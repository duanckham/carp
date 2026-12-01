use crate::capsule;
use crate::hooks;
use crate::keys::Identity;
use crate::masque::{DatagramTransport, DialOptions, IpConnection, TransportHealth};
use crate::tun::IpDevice;
use crate::{log_info, log_warn};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub struct TunnelOptions {
    pub sni: String,
    pub endpoint: SocketAddr,
    pub endpoints: Vec<SocketAddr>,
    pub fallback_endpoints: Vec<SocketAddr>,
    pub transport_health: Arc<TransportHealth>,
    pub pinned_key: Option<Vec<u8>>,
    pub keepalive: Duration,
    pub initial_packet_size: u16,
    pub http2: bool,
    pub mtu: usize,
    pub reconnect_delay: Duration,
    pub always_reconnect: bool,
    pub on_connect: String,
    pub on_disconnect: String,
    pub hook_env: Vec<(String, String)>,
}

pub async fn maintain(identity: &Identity, options: &TunnelOptions, device: &mut dyn IpDevice) {
    let mut buffer = vec![0u8; options.mtu + 1];
    loop {
        if !options.always_reconnect {
            log_info!("Tunnel idle. Waiting for outbound activity before reconnecting...");
            match device.read_packet(&mut buffer).await {
                Ok(n) => log_info!("Detected outbound activity ({n} bytes). Reconnecting..."),
                Err(err) => {
                    log_warn!("Failed to read from TUN device while waiting for activity: {err}");
                    tokio::time::sleep(options.reconnect_delay).await;
                    continue;
                }
            }
        }

        log_info!("Establishing MASQUE connection to {}", options.endpoint);
        let tunnel = IpConnection::dial_with_fallback(
            DialOptions {
                identity,
                server_name: &options.sni,
                pinned: options.pinned_key.clone(),
                keepalive: options.keepalive,
                initial_packet_size: options.initial_packet_size,
                http2: options.http2,
            },
            &options.endpoints,
            &options.fallback_endpoints,
            &options.transport_health,
        )
        .await;
        let tunnel = match tunnel {
            Ok(tunnel) => tunnel,
            Err(err) => {
                log_warn!("Failed to connect tunnel: {err}");
                tokio::time::sleep(options.reconnect_delay).await;
                continue;
            }
        };
        log_info!("Connected to MASQUE server");
        hooks::run(
            &options.on_connect,
            "connect",
            &with_endpoint(&options.hook_env, options.endpoint),
        );

        let (datagrams, mut capsules) = tunnel.split();
        tokio::spawn(async move {
            loop {
                match capsules.next_capsule().await {
                    Ok(Some(capsule))
                        if capsule.kind == capsule::ADDRESS_ASSIGN
                            || capsule.kind == capsule::ROUTE_ADVERTISEMENT =>
                    {
                        let ranges = if capsule.kind == capsule::ADDRESS_ASSIGN {
                            capsule::parse_address_assign(&capsule.value)
                        } else {
                            capsule::parse_route_advertisement(&capsule.value)
                        };
                        if let Some(ranges) = ranges {
                            for range in ranges {
                                log_info!(
                                    "Tunnel address assignment: {:?}/{}",
                                    range.start,
                                    range.prefix_len
                                );
                            }
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        });

        let result = forward(device, &datagrams, &mut buffer).await;
        if let Err(err) = result {
            log_warn!("Tunnel connection lost: {err}. Reconnecting...");
        }
        hooks::run(
            &options.on_disconnect,
            "disconnect",
            &with_endpoint(&options.hook_env, options.endpoint),
        );
        datagrams.close();
        tokio::time::sleep(options.reconnect_delay).await;
    }
}

fn with_endpoint(base: &[(String, String)], endpoint: SocketAddr) -> Vec<(String, String)> {
    let mut env = base.to_vec();
    env.push(("CARP_ENDPOINT".to_string(), endpoint.to_string()));
    env
}

async fn forward(
    device: &mut dyn IpDevice,
    datagrams: &DatagramTransport,
    buffer: &mut [u8],
) -> crate::Result<()> {
    loop {
        tokio::select! {
            read = device.read_packet(buffer) => {
                let n = read?;
                if n > 0 {
                    if let Err(err) = datagrams.send_packet(&buffer[..n]) {
                        log_warn!("Error writing to IP connection: {err}, continuing...");
                    }
                }
            }
            packet = datagrams.recv_packet() => {
                let packet = packet?;
                if let Err(err) = device.write_packet(&packet).await {
                    log_warn!("Error writing to TUN device: {err}, continuing...");
                }
            }
        }
    }
}
