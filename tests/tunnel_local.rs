use bytes::Bytes;
use carp::keys::Identity;
use carp::masque::TransportHealth;
use carp::tun::IpDevice;
use carp::tunnel::{self, TunnelOptions};
use carp::varint;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

fn server_tls(identity: &Identity) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = CertificateDer::from(identity.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.pkcs8_der.clone()));
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    config.alpn_protocols = vec![b"h3".to_vec()];
    Arc::new(config)
}

async fn read_frame(recv: &mut quinn::RecvStream, buf: &mut Vec<u8>) -> Option<(u64, Vec<u8>)> {
    loop {
        if let Ok((kind, kind_len)) = varint::get(buf) {
            if let Ok((len, len_len)) = varint::get(&buf[kind_len..]) {
                let len = len as usize;
                let frame_len = kind_len + len_len + len;
                if buf.len() >= frame_len {
                    let payload = buf[kind_len + len_len..frame_len].to_vec();
                    buf.drain(..frame_len);
                    return Some((kind, payload));
                }
            }
        }
        match recv.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk.bytes),
            _ => return None,
        }
    }
}

async fn write_frame(send: &mut quinn::SendStream, kind: u64, payload: &[u8]) {
    let mut out = Vec::new();
    varint::put(&mut out, kind);
    varint::put(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    send.write_all(&out).await.unwrap();
}

async fn start_echo(identity: &Identity) -> std::net::SocketAddr {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls(identity)).unwrap(),
    ));
    config.transport_config(Arc::new(transport));
    let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn = incoming.await.unwrap();
            tokio::spawn(async move {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let mut frame_buffer = Vec::new();
                let Some((_kind, block)) = read_frame(&mut recv, &mut frame_buffer).await else {
                    return;
                };
                let fields = carp::qpack::decode_fields(&block).unwrap();
                assert!(fields.iter().any(|field| field.name == ":protocol"
                    && field.value.as_deref() == Some("cf-connect-ip")));
                write_frame(&mut send, 0x01, &carp::qpack::encode_status(200)).await;
                while let Ok(datagram) = conn.read_datagram().await {
                    let (quarter, quarter_len) = varint::get(&datagram).unwrap();
                    let (_, context_len) = varint::get(&datagram[quarter_len..]).unwrap();
                    let mut out = Vec::new();
                    varint::put(&mut out, quarter);
                    varint::put(&mut out, 0);
                    out.extend_from_slice(&datagram[quarter_len + context_len..]);
                    let _ = conn.send_datagram(Bytes::from(out));
                }
            });
        }
    });
    addr
}

struct MockDevice {
    to_tunnel: mpsc::UnboundedReceiver<Vec<u8>>,
    from_tunnel: mpsc::UnboundedSender<Vec<u8>>,
}

impl IpDevice for MockDevice {
    fn read_packet<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            match self.to_tunnel.recv().await {
                Some(packet) => {
                    let n = packet.len().min(buf.len());
                    buf[..n].copy_from_slice(&packet[..n]);
                    Ok(n)
                }
                None => std::future::pending().await,
            }
        })
    }

    fn write_packet<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let _ = self.from_tunnel.send(packet.to_vec());
            Ok(())
        })
    }
}

#[tokio::test]
async fn tunnel_loop_carries_packets_both_ways() {
    let server = Identity::generate().unwrap();
    let addr = start_echo(&server).await;
    let client = Identity::generate().unwrap();
    let (to_tunnel_tx, to_tunnel_rx) = mpsc::unbounded_channel();
    let (from_tunnel_tx, mut from_tunnel_rx) = mpsc::unbounded_channel();
    let mut device = MockDevice {
        to_tunnel: to_tunnel_rx,
        from_tunnel: from_tunnel_tx,
    };
    let options = TunnelOptions {
        sni: "localhost".to_string(),
        endpoint: addr,
        endpoints: vec![addr],
        fallback_endpoints: Vec::new(),
        transport_health: Arc::new(TransportHealth::default()),
        pinned_key: None,
        keepalive: Duration::from_secs(5),
        initial_packet_size: 0,
        http2: false,
        mtu: 1280,
        reconnect_delay: Duration::from_millis(50),
        always_reconnect: true,
        on_connect: String::new(),
        on_disconnect: String::new(),
        hook_env: Vec::new(),
    };
    let task = tokio::spawn(async move {
        tunnel::maintain(&client, &options, &mut device).await;
    });

    to_tunnel_tx.send(b"packet-out".to_vec()).unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), from_tunnel_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, b"packet-out");
    task.abort();
}
