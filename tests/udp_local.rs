use bytes::Bytes;
use carp::keys::Identity;
use carp::masque::ConnectIp;
use carp::socks5::{self, SocksOptions};
use carp::tcp::TunnelClient;
use carp::udp::{self, UdpTunnel};
use carp::varint;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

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

async fn start_ip_echo(identity: &Identity) -> SocketAddr {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls(identity)).unwrap(),
    ));
    config.transport_config(Arc::new(transport));
    let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut frame_buffer = Vec::new();
        let (_kind, block) = read_frame(&mut recv, &mut frame_buffer).await.unwrap();
        let fields = carp::qpack::decode_fields(&block).unwrap();
        assert!(fields
            .iter()
            .any(|field| field.name == ":protocol"
                && field.value.as_deref() == Some("cf-connect-ip")));
        write_frame(&mut send, 0x01, &carp::qpack::encode_status(200)).await;
        loop {
            let datagram = match conn.read_datagram().await {
                Ok(datagram) => datagram,
                Err(_) => break,
            };
            let (quarter, quarter_len) = varint::get(&datagram).unwrap();
            let (_, context_len) = varint::get(&datagram[quarter_len..]).unwrap();
            let packet = &datagram[quarter_len + context_len..];
            let Some((src, payload)) = udp::parse_udp(packet) else {
                continue;
            };
            if packet.len() < 28 || packet[0] >> 4 != 4 {
                continue;
            }
            let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let dst_port = u16::from_be_bytes([packet[22], packet[23]]);
            let reply = udp::build_ipv4_udp(
                dst_ip,
                match src.ip() {
                    std::net::IpAddr::V4(ip) => ip,
                    _ => Ipv4Addr::UNSPECIFIED,
                },
                dst_port,
                src.port(),
                &payload,
            );
            let mut out = Vec::new();
            varint::put(&mut out, quarter);
            varint::put(&mut out, 0);
            out.extend_from_slice(&reply);
            let _ = conn.send_datagram(Bytes::from(out));
        }
    });
    addr
}

#[tokio::test]
async fn udp_flows_roundtrip_through_connect_ip() {
    let server = Identity::generate().unwrap();
    let addr = start_ip_echo(&server).await;
    let client = Identity::generate().unwrap();
    let tunnel = ConnectIp::dial(&client, "localhost", None, addr, Duration::from_secs(5), 0)
        .await
        .unwrap();
    let (datagrams, _capsules) = tunnel.split();
    let udp = Arc::new(UdpTunnel::new(
        Arc::new(datagrams),
        "172.16.0.2",
        "2606:4700::2",
    ));
    tokio::spawn(udp.clone().run());

    let remote: SocketAddr = "10.0.0.9:9999".parse().unwrap();
    let (first, mut receiver) = udp.subscribe(remote).unwrap();
    let (second, mut second_receiver) = udp.subscribe(remote).unwrap();
    udp.send(first, b"ping").unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed[..], b"ping");
    udp.send(second, b"pong").unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), second_receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed[..], b"pong");
    assert!(receiver.try_recv().is_err());
}

#[tokio::test]
async fn socks5_udp_associate_relays_datagrams() {
    let server = Identity::generate().unwrap();
    let addr = start_ip_echo(&server).await;
    let client = Identity::generate().unwrap();
    let tunnel = ConnectIp::dial(&client, "localhost", None, addr, Duration::from_secs(5), 0)
        .await
        .unwrap();
    let (datagrams, _capsules) = tunnel.split();
    let udp = Arc::new(UdpTunnel::new(
        Arc::new(datagrams),
        "172.16.0.2",
        "2606:4700::2",
    ));
    tokio::spawn(udp.clone().run());

    let proxy_identity = Identity::generate().unwrap();
    let l4_endpoint = {
        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(1 << 20));
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_tls(&proxy_identity)).unwrap(),
        ));
        config.transport_config(Arc::new(transport));
        let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            if let Some(incoming) = endpoint.accept().await {
                if let Ok(conn) = incoming.await {
                    let _ = conn.closed().await;
                }
            }
        });
        addr
    };
    let proxy = Arc::new(
        carp::masque::Proxy::connect(
            &proxy_identity,
            l4_endpoint,
            None,
            Duration::from_secs(5),
            0,
        )
        .await
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = listener.local_addr().unwrap();
    tokio::spawn(socks5::serve_on(
        listener,
        TunnelClient::l4(proxy),
        SocksOptions {
            bind: socks_addr,
            username: String::new(),
            password: String::new(),
            dns: None,
            udp: Some(udp),
        },
    ));

    let mut control = tokio::net::TcpStream::connect(socks_addr).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).await.unwrap();
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0, 1, 10, 0, 0, 9];
    packet.extend_from_slice(&9999u16.to_be_bytes());
    packet.extend_from_slice(b"udp-ping");
    socket.send_to(&packet, relay).await.unwrap();
    let mut buf = vec![0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[10..n], b"udp-ping");
}
