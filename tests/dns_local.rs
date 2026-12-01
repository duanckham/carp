use carp::dns::{self, InTunnelDns};
use carp::keys::{insecure_tls_config, Identity};
use carp::masque::Proxy;
use carp::qpack;
use carp::tcp::TunnelClient;
use carp::varint;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

async fn start_h3_proxy(identity: &Identity) -> SocketAddr {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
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
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut frame_buffer = Vec::new();
                    tokio::spawn(async move {
                        let Some((_kind, block)) = read_frame(&mut recv, &mut frame_buffer).await
                        else {
                            return;
                        };
                        let fields = qpack::decode_fields(&block).unwrap();
                        let authority = fields
                            .iter()
                            .find(|field| field.name == ":authority")
                            .and_then(|field| field.value.clone())
                            .unwrap();
                        let mut tcp = tokio::net::TcpStream::connect(authority.as_ref())
                            .await
                            .unwrap();
                        write_frame(&mut send, 0x01, &qpack::encode_status(200)).await;
                        let mut buf = vec![0u8; 8192];
                        loop {
                            tokio::select! {
                                frame = read_frame(&mut recv, &mut frame_buffer) => {
                                    match frame {
                                        Some((0, data)) => {
                                            if tcp.write_all(&data).await.is_err() {
                                                break;
                                            }
                                        }
                                        Some(_) => {}
                                        None => break,
                                    }
                                }
                                read = tcp.read(&mut buf) => {
                                    match read {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => write_frame(&mut send, 0x00, &buf[..n]).await,
                                    }
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    addr
}

async fn start_dot_server() -> (SocketAddr, Identity) {
    let identity = Identity::generate().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls(&identity));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        break;
                    }
                    let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    let response = answer(&query);
                    let mut framed = (response.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&response);
                    if stream.write_all(&framed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, identity)
}

async fn start_tcp_dns_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        break;
                    }
                    let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    let response = answer(&query);
                    let mut framed = (response.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&response);
                    if stream.write_all(&framed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn answer(query: &[u8]) -> Vec<u8> {
    let mut offset = 12;
    loop {
        let len = query[offset] as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        offset += 1 + len;
    }
    let question = &query[12..offset + 4];
    let query_type = u16::from_be_bytes([query[offset], query[offset + 1]]);
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    let answers = if query_type == 1 { 1u16 } else { 0u16 };
    response.extend_from_slice(&answers.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(question);
    if answers == 1 {
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    }
    response
}

#[tokio::test]
async fn resolves_names_over_dot_inside_connect_stream() {
    let (dot_addr, _dot_identity) = start_dot_server().await;
    let h3_identity = Identity::generate().unwrap();
    let h3_addr = start_h3_proxy(&h3_identity).await;
    let client = Identity::generate().unwrap();
    let proxy = Arc::new(
        Proxy::connect(&client, h3_addr, None, Duration::from_secs(5), 0)
            .await
            .unwrap(),
    );
    let resolver = InTunnelDns::with_tls(
        TunnelClient::l4(proxy),
        vec![dot_addr],
        Duration::from_secs(5),
        insecure_tls_config().unwrap(),
    );
    let addresses = resolver.resolve("example.com").await.unwrap();
    assert!(addresses.contains(&IpAddr::V4("1.2.3.4".parse().unwrap())));
}

#[tokio::test]
async fn resolves_names_over_tcp_inside_connect_stream() {
    let dns_addr = start_tcp_dns_server().await;
    let h3_identity = Identity::generate().unwrap();
    let h3_addr = start_h3_proxy(&h3_identity).await;
    let client = Identity::generate().unwrap();
    let proxy = Arc::new(
        Proxy::connect(&client, h3_addr, None, Duration::from_secs(5), 0)
            .await
            .unwrap(),
    );
    let resolver = InTunnelDns::new(
        TunnelClient::l4(proxy),
        vec![dns_addr],
        Duration::from_secs(5),
    )
    .unwrap();
    let addresses = resolver.resolve("example.com").await.unwrap();
    assert!(addresses.contains(&IpAddr::V4("1.2.3.4".parse().unwrap())));
}

#[test]
fn query_and_answer_roundtrip() {
    let query = dns::build_query("example.com", 1, 7);
    let response = answer(&query);
    assert_eq!(
        dns::parse_response(&response),
        vec![IpAddr::V4("1.2.3.4".parse().unwrap())]
    );
}
