use bytes::Bytes;
use carp::http_proxy::{self, HttpProxyOptions};
use carp::keys::Identity;
use carp::masque::Proxy;
use carp::qpack;
use carp::socks5::{self, SocksOptions};
use carp::tcp::TunnelClient;
use carp::varint;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, RecvStream, SendStream, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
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

async fn read_frame(recv: &mut RecvStream, buf: &mut Vec<u8>) -> Option<(u64, Vec<u8>)> {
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

async fn write_frame(send: &mut SendStream, kind: u64, payload: &[u8]) {
    let mut out = Vec::new();
    varint::put(&mut out, kind);
    varint::put(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    send.write_all(&out).await.unwrap();
}

async fn start_h3_proxy(identity: &Identity) -> (Endpoint, SocketAddr) {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls(identity)).unwrap(),
    ));
    config.transport_config(Arc::new(transport));
    let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let task_endpoint = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = task_endpoint.accept().await {
            let conn = incoming.await.unwrap();
            tokio::spawn(async move {
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut frame_buffer = Vec::new();
                    tokio::spawn(async move {
                        let Some((kind, block)) = read_frame(&mut recv, &mut frame_buffer).await
                        else {
                            return;
                        };
                        assert_eq!(kind, 0x01);
                        let fields = qpack::decode_fields(&block).unwrap();
                        let authority = fields
                            .iter()
                            .find(|field| field.name == ":authority")
                            .and_then(|field| field.value.clone())
                            .unwrap();
                        assert!(fields.iter().any(|field| field.name == ":method"));
                        let mut tcp = tokio::net::TcpStream::connect(authority.as_ref())
                            .await
                            .unwrap();
                        write_frame(&mut send, 0x01, &qpack::encode_status(200)).await;
                        let (mut tcp_read, mut tcp_write) = tcp.split();
                        let h3_to_tcp = async move {
                            loop {
                                match read_frame(&mut recv, &mut frame_buffer).await {
                                    Some((0, data)) => {
                                        if tcp_write.write_all(&data).await.is_err() {
                                            break;
                                        }
                                    }
                                    Some(_) => {}
                                    None => break,
                                }
                            }
                            let _ = tcp_write.shutdown().await;
                        };
                        let tcp_to_h3 = async move {
                            let mut buf = vec![0u8; 8192];
                            loop {
                                match tcp_read.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => write_frame(&mut send, 0x00, &buf[..n]).await,
                                }
                            }
                            let _ = send.finish();
                        };
                        tokio::join!(h3_to_tcp, tcp_to_h3);
                    });
                }
            });
        }
    });
    (endpoint, addr)
}

async fn start_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn start_sink(expected: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = vec![0u8; expected];
        stream.read_exact(&mut received).await.unwrap();
        stream.write_all(b"ok").await.unwrap();
    });
    addr
}

async fn proxy_to(endpoint: SocketAddr) -> Arc<Proxy> {
    let identity = Identity::generate().unwrap();
    Arc::new(
        Proxy::connect(&identity, endpoint, None, Duration::from_secs(5), 0)
            .await
            .unwrap(),
    )
}

#[tokio::test]
async fn socks5_connect_reaches_target_through_http3() {
    let server = Identity::generate().unwrap();
    let (_endpoint, h3_addr) = start_h3_proxy(&server).await;
    let echo = start_echo().await;
    let proxy = proxy_to(h3_addr).await;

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
            udp: None,
        },
    ));

    let mut client = tokio::net::TcpStream::connect(socks_addr).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);

    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(
        &echo
            .ip()
            .to_string()
            .parse::<std::net::Ipv4Addr>()
            .unwrap()
            .octets(),
    );
    request.extend_from_slice(&echo.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    client.write_all(b"hello socks").await.unwrap();
    let mut echoed = vec![0u8; 11];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"hello socks");
}

#[tokio::test]
async fn socks5_large_transfer_uses_bidirectional_relay() {
    let server = Identity::generate().unwrap();
    let (_endpoint, h3_addr) = start_h3_proxy(&server).await;
    let echo = start_echo().await;
    let proxy = proxy_to(h3_addr).await;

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
            udp: None,
        },
    ));

    let mut client = tokio::net::TcpStream::connect(socks_addr).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);

    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(
        &echo
            .ip()
            .to_string()
            .parse::<std::net::Ipv4Addr>()
            .unwrap()
            .octets(),
    );
    request.extend_from_slice(&echo.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    let payload = (0..2 * 1024 * 1024)
        .map(|offset| (offset % 241) as u8)
        .collect::<Vec<_>>();
    let expected = payload.clone();
    let mut echoed = vec![0u8; payload.len()];
    let (mut read, mut write) = client.into_split();
    let writer = tokio::spawn(async move { write.write_all(&payload).await });
    tokio::time::timeout(Duration::from_secs(10), read.read_exact(&mut echoed))
        .await
        .expect("timed out reading the echoed SOCKS payload")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("timed out writing the SOCKS payload")
        .unwrap()
        .unwrap();
    assert_eq!(echoed, expected);
}

#[tokio::test]
async fn http_connect_reaches_target_through_http3() {
    let server = Identity::generate().unwrap();
    let (_endpoint, h3_addr) = start_h3_proxy(&server).await;
    let echo = start_echo().await;
    let proxy = proxy_to(h3_addr).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    tokio::spawn(http_proxy::serve_on(
        listener,
        TunnelClient::l4(proxy),
        HttpProxyOptions {
            bind: http_addr,
            username: String::new(),
            password: String::new(),
            dns: None,
        },
    ));

    let mut client = tokio::net::TcpStream::connect(http_addr).await.unwrap();
    let request = format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));

    client.write_all(b"hello http").await.unwrap();
    let mut echoed = vec![0u8; 10];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"hello http");
}

#[tokio::test]
async fn http_forward_request_reaches_target_through_http3() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let server = Identity::generate().unwrap();
    let (_endpoint, h3_addr) = start_h3_proxy(&server).await;
    let proxy = proxy_to(h3_addr).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    tokio::spawn(http_proxy::serve_on(
        listener,
        TunnelClient::l4(proxy),
        HttpProxyOptions {
            bind: http_addr,
            username: String::new(),
            password: String::new(),
            dns: None,
        },
    ));

    let mut client = tokio::net::TcpStream::connect(http_addr).await.unwrap();
    let request = format!(
        "GET http://{origin_addr}/hello HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.ends_with("ok"));
}

#[tokio::test]
async fn large_transfer_uses_the_direct_l4_stream() {
    let server = Identity::generate().unwrap();
    let (_endpoint, h3_addr) = start_h3_proxy(&server).await;
    let echo = start_echo().await;
    let proxy = proxy_to(h3_addr).await;
    let stream = TunnelClient::l4(proxy)
        .dial(&echo.to_string())
        .await
        .unwrap();

    let payload = (0..2 * 1024 * 1024)
        .map(|offset| (offset % 251) as u8)
        .collect::<Vec<_>>();
    let mut echoed = vec![0u8; payload.len()];
    let (mut read, mut write) = tokio::io::split(stream);
    let expected = payload.clone();
    let writer = tokio::spawn(async move { write.write_all(&payload).await });
    tokio::time::timeout(Duration::from_secs(10), read.read_exact(&mut echoed))
        .await
        .expect("timed out reading the echoed payload")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("timed out writing the payload")
        .unwrap()
        .unwrap();
    assert_eq!(echoed, expected);
}

#[tokio::test]
async fn owned_bytes_write_handles_a_large_payload() {
    let server = Identity::generate().unwrap();
    let (_endpoint, h3_addr) = start_h3_proxy(&server).await;
    let payload = (0..2 * 1024 * 1024)
        .map(|offset| (offset % 239) as u8)
        .collect::<Vec<_>>();
    let sink = start_sink(payload.len()).await;
    let proxy = proxy_to(h3_addr).await;
    let mut stream = TunnelClient::l4(proxy)
        .dial(&sink.to_string())
        .await
        .unwrap();

    stream.write_bytes(Bytes::from(payload)).await.unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
}
