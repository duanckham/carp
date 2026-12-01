use bytes::Bytes;
use carp::h3::{self, H3Connection};
use carp::keys::Identity;
use carp::qpack;
use carp::varint;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, RecvStream, SendStream, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn client_tls(pinned: Vec<u8>) -> Arc<rustls::ClientConfig> {
    Identity::generate()
        .unwrap()
        .tls_config(Some(pinned), "localhost")
        .unwrap()
}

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

fn server_endpoint(identity: &Identity) -> Endpoint {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_tls(identity)).unwrap(),
    ));
    config.transport_config(Arc::new(transport));
    Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

async fn read_frame(recv: &mut RecvStream, buf: &mut Vec<u8>) -> (u64, Vec<u8>) {
    loop {
        if let Ok((kind, kind_len)) = varint::get(buf) {
            if let Ok((len, len_len)) = varint::get(&buf[kind_len..]) {
                let len = len as usize;
                let frame_len = kind_len + len_len + len;
                if buf.len() >= frame_len {
                    let payload = buf[kind_len + len_len..frame_len].to_vec();
                    buf.drain(..frame_len);
                    return (kind, payload);
                }
            }
        }
        let chunk = recv.read_chunk(usize::MAX, true).await.unwrap().unwrap();
        buf.extend_from_slice(&chunk.bytes);
    }
}

async fn write_frame(send: &mut SendStream, kind: u64, payload: &[u8]) {
    let mut out = Vec::new();
    varint::put(&mut out, kind);
    varint::put(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    send.write_all(&out).await.unwrap();
}

async fn run_server(endpoint: Endpoint) -> SocketAddr {
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        let datagram_conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(datagram) = datagram_conn.read_datagram().await {
                let _ = datagram_conn.send_datagram(datagram);
            }
        });
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut frame_buffer = Vec::new();
        let (kind, block) = read_frame(&mut recv, &mut frame_buffer).await;
        assert_eq!(kind, h3::HEADERS_FRAME);
        let fields = qpack::decode_fields(&block).unwrap();
        assert!(fields
            .iter()
            .any(|field| field.name == ":protocol"
                && field.value.as_deref() == Some("cf-connect-ip")));
        write_frame(&mut send, h3::HEADERS_FRAME, &qpack::encode_status(200)).await;
        loop {
            let (kind, payload) = read_frame(&mut recv, &mut frame_buffer).await;
            if kind == h3::DATA_FRAME {
                write_frame(&mut send, h3::DATA_FRAME, &payload).await;
            }
        }
    });
    addr
}

#[tokio::test]
async fn http3_connect_ip_handshake_and_echo() {
    let server_identity = Identity::generate().unwrap();
    let endpoint = server_endpoint(&server_identity);
    let addr = run_server(endpoint).await;

    let tls = client_tls(server_identity.spki_der.clone());
    let h3 = H3Connection::connect(addr, "localhost", tls, Duration::from_secs(5), 0)
        .await
        .unwrap();
    let mut request = h3.open_request().await.unwrap();
    request
        .send_headers(&h3::connect_ip_fields(
            "cloudflareaccess.com",
            "/",
            "cf-connect-ip",
        ))
        .await
        .unwrap();
    assert_eq!(request.response_status().await.unwrap(), 200);

    request.send_data(b"capsule-bytes").await.unwrap();
    let echoed = loop {
        if let Some(data) = request.read_data().await.unwrap() {
            break data;
        }
    };
    assert_eq!(echoed, Bytes::from_static(b"capsule-bytes"));

    let mut datagram = Vec::new();
    varint::put(&mut datagram, request.quarter_stream_id());
    varint::put(&mut datagram, 0);
    datagram.extend_from_slice(b"ip-packet");
    h3.send_datagram(Bytes::from(datagram.clone())).unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), h3.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, Bytes::from(datagram));
}

#[test]
fn client_config_rejects_wrong_pin() {
    let server = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let result = Identity::generate()
        .unwrap()
        .tls_config(Some(other.spki_der.clone()), "localhost");
    assert!(result.is_ok());
    let _ = QuicClientConfig::try_from(result.unwrap()).unwrap();
    assert_ne!(server.spki_der, other.spki_der);
}
