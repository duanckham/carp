use crate::qpack;
use crate::varint;
use crate::Result;
use bytes::{Buf, Bytes, BytesMut};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, ConnectionId, ConnectionIdGenerator, Endpoint, EndpointConfig, RecvStream,
    SendStream, TransportConfig,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const DATA_FRAME: u64 = 0x00;
pub const HEADERS_FRAME: u64 = 0x01;
pub const SETTINGS_FRAME: u64 = 0x04;
pub const GOAWAY_FRAME: u64 = 0x07;

pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
pub const SETTINGS_H3_DATAGRAM: u64 = 0x33;
pub const SETTINGS_H3_DATAGRAM_LEGACY: u64 = 0x276;

const CONTROL_STREAM: u64 = 0x00;
const QPACK_ENCODER_STREAM: u64 = 0x02;
const QPACK_DECODER_STREAM: u64 = 0x03;
const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
const CONNECTION_ID_LENGTH: usize = 20;

struct FixedLengthCidGenerator;

static CID_FALLBACK: AtomicU64 = AtomicU64::new(1);

impl ConnectionIdGenerator for FixedLengthCidGenerator {
    fn cid_len(&self) -> usize {
        CONNECTION_ID_LENGTH
    }

    fn generate_cid(&mut self) -> ConnectionId {
        let mut bytes = [0u8; CONNECTION_ID_LENGTH];
        if let Err(err) = getrandom::fill(&mut bytes) {
            crate::log_warn!("Secure random unavailable for QUIC connection ID: {err}");
            let count = CID_FALLBACK.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos() as u64)
                .unwrap_or(0);
            let mut seed = count ^ nanos;
            for byte in &mut bytes {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = seed as u8;
            }
        }
        ConnectionId::new(&bytes)
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[derive(Debug)]
pub enum Frame {
    Headers(Vec<u8>),
    Data(Bytes),
    Other(u64, Vec<u8>),
}

pub struct H3Connection {
    _endpoint: Endpoint,
    conn: quinn::Connection,
    _control: SendStream,
    _encoder: SendStream,
    _decoder: SendStream,
}

impl H3Connection {
    pub async fn connect(
        remote: SocketAddr,
        server_name: &str,
        tls: Arc<rustls::ClientConfig>,
        keepalive: Duration,
        initial_packet_size: u16,
    ) -> Result<Self> {
        let quic_tls = QuicClientConfig::try_from(tls)?;
        let mut client_config = ClientConfig::new(Arc::new(quic_tls));
        let mut transport = TransportConfig::default();
        transport.keep_alive_interval((!keepalive.is_zero()).then_some(keepalive));
        transport.max_idle_timeout(Some(Duration::from_secs(90).try_into()?));
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        if initial_packet_size > 0 {
            transport.initial_mtu(initial_packet_size);
            transport.mtu_discovery_config(None);
        }
        client_config.transport_config(Arc::new(transport));

        let bind = if remote.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let socket = std::net::UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let runtime = quinn::default_runtime().ok_or("no async runtime available for QUIC")?;
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.cid_generator(|| Box::new(FixedLengthCidGenerator));
        let mut endpoint = Endpoint::new(endpoint_config, None, socket, runtime)?;
        endpoint.set_default_client_config(client_config);
        let conn = endpoint.connect(remote, server_name)?.await?;

        let mut control = conn.open_uni().await?;
        let mut header = Vec::new();
        varint::put(&mut header, CONTROL_STREAM);
        write_frame(&mut header, SETTINGS_FRAME, &settings_payload());
        control.write_all(&header).await?;

        let mut encoder = conn.open_uni().await?;
        encoder
            .write_all(&varint::encode(QPACK_ENCODER_STREAM))
            .await?;
        let mut decoder = conn.open_uni().await?;
        decoder
            .write_all(&varint::encode(QPACK_DECODER_STREAM))
            .await?;

        Ok(Self {
            _endpoint: endpoint,
            conn,
            _control: control,
            _encoder: encoder,
            _decoder: decoder,
        })
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    pub async fn open_request(&self) -> Result<H3Stream> {
        let (send, recv) = self.conn.open_bi().await?;
        let stream_id = u64::from(send.id());
        Ok(H3Stream {
            send,
            recv,
            buffer: BytesMut::new(),
            stream_id,
            finished: false,
        })
    }

    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    pub fn send_datagram(&self, payload: Bytes) -> Result<()> {
        self.conn.send_datagram(payload)?;
        Ok(())
    }

    pub async fn read_datagram(&self) -> Result<Bytes> {
        Ok(self.conn.read_datagram().await?)
    }

    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    pub async fn closed(&self) -> quinn::ConnectionError {
        self.conn.closed().await
    }

    pub fn close(&self, reason: &str) {
        self.conn.close(0u32.into(), reason.as_bytes());
    }
}

fn settings_payload() -> Vec<u8> {
    let mut out = Vec::new();
    for (id, value) in [
        (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0),
        (SETTINGS_QPACK_BLOCKED_STREAMS, 0),
        (SETTINGS_MAX_FIELD_SECTION_SIZE, 1 << 20),
        (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
        (SETTINGS_H3_DATAGRAM, 1),
        (SETTINGS_H3_DATAGRAM_LEGACY, 1),
    ] {
        varint::put(&mut out, id);
        varint::put(&mut out, value);
    }
    out
}

fn write_frame(out: &mut Vec<u8>, kind: u64, payload: &[u8]) {
    varint::put(out, kind);
    varint::put(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

pub struct H3Stream {
    send: SendStream,
    recv: RecvStream,
    buffer: BytesMut,
    stream_id: u64,
    finished: bool,
}

impl H3Stream {
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    pub fn quarter_stream_id(&self) -> u64 {
        self.stream_id / 4
    }

    pub async fn send_headers(&mut self, fields: &[(&str, &str)]) -> Result<()> {
        let block = qpack::encode_fields(fields);
        let mut frame = Vec::with_capacity(block.len() + 16);
        write_frame(&mut frame, HEADERS_FRAME, &block);
        self.send.write_all(&frame).await?;
        Ok(())
    }

    pub async fn send_data(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(data.len() + 16);
        write_frame(&mut frame, DATA_FRAME, data);
        self.send.write_all(&frame).await?;
        Ok(())
    }

    pub fn finish(&mut self) -> Result<()> {
        if !self.finished {
            self.finished = true;
            self.send.finish()?;
        }
        Ok(())
    }

    pub fn reset(&mut self, code: u32) {
        self.finished = true;
        let _ = self.send.reset(code.into());
    }

    async fn fill(&mut self) -> Result<()> {
        match self.recv.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => {
                self.buffer.extend_from_slice(&chunk.bytes);
                Ok(())
            }
            Ok(None) => Err("HTTP/3 stream closed".into()),
            Err(err) => Err(Box::new(err)),
        }
    }

    pub async fn next_frame(&mut self) -> Result<Frame> {
        loop {
            if let Some(frame) = self.take_frame()? {
                return Ok(frame);
            }
            self.fill().await?;
        }
    }

    fn take_frame(&mut self) -> Result<Option<Frame>> {
        if self.buffer.is_empty() {
            return Ok(None);
        }
        let (kind, kind_len) = match varint::get(&self.buffer) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let (len, len_len) = match varint::get(&self.buffer[kind_len..]) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let len = usize::try_from(len)?;
        if len > MAX_FRAME_SIZE {
            return Err("HTTP/3 frame exceeds size limit".into());
        }
        let header = kind_len + len_len;
        if self.buffer.len() < header + len {
            return Ok(None);
        }
        self.buffer.advance(header);
        let payload = self.buffer.split_to(len).freeze();
        Ok(Some(match kind {
            HEADERS_FRAME => Frame::Headers(payload.to_vec()),
            DATA_FRAME => Frame::Data(payload),
            other => Frame::Other(other, payload.to_vec()),
        }))
    }

    pub async fn response_status(&mut self) -> Result<u16> {
        loop {
            match self.next_frame().await? {
                Frame::Headers(block) => {
                    let fields = qpack::decode_fields(&block)?;
                    if let Some(status) = qpack::status_from_fields(&fields) {
                        if (100..200).contains(&status) {
                            continue;
                        }
                        return Ok(status);
                    }
                    return Err("response is missing :status".into());
                }
                Frame::Data(_) | Frame::Other(_, _) => continue,
            }
        }
    }

    pub fn split(self) -> (H3ReadHalf, H3WriteHalf) {
        (
            H3ReadHalf {
                recv: self.recv,
                buffer: self.buffer,
            },
            H3WriteHalf {
                send: self.send,
                finished: self.finished,
            },
        )
    }

    pub async fn read_data(&mut self) -> Result<Option<Bytes>> {
        loop {
            match self.next_frame().await {
                Ok(Frame::Data(data)) => return Ok(Some(data)),
                Ok(Frame::Headers(_)) | Ok(Frame::Other(_, _)) => continue,
                Err(err) => {
                    if err.to_string().contains("stream closed") {
                        return Ok(None);
                    }
                    return Err(err);
                }
            }
        }
    }
}

pub struct H3ReadHalf {
    recv: RecvStream,
    buffer: BytesMut,
}

impl H3ReadHalf {
    async fn fill(&mut self) -> Result<()> {
        match self.recv.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => {
                self.buffer.extend_from_slice(&chunk.bytes);
                Ok(())
            }
            Ok(None) => Err("HTTP/3 stream closed".into()),
            Err(err) => Err(Box::new(err)),
        }
    }

    fn take_frame(&mut self) -> Result<Option<Frame>> {
        if self.buffer.is_empty() {
            return Ok(None);
        }
        let (kind, kind_len) = match varint::get(&self.buffer) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let (len, len_len) = match varint::get(&self.buffer[kind_len..]) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let len = usize::try_from(len)?;
        if len > MAX_FRAME_SIZE {
            return Err("HTTP/3 frame exceeds size limit".into());
        }
        let header = kind_len + len_len;
        if self.buffer.len() < header + len {
            return Ok(None);
        }
        self.buffer.advance(header);
        let payload = self.buffer.split_to(len).freeze();
        Ok(Some(match kind {
            HEADERS_FRAME => Frame::Headers(payload.to_vec()),
            DATA_FRAME => Frame::Data(payload),
            other => Frame::Other(other, payload.to_vec()),
        }))
    }

    pub async fn read_data(&mut self) -> Result<Option<Bytes>> {
        loop {
            while let Some(frame) = self.take_frame()? {
                if let Frame::Data(data) = frame {
                    return Ok(Some(data));
                }
            }
            match self.fill().await {
                Ok(()) => {}
                Err(err) if err.to_string().contains("stream closed") => return Ok(None),
                Err(err) => return Err(err),
            }
        }
    }
}

pub struct H3WriteHalf {
    send: SendStream,
    finished: bool,
}

impl H3WriteHalf {
    pub async fn send_data(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut frame = Vec::with_capacity(data.len() + 16);
        write_frame(&mut frame, DATA_FRAME, data);
        self.send.write_all(&frame).await?;
        Ok(())
    }

    pub fn finish(&mut self) -> Result<()> {
        if !self.finished {
            self.finished = true;
            self.send.finish()?;
        }
        Ok(())
    }
}

pub fn connect_ip_fields<'a>(
    authority: &'a str,
    path: &'a str,
    protocol: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        (":method", "CONNECT"),
        (":protocol", protocol),
        (":scheme", "https"),
        (":authority", authority),
        (":path", path),
        ("user-agent", ""),
    ]
}

pub fn connect_fields(authority: &str) -> Vec<(&str, &str)> {
    vec![(":method", "CONNECT"), (":authority", authority)]
}
