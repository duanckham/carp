use crate::buffer::BufferPool;
use crate::qpack;
use crate::varint;
use crate::Result;
use bytes::{Buf, Bytes};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, ConnectionId, ConnectionIdGenerator, Endpoint, EndpointConfig, RecvStream,
    SendStream, TransportConfig, VarInt,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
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
const SMALL_FRAME_COPY_LIMIT: usize = 4 * 1024;
const LARGE_CHUNK_PIN_LIMIT: usize = 32 * 1024;

fn frame_buffer_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| BufferPool::new(64, 8 * 1024))
}

fn frame_header_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| BufferPool::new(256, 16))
}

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
    Headers(Bytes),
    Data(Bytes),
    Other(u64, Bytes),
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
        transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        transport.keep_alive_interval((!keepalive.is_zero()).then_some(keepalive));
        transport.max_idle_timeout(Some(Duration::from_secs(90).try_into()?));
        transport.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
        transport.receive_window(VarInt::from_u32(32 * 1024 * 1024));
        transport.send_window(32 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(8 * 1024 * 1024));
        transport.datagram_send_buffer_size(8 * 1024 * 1024);
        if initial_packet_size > 0 {
            transport.initial_mtu(initial_packet_size);
        }
        client_config.transport_config(Arc::new(transport));

        let bind = if remote.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let domain = if remote.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_nonblocking(true)?;
        let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
        let bind: socket2::SockAddr = bind.into();
        socket.bind(&bind)?;
        let socket: std::net::UdpSocket = socket.into();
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
            frames: FrameBuffer::new(),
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
    write_frame_header(out, kind, payload.len());
    out.extend_from_slice(payload);
}

fn write_frame_header(out: &mut Vec<u8>, kind: u64, len: usize) {
    varint::put(out, kind);
    varint::put(out, len as u64);
}

fn data_frame_header(len: usize) -> Bytes {
    let mut header = frame_header_pool().acquire();
    varint::put_buf(header.as_mut_buf(), DATA_FRAME);
    varint::put_buf(header.as_mut_buf(), len as u64);
    header.into_bytes()
}

struct FrameBuffer {
    chunks: VecDeque<Bytes>,
    len: usize,
}

impl FrameBuffer {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            len: 0,
        }
    }

    fn push(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        self.len += bytes.len();
        self.chunks.push_back(bytes);
    }

    fn take_frame(&mut self) -> Result<Option<Frame>> {
        if self.len == 0 {
            return Ok(None);
        }
        let mut prefix = [0u8; 16];
        let available = self.peek_prefix(&mut prefix);
        let (kind, kind_len) = match varint::get(&prefix[..available]) {
            Ok(value) => value,
            Err(_) if available < 8 => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let remaining = available - kind_len;
        let (len, len_len) = match varint::get(&prefix[kind_len..available]) {
            Ok(value) => value,
            Err(_) if remaining < 8 => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let len = usize::try_from(len)?;
        if len > MAX_FRAME_SIZE {
            return Err("HTTP/3 frame exceeds size limit".into());
        }
        let header = kind_len + len_len;
        if self.len < header + len {
            return Ok(None);
        }
        self.consume(header);
        let payload = self.take_payload(len);
        Ok(Some(match kind {
            HEADERS_FRAME => Frame::Headers(payload),
            DATA_FRAME => Frame::Data(payload),
            other => Frame::Other(other, payload),
        }))
    }

    fn peek_prefix(&self, out: &mut [u8; 16]) -> usize {
        let mut copied = 0;
        for chunk in &self.chunks {
            let take = (out.len() - copied).min(chunk.len());
            out[copied..copied + take].copy_from_slice(&chunk[..take]);
            copied += take;
            if copied == out.len() {
                break;
            }
        }
        copied
    }

    fn consume(&mut self, mut count: usize) {
        while count > 0 {
            let front = self
                .chunks
                .front_mut()
                .expect("frame buffer length must match chunks");
            let take = front.len().min(count);
            front.advance(take);
            count -= take;
            self.len -= take;
            if front.is_empty() {
                self.chunks.pop_front();
            }
        }
    }

    fn take_payload(&mut self, mut count: usize) -> Bytes {
        if count == 0 {
            return Bytes::new();
        }
        if self
            .chunks
            .front()
            .is_some_and(|front| front.len() >= count)
        {
            if count <= SMALL_FRAME_COPY_LIMIT
                && self
                    .chunks
                    .front()
                    .is_some_and(|front| front.len() > LARGE_CHUNK_PIN_LIMIT)
            {
                let front = self.chunks.front_mut().expect("front chunk exists");
                let payload = Bytes::copy_from_slice(&front[..count]);
                front.advance(count);
                self.len -= count;
                if self.chunks.front().is_some_and(|front| front.is_empty()) {
                    self.chunks.pop_front();
                }
                return payload;
            }
            let payload = self
                .chunks
                .front_mut()
                .expect("front chunk exists")
                .split_to(count);
            self.len -= count;
            if self.chunks.front().is_some_and(|front| front.is_empty()) {
                self.chunks.pop_front();
            }
            return payload;
        }

        let mut payload = frame_buffer_pool().acquire();
        while count > 0 {
            let front = self
                .chunks
                .front_mut()
                .expect("frame buffer length must match chunks");
            let take = front.len().min(count);
            payload.as_mut_buf().extend_from_slice(&front[..take]);
            front.advance(take);
            count -= take;
            self.len -= take;
            if front.is_empty() {
                self.chunks.pop_front();
            }
        }
        payload.into_bytes()
    }
}

pub struct H3Stream {
    send: SendStream,
    recv: RecvStream,
    frames: FrameBuffer,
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
        self.send_header_block(block).await
    }

    pub async fn send_headers_with_prefix(&mut self, fields: &[(&str, &str)]) -> Result<()> {
        let block = qpack::encode_fields_with_prefix(fields);
        self.send_header_block(block).await
    }

    pub async fn send_headers_and_data(
        &mut self,
        fields: &[(&str, &str)],
        data: Bytes,
    ) -> Result<()> {
        let block = qpack::encode_fields_with_prefix(fields);
        self.send_header_block_and_data(block, data).await
    }

    async fn send_header_block(&mut self, block: Vec<u8>) -> Result<()> {
        let mut frame = Vec::with_capacity(block.len() + 16);
        write_frame(&mut frame, HEADERS_FRAME, &block);
        self.send.write_all(&frame).await?;
        Ok(())
    }

    async fn send_header_block_and_data(&mut self, block: Vec<u8>, data: Bytes) -> Result<()> {
        let mut chunks = header_block_and_data_chunks(&block, data);
        self.send.write_all_chunks(&mut chunks).await?;
        Ok(())
    }

    pub async fn send_data(&mut self, data: &[u8]) -> Result<()> {
        self.send_bytes(Bytes::copy_from_slice(data)).await
    }

    pub async fn send_bytes(&mut self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut chunks = [data_frame_header(data.len()), data];
        self.send.write_all_chunks(&mut chunks).await?;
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
                self.frames.push(chunk.bytes);
                Ok(())
            }
            Ok(None) => Err("HTTP/3 stream closed".into()),
            Err(err) => Err(Box::new(err)),
        }
    }

    pub async fn next_frame(&mut self) -> Result<Frame> {
        loop {
            if let Some(frame) = self.frames.take_frame()? {
                return Ok(frame);
            }
            self.fill().await?;
        }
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
                frames: self.frames,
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
    frames: FrameBuffer,
}

impl H3ReadHalf {
    async fn fill(&mut self) -> Result<()> {
        match self.recv.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => {
                self.frames.push(chunk.bytes);
                Ok(())
            }
            Ok(None) => Err("HTTP/3 stream closed".into()),
            Err(err) => Err(Box::new(err)),
        }
    }

    pub async fn read_data(&mut self) -> Result<Option<Bytes>> {
        loop {
            while let Some(frame) = self.frames.take_frame()? {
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
        self.send_bytes(Bytes::copy_from_slice(data)).await
    }

    pub async fn send_bytes(&mut self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut chunks = [data_frame_header(data.len()), data];
        self.send.write_all_chunks(&mut chunks).await?;
        Ok(())
    }

    pub async fn send_data_batch(&mut self, data: &mut [Bytes]) -> Result<()> {
        let mut chunks = Vec::with_capacity(data.len() * 2);
        for payload in data {
            if payload.is_empty() {
                continue;
            }
            chunks.push(data_frame_header(payload.len()));
            chunks.push(std::mem::take(payload));
        }
        if !chunks.is_empty() {
            self.send.write_all_chunks(&mut chunks).await?;
        }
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

fn header_block_and_data_chunks(block: &[u8], data: Bytes) -> Vec<Bytes> {
    let mut header = Vec::with_capacity(block.len() + 16);
    write_frame(&mut header, HEADERS_FRAME, block);
    let mut chunks = Vec::with_capacity(3);
    chunks.push(Bytes::from(header));
    if !data.is_empty() {
        chunks.push(data_frame_header(data.len()));
        chunks.push(data);
    }
    chunks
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

#[cfg(test)]
mod tests {
    use super::*;

    fn data_frame(payload: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        write_frame_header(&mut raw, DATA_FRAME, payload.len());
        raw.extend_from_slice(payload);
        raw
    }

    #[test]
    fn frame_buffer_slices_single_chunk_payloads_without_copying() {
        let raw = data_frame(b"payload");
        let header_len = raw.len() - b"payload".len();
        let chunk = Bytes::from(raw);
        let expected = chunk[header_len..].as_ptr();
        let mut frames = FrameBuffer::new();
        frames.push(chunk);
        let Frame::Data(payload) = frames.take_frame().unwrap().unwrap() else {
            panic!("expected DATA frame");
        };
        assert_eq!(&payload[..], b"payload");
        assert_eq!(payload.as_ptr(), expected);
    }

    #[test]
    fn frame_buffer_joins_headers_and_payloads_across_chunks() {
        let raw = Bytes::from(data_frame(b"split payload"));
        let mut frames = FrameBuffer::new();
        frames.push(raw.slice(..1));
        assert!(frames.take_frame().unwrap().is_none());
        frames.push(raw.slice(1..6));
        assert!(frames.take_frame().unwrap().is_none());
        frames.push(raw.slice(6..));
        let Frame::Data(payload) = frames.take_frame().unwrap().unwrap() else {
            panic!("expected DATA frame");
        };
        assert_eq!(&payload[..], b"split payload");
    }

    #[test]
    fn frame_buffer_preserves_following_frames_in_the_same_chunk() {
        let mut raw = data_frame(b"one");
        raw.extend_from_slice(&data_frame(b"two"));
        let mut frames = FrameBuffer::new();
        frames.push(Bytes::from(raw));
        let Frame::Data(first) = frames.take_frame().unwrap().unwrap() else {
            panic!("expected first DATA frame");
        };
        let Frame::Data(second) = frames.take_frame().unwrap().unwrap() else {
            panic!("expected second DATA frame");
        };
        assert_eq!(&first[..], b"one");
        assert_eq!(&second[..], b"two");
    }

    #[test]
    fn frame_buffer_copies_small_payloads_out_of_large_chunks() {
        let mut raw = data_frame(b"small");
        let header_len = raw.len() - b"small".len();
        raw.resize(64 * 1024, 0);
        let chunk = Bytes::from(raw);
        let chunk_start = chunk.as_ptr() as usize;
        let chunk_end = chunk_start + chunk.len();
        let mut frames = FrameBuffer::new();
        frames.push(chunk);
        let Frame::Data(payload) = frames.take_frame().unwrap().unwrap() else {
            panic!("expected DATA frame");
        };
        assert_eq!(&payload[..], b"small");
        let payload_start = payload.as_ptr() as usize;
        assert!(!(chunk_start..chunk_end).contains(&payload_start));
        assert_eq!(frames.len, 64 * 1024 - header_len - payload.len());
    }

    #[test]
    fn data_frame_header_encodes_kind_and_length() {
        for len in [0usize, 5, 63, 64, 16_383, 16_384] {
            let header = data_frame_header(len);
            let (kind, kind_len) = crate::varint::get(&header).unwrap();
            let (parsed_len, len_len) = crate::varint::get(&header[kind_len..]).unwrap();
            assert_eq!(kind, DATA_FRAME);
            assert_eq!(parsed_len, len as u64);
            assert_eq!(header.len(), kind_len + len_len);
        }
    }

    #[test]
    fn header_and_data_chunks_share_one_batch() {
        let chunks = header_block_and_data_chunks(b"fields", Bytes::from_static(b"payload"));
        assert_eq!(chunks.len(), 3);
        let mut frames = FrameBuffer::new();
        for chunk in chunks {
            frames.push(chunk);
        }
        let Frame::Headers(block) = frames.take_frame().unwrap().unwrap() else {
            panic!("expected HEADERS frame");
        };
        let Frame::Data(payload) = frames.take_frame().unwrap().unwrap() else {
            panic!("expected DATA frame");
        };
        assert_eq!(&block[..], b"fields");
        assert_eq!(&payload[..], b"payload");
    }
}
