use crate::capsule::{self, Capsule};
use crate::{log_warn, Result};
use bytes::{Buf, BytesMut};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, Mutex};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const CLIENT_STREAM_ID: u32 = 1;
const MAX_FRAME_SIZE: usize = 16_384;
const MAX_HEADER_BLOCK: usize = 1 << 20;
const MAX_CAPSULE_BUFFER: usize = 16 << 20;

const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FRAME_CONTINUATION: u8 = 0x09;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;

const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u16 = 0x08;

const INITIAL_WINDOW: i64 = 65_535;
const RECEIVE_WINDOW: i64 = 8 * 1024 * 1024;
const STREAM_RECEIVE_WINDOW: i64 = 2 * 1024 * 1024;
const ERROR_CANCEL: u32 = 0x08;

pub const MAX_PACKET_SIZE: usize = 65_535;

enum Command {
    Data(Vec<u8>),
    Control(Vec<u8>),
    AddConnectionWindow(i64),
    AddStreamWindow(i64),
    Close,
}

pub struct H2Connection {
    commands: mpsc::Sender<Command>,
    datagrams: Mutex<mpsc::Receiver<Vec<u8>>>,
    capsules: Mutex<mpsc::Receiver<Capsule>>,
    closed: Arc<AtomicBool>,
}

impl H2Connection {
    pub async fn connect(
        endpoint: SocketAddr,
        server_name: &str,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self> {
        let stream = crate::egress::connect_tls(
            &endpoint.ip().to_string(),
            endpoint.port(),
            tls,
            server_name,
        )
        .await?;
        Self::handshake(stream).await
    }

    async fn handshake<S>(mut stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        stream.write_all(PREFACE).await?;
        stream.write_all(&settings_frame()).await?;
        stream
            .write_all(&window_update_frame(0, RECEIVE_WINDOW - INITIAL_WINDOW))
            .await?;
        stream
            .write_all(&headers_frame(&request_header_block()))
            .await?;
        stream.flush().await?;

        let mut connection_window = INITIAL_WINDOW;
        let mut stream_window = INITIAL_WINDOW;
        let mut peer_initial_stream_window = INITIAL_WINDOW;
        let mut pending_control = Vec::new();
        let mut early_data = Vec::new();
        let mut hpack = HpackDecoder::default();
        let (status, early_data_ended) = loop {
            let frame = read_frame(&mut stream).await?;
            match frame.kind {
                FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => {
                    let update = parse_settings(&frame.payload)?;
                    if let Some(window) = update.stream_window {
                        stream_window =
                            stream_window.saturating_add(window - peer_initial_stream_window);
                        peer_initial_stream_window = window;
                    }
                    pending_control.push(ack_frame());
                }
                FRAME_WINDOW_UPDATE => {
                    let increment = parse_window_update(&frame.payload)?;
                    if frame.stream_id == 0 {
                        connection_window = connection_window.saturating_add(increment);
                    } else if frame.stream_id == CLIENT_STREAM_ID {
                        stream_window = stream_window.saturating_add(increment);
                    }
                }
                FRAME_PING if frame.flags & FLAG_ACK == 0 => {
                    pending_control.push(ping_ack_frame(&frame.payload)?);
                }
                FRAME_HEADERS if frame.stream_id == CLIENT_STREAM_ID => {
                    let block = read_header_block(&mut stream, frame.payload, frame.flags).await?;
                    let fields = decode_fields_with(&block, &mut hpack)?;
                    let status = fields
                        .iter()
                        .find(|(name, _)| name == ":status")
                        .and_then(|(_, value)| value.as_deref())
                        .and_then(|value| value.parse::<u16>().ok())
                        .ok_or("HTTP/2 response is missing a decodable :status")?;
                    if (100..200).contains(&status) {
                        if frame.flags & FLAG_END_STREAM != 0 {
                            return Err(
                                "HTTP/2 peer ended the stream with an informational response"
                                    .into(),
                            );
                        }
                        continue;
                    }
                    break (status, frame.flags & FLAG_END_STREAM != 0);
                }
                FRAME_DATA if frame.stream_id == CLIENT_STREAM_ID => {
                    early_data.extend_from_slice(&frame.payload);
                }
                FRAME_RST_STREAM if frame.stream_id == CLIENT_STREAM_ID => {
                    return Err("HTTP/2 CONNECT stream was reset before a response".into());
                }
                FRAME_GOAWAY => return Err("HTTP/2 peer sent GOAWAY".into()),
                _ => {}
            }
        };
        if !(200..300).contains(&status) {
            return Err(format!("CONNECT-IP over HTTP/2 rejected with status {status}").into());
        }

        let (read, mut write) = tokio::io::split(stream);
        for frame in pending_control {
            write.write_all(&frame).await?;
        }
        write.flush().await?;

        let (command_tx, command_rx) = mpsc::channel(4096);
        let (datagram_tx, datagram_rx) = mpsc::channel(1024);
        let (capsule_tx, capsule_rx) = mpsc::channel(64);
        let closed = Arc::new(AtomicBool::new(false));

        tokio::spawn(writer_loop(
            write,
            command_rx,
            connection_window,
            stream_window,
            closed.clone(),
        ));
        tokio::spawn(reader_loop(
            read,
            command_tx.clone(),
            datagram_tx,
            capsule_tx,
            ReaderStartup {
                early_data,
                early_data_ended,
                peer_initial_stream_window,
                hpack,
            },
            closed.clone(),
        ));

        Ok(Self {
            commands: command_tx,
            datagrams: Mutex::new(datagram_rx),
            capsules: Mutex::new(capsule_rx),
            closed,
        })
    }

    pub fn max_packet_size(&self) -> usize {
        MAX_PACKET_SIZE
    }

    pub fn send_packet(&self, packet: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err("HTTP/2 connection is closed".into());
        }
        if packet.len() + 2 > MAX_PACKET_SIZE {
            return Err(format!(
                "packet of {} bytes exceeds HTTP/2 tunnel limit",
                packet.len()
            )
            .into());
        }
        let mut value = Vec::with_capacity(packet.len() + 2);
        crate::varint::put(&mut value, 0);
        value.extend_from_slice(packet);
        let capsule = capsule::encode(0, &value);
        self.commands
            .try_send(Command::Data(capsule))
            .map_err(|_| "HTTP/2 send queue is full or closed".into())
    }

    pub async fn recv_packet(&self) -> Result<Vec<u8>> {
        self.datagrams
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| "HTTP/2 connection is closed".into())
    }

    pub async fn next_capsule(&self) -> Result<Option<Capsule>> {
        Ok(self.capsules.lock().await.recv().await)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn close(&self, _reason: &str) {
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.commands.try_send(Command::Close);
    }
}

async fn writer_loop<S>(
    mut write: WriteHalf<S>,
    mut commands: mpsc::Receiver<Command>,
    mut connection_window: i64,
    mut stream_window: i64,
    closed: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pending = VecDeque::<Vec<u8>>::new();
    loop {
        if connection_window > 0 && stream_window > 0 {
            while let Some(front) = pending.front_mut() {
                let allowance = connection_window.min(stream_window) as usize;
                if allowance == 0 {
                    break;
                }
                let length = front.len().min(MAX_FRAME_SIZE).min(allowance);
                let chunk = front.drain(..length).collect::<Vec<_>>();
                if front.is_empty() {
                    pending.pop_front();
                }
                if let Err(err) =
                    write_all_frame(&mut write, &frame(FRAME_DATA, 0, CLIENT_STREAM_ID, &chunk))
                        .await
                {
                    log_warn!("HTTP/2 writer stopped: {err}");
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
                connection_window -= length as i64;
                stream_window -= length as i64;
            }
        }

        match commands.recv().await {
            Some(Command::Data(data)) => pending.push_back(data),
            Some(Command::Control(bytes)) => {
                if let Err(err) = write_all_frame(&mut write, &bytes).await {
                    log_warn!("HTTP/2 writer stopped: {err}");
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
            }
            Some(Command::AddConnectionWindow(increment)) => {
                connection_window = connection_window.saturating_add(increment);
            }
            Some(Command::AddStreamWindow(increment)) => {
                stream_window = stream_window.saturating_add(increment);
            }
            Some(Command::Close) | None => {
                let reset = frame(
                    FRAME_RST_STREAM,
                    0,
                    CLIENT_STREAM_ID,
                    &ERROR_CANCEL.to_be_bytes(),
                );
                let _ = write_all_frame(&mut write, &reset).await;
                let _ = write.shutdown().await;
                closed.store(true, Ordering::Relaxed);
                return;
            }
        }
    }
}

struct ReaderStartup {
    early_data: Vec<u8>,
    early_data_ended: bool,
    peer_initial_stream_window: i64,
    hpack: HpackDecoder,
}

async fn reader_loop<S>(
    mut read: ReadHalf<S>,
    commands: mpsc::Sender<Command>,
    datagrams: mpsc::Sender<Vec<u8>>,
    capsules: mpsc::Sender<Capsule>,
    startup: ReaderStartup,
    closed: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ReaderStartup {
        early_data,
        early_data_ended,
        mut peer_initial_stream_window,
        mut hpack,
    } = startup;
    let mut capsule_buffer = BytesMut::new();
    if !early_data.is_empty()
        && !process_capsules(&early_data, &mut capsule_buffer, &datagrams, &capsules).await
    {
        closed.store(true, Ordering::Relaxed);
        return;
    }
    if early_data_ended {
        closed.store(true, Ordering::Relaxed);
        return;
    }

    loop {
        let frame = match read_frame(&mut read).await {
            Ok(frame) => frame,
            Err(_) => {
                closed.store(true, Ordering::Relaxed);
                return;
            }
        };
        match frame.kind {
            FRAME_HEADERS if frame.stream_id == CLIENT_STREAM_ID => {
                let end_stream = frame.flags & FLAG_END_STREAM != 0;
                let Ok(block) = read_header_block(&mut read, frame.payload, frame.flags).await
                else {
                    closed.store(true, Ordering::Relaxed);
                    return;
                };
                if decode_fields_with(&block, &mut hpack).is_err() {
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
                if end_stream {
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
            }
            FRAME_DATA => {
                if frame.stream_id == CLIENT_STREAM_ID {
                    if !process_capsules(&frame.payload, &mut capsule_buffer, &datagrams, &capsules)
                        .await
                    {
                        closed.store(true, Ordering::Relaxed);
                        return;
                    }
                    let amount = frame.payload.len() as i64;
                    let _ = commands
                        .send(Command::Control(window_update_frame(0, amount)))
                        .await;
                    let _ = commands
                        .send(Command::Control(window_update_frame(
                            CLIENT_STREAM_ID,
                            amount,
                        )))
                        .await;
                }
                if frame.flags & FLAG_END_STREAM != 0 {
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
            }
            FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => match parse_settings(&frame.payload) {
                Ok(update) => {
                    if let Some(window) = update.stream_window {
                        let delta = window - peer_initial_stream_window;
                        peer_initial_stream_window = window;
                        if delta != 0 {
                            let _ = commands.send(Command::AddStreamWindow(delta)).await;
                        }
                    }
                    let _ = commands.send(Command::Control(ack_frame())).await;
                }
                Err(_) => {
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
            },
            FRAME_WINDOW_UPDATE => match parse_window_update(&frame.payload) {
                Ok(increment) if frame.stream_id == 0 => {
                    let _ = commands.send(Command::AddConnectionWindow(increment)).await;
                }
                Ok(increment) if frame.stream_id == CLIENT_STREAM_ID => {
                    let _ = commands.send(Command::AddStreamWindow(increment)).await;
                }
                Ok(_) => {}
                Err(_) => {
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
            },
            FRAME_PING if frame.flags & FLAG_ACK == 0 => {
                if let Ok(ack) = ping_ack_frame(&frame.payload) {
                    let _ = commands.send(Command::Control(ack)).await;
                }
            }
            FRAME_GOAWAY => {
                closed.store(true, Ordering::Relaxed);
                return;
            }
            FRAME_RST_STREAM if frame.stream_id == CLIENT_STREAM_ID => {
                closed.store(true, Ordering::Relaxed);
                return;
            }
            _ => {}
        }
    }
}

async fn process_capsules(
    data: &[u8],
    buffer: &mut BytesMut,
    datagrams: &mpsc::Sender<Vec<u8>>,
    capsules: &mpsc::Sender<Capsule>,
) -> bool {
    if buffer.len().saturating_add(data.len()) > MAX_CAPSULE_BUFFER {
        return false;
    }
    buffer.extend_from_slice(data);
    loop {
        let Some((capsule, used)) = capsule::decode(buffer) else {
            return true;
        };
        buffer.advance(used);
        if capsule.kind == 0 {
            let Ok((context, offset)) = crate::varint::get(&capsule.value) else {
                continue;
            };
            if context != 0 {
                continue;
            }
            if datagrams
                .try_send(capsule.value[offset..].to_vec())
                .is_err()
            {
                return false;
            }
        } else if capsules.try_send(capsule).is_err() {
            return false;
        }
    }
}

async fn read_header_block<R: AsyncReadExt + Unpin>(
    read: &mut R,
    first: Vec<u8>,
    mut flags: u8,
) -> Result<Vec<u8>> {
    let mut block = first;
    while flags & FLAG_END_HEADERS == 0 {
        if block.len() > MAX_HEADER_BLOCK {
            return Err("HTTP/2 response header block is too large".into());
        }
        let frame = read_frame(read).await?;
        if frame.kind != FRAME_CONTINUATION {
            return Err("HTTP/2 HEADERS was not followed by CONTINUATION".into());
        }
        block.extend_from_slice(&frame.payload);
        flags = frame.flags;
    }
    if block.len() > MAX_HEADER_BLOCK {
        return Err("HTTP/2 response header block is too large".into());
    }
    Ok(block)
}

struct Frame {
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

async fn read_frame<R: AsyncReadExt + Unpin>(read: &mut R) -> Result<Frame> {
    let mut header = [0u8; 9];
    read.read_exact(&mut header).await?;
    let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
    if len > MAX_FRAME_SIZE * 64 {
        return Err("HTTP/2 frame exceeds size limit".into());
    }
    let mut payload = vec![0u8; len];
    read.read_exact(&mut payload).await?;
    Ok(Frame {
        kind: header[3],
        flags: header[4],
        stream_id: u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff,
        payload,
    })
}

async fn write_all_frame<S>(write: &mut WriteHalf<S>, bytes: &[u8]) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    write.write_all(bytes).await?;
    write.flush().await
}

fn frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn settings_frame() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
    payload.extend_from_slice(&(STREAM_RECEIVE_WINDOW as u32).to_be_bytes());
    payload.extend_from_slice(&SETTINGS_ENABLE_CONNECT_PROTOCOL.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    frame(FRAME_SETTINGS, 0, 0, &payload)
}

fn ack_frame() -> Vec<u8> {
    frame(FRAME_SETTINGS, FLAG_ACK, 0, &[])
}

fn window_update_frame(stream_id: u32, increment: i64) -> Vec<u8> {
    let increment = increment.clamp(0, i32::MAX as i64) as u32 & 0x7fff_ffff;
    frame(FRAME_WINDOW_UPDATE, 0, stream_id, &increment.to_be_bytes())
}

fn ping_ack_frame(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() != 8 {
        return Err("HTTP/2 PING frame has invalid length".into());
    }
    Ok(frame(FRAME_PING, FLAG_ACK, 0, payload))
}

struct SettingsUpdate {
    stream_window: Option<i64>,
}

fn parse_settings(payload: &[u8]) -> Result<SettingsUpdate> {
    if !payload.len().is_multiple_of(6) {
        return Err("malformed HTTP/2 SETTINGS frame".into());
    }
    let mut stream_window = None;
    for entry in payload.as_chunks::<6>().0 {
        let id = u16::from_be_bytes([entry[0], entry[1]]);
        let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
        if id == SETTINGS_INITIAL_WINDOW_SIZE {
            if value > i32::MAX as u32 {
                return Err("invalid HTTP/2 initial window size".into());
            }
            stream_window = Some(value as i64);
        }
    }
    Ok(SettingsUpdate { stream_window })
}

fn parse_window_update(payload: &[u8]) -> Result<i64> {
    if payload.len() != 4 {
        return Err("malformed HTTP/2 WINDOW_UPDATE frame".into());
    }
    let increment =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
    if increment == 0 {
        return Err("HTTP/2 WINDOW_UPDATE increment is zero".into());
    }
    Ok(increment as i64)
}

fn headers_frame(block: &[u8]) -> Vec<u8> {
    frame(FRAME_HEADERS, FLAG_END_HEADERS, CLIENT_STREAM_ID, block)
}

fn request_header_block() -> Vec<u8> {
    encode_fields(&[
        (":method", "CONNECT"),
        (":authority", "cloudflareaccess.com"),
        ("cf-connect-proto", "cf-connect-ip"),
        ("pq-enabled", "false"),
        ("user-agent", ""),
    ])
}

fn encode_fields(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        put_prefixed_int(&mut out, 0, 4, 0);
        put_string(&mut out, name, 7);
        put_string(&mut out, value, 7);
    }
    out
}

fn put_string(out: &mut Vec<u8>, value: &str, prefix_bits: u8) {
    put_prefixed_int(out, value.len() as u64, prefix_bits, 0);
    out.extend_from_slice(value.as_bytes());
}

fn put_prefixed_int(out: &mut Vec<u8>, value: u64, prefix_bits: u8, flags: u8) {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | max as u8);
    let mut rest = value - max;
    while rest >= 128 {
        out.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

fn get_prefixed_int(buf: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let max = (1u64 << prefix_bits) - 1;
    let mut value = (first as u64) & max;
    let mut used = 1usize;
    if value < max {
        return Some((value, used));
    }
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(used)?;
        used += 1;
        value = value.checked_add(((byte & 0x7f) as u64) << shift)?;
        if byte & 0x80 == 0 {
            return Some((value, used));
        }
        shift += 7;
        if shift > 49 {
            return None;
        }
    }
}

#[cfg(test)]
fn decode_fields(buf: &[u8]) -> Result<Vec<(String, Option<String>)>> {
    let mut decoder = HpackDecoder::default();
    decode_fields_with(buf, &mut decoder)
}

fn decode_fields_with(
    buf: &[u8],
    decoder: &mut HpackDecoder,
) -> Result<Vec<(String, Option<String>)>> {
    let mut fields = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        let first = buf[offset];
        if first & 0x80 != 0 {
            let (index, used) =
                get_prefixed_int(&buf[offset..], 7).ok_or("malformed HPACK indexed field")?;
            offset += used;
            fields.push(decoder.lookup(index.checked_sub(1).ok_or("HPACK index zero")?)?);
        } else if first & 0x40 != 0 {
            let (index, used) =
                get_prefixed_int(&buf[offset..], 6).ok_or("malformed HPACK literal field")?;
            offset += used;
            let (name, value, used) = decode_literal(&buf[offset..], decoder, index)?;
            offset += used;
            decoder.insert(name.clone(), value.clone());
            fields.push((name, value));
        } else if first & 0x20 != 0 {
            let (size, used) =
                get_prefixed_int(&buf[offset..], 5).ok_or("malformed HPACK table update")?;
            offset += used;
            decoder.resize(size as usize)?;
        } else {
            let (index, used) =
                get_prefixed_int(&buf[offset..], 4).ok_or("malformed HPACK literal field")?;
            offset += used;
            let (name, value, used) = decode_literal(&buf[offset..], decoder, index)?;
            offset += used;
            fields.push((name, value));
        }
    }
    Ok(fields)
}

fn decode_literal(
    buf: &[u8],
    decoder: &HpackDecoder,
    index: u64,
) -> Result<(String, Option<String>, usize)> {
    let (name, used_name) = if index == 0 {
        let (name, used) = get_string(buf).ok_or("malformed HPACK header name")?;
        (name.unwrap_or_default(), used)
    } else {
        let (name, _) = decoder.lookup(index - 1)?;
        (name, 0)
    };
    let (value, used_value) =
        get_string(&buf[used_name..]).ok_or("malformed HPACK header value")?;
    Ok((name, value, used_name + used_value))
}

fn get_string(buf: &[u8]) -> Option<(Option<String>, usize)> {
    let huffman = *buf.first()? & 0x80 != 0;
    let (len, header) = get_prefixed_int(buf, 7)?;
    let len = usize::try_from(len).ok()?;
    let end = header.checked_add(len)?;
    let raw = buf.get(header..end)?;
    Some((
        if huffman {
            Some(crate::huffman::decode(raw)?)
        } else {
            Some(String::from_utf8_lossy(raw).into_owned())
        },
        end,
    ))
}

struct HpackDecoder {
    dynamic: VecDeque<(String, Option<String>)>,
    size: usize,
    max_size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self {
            dynamic: VecDeque::new(),
            size: 0,
            max_size: 4096,
        }
    }
}

impl HpackDecoder {
    fn lookup(&self, index: u64) -> Result<(String, Option<String>)> {
        let index = usize::try_from(index).map_err(|_| "HPACK index is too large")?;
        if let Some((name, value)) = HPACK_STATIC_TABLE.get(index) {
            return Ok(((*name).to_string(), Some((*value).to_string())));
        }
        self.dynamic
            .get(index.saturating_sub(HPACK_STATIC_TABLE.len()))
            .cloned()
            .ok_or_else(|| "HPACK dynamic index is out of range".into())
    }

    fn insert(&mut self, name: String, value: Option<String>) {
        let entry_size = name.len() + value.as_ref().map_or(0, String::len) + 32;
        if entry_size > self.max_size {
            self.dynamic.clear();
            self.size = 0;
            return;
        }
        while self.size + entry_size > self.max_size {
            if let Some((name, value)) = self.dynamic.pop_back() {
                self.size -= name.len() + value.as_ref().map_or(0, String::len) + 32;
            } else {
                break;
            }
        }
        self.dynamic.push_front((name, value));
        self.size += entry_size;
    }

    fn resize(&mut self, size: usize) -> Result<()> {
        self.max_size = size;
        while self.size > self.max_size {
            if let Some((name, value)) = self.dynamic.pop_back() {
                self.size -= name.len() + value.as_ref().map_or(0, String::len) + 32;
            } else {
                self.size = 0;
                break;
            }
        }
        Ok(())
    }
}

const HPACK_STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_a_request_and_decodes_a_static_status() {
        let block = request_header_block();
        let fields = decode_fields(&block).unwrap();
        assert!(fields
            .iter()
            .any(|(name, value)| name == "cf-connect-proto"
                && value.as_deref() == Some("cf-connect-ip")));
        assert_eq!(
            decode_fields(&[0x88]).unwrap(),
            vec![(":status".to_string(), Some("200".to_string()))]
        );
    }

    #[test]
    fn decodes_an_indexed_literal_response_status() {
        let mut block = vec![0x08];
        put_string(&mut block, "201", 7);
        let fields = decode_fields(&block).unwrap();
        assert_eq!(fields[0], (":status".to_string(), Some("201".to_string())));
    }

    #[test]
    fn decodes_huffman_literals() {
        let block = [
            0x00, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c,
            0xbf,
        ];
        assert_eq!(
            decode_fields(&block).unwrap(),
            vec![("no-cache".to_string(), Some("no-cache".to_string()))]
        );
    }

    #[test]
    fn parses_settings_and_window_updates() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
        payload.extend_from_slice(&1_000_000u32.to_be_bytes());
        assert_eq!(
            parse_settings(&payload).unwrap().stream_window,
            Some(1_000_000)
        );
        assert_eq!(parse_window_update(&[0, 0, 0x10, 0]).unwrap(), 4096);
        assert!(parse_window_update(&[0, 0, 0, 0]).is_err());
    }

    #[test]
    fn builds_and_reads_a_capsule() {
        let mut value = Vec::new();
        crate::varint::put(&mut value, 0);
        value.extend_from_slice(b"packet");
        let raw = capsule::encode(0, &value);
        let (decoded, used) = capsule::decode(&raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(decoded.kind, 0);
    }

    #[tokio::test]
    async fn handshake_and_datagram_echo_over_an_in_memory_stream() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            let mut preface = [0u8; PREFACE.len()];
            server.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, PREFACE);
            server
                .write_all(&frame(FRAME_SETTINGS, 0, 0, &[]))
                .await
                .unwrap();
            loop {
                let frame = read_frame(&mut server).await.unwrap();
                if frame.kind == FRAME_HEADERS && frame.stream_id == CLIENT_STREAM_ID {
                    let fields = decode_fields(&frame.payload).unwrap();
                    assert!(fields.iter().any(|(name, value)| {
                        name == "cf-connect-proto" && value.as_deref() == Some("cf-connect-ip")
                    }));
                    break;
                }
            }
            server
                .write_all(&frame(
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    CLIENT_STREAM_ID,
                    &[0x88],
                ))
                .await
                .unwrap();
            loop {
                let incoming = read_frame(&mut server).await.unwrap();
                if incoming.kind == FRAME_DATA && incoming.stream_id == CLIENT_STREAM_ID {
                    let (capsule, used) = capsule::decode(&incoming.payload).unwrap();
                    assert_eq!(used, incoming.payload.len());
                    assert_eq!(capsule.kind, 0);
                    let (context, offset) = crate::varint::get(&capsule.value).unwrap();
                    assert_eq!(context, 0);
                    assert_eq!(&capsule.value[offset..], b"packet");
                    server
                        .write_all(&frame(FRAME_DATA, 0, CLIENT_STREAM_ID, &incoming.payload))
                        .await
                        .unwrap();
                    loop {
                        match read_frame(&mut server).await {
                            Ok(frame) if frame.kind == FRAME_RST_STREAM => break,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                    break;
                }
            }
        });

        let connection = H2Connection::handshake(client).await.unwrap();
        connection.send_packet(b"packet").unwrap();
        let echoed =
            tokio::time::timeout(std::time::Duration::from_secs(2), connection.recv_packet())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(echoed, b"packet");
        connection.close("done");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn settings_updates_adjust_the_peer_window_by_delta() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            let mut preface = [0u8; PREFACE.len()];
            server.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, PREFACE);

            let mut zero_window = Vec::new();
            zero_window.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
            zero_window.extend_from_slice(&0u32.to_be_bytes());
            server
                .write_all(&frame(FRAME_SETTINGS, 0, 0, &zero_window))
                .await
                .unwrap();

            loop {
                let frame = read_frame(&mut server).await.unwrap();
                if frame.kind == FRAME_HEADERS && frame.stream_id == CLIENT_STREAM_ID {
                    break;
                }
            }
            server
                .write_all(&frame(
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    CLIENT_STREAM_ID,
                    &[0x88],
                ))
                .await
                .unwrap();

            let mut restored_window = Vec::new();
            restored_window.extend_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
            restored_window.extend_from_slice(&(INITIAL_WINDOW as u32).to_be_bytes());
            server
                .write_all(&frame(FRAME_SETTINGS, 0, 0, &restored_window))
                .await
                .unwrap();

            loop {
                let frame = read_frame(&mut server).await.unwrap();
                if frame.kind == FRAME_DATA && frame.stream_id == CLIENT_STREAM_ID {
                    assert!(!frame.payload.is_empty());
                    break;
                }
            }
        });

        let connection = H2Connection::handshake(client).await.unwrap();
        connection.send_packet(b"packet").unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn end_stream_headers_close_the_connect_stream() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let peer = tokio::spawn(async move {
            let mut preface = [0u8; PREFACE.len()];
            server.read_exact(&mut preface).await.unwrap();
            loop {
                let frame = read_frame(&mut server).await.unwrap();
                if frame.kind == FRAME_HEADERS && frame.stream_id == CLIENT_STREAM_ID {
                    break;
                }
            }
            server
                .write_all(&frame(
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    CLIENT_STREAM_ID,
                    &[0x88],
                ))
                .await
                .unwrap();
            server
                .write_all(&frame(
                    FRAME_HEADERS,
                    FLAG_END_HEADERS | FLAG_END_STREAM,
                    CLIENT_STREAM_ID,
                    &[],
                ))
                .await
                .unwrap();
            let _ = hold_rx.await;
        });

        let connection = H2Connection::handshake(client).await.unwrap();
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(2), connection.recv_packet())
                .await
                .unwrap();
        assert!(result.is_err());
        assert!(connection.is_closed());
        let _ = hold_tx.send(());
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn informational_response_does_not_end_the_connect_handshake() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            let mut preface = [0u8; PREFACE.len()];
            server.read_exact(&mut preface).await.unwrap();
            loop {
                let frame = read_frame(&mut server).await.unwrap();
                if frame.kind == FRAME_HEADERS && frame.stream_id == CLIENT_STREAM_ID {
                    break;
                }
            }
            server
                .write_all(&frame(
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    CLIENT_STREAM_ID,
                    &[0x08, 0x03, b'1', b'0', b'3'],
                ))
                .await
                .unwrap();
            server
                .write_all(&frame(
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    CLIENT_STREAM_ID,
                    &[0x88],
                ))
                .await
                .unwrap();
        });

        let connection = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            H2Connection::handshake(client),
        )
        .await
        .unwrap()
        .unwrap();
        connection.close("done");
        peer.await.unwrap();
    }
}
