use crate::buffer::BufferPool;
use crate::capsule::{self, Capsule};
use crate::{log_warn, Result};
use bytes::{Bytes, BytesMut};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, Mutex};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const CLIENT_STREAM_ID: u32 = 1;
const MAX_FRAME_SIZE: usize = 16_384;
const MAX_HEADER_BLOCK: usize = 1 << 20;
const MAX_CAPSULE_BUFFER: usize = 16 << 20;
const MAX_DATA_BATCH_BYTES: usize = 256 * 1024;

fn h2_frame_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| BufferPool::new(64, MAX_FRAME_SIZE))
}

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
    Data(Bytes),
    Control(Vec<u8>),
    AddConnectionWindow(i64),
    AddStreamWindow(i64),
    Close,
}

pub struct H2Connection {
    commands: mpsc::Sender<Command>,
    datagrams: Mutex<mpsc::Receiver<Bytes>>,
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
        let mut early_data = BytesMut::new();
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
                    let mut status = None;
                    hpack.decode_fields_each(&block, |(name, value)| {
                        if name == ":status" {
                            status = value.as_deref().and_then(|value| value.parse::<u16>().ok());
                        }
                        Ok(())
                    })?;
                    let status = status.ok_or("HTTP/2 response is missing a decodable :status")?;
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
                early_data: early_data.freeze(),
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
        // Cloudflare's HTTP/2 CONNECT-IP framing carries the IP packet
        // directly, unlike HTTP/3 datagrams which prefix it with context IDs.
        let capsule = capsule::encode(0, packet);
        self.commands
            .try_send(Command::Data(Bytes::from(capsule)))
            .map_err(|_| "HTTP/2 send queue is full or closed".into())
    }

    pub async fn recv_packet(&self) -> Result<Bytes> {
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
    write: WriteHalf<S>,
    commands: mpsc::Receiver<Command>,
    connection_window: i64,
    stream_window: i64,
    closed: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    writer_loop_io(write, commands, connection_window, stream_window, closed).await;
}

async fn writer_loop_io<W>(
    mut write: W,
    mut commands: mpsc::Receiver<Command>,
    mut connection_window: i64,
    mut stream_window: i64,
    closed: Arc<AtomicBool>,
) where
    W: AsyncWrite + Unpin,
{
    let mut pending_data = VecDeque::<Bytes>::new();
    let mut pending_control = Vec::new();
    let mut data_batch = Vec::<(Bytes, [u8; 9])>::new();
    loop {
        let mut close = false;
        loop {
            match commands.try_recv() {
                Ok(command) => {
                    if apply_command(
                        command,
                        &mut pending_data,
                        &mut pending_control,
                        &mut connection_window,
                        &mut stream_window,
                    ) {
                        close = true;
                        break;
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    close = true;
                    break;
                }
            }
        }
        let closing = close;

        data_batch.clear();
        plan_data_batch(
            &mut data_batch,
            &mut pending_data,
            &mut connection_window,
            &mut stream_window,
        );
        let mut bufs = Vec::with_capacity(1 + data_batch.len() * 2);
        if !pending_control.is_empty() {
            bufs.push(IoSlice::new(&pending_control));
        }
        for (payload, header) in &data_batch {
            bufs.push(IoSlice::new(header));
            bufs.push(IoSlice::new(payload));
        }
        if !bufs.is_empty() {
            if let Err(err) = write_all_vectored(&mut write, &mut bufs).await {
                log_warn!("HTTP/2 writer stopped: {err}");
                closed.store(true, Ordering::Relaxed);
                return;
            }
            if let Err(err) = write.flush().await {
                log_warn!("HTTP/2 writer stopped: {err}");
                closed.store(true, Ordering::Relaxed);
                return;
            }
        }
        pending_control.clear();
        if closing {
            close_stream(&mut write, closed).await;
            return;
        }
        if !pending_data.is_empty() && connection_window > 0 && stream_window > 0 {
            continue;
        }

        if let Some(command) = commands.recv().await {
            if apply_command(
                command,
                &mut pending_data,
                &mut pending_control,
                &mut connection_window,
                &mut stream_window,
            ) {
                close_stream(&mut write, closed).await;
                return;
            }
        } else {
            close_stream(&mut write, closed).await;
            return;
        }
    }
}

fn apply_command(
    command: Command,
    pending_data: &mut VecDeque<Bytes>,
    pending_control: &mut Vec<u8>,
    connection_window: &mut i64,
    stream_window: &mut i64,
) -> bool {
    match command {
        Command::Data(data) => {
            if !data.is_empty() {
                pending_data.push_back(data);
            }
            false
        }
        Command::Control(bytes) => {
            pending_control.extend_from_slice(&bytes);
            false
        }
        Command::AddConnectionWindow(increment) => {
            *connection_window = connection_window.saturating_add(increment);
            false
        }
        Command::AddStreamWindow(increment) => {
            *stream_window = stream_window.saturating_add(increment);
            false
        }
        Command::Close => true,
    }
}

fn plan_data_batch(
    batch: &mut Vec<(Bytes, [u8; 9])>,
    pending: &mut VecDeque<Bytes>,
    connection_window: &mut i64,
    stream_window: &mut i64,
) {
    let mut batch_bytes = 0usize;
    while batch_bytes < MAX_DATA_BATCH_BYTES {
        let allowance = (*connection_window).min(*stream_window);
        if allowance <= 0 {
            break;
        }
        let Some(front) = pending.front_mut() else {
            break;
        };
        let length = front
            .len()
            .min(MAX_FRAME_SIZE)
            .min(allowance as usize)
            .min(MAX_DATA_BATCH_BYTES - batch_bytes);
        if length == 0 {
            if front.is_empty() {
                pending.pop_front();
                continue;
            }
            break;
        }
        let payload = front.split_to(length);
        if front.is_empty() {
            pending.pop_front();
        }
        batch.push((
            payload,
            frame_header(FRAME_DATA, 0, CLIENT_STREAM_ID, length),
        ));
        batch_bytes += length;
        *connection_window -= length as i64;
        *stream_window -= length as i64;
    }
}

async fn close_stream<W>(write: &mut W, closed: Arc<AtomicBool>)
where
    W: AsyncWrite + Unpin,
{
    let reset = frame(
        FRAME_RST_STREAM,
        0,
        CLIENT_STREAM_ID,
        &ERROR_CANCEL.to_be_bytes(),
    );
    let _ = write_all_frame(write, &reset).await;
    let _ = write.flush().await;
    let _ = write.shutdown().await;
    closed.store(true, Ordering::Relaxed);
}

struct ReaderStartup {
    early_data: Bytes,
    early_data_ended: bool,
    peer_initial_stream_window: i64,
    hpack: HpackDecoder,
}

async fn reader_loop<S>(
    mut read: ReadHalf<S>,
    commands: mpsc::Sender<Command>,
    datagrams: mpsc::Sender<Bytes>,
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
        && !process_capsules(early_data, &mut capsule_buffer, &datagrams, &capsules)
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
                if hpack.decode_fields_each(&block, |(_, _)| Ok(())).is_err() {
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
                    let amount = frame.payload.len() as i64;
                    if !process_capsules(frame.payload, &mut capsule_buffer, &datagrams, &capsules)
                    {
                        closed.store(true, Ordering::Relaxed);
                        return;
                    }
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

fn process_capsules(
    mut data: Bytes,
    buffer: &mut BytesMut,
    datagrams: &mpsc::Sender<Bytes>,
    capsules: &mpsc::Sender<Capsule>,
) -> bool {
    if buffer.len().saturating_add(data.len()) > MAX_CAPSULE_BUFFER {
        return false;
    }
    if buffer.is_empty() {
        while !data.is_empty() {
            let Some((capsule, used)) = capsule::decode_bytes(data.clone()) else {
                buffer.extend_from_slice(&data);
                return true;
            };
            data = data.slice(used..);
            if !dispatch_capsule(capsule, datagrams, capsules) {
                return false;
            }
        }
        return true;
    }
    buffer.extend_from_slice(&data);
    while let Some(capsule) = capsule::decode_owned(buffer) {
        if !dispatch_capsule(capsule, datagrams, capsules) {
            return false;
        }
    }
    true
}

fn dispatch_capsule(
    capsule: Capsule,
    datagrams: &mpsc::Sender<Bytes>,
    capsules: &mpsc::Sender<Capsule>,
) -> bool {
    if capsule.kind == 0 {
        // HTTP/2 CONNECT-IP capsules contain the IP packet without a
        // context-id prefix.
        if datagrams.try_send(capsule.value).is_err() {
            return false;
        }
    } else if capsules.try_send(capsule).is_err() {
        return false;
    }
    true
}

async fn read_header_block<R: AsyncReadExt + Unpin>(
    read: &mut R,
    first: Bytes,
    mut flags: u8,
) -> Result<Bytes> {
    if flags & FLAG_END_HEADERS != 0 {
        return Ok(first);
    }
    let mut block = BytesMut::with_capacity(first.len());
    block.extend_from_slice(&first);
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
    Ok(block.freeze())
}

struct Frame {
    kind: u8,
    flags: u8,
    stream_id: u32,
    payload: Bytes,
}

async fn read_frame<R: AsyncReadExt + Unpin>(read: &mut R) -> Result<Frame> {
    let mut header = [0u8; 9];
    read.read_exact(&mut header).await?;
    let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
    if len > MAX_FRAME_SIZE * 64 {
        return Err("HTTP/2 frame exceeds size limit".into());
    }
    let mut payload = h2_frame_pool().acquire();
    {
        let mut limited = read.take(len as u64);
        while payload.len() < len {
            if limited.read_buf(payload.as_mut_buf()).await? == 0 {
                return Err("HTTP/2 frame ended unexpectedly".into());
            }
        }
    }
    payload.truncate(len);
    Ok(Frame {
        kind: header[3],
        flags: header[4],
        stream_id: u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff,
        payload: payload.into_bytes(),
    })
}

async fn write_all_frame<W>(write: &mut W, bytes: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write.write_all(bytes).await
}

async fn write_all_vectored<W>(write: &mut W, bufs: &mut [IoSlice<'_>]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut start = 0usize;
    while start < bufs.len() {
        let written = std::future::poll_fn(|cx| {
            std::pin::Pin::new(&mut *write).poll_write_vectored(cx, &bufs[start..])
        })
        .await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "HTTP/2 writer made no progress",
            ));
        }
        let mut remaining = written;
        while start < bufs.len() && remaining >= bufs[start].len() {
            remaining -= bufs[start].len();
            start += 1;
        }
        if remaining != 0 && start < bufs.len() {
            bufs[start].advance(remaining);
        }
    }
    Ok(())
}

fn frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.extend_from_slice(&frame_header(kind, flags, stream_id, len));
    out.extend_from_slice(payload);
    out
}

fn frame_header(kind: u8, flags: u8, stream_id: u32, len: usize) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = (len >> 16) as u8;
    out[1] = (len >> 8) as u8;
    out[2] = len as u8;
    out[3] = kind;
    out[4] = flags;
    out[5..9].copy_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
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
    Ok(decode_fields_with(buf, &mut decoder)?
        .into_iter()
        .map(|(name, value)| (name.into_owned(), value.map(Cow::into_owned)))
        .collect())
}

type HeaderField<'a> = (Cow<'a, str>, Option<Cow<'a, str>>);

#[cfg(test)]
fn decode_fields_with<'a>(
    buf: &'a [u8],
    decoder: &mut HpackDecoder,
) -> Result<Vec<HeaderField<'a>>> {
    let mut fields = Vec::new();
    decoder.decode_fields_each(buf, |field| {
        fields.push(field);
        Ok(())
    })?;
    Ok(fields)
}

impl HpackDecoder {
    fn decode_fields_each<'a, F>(&mut self, buf: &'a [u8], mut on_field: F) -> Result<()>
    where
        F: FnMut(HeaderField<'a>) -> Result<()>,
    {
        let mut offset = 0usize;
        while offset < buf.len() {
            let first = buf[offset];
            if first & 0x80 != 0 {
                let (index, used) =
                    get_prefixed_int(&buf[offset..], 7).ok_or("malformed HPACK indexed field")?;
                offset += used;
                on_field(self.lookup(index.checked_sub(1).ok_or("HPACK index zero")?)?)?;
            } else if first & 0x40 != 0 {
                let (index, used) =
                    get_prefixed_int(&buf[offset..], 6).ok_or("malformed HPACK literal field")?;
                offset += used;
                let (name, value, used) = decode_literal(&buf[offset..], self, index)?;
                offset += used;
                self.insert(name.to_string(), value.as_ref().map(ToString::to_string));
                on_field((name, value))?;
            } else if first & 0x20 != 0 {
                let (size, used) =
                    get_prefixed_int(&buf[offset..], 5).ok_or("malformed HPACK table update")?;
                offset += used;
                self.resize(size as usize)?;
            } else {
                let (index, used) =
                    get_prefixed_int(&buf[offset..], 4).ok_or("malformed HPACK literal field")?;
                offset += used;
                let (name, value, used) = decode_literal(&buf[offset..], self, index)?;
                offset += used;
                on_field((name, value))?;
            }
        }
        Ok(())
    }
}

fn decode_literal<'a>(
    buf: &'a [u8],
    decoder: &HpackDecoder,
    index: u64,
) -> Result<(Cow<'a, str>, Option<Cow<'a, str>>, usize)> {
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

fn get_string<'a>(buf: &'a [u8]) -> Option<(Option<Cow<'a, str>>, usize)> {
    let huffman = *buf.first()? & 0x80 != 0;
    let (len, header) = get_prefixed_int(buf, 7)?;
    let len = usize::try_from(len).ok()?;
    let end = header.checked_add(len)?;
    let raw = buf.get(header..end)?;
    Some((
        if huffman {
            Some(Cow::Owned(crate::huffman::decode(raw)?))
        } else {
            Some(String::from_utf8_lossy(raw))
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
    fn lookup<'a>(&self, index: u64) -> Result<(Cow<'a, str>, Option<Cow<'a, str>>)> {
        let index = usize::try_from(index).map_err(|_| "HPACK index is too large")?;
        if let Some((name, value)) = HPACK_STATIC_TABLE.get(index) {
            return Ok((Cow::Borrowed(*name), Some(Cow::Borrowed(*value))));
        }
        self.dynamic
            .get(index.saturating_sub(HPACK_STATIC_TABLE.len()))
            .map(|(name, value)| {
                (
                    Cow::Owned(name.clone()),
                    value.as_ref().map(|value| Cow::Owned(value.clone())),
                )
            })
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
    use std::time::Duration;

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
    fn non_huffman_hpack_fields_borrow_the_block() {
        let mut block = vec![0x00];
        put_string(&mut block, "x-test", 7);
        put_string(&mut block, "value", 7);
        let mut decoder = HpackDecoder::default();
        let fields = decode_fields_with(&block, &mut decoder).unwrap();
        assert!(matches!(fields[0].0, Cow::Borrowed("x-test")));
        let value = fields[0].1.as_ref().unwrap();
        assert!(matches!(value, Cow::Borrowed("value")));
        let value_ptr = value.as_ptr() as usize;
        let block_start = block.as_ptr() as usize;
        assert!((block_start..block_start + block.len()).contains(&value_ptr));
    }

    struct VectoredWriter {
        bytes: Vec<u8>,
        calls: usize,
        chunk: usize,
    }

    impl AsyncWrite for VectoredWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.calls += 1;
            let take = self.chunk.min(buf.len());
            self.bytes.extend_from_slice(&buf[..take]);
            std::task::Poll::Ready(Ok(take))
        }

        fn poll_write_vectored(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.calls += 1;
            let mut written = 0;
            for buf in bufs {
                if written == self.chunk {
                    break;
                }
                let take = (self.chunk - written).min(buf.len());
                self.bytes.extend_from_slice(&buf[..take]);
                written += take;
            }
            std::task::Poll::Ready(Ok(written))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn vectored_write_handles_partial_writes() {
        let mut writer = VectoredWriter {
            bytes: Vec::new(),
            calls: 0,
            chunk: 3,
        };
        let header = b"hd";
        let payload = b"payload";
        let mut bufs = [IoSlice::new(header), IoSlice::new(payload)];
        write_all_vectored(&mut writer, &mut bufs).await.unwrap();
        assert_eq!(writer.bytes, b"hdpayload");
        assert!(writer.calls > 1);
    }

    #[derive(Clone, Default)]
    struct SharedWriterState {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
        writes: Arc<std::sync::atomic::AtomicUsize>,
        flushes: Arc<std::sync::atomic::AtomicUsize>,
    }

    struct SharedWriter(SharedWriterState);

    impl AsyncWrite for SharedWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.0.writes.fetch_add(1, Ordering::Relaxed);
            self.0.bytes.lock().unwrap().extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.0.writes.fetch_add(1, Ordering::Relaxed);
            let mut bytes = self.0.bytes.lock().unwrap();
            let mut written = 0;
            for buf in bufs {
                bytes.extend_from_slice(buf);
                written += buf.len();
            }
            std::task::Poll::Ready(Ok(written))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.0.flushes.fetch_add(1, Ordering::Relaxed);
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn writer_batches_control_and_data_frames() {
        let state = SharedWriterState::default();
        let writer = SharedWriter(state.clone());
        let (commands, command_rx) = mpsc::channel(8);
        let closed = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(writer_loop_io(writer, command_rx, 1 << 20, 1 << 20, closed));
        commands
            .send(Command::Data(Bytes::from_static(b"one")))
            .await
            .unwrap();
        commands.send(Command::Control(ack_frame())).await.unwrap();
        commands
            .send(Command::Data(Bytes::from_static(b"two")))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            while state.writes.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state.writes.load(Ordering::Relaxed), 1);
        assert_eq!(state.flushes.load(Ordering::Relaxed), 1);

        let bytes = state.bytes.lock().unwrap().clone();
        assert_eq!(bytes.len(), 9 + 9 + 3 + 9 + 3);
        assert_eq!(bytes[3], FRAME_SETTINGS);
        assert_eq!(bytes[9 + 3], FRAME_DATA);
        assert_eq!(&bytes[9 + 9..9 + 12], b"one");
        assert_eq!(&bytes[9 + 9 + 3 + 9..], b"two");

        commands.send(Command::Close).await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn writer_drains_data_beyond_one_batch_without_new_commands() {
        let state = SharedWriterState::default();
        let writer = SharedWriter(state.clone());
        let (commands, command_rx) = mpsc::channel(2);
        let closed = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(writer_loop_io(writer, command_rx, 1 << 20, 1 << 20, closed));
        let payload = MAX_DATA_BATCH_BYTES + 100;
        commands
            .send(Command::Data(Bytes::from(vec![7u8; payload])))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            while state.writes.load(Ordering::Relaxed) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state.writes.load(Ordering::Relaxed), 2);
        assert_eq!(state.flushes.load(Ordering::Relaxed), 2);
        assert!(state.bytes.lock().unwrap().len() > payload);

        commands.send(Command::Close).await.unwrap();
        task.await.unwrap();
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
        let raw = capsule::encode(0, b"packet");
        let (decoded, used) = capsule::decode(&raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(decoded.kind, 0);
        assert_eq!(&decoded.value[..], b"packet");
    }

    #[tokio::test]
    async fn inbound_capsules_keep_the_frame_payload_slice() {
        let raw = Bytes::from(capsule::encode(0, b"packet"));
        let expected = raw[raw.len() - b"packet".len()..].as_ptr();
        let (datagrams, mut received) = mpsc::channel(1);
        let (capsules, _capsule_rx) = mpsc::channel(1);
        assert!(process_capsules(
            raw,
            &mut BytesMut::new(),
            &datagrams,
            &capsules
        ));
        let datagram = received.recv().await.unwrap();
        assert_eq!(&datagram[..], b"packet");
        assert_eq!(datagram.as_ptr(), expected);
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
                    assert_eq!(&capsule.value[..], b"packet");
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
        assert_eq!(&echoed[..], b"packet");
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
