use crate::Result;
use rustls::crypto::ring;
use std::sync::Arc;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

const MAX_RESPONSE_HEAD: usize = 64 * 1024;

pub async fn request(
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut stream = crate::egress::connect_tls(host, 443, Arc::new(tls), host).await?;
    request_with_stream(&mut stream, method, host, path, headers, body).await
}

pub async fn request_with_stream<S>(
    stream: &mut S,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let has_header = |name: &str| {
        headers
            .iter()
            .any(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
    };
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(body) = body {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !has_header("user-agent") {
        head.push_str(&format!("User-Agent: {}\r\n", crate::USER_AGENT));
    }
    if !has_header("accept") {
        head.push_str("Accept: */*\r\n");
    }
    head.push_str("Connection: close\r\n");
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if let Some(body) = body {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    parse_response(&raw)
}

pub async fn request_with_stream_keepalive<S>(
    stream: &mut S,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>, bool)>
where
    S: AsyncBufRead + AsyncWrite + Unpin,
{
    let has_header = |name: &str| {
        headers
            .iter()
            .any(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
    };
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(body) = body {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !has_header("user-agent") {
        head.push_str(&format!("User-Agent: {}\r\n", crate::USER_AGENT));
    }
    if !has_header("accept") {
        head.push_str("Accept: */*\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if let Some(body) = body {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    read_response_keepalive(stream).await
}

pub async fn read_response_keepalive<S>(stream: &mut S) -> Result<(u16, Vec<u8>, bool)>
where
    S: AsyncBufRead + Unpin,
{
    let mut head = Vec::new();
    loop {
        let read = stream.read_until(b'\n', &mut head).await?;
        if read == 0 {
            return Err("connection closed before HTTP response".into());
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > MAX_RESPONSE_HEAD {
            return Err("HTTP response headers are too large".into());
        }
    }
    let text = std::str::from_utf8(&head)?;
    let mut lines = text.lines();
    let status_line = lines.next().ok_or("malformed HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("malformed HTTP status line")?
        .parse()?;
    let mut content_length = None;
    let mut chunked = false;
    let mut connection_close = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = Some(value.parse::<usize>()?);
        } else if name == "transfer-encoding"
            && value
                .split(',')
                .any(|encoding| encoding.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        } else if name == "connection" {
            connection_close = value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"));
        }
    }

    let body = if chunked {
        read_chunked(stream).await?
    } else if let Some(length) = content_length {
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).await?;
        body
    } else {
        let mut body = Vec::new();
        stream.read_to_end(&mut body).await?;
        connection_close = true;
        body
    };
    let reusable = !connection_close && (chunked || content_length.is_some());
    Ok((status, body, reusable))
}

async fn read_chunked<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let mut line = Vec::new();
        if stream.read_until(b'\n', &mut line).await? == 0 {
            return Err("truncated chunk header".into());
        }
        let line = std::str::from_utf8(&line)?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)?;
        if size == 0 {
            loop {
                let mut trailer = Vec::new();
                if stream.read_until(b'\n', &mut trailer).await? == 0 {
                    break;
                }
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            return Ok(body);
        }
        let mut chunk = vec![0u8; size + 2];
        stream.read_exact(&mut chunk).await?;
        if &chunk[size..] != b"\r\n" {
            return Err("malformed chunk terminator".into());
        }
        body.extend_from_slice(&chunk[..size]);
    }
}

pub fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("malformed HTTP response: missing header terminator")?;
    let head = std::str::from_utf8(&raw[..split])?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("malformed HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("malformed HTTP status line")?
        .parse()?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = Some(value.parse::<usize>()?);
        } else if name == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
    }
    let body = &raw[split + 4..];
    if chunked {
        return Ok((status, decode_chunked(body)?));
    }
    if let Some(len) = content_length {
        if body.len() < len {
            return Err("truncated HTTP response body".into());
        }
        return Ok((status, body[..len].to_vec()));
    }
    Ok((status, body.to_vec()))
}

fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("truncated chunk header")?;
        let line = std::str::from_utf8(&body[..line_end])?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)?;
        let header_end = line_end.checked_add(2).ok_or("truncated chunk header")?;
        if header_end > body.len() {
            return Err("truncated chunk header".into());
        }
        body = &body[header_end..];
        if size == 0 {
            return Ok(out);
        }
        let chunk_end = size.checked_add(2).ok_or("chunk too large")?;
        if body.len() < chunk_end {
            return Err("truncated chunk body".into());
        }
        out.extend_from_slice(&body[..size]);
        body = &body[chunk_end..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_length_response() {
        let (status, body) =
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"hello");
    }

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (status, body) = parse_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn reads_multiple_keepalive_responses_from_one_stream() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello\
HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nbye\r\n0\r\n\r\n";
        let mut stream = tokio::io::BufReader::new(&raw[..]);
        let (status, body, reusable) = read_response_keepalive(&mut stream).await.unwrap();
        assert_eq!(
            (status, body.as_slice(), reusable),
            (200, &b"hello"[..], true)
        );
        let (status, body, reusable) = read_response_keepalive(&mut stream).await.unwrap();
        assert_eq!(
            (status, body.as_slice(), reusable),
            (200, &b"bye"[..], true)
        );
    }

    #[tokio::test]
    async fn marks_connection_close_as_not_reusable() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let mut stream = tokio::io::BufReader::new(&raw[..]);
        let (status, body, reusable) = read_response_keepalive(&mut stream).await.unwrap();
        assert_eq!(
            (status, body.as_slice(), reusable),
            (200, &b"ok"[..], false)
        );
    }
}
