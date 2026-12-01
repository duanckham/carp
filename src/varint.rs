use bytes::BufMut;
use std::fmt;

pub const MAX_VARINT: u64 = (1 << 62) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarintError;

impl fmt::Display for VarintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("truncated or invalid varint")
    }
}

impl std::error::Error for VarintError {}

pub fn encoded_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

pub fn put(buf: &mut Vec<u8>, value: u64) {
    put_buf(buf, value);
}

pub fn put_buf<B: BufMut>(buf: &mut B, value: u64) {
    assert!(value <= MAX_VARINT, "varint out of range");
    match encoded_len(value) {
        1 => buf.put_u8(value as u8),
        2 => buf.put_slice(&((value as u16) | 0x4000).to_be_bytes()),
        4 => buf.put_slice(&((value as u32) | 0x8000_0000).to_be_bytes()),
        _ => buf.put_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes()),
    }
}

pub fn encode(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(value));
    put(&mut out, value);
    out
}

pub fn get(buf: &[u8]) -> std::result::Result<(u64, usize), VarintError> {
    let first = *buf.first().ok_or(VarintError)?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return Err(VarintError);
    }
    let mut value = (first & 0x3f) as u64;
    for byte in &buf[1..len] {
        value = (value << 8) | *byte as u64;
    }
    Ok((value, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_boundaries() {
        for value in [
            0,
            1,
            63,
            64,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            MAX_VARINT,
        ] {
            let encoded = encode(value);
            assert_eq!(encoded.len(), encoded_len(value));
            let (decoded, used) = get(&encoded).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(used, encoded.len());
        }
    }

    #[test]
    fn rejects_truncated() {
        assert!(get(&[]).is_err());
        assert!(get(&[0x40]).is_err());
        assert!(get(&[0x80, 0, 0]).is_err());
    }
}
