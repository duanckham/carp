use crate::varint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    pub kind: u64,
    pub value: Vec<u8>,
}

pub const ADDRESS_ASSIGN: u64 = 0x01;
pub const ADDRESS_REQUEST: u64 = 0x02;
pub const ROUTE_ADVERTISEMENT: u64 = 0x03;

pub fn encode(kind: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + value.len());
    varint::put(&mut out, kind);
    varint::put(&mut out, value.len() as u64);
    out.extend_from_slice(value);
    out
}

pub fn decode(buf: &[u8]) -> Option<(Capsule, usize)> {
    let (kind, kind_len) = varint::get(buf).ok()?;
    let (len, len_len) = varint::get(&buf[kind_len..]).ok()?;
    let header = kind_len + len_len;
    let len = usize::try_from(len).ok()?;
    let end = header.checked_add(len)?;
    if buf.len() < end {
        return None;
    }
    Some((
        Capsule {
            kind,
            value: buf[header..end].to_vec(),
        },
        end,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRange {
    pub request_id: u64,
    pub start: Vec<u8>,
    pub prefix_len: u8,
}

fn parse_ranges(value: &[u8], has_request_id: bool) -> Option<(u64, Vec<IpRange>)> {
    let (request_id, mut offset) = if has_request_id {
        varint::get(value).ok()?
    } else {
        (0, 0)
    };
    let mut ranges = Vec::new();
    while offset < value.len() {
        let version = *value.get(offset)?;
        offset += 1;
        let addr_len = match version {
            4 => 4,
            6 => 16,
            _ => return None,
        };
        let address_end = offset.checked_add(addr_len)?;
        if value.len() <= address_end {
            return None;
        }
        let start = value[offset..address_end].to_vec();
        offset = address_end;
        let prefix_len = value[offset];
        offset += 1;
        ranges.push(IpRange {
            request_id,
            start,
            prefix_len,
        });
    }
    Some((request_id, ranges))
}

pub fn parse_address_assign(value: &[u8]) -> Option<Vec<IpRange>> {
    parse_ranges(value, true).map(|(_, ranges)| ranges)
}

pub fn parse_route_advertisement(value: &[u8]) -> Option<Vec<IpRange>> {
    parse_ranges(value, false).map(|(_, ranges)| ranges)
}

pub fn encode_address_request(request_id: u64) -> Vec<u8> {
    let mut value = Vec::new();
    varint::put(&mut value, request_id);
    encode(ADDRESS_REQUEST, &value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsule_roundtrip() {
        let raw = encode(ADDRESS_ASSIGN, &[0, 4, 10, 0, 0, 1, 32]);
        let (capsule, used) = decode(&raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(capsule.kind, ADDRESS_ASSIGN);
        assert_eq!(capsule.value, vec![0, 4, 10, 0, 0, 1, 32]);
    }

    #[test]
    fn parses_address_assignment() {
        let value = [
            0, 4, 10, 0, 0, 1, 32, 6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            128,
        ];
        let ranges = parse_address_assign(&value).unwrap();
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].start, vec![10, 0, 0, 1]);
        assert_eq!(ranges[0].prefix_len, 32);
        assert_eq!(ranges[1].prefix_len, 128);
    }

    #[test]
    fn parses_route_advertisement_without_a_request_id() {
        let mut value = vec![4, 162, 159, 198, 0, 32, 6, 0x26, 0x06, 0x47, 0x00];
        value.extend_from_slice(&[0u8; 12]);
        value.push(48);
        let ranges = parse_route_advertisement(&value).unwrap();
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].start, vec![162, 159, 198, 0]);
        assert_eq!(ranges[0].prefix_len, 32);
        assert_eq!(ranges[1].prefix_len, 48);
    }

    #[test]
    fn rejects_invalid_ip_versions_and_truncation() {
        assert!(parse_address_assign(&[0, 5, 1, 2, 3, 4, 32]).is_none());
        assert!(parse_address_assign(&[0, 4, 10, 0, 0, 1]).is_none());
        assert!(parse_route_advertisement(&[6, 0x20]).is_none());
    }
}
