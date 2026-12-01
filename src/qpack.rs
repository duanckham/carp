use std::borrow::Cow;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field<'a> {
    pub name: Cow<'a, str>,
    pub value: Option<Cow<'a, str>>,
}

impl Field<'_> {
    pub fn text(&self) -> Option<(&str, &str)> {
        Some((self.name.as_ref(), self.value.as_deref()?))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed QPACK field section")
    }
}

impl std::error::Error for DecodeError {}

// RFC 9204 Appendix A. Only the entries needed to interpret CONNECT responses
// are load-bearing; the remainder is kept for completeness.
pub const STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    (":status", "502"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

fn put_prefixed_int(out: &mut Vec<u8>, value: u64, prefix_bits: u8, first_flags: u8) {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        out.push(first_flags | value as u8);
        return;
    }
    out.push(first_flags | max as u8);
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

fn put_string(out: &mut Vec<u8>, value: &str, prefix_bits: u8) {
    put_prefixed_int(out, value.len() as u64, prefix_bits, 0);
    out.extend_from_slice(value.as_bytes());
}

fn get_string<'a>(buf: &'a [u8], prefix_bits: u8) -> Option<(Option<Cow<'a, str>>, usize)> {
    let huffman = *buf.first()? & (1u8 << prefix_bits) != 0;
    let (len, header) = get_prefixed_int(buf, prefix_bits)?;
    let len = usize::try_from(len).ok()?;
    let end = header.checked_add(len)?;
    let raw = buf.get(header..end)?;
    if huffman {
        Some((Some(Cow::Owned(crate::huffman::decode(raw)?)), end))
    } else {
        Some((Some(String::from_utf8_lossy(raw)), end))
    }
}

pub fn encode_fields(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        // Literal Field Line With Literal Name, never indexed.
        put_prefixed_int(&mut out, name.len() as u64, 3, 0x30);
        out.extend_from_slice(name.as_bytes());
        put_string(&mut out, value, 7);
    }
    out
}

pub fn encode_fields_with_prefix(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend(encode_fields(fields));
    out
}

pub fn encode_status(status: u16) -> Vec<u8> {
    if let Some(index) = STATIC_TABLE
        .iter()
        .position(|(name, value)| *name == ":status" && *value == status.to_string())
    {
        let mut out = Vec::new();
        put_prefixed_int(&mut out, index as u64, 6, 0xC0);
        return out;
    }
    encode_fields(&[(":status", &status.to_string())])
}

pub fn decode_fields<'a>(buf: &'a [u8]) -> Result<Vec<Field<'a>>, DecodeError> {
    let mut fields = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        let first = buf[offset];
        if first & 0x80 != 0 {
            let static_ref = first & 0x40 != 0;
            let (index, used) = get_prefixed_int(&buf[offset..], 6).ok_or(DecodeError)?;
            offset += used;
            if static_ref {
                if let Some((name, value)) = STATIC_TABLE.get(index as usize) {
                    fields.push(Field {
                        name: Cow::Borrowed(*name),
                        value: Some(Cow::Borrowed(*value)),
                    });
                } else {
                    fields.push(Field {
                        name: Cow::Borrowed(""),
                        value: None,
                    });
                }
            } else {
                fields.push(Field {
                    name: Cow::Borrowed(""),
                    value: None,
                });
            }
        } else if first & 0x40 != 0 {
            let static_ref = first & 0x10 != 0;
            let (index, used) = get_prefixed_int(&buf[offset..], 4).ok_or(DecodeError)?;
            offset += used;
            let (value, used) = get_string(&buf[offset..], 7).ok_or(DecodeError)?;
            offset += used;
            let name = if static_ref {
                STATIC_TABLE
                    .get(index as usize)
                    .map(|(name, _)| Cow::Borrowed(*name))
            } else {
                None
            };
            fields.push(Field {
                name: name.unwrap_or(Cow::Borrowed("")),
                value,
            });
        } else if first & 0x20 != 0 {
            let (name, used) = get_string(&buf[offset..], 3).ok_or(DecodeError)?;
            offset += used;
            let (value, used) = get_string(&buf[offset..], 7).ok_or(DecodeError)?;
            offset += used;
            fields.push(Field {
                name: name.unwrap_or(Cow::Borrowed("")),
                value,
            });
        } else if first & 0x10 != 0 {
            let (_, used) = get_prefixed_int(&buf[offset..], 4).ok_or(DecodeError)?;
            offset += used;
            fields.push(Field {
                name: Cow::Borrowed(""),
                value: None,
            });
        } else {
            let (_, used) = get_prefixed_int(&buf[offset..], 3).ok_or(DecodeError)?;
            offset += used;
            let (value, used) = get_string(&buf[offset..], 7).ok_or(DecodeError)?;
            offset += used;
            fields.push(Field {
                name: Cow::Borrowed(""),
                value,
            });
        }
    }
    Ok(fields)
}

pub fn status_from_fields(fields: &[Field<'_>]) -> Option<u16> {
    fields
        .iter()
        .find(|field| field.name.as_ref() == ":status")
        .and_then(|field| field.value.as_deref())
        .and_then(|value| value.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_literals() {
        let raw = encode_fields(&[
            (":method", "CONNECT"),
            (":protocol", "cf-connect-ip"),
            (":scheme", "https"),
            (":authority", "cloudflareaccess.com"),
            (":path", "/"),
        ]);
        let fields = decode_fields(&raw).unwrap();
        assert_eq!(
            fields.iter().filter_map(|f| f.text()).collect::<Vec<_>>(),
            vec![
                (":method", "CONNECT"),
                (":protocol", "cf-connect-ip"),
                (":scheme", "https"),
                (":authority", "cloudflareaccess.com"),
                (":path", "/"),
            ]
        );
    }

    #[test]
    fn prefixed_field_section_has_zero_insert_count_and_base() {
        let raw = encode_fields_with_prefix(&[(":method", "POST"), (":path", "/dns-query")]);
        assert_eq!(&raw[..2], &[0, 0]);
        let fields = decode_fields(&raw[2..]).unwrap();
        assert_eq!(
            fields.iter().filter_map(|f| f.text()).collect::<Vec<_>>(),
            vec![(":method", "POST"), (":path", "/dns-query")]
        );
    }

    #[test]
    fn decodes_static_status() {
        let fields = decode_fields(&[0xD9]).unwrap();
        assert_eq!(status_from_fields(&fields), Some(200));
    }

    #[test]
    fn decodes_large_static_index() {
        let fields = decode_fields(&[0xC0 | 0x3f, 0x01]).unwrap();
        assert_eq!(status_from_fields(&fields), Some(204));
    }

    #[test]
    fn decodes_post_base_name_reference_with_three_bit_prefix() {
        let fields = decode_fields(&[0x07, 0x01, 0x01, b'v']).unwrap();
        assert_eq!(
            fields,
            vec![Field {
                name: Cow::Borrowed(""),
                value: Some(Cow::Borrowed("v")),
            }]
        );
    }

    #[test]
    fn decodes_huffman_literal_values() {
        let raw = [0x21, b'x', 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        let fields = decode_fields(&raw).unwrap();
        assert_eq!(fields[0].text(), Some(("x", "no-cache")));
    }

    #[test]
    fn non_huffman_literals_borrow_the_field_section() {
        let raw = encode_fields(&[("x-test", "value")]);
        let fields = decode_fields(&raw).unwrap();
        assert!(matches!(fields[0].name, Cow::Borrowed("x-test")));
        let value = fields[0].value.as_ref().unwrap();
        assert!(matches!(value, Cow::Borrowed("value")));
        let value_ptr = value.as_ptr() as usize;
        let section_start = raw.as_ptr() as usize;
        assert!((section_start..section_start + raw.len()).contains(&value_ptr));
    }
}
