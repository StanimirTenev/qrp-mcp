//! Byte-level helpers of qrp-mcp's certificate reader: Python's `base64.b64decode` (both the
//! lenient and the `validate=True` form, as CPython's binascii decodes), `_der_header`,
//! `_decode_oid`, `_iter_oids`, and a strict DER reader for the structures `cryptography`
//! parses (certificates and keys).

use std::collections::BTreeSet;

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `base64.b64decode(s, validate=False)` on a str: non-ASCII raises; characters outside the
/// alphabet are skipped; decoding stops at the padding that completes a quantum.
pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() {
        return None;
    }
    b64decode_bytes(s.as_bytes())
}

/// The same on bytes (CPython `binascii.a2b_base64`, `strict_mode=False`).
pub fn b64decode_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let (mut quad, mut left, mut pads) = (0u8, 0u8, 0u8);
    for &c in data {
        if c == b'=' {
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = b64_value(c) else { continue };
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    if quad != 0 { None } else { Some(out) }
}

/// `base64.b64decode(s, validate=True)`: only the alphabet, padding only at the end and only
/// to complete the last quantum.
pub fn b64decode_strict(data: &[u8]) -> Option<Vec<u8>> {
    let body_end = data.iter().position(|&c| c == b'=').unwrap_or(data.len());
    let (body, pad) = data.split_at(body_end);
    if body.iter().any(|&c| b64_value(c).is_none()) || pad.iter().any(|&c| c != b'=') {
        return None;
    }
    let rem = body.len() % 4;
    match (rem, pad.len()) {
        (0, 0) | (2, 2) | (3, 1) => {}
        // CPython strict mode: excess padding after a complete quantum is an error, and so is
        // a quantum left short.
        _ => return None,
    }
    b64decode_bytes(data)
}

/// `_der_header`: (length, start of contents) of the element at i if its tag is `tag`.
pub fn der_header(blob: &[u8], i: usize, tag: u8) -> Option<(usize, usize)> {
    if i + 1 >= blob.len() || blob[i] != tag {
        return None;
    }
    let first = blob[i + 1];
    if first < 0x80 {
        return Some((first as usize, i + 2));
    }
    let count = (first & 0x7f) as usize;
    if !(1..=3).contains(&count) || i + 2 + count > blob.len() {
        return None;
    }
    let mut n = 0usize;
    for b in &blob[i + 2..i + 2 + count] {
        n = (n << 8) | *b as usize;
    }
    Some((n, i + 2 + count))
}

/// `_decode_oid`: DER contents octets of an OBJECT IDENTIFIER, dotted.
pub fn decode_oid(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    let first = body[0] as u64;
    let mut parts = vec![(first / 40).to_string(), (first % 40).to_string()];
    // Python ints do not overflow; a u128 holds any arc the 32-byte cap allows to matter.
    let mut value: u128 = 0;
    let mut big = false;
    let mut digits = num_bigint::BigUint::from(0u8);
    for &b in &body[1..] {
        if !big && value >> 120 != 0 {
            big = true;
            digits = num_bigint::BigUint::from(value);
        }
        if big {
            digits = (digits << 7u32) | num_bigint::BigUint::from(b & 0x7f);
        } else {
            value = (value << 7) | (b & 0x7f) as u128;
        }
        if b & 0x80 == 0 {
            parts.push(if big { digits.to_string() } else { value.to_string() });
            value = 0;
            big = false;
            digits = num_bigint::BigUint::from(0u8);
        }
    }
    parts.join(".")
}

/// `_iter_oids`: every short-form OBJECT IDENTIFIER of 1..32 bytes, by a linear walk.
/// A BTreeSet: Python sorts the set it returns before use (str order = byte order here).
pub fn iter_oids(der: &[u8]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let n = der.len();
    let mut i = 0;
    while i + 1 < n {
        if der[i] == 0x06 {
            let length = der[i + 1] as usize;
            if (1..=32).contains(&length) && i + 2 + length <= n {
                found.insert(decode_oid(&der[i + 2..i + 2 + length]));
                i += 2 + length;
                continue;
            }
        }
        i += 1;
    }
    found
}

/// Dotted OID to its DER contents octets (for building markers and comparing).
pub fn encode_oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|a| a.parse().ok()).collect();
    let mut out = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &a in &arcs[2..] {
        let mut stack = vec![(a & 0x7f) as u8];
        let mut v = a >> 7;
        while v > 0 {
            stack.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        stack.reverse();
        out.extend(stack);
    }
    out
}

// -- A strict DER reader ------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// The whole element, header included.
    pub raw: &'a [u8],
}

/// One DER element at the start of `data`: low tag numbers only, definite minimal lengths.
pub fn read_tlv(data: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = data[1];
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return None;
        }
        let bytes = &data[2..2 + count];
        if bytes[0] == 0 {
            return None;
        }
        let mut n = 0usize;
        for b in bytes {
            n = (n << 8) | *b as usize;
        }
        if n < 0x80 {
            return None;
        }
        (n, 2 + count)
    };
    if data.len() < hdr + len {
        return None;
    }
    Some((Tlv { tag, content: &data[hdr..hdr + len], raw: &data[..hdr + len] }, &data[hdr + len..]))
}

/// A cursor over the elements of a constructed value.
/// Row 1024: the leading BER element as DER, so far as PKCS#7 and PKCS#12 files need it: definite
/// lengths, and an OCTET STRING sent in pieces in one. None where it does not end where it says.
pub fn ber_to_der(data: &[u8]) -> Option<Vec<u8>> {
    ber_element(data, 0).map(|e| e.0)
}

fn ber_element(data: &[u8], depth: usize) -> Option<(Vec<u8>, usize)> {
    let (&tag, &first) = (data.first()?, data.get(1)?);
    if tag & 0x1f == 0x1f || depth > 60 {
        return None;
    }
    let (mut at, mut end) = (2, None);
    if first < 0x80 {
        end = Some(2 + first as usize);
    } else if first > 0x80 {
        let count = (first & 0x7f) as usize;
        let size = data.get(2..2 + count).filter(|_| count <= 4)?.iter().fold(0usize, |n, b| n << 8 | *b as usize);
        at = 2 + count;
        end = Some(at + size);
    }
    if end.is_some_and(|e| e > data.len()) || (end.is_none() && tag & 0x20 == 0) {
        return None;
    }
    let mut body: Vec<u8> = vec![];
    if let (Some(e), 0) = (end, tag & 0x20) {
        body.extend(&data[at..e]);
        at = e;
    } else {
        loop {
            if end == Some(at) {
                break;
            }
            if end.is_none() && data.get(at..at + 2)? == [0, 0] {
                at += 2;
                break;
            }
            let (part, size) = ber_element(&data[at..end.unwrap_or(data.len())], depth + 1)?;
            // A piece of an OCTET STRING gives its contents, not itself.
            body.extend(if tag == 0x24 { read_tlv(&part)?.0.content } else { &part[..] });
            at += size;
        }
    }
    let mut out = vec![if tag == 0x24 { 0x04 } else { tag }];
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        let size = body.len().to_be_bytes();
        let from = size.iter().position(|b| *b != 0).unwrap();
        out.push(0x80 | (size.len() - from) as u8);
        out.extend(&size[from..]);
    }
    out.extend(body);
    Some((out, at))
}

pub struct Reader<'a> {
    pub rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { rest: data }
    }
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }
    pub fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }
    pub fn any(&mut self) -> Option<Tlv<'a>> {
        let (t, rest) = read_tlv(self.rest)?;
        self.rest = rest;
        Some(t)
    }
    pub fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        if self.peek_tag()? != tag {
            return None;
        }
        self.any()
    }
    /// An element with this tag if it is next.
    pub fn optional(&mut self, tag: u8) -> Option<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) { self.any().map(Some) } else { Some(None) }
    }
}

/// The whole of `data` is one element with this tag.
pub fn single(data: &[u8], tag: u8) -> Option<Tlv<'_>> {
    let (t, rest) = read_tlv(data)?;
    (t.tag == tag && rest.is_empty()).then_some(t)
}

/// A DER INTEGER's contents: minimal (no needless leading 0x00 / 0xff).
pub fn integer_ok(c: &[u8]) -> bool {
    !c.is_empty() && !(c.len() > 1 && ((c[0] == 0 && c[1] & 0x80 == 0) || (c[0] == 0xff && c[1] & 0x80 != 0)))
}

/// A non-negative INTEGER as an unsigned big integer.
pub fn uint(c: &[u8]) -> Option<num_bigint::BigUint> {
    if !integer_ok(c) || c[0] & 0x80 != 0 {
        return None;
    }
    Some(num_bigint::BigUint::from_bytes_be(c))
}

pub fn oid_of(t: &Tlv) -> Option<String> {
    (t.tag == 0x06 && !t.content.is_empty()).then(|| decode_oid(t.content))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64_as_cpython() {
        let ok = |s: &str| b64decode(s);
        assert_eq!(ok("YQ==YQ=="), Some(b"a".to_vec()));
        assert_eq!(ok("YQ="), None);
        assert_eq!(ok("YWJj="), Some(b"abc".to_vec()));
        assert_eq!(ok("YQ"), None);
        assert_eq!(ok("Y"), None);
        assert_eq!(ok("YWJjZA=x="), Some(b"abcd\x0c".to_vec()));
        assert_eq!(ok("=YWJj"), Some(b"abc".to_vec()));
        assert_eq!(ok("YW=Jj"), Some(b"abc".to_vec()));
        assert_eq!(ok("YWJjZ"), None);
        assert_eq!(ok("YQ==\nYWJj"), Some(b"a".to_vec()));
        assert_eq!(ok("Y\u{e9}Q=="), None);
        assert_eq!(b64decode_strict(b"YQ=="), Some(b"a".to_vec()));
        assert_eq!(b64decode_strict(b"YQ"), None);
        assert_eq!(b64decode_strict(b"YQ==YQ=="), None);
        assert_eq!(b64decode_strict(b"Y Q=="), None);
    }
    #[test]
    fn oids() {
        assert_eq!(decode_oid(&encode_oid("1.2.840.113549.1.1.11")), "1.2.840.113549.1.1.11");
        assert_eq!(decode_oid(&encode_oid("2.16.840.1.101.3.4.3.17")), "2.16.840.1.101.3.4.3.17");
    }
}
