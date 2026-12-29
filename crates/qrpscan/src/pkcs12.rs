//! Row 1024: a PKCS#12 file (RFC 7292) that anyone opens -- its bags in clear, or encrypted under the
//! empty password -- read as `cryptography`'s `load_pkcs12(raw, None)` reads it: the certificates and
//! the private key. Decryption only, of data that is not secret; no key of the user's is handled.
//! The ciphers are those of RFC 7292 appendix C and of PBES1 and PBES2 (RFC 8018) that OpenSSL
//! writes. Any other (Camellia, SEED) leaves the file as one that needs a password.
use crate::der::{Reader, Tlv, oid_of, single};
use crate::sigcheck::{HASHES, hash};

const DATA: &str = "1.2.840.113549.1.7.1";
const ENCRYPTED: &str = "1.2.840.113549.1.7.6";
/// More rounds than this are not derived: the count is the file's, and the time ours. As
/// derread.MOST_ROUNDS.
const MOST_ROUNDS: usize = 1_000_000;

pub struct Bundle {
    /// The certificate of the key first, then the others in the order of the file.
    pub certificates: Vec<Vec<u8>>,
    /// The private key, as a PKCS#8 PrivateKeyInfo.
    pub key: Option<Vec<u8>>,
}

#[derive(Default)]
struct Bags {
    certificates: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    keys: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

pub fn open(raw: &[u8]) -> Option<Bundle> {
    let pfx = single(raw, 0x30)?;
    let mut r = Reader::new(pfx.content);
    r.expect(0x02)?;
    let safe = explicit_octets(&r.expect(0x30)?, DATA)?;
    let mac = r.optional(0x30)?;
    // An empty password is two zero octets as a BMPString, or no password at all.
    [&[0u8, 0][..], &[]].iter().find_map(|password| {
        if let Some(m) = &mac {
            mac_ok(m, safe, password).filter(|ok| *ok)?;
        }
        let mut bags = Bags::default();
        let list = single(safe, 0x30)?;
        let mut contents = Reader::new(list.content);
        while !contents.is_empty() {
            let info = contents.expect(0x30)?;
            match explicit_octets(&info, DATA) {
                Some(clear) => safe_contents(clear, password, &mut bags, 0)?,
                None => safe_contents(&encrypted_data(&info, password)?, password, &mut bags, 0)?,
            }
        }
        let key = bags.keys.into_iter().next();
        let mut certificates = bags.certificates;
        if let Some((_, Some(id))) = &key {
            if let Some(at) = certificates.iter().position(|c| c.1.as_ref() == Some(id)) {
                let own = certificates.remove(at);
                certificates.insert(0, own);
            }
        }
        Some(Bundle { certificates: certificates.into_iter().map(|c| c.0).collect(), key: key.map(|k| k.0) })
    })
}

/// The octets of a ContentInfo `{ kind, [0] EXPLICIT OCTET STRING }`.
fn explicit_octets<'a>(info: &Tlv<'a>, kind: &str) -> Option<&'a [u8]> {
    let mut r = Reader::new(info.content);
    if oid_of(&r.expect(0x06)?)? != kind {
        return None;
    }
    Some(single(r.expect(0xa0)?.content, 0x04)?.content)
}

fn encrypted_data(info: &Tlv, password: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(info.content);
    if oid_of(&r.expect(0x06)?)? != ENCRYPTED {
        return None;
    }
    let data = single(r.expect(0xa0)?.content, 0x30)?;
    let mut d = Reader::new(data.content);
    d.expect(0x02)?;
    let mut c = Reader::new(d.expect(0x30)?.content);
    c.expect(0x06)?;
    let algorithm = c.expect(0x30)?;
    decrypt(&algorithm, c.expect(0x80)?.content, password)
}

fn safe_contents(der: &[u8], password: &[u8], bags: &mut Bags, depth: usize) -> Option<()> {
    let list = single(der, 0x30).filter(|_| depth < 8)?;
    let mut r = Reader::new(list.content);
    while !r.is_empty() {
        let mut bag = Reader::new(r.expect(0x30)?.content);
        let kind = oid_of(&bag.expect(0x06)?)?;
        let value = bag.expect(0xa0)?.content;
        let id = bag.optional(0x31)?.and_then(|set| local_key_id(set.content));
        match kind.strip_prefix("1.2.840.113549.1.12.10.1.") {
            Some("1") => bags.keys.push((value.to_vec(), id)),
            Some("2") => {
                let locked = single(value, 0x30)?;
                let mut l = Reader::new(locked.content);
                let algorithm = l.expect(0x30)?;
                bags.keys.push((decrypt(&algorithm, l.expect(0x04)?.content, password)?, id));
            }
            Some("3") => {
                let holder = single(value, 0x30)?;
                let mut c = Reader::new(holder.content);
                if oid_of(&c.expect(0x06)?)? == "1.2.840.113549.1.9.22.1" {
                    bags.certificates.push((single(c.expect(0xa0)?.content, 0x04)?.content.to_vec(), id));
                }
            }
            Some("6") => safe_contents(value, password, bags, depth + 1)?,
            _ => {}
        }
    }
    Some(())
}

fn local_key_id(attributes: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(attributes);
    while !r.is_empty() {
        let mut a = Reader::new(r.expect(0x30)?.content);
        if oid_of(&a.expect(0x06)?)? == "1.2.840.113549.1.9.21" {
            return Some(a.expect(0x31)?.content.to_vec());
        }
    }
    None
}

fn number(t: &Tlv) -> Option<usize> {
    (t.content.len() <= 4).then(|| t.content.iter().fold(0, |n, b| n << 8 | *b as usize)).filter(|n| (1..=MOST_ROUNDS).contains(n))
}

/// RFC 7292 appendix A and B.4: the MAC over the bags, whether it is this password's.
fn mac_ok(mac: &Tlv, safe: &[u8], password: &[u8]) -> Option<bool> {
    let mut m = Reader::new(mac.content);
    let mut info = Reader::new(m.expect(0x30)?.content);
    let named = oid_of(&Reader::new(info.expect(0x30)?.content).expect(0x06)?)?;
    let name = HASHES.iter().find(|h| h.1 == named)?.0;
    let digest = info.expect(0x04)?.content;
    let salt = m.expect(0x04)?.content;
    let rounds = m.optional(0x02)?.map_or(Some(1), |n| number(&n))?;
    let key = derive(name, 3, password, salt, rounds, hash(name, b"").len());
    Some(hmac(name, &key, safe) == digest)
}

/// The octets a hash takes at a time.
fn block_size(name: &str) -> usize {
    if matches!(name, "SHA384" | "SHA512") { 128 } else { 64 }
}

/// RFC 7292 B.2.
fn derive(name: &str, purpose: u8, password: &[u8], salt: &[u8], rounds: usize, size: usize) -> Vec<u8> {
    let v = block_size(name);
    let filled = |s: &[u8]| -> Vec<u8> { s.iter().copied().cycle().take(if s.is_empty() { 0 } else { s.len().div_ceil(v) * v }).collect() };
    let mut input = [filled(salt), filled(password)].concat();
    let mut out = vec![];
    while out.len() < size {
        let mut a = hash(name, &[vec![purpose; v], input.clone()].concat());
        for _ in 1..rounds {
            a = hash(name, &a);
        }
        let b: Vec<u8> = a.iter().copied().cycle().take(v).collect();
        for block in input.chunks_exact_mut(v) {
            // block = block + b + 1 mod 2^(8v)
            let mut carry = 1u16;
            for (x, y) in block.iter_mut().rev().zip(b.iter().rev()) {
                carry += *x as u16 + *y as u16;
                *x = carry as u8;
                carry >>= 8;
            }
        }
        out.extend(a);
    }
    out.truncate(size);
    out
}

fn hmac(name: &str, key: &[u8], data: &[u8]) -> Vec<u8> {
    let size = block_size(name);
    let mut key = if key.len() > size { hash(name, key) } else { key.to_vec() };
    key.resize(size, 0);
    let pad = |with: u8| -> Vec<u8> { key.iter().map(|k| k ^ with).collect() };
    let inner = hash(name, &[&pad(0x36), data].concat());
    hash(name, &[pad(0x5c), inner].concat())
}

/// RFC 8018 5.2 with an empty password (PBES2 takes it as its octets, of which there are none).
fn pbkdf2(name: &str, salt: &[u8], rounds: usize, size: usize) -> Vec<u8> {
    let mut out = vec![];
    for n in 1u32.. {
        if out.len() >= size {
            break;
        }
        let mut u = hmac(name, &[], &[salt, &n.to_be_bytes()].concat());
        let mut t = u.clone();
        for _ in 1..rounds {
            u = hmac(name, &[], &u);
            t.iter_mut().zip(&u).for_each(|(a, b)| *a ^= b);
        }
        out.extend(t);
    }
    out.truncate(size);
    out
}

fn decrypt(algorithm: &Tlv, data: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    let mut a = Reader::new(algorithm.content);
    let named = oid_of(&a.expect(0x06)?)?;
    let parameters = a.expect(0x30)?;
    let mut p = Reader::new(parameters.content);
    if named == "1.2.840.113549.1.5.13" {
        return pbes2(&mut p, data);
    }
    let salt = p.expect(0x04)?.content;
    let rounds = number(&p.expect(0x02)?)?;
    if let Some(n) = named.strip_prefix("1.2.840.113549.1.12.1.") {
        let key = |size| derive("SHA1", 1, password, salt, rounds, size);
        let iv = derive("SHA1", 2, password, salt, rounds, 8);
        return match n {
            "1" => Some(rc4(&key(16), data)),
            "2" => Some(rc4(&key(5), data)),
            "3" => cbc(&des3(&key(24)), &iv, data),
            "4" => {
                let k = key(16);
                cbc(&des3(&[&k[..], &k[..8]].concat()), &iv, data)
            }
            "5" => cbc(&rc2(&key(16)), &iv, data),
            "6" => cbc(&rc2(&key(5)), &iv, data),
            _ => None,
        };
    }
    // PBES1 (RFC 8018 6.1): the key and the IV are the two halves of PBKDF1's output.
    let name = match named.as_str() {
        "1.2.840.113549.1.5.3" => "MD5",
        "1.2.840.113549.1.5.10" => "SHA1",
        _ => return None,
    };
    let mut t = hash(name, salt);
    for _ in 1..rounds {
        t = hash(name, &t);
    }
    let one = des_schedule(&t[..8]);
    cbc(&|block: u64| des(block, &one, true), &t[8..16], data)
}

fn pbes2(p: &mut Reader, data: &[u8]) -> Option<Vec<u8>> {
    let mut derivation = Reader::new(p.expect(0x30)?.content);
    let mut scheme = Reader::new(p.expect(0x30)?.content);
    if oid_of(&derivation.expect(0x06)?)? != "1.2.840.113549.1.5.12" {
        return None;
    }
    let mut d = Reader::new(derivation.expect(0x30)?.content);
    let salt = d.expect(0x04)?.content;
    let rounds = number(&d.expect(0x02)?)?;
    d.optional(0x02)?;
    let name = match d.optional(0x30)? {
        None => "SHA1",
        Some(prf) => match oid_of(&Reader::new(prf.content).expect(0x06)?)?.as_str() {
            "1.2.840.113549.2.7" => "SHA1",
            "1.2.840.113549.2.8" => "SHA224",
            "1.2.840.113549.2.9" => "SHA256",
            "1.2.840.113549.2.10" => "SHA384",
            "1.2.840.113549.2.11" => "SHA512",
            _ => return None,
        },
    };
    let cipher = oid_of(&scheme.expect(0x06)?)?;
    let iv = scheme.expect(0x04)?.content;
    let key = |size| pbkdf2(name, salt, rounds, size);
    match cipher.as_str() {
        "2.16.840.1.101.3.4.1.2" => aes_cbc(&key(16), iv, data),
        "2.16.840.1.101.3.4.1.22" => aes_cbc(&key(24), iv, data),
        "2.16.840.1.101.3.4.1.42" => aes_cbc(&key(32), iv, data),
        "1.2.840.113549.3.7" => cbc(&des3(&key(24)), iv, data),
        "1.3.14.3.2.7" => {
            let one = des_schedule(&key(8));
            cbc(&|block: u64| des(block, &one, true), iv, data)
        }
        _ => None,
    }
}

/// The padding of RFC 8018 6.1.1 taken off.
fn unpadded(mut out: Vec<u8>, block: usize) -> Option<Vec<u8>> {
    let pad = *out.last()? as usize;
    if pad == 0 || pad > block || out[out.len() - pad..].iter().any(|b| *b as usize != pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

/// CBC over a cipher of 64-bit blocks.
fn cbc(open: &dyn Fn(u64) -> u64, iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % 8 != 0 {
        return None;
    }
    let mut last = u64::from_be_bytes(iv.try_into().ok()?);
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(8) {
        let c = u64::from_be_bytes(block.try_into().unwrap());
        out.extend((open(c) ^ last).to_be_bytes());
        last = c;
    }
    unpadded(out, 8)
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) % 256;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    data.iter()
        .map(|b| {
            i = (i + 1) % 256;
            j = (j + s[i] as usize) % 256;
            s.swap(i, j);
            b ^ s[(s[i] as usize + s[j] as usize) % 256]
        })
        .collect()
}

/// RFC 2268, section 2: the permutation its key expansion uses.
pub(crate) const RC2_PI: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d, 0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32, 0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc, 0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03, 0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a, 0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39, 0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9, 0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e, 0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

/// RC2 (RFC 2268) with as many effective key bits as the key has.
fn rc2(key: &[u8]) -> impl Fn(u64) -> u64 + use<> {
    let t = key.len();
    let mut l = [0u8; 128];
    l[..t].copy_from_slice(key);
    for i in t..128 {
        l[i] = RC2_PI[l[i - 1].wrapping_add(l[i - t]) as usize];
    }
    l[128 - t] = RC2_PI[l[128 - t] as usize];
    for i in (0..128 - t).rev() {
        l[i] = RC2_PI[(l[i + 1] ^ l[i + t]) as usize];
    }
    let k: Vec<u16> = l.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
    move |block: u64| {
        let b = block.to_be_bytes();
        let mut r: Vec<u16> = b.chunks_exact(2).map(|w| u16::from_le_bytes([w[0], w[1]])).collect();
        let mut j = 64;
        for round in (0..16).rev() {
            for i in (0..4).rev() {
                j -= 1;
                r[i] = r[i].rotate_right([1, 2, 3, 5][i]);
                r[i] = r[i].wrapping_sub(k[j]).wrapping_sub(r[(i + 3) % 4] & r[(i + 2) % 4]).wrapping_sub(!r[(i + 3) % 4] & r[(i + 1) % 4]);
            }
            if round == 11 || round == 5 {
                for i in (0..4).rev() {
                    r[i] = r[i].wrapping_sub(k[(r[(i + 3) % 4] & 63) as usize]);
                }
            }
        }
        let mut out = [0u8; 8];
        out.chunks_exact_mut(2).zip(r).for_each(|(o, w)| o.copy_from_slice(&w.to_le_bytes()));
        u64::from_be_bytes(out)
    }
}

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45,
    37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42,
    10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13,
    5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const S: [&[u8; 64]; 8] = [
    b"\x0e\x04\x0d\x01\x02\x0f\x0b\x08\x03\x0a\x06\x0c\x05\x09\x00\x07\x00\x0f\x07\x04\x0e\x02\x0d\x01\x0a\x06\x0c\x0b\x09\x05\x03\x08\x04\x01\x0e\x08\x0d\x06\x02\x0b\x0f\x0c\x09\x07\x03\x0a\x05\x00\x0f\x0c\x08\x02\x04\x09\x01\x07\x05\x0b\x03\x0e\x0a\x00\x06\x0d",
    b"\x0f\x01\x08\x0e\x06\x0b\x03\x04\x09\x07\x02\x0d\x0c\x00\x05\x0a\x03\x0d\x04\x07\x0f\x02\x08\x0e\x0c\x00\x01\x0a\x06\x09\x0b\x05\x00\x0e\x07\x0b\x0a\x04\x0d\x01\x05\x08\x0c\x06\x09\x03\x02\x0f\x0d\x08\x0a\x01\x03\x0f\x04\x02\x0b\x06\x07\x0c\x00\x05\x0e\x09",
    b"\x0a\x00\x09\x0e\x06\x03\x0f\x05\x01\x0d\x0c\x07\x0b\x04\x02\x08\x0d\x07\x00\x09\x03\x04\x06\x0a\x02\x08\x05\x0e\x0c\x0b\x0f\x01\x0d\x06\x04\x09\x08\x0f\x03\x00\x0b\x01\x02\x0c\x05\x0a\x0e\x07\x01\x0a\x0d\x00\x06\x09\x08\x07\x04\x0f\x0e\x03\x0b\x05\x02\x0c",
    b"\x07\x0d\x0e\x03\x00\x06\x09\x0a\x01\x02\x08\x05\x0b\x0c\x04\x0f\x0d\x08\x0b\x05\x06\x0f\x00\x03\x04\x07\x02\x0c\x01\x0a\x0e\x09\x0a\x06\x09\x00\x0c\x0b\x07\x0d\x0f\x01\x03\x0e\x05\x02\x08\x04\x03\x0f\x00\x06\x0a\x01\x0d\x08\x09\x04\x05\x0b\x0c\x07\x02\x0e",
    b"\x02\x0c\x04\x01\x07\x0a\x0b\x06\x08\x05\x03\x0f\x0d\x00\x0e\x09\x0e\x0b\x02\x0c\x04\x07\x0d\x01\x05\x00\x0f\x0a\x03\x09\x08\x06\x04\x02\x01\x0b\x0a\x0d\x07\x08\x0f\x09\x0c\x05\x06\x03\x00\x0e\x0b\x08\x0c\x07\x01\x0e\x02\x0d\x06\x0f\x00\x09\x0a\x04\x05\x03",
    b"\x0c\x01\x0a\x0f\x09\x02\x06\x08\x00\x0d\x03\x04\x0e\x07\x05\x0b\x0a\x0f\x04\x02\x07\x0c\x09\x05\x06\x01\x0d\x0e\x00\x0b\x03\x08\x09\x0e\x0f\x05\x02\x08\x0c\x03\x07\x00\x04\x0a\x01\x0d\x0b\x06\x04\x03\x02\x0c\x09\x05\x0f\x0a\x0b\x0e\x01\x07\x06\x00\x08\x0d",
    b"\x04\x0b\x02\x0e\x0f\x00\x08\x0d\x03\x0c\x09\x07\x05\x0a\x06\x01\x0d\x00\x0b\x07\x04\x09\x01\x0a\x0e\x03\x05\x0c\x02\x0f\x08\x06\x01\x04\x0b\x0d\x0c\x03\x07\x0e\x0a\x0f\x06\x08\x00\x05\x09\x02\x06\x0b\x0d\x08\x01\x04\x0a\x07\x09\x05\x00\x0f\x0e\x02\x03\x0c",
    b"\x0d\x02\x08\x04\x06\x0f\x0b\x01\x0a\x09\x03\x0e\x05\x00\x0c\x07\x01\x0f\x0d\x08\x0a\x03\x07\x04\x0c\x05\x06\x0b\x00\x0e\x09\x02\x07\x0b\x04\x01\x09\x0c\x0e\x02\x00\x06\x0a\x0d\x0f\x03\x05\x08\x02\x01\x0e\x07\x04\x0a\x08\x0d\x0f\x0c\x09\x00\x03\x05\x06\x0b",
];

/// The bits of a value of `size` bits that a FIPS 46-3 table names, 1 the highest.
fn pick(value: u64, size: u32, table: &[u8]) -> u64 {
    table.iter().fold(0, |out, at| out << 1 | (value >> (size - *at as u32) & 1))
}

pub(crate) fn des_schedule(key: &[u8]) -> Vec<u64> {
    let halves = pick(u64::from_be_bytes(key[..8].try_into().unwrap()), 64, &PC1);
    let (mut c, mut d) = (halves >> 28, halves & 0xfffffff);
    (0..16)
        .map(|round| {
            let by = if matches!(round, 0 | 1 | 8 | 15) { 1 } else { 2 };
            let turn = |h: u64| (h << by | h >> (28 - by)) & 0xfffffff;
            (c, d) = (turn(c), turn(d));
            pick(c << 28 | d, 56, &PC2)
        })
        .collect()
}

/// FIPS 46-3, one block.
pub(crate) fn des(block: u64, keys: &[u64], open: bool) -> u64 {
    let mixed = pick(block, 64, &IP);
    let (mut l, mut r) = (mixed >> 32, mixed & 0xffffffff);
    for n in 0..16 {
        let x = pick(r, 32, &E) ^ keys[if open { 15 - n } else { n }];
        let s = (0..8).fold(0u64, |out, i| {
            let six = (x >> (42 - 6 * i) & 63) as usize;
            out << 4 | S[i as usize][(six & 0x20) | (six & 1) << 4 | (six >> 1 & 15)] as u64
        });
        (l, r) = (r, l ^ pick(s, 32, &P));
    }
    pick(r << 32 | l, 64, &FP)
}

fn des3(key: &[u8]) -> impl Fn(u64) -> u64 + use<> {
    let k: Vec<Vec<u64>> = key.chunks_exact(8).map(des_schedule).collect();
    move |block: u64| des(des(des(block, &k[2], true), &k[1], false), &k[0], true)
}

/// AES (FIPS 197), its inverse cipher, in CBC.
fn aes_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if iv.len() != 16 || data.len() % 16 != 0 {
        return None;
    }
    let times = |a: u8, b: u8| -> u8 { (0..8).rev().fold(0u8, |out, i| (out << 1) ^ (if out & 0x80 != 0 { 0x1b } else { 0 }) ^ (if b >> i & 1 == 1 { a } else { 0 })) };
    let (mut sbox, mut back) = ([0u8; 256], [0u8; 256]);
    for x in 0..=255u8 {
        let inverse = (1..=255u8).find(|y| times(x, *y) == 1).unwrap_or(0);
        let s = inverse ^ inverse.rotate_left(1) ^ inverse.rotate_left(2) ^ inverse.rotate_left(3) ^ inverse.rotate_left(4) ^ 0x63;
        sbox[x as usize] = s;
        back[s as usize] = x;
    }
    let by: Vec<[u8; 256]> = [14, 11, 13, 9].iter().map(|n| std::array::from_fn(|x| times(x as u8, *n))).collect();
    let nk = key.len() / 4;
    let mut w: Vec<[u8; 4]> = key.chunks_exact(4).map(|c| c.try_into().unwrap()).collect();
    let mut constant = 1u8;
    for i in nk..4 * (nk + 7) {
        let mut t = w[i - 1];
        if i % nk == 0 {
            t = [t[1], t[2], t[3], t[0]].map(|b| sbox[b as usize]);
            t[0] ^= constant;
            constant = times(constant, 2);
        } else if nk > 6 && i % nk == 4 {
            t = t.map(|b| sbox[b as usize]);
        }
        w.push(std::array::from_fn(|n| t[n] ^ w[i - nk][n]));
    }
    let round_key = |n: usize| w[4 * n..4 * n + 4].concat();
    let mut out = Vec::with_capacity(data.len());
    let mut last = iv.to_vec();
    for block in data.chunks_exact(16) {
        let mut s: Vec<u8> = block.iter().zip(round_key(nk + 6)).map(|(a, b)| a ^ b).collect();
        for round in (0..nk + 6).rev() {
            s = (0..16).map(|i| back[s[(i + 16 - 4 * (i % 4)) % 16] as usize]).collect();
            s.iter_mut().zip(round_key(round)).for_each(|(a, b)| *a ^= b);
            if round > 0 {
                s = (0..16).map(|i| (0..4).fold(0, |x, n| x ^ by[n][s[i / 4 * 4 + (i + n) % 4] as usize])).collect();
            }
        }
        out.extend(s.iter().zip(&last).map(|(a, b)| a ^ b));
        last = block.to_vec();
    }
    unpadded(out, 16)
}
