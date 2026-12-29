//! Row 1024: the hashes and the RSA paddings a certificate's self-signature is checked with, so that
//! Rust checks each scheme `cryptography` 50 does: RSA PKCS#1 v1.5 (RFC 8017 9.2) and RSASSA-PSS
//! (RFC 8017 9.1.2), ECDSA and DSA, over MD5, SHA-1, SHA-2 and SHA-3 (NIST CSOR `sigAlgs`).
use crate::der::{Reader, Tlv, encode_oid, oid_of, single};

/// The hash a signature identifier names; None for a scheme not checked here.
pub fn signature_hash(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.1.1.4" => "MD5",
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.2.840.10040.4.3" => "SHA1",
        "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" | "2.16.840.1.101.3.4.3.1" => "SHA224",
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" | "2.16.840.1.101.3.4.3.2" => "SHA256",
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => "SHA384",
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => "SHA512",
        "2.16.840.1.101.3.4.3.9" | "2.16.840.1.101.3.4.3.13" => "SHA3-224",
        "2.16.840.1.101.3.4.3.10" | "2.16.840.1.101.3.4.3.14" => "SHA3-256",
        "2.16.840.1.101.3.4.3.11" | "2.16.840.1.101.3.4.3.15" => "SHA3-384",
        "2.16.840.1.101.3.4.3.12" | "2.16.840.1.101.3.4.3.16" => "SHA3-512",
        _ => return None,
    })
}

pub const HASHES: [(&str, &str); 10] = [
    ("MD5", "1.2.840.113549.2.5"),
    ("SHA1", "1.3.14.3.2.26"),
    ("SHA256", "2.16.840.1.101.3.4.2.1"),
    ("SHA384", "2.16.840.1.101.3.4.2.2"),
    ("SHA512", "2.16.840.1.101.3.4.2.3"),
    ("SHA224", "2.16.840.1.101.3.4.2.4"),
    ("SHA3-224", "2.16.840.1.101.3.4.2.7"),
    ("SHA3-256", "2.16.840.1.101.3.4.2.8"),
    ("SHA3-384", "2.16.840.1.101.3.4.2.9"),
    ("SHA3-512", "2.16.840.1.101.3.4.2.10"),
];

pub fn hash(name: &str, data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    match name {
        "MD5" => md5(data).to_vec(),
        "SHA1" => sha1::Sha1::digest(data).to_vec(),
        "SHA224" => sha2::Sha224::digest(data).to_vec(),
        "SHA256" => sha2::Sha256::digest(data).to_vec(),
        "SHA384" => sha2::Sha384::digest(data).to_vec(),
        "SHA512" => sha2::Sha512::digest(data).to_vec(),
        _ => sha3(name[5..].parse::<usize>().unwrap() / 8, data),
    }
}

/// RFC 1321. Only to check an old certificate's signature of itself.
fn md5(data: &[u8]) -> [u8; 16] {
    const SHIFTS: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut message = data.to_vec();
    message.push(0x80);
    message.resize((data.len() + 9).div_ceil(64) * 64 - 8, 0);
    message.extend(((data.len() as u64) * 8).to_le_bytes());
    for block in message.chunks_exact(64) {
        let word = |n: usize| u32::from_le_bytes(block[n * 4..n * 4 + 4].try_into().unwrap());
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, n) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let constant = (((i + 1) as f64).sin().abs() * 4294967296.0) as u32;
            let sum = a.wrapping_add(f).wrapping_add(constant).wrapping_add(word(n));
            (a, d, c) = (d, c, b);
            b = b.wrapping_add(sum.rotate_left(SHIFTS[i / 16][i % 4]));
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0; 16];
    for (o, s) in out.chunks_exact_mut(4).zip(state) {
        o.copy_from_slice(&s.to_le_bytes());
    }
    out
}

/// FIPS 202: the sponge of SHA-3 over the `keccak` crate's permutation.
fn sha3(size: usize, data: &[u8]) -> Vec<u8> {
    let rate = 200 - 2 * size;
    let mut message = data.to_vec();
    message.push(0x06);
    message.resize(message.len().div_ceil(rate) * rate, 0);
    *message.last_mut().unwrap() |= 0x80;
    let mut state = [0u64; 25];
    for block in message.chunks_exact(rate) {
        for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        keccak::Keccak::new().with_f1600(|f| f(&mut state));
    }
    state.iter().flat_map(|lane| lane.to_le_bytes()).take(size).collect()
}

/// EMSA-PKCS1-v1_5 (RFC 8017 9.2): what the signature opens to, `size` bytes long.
pub fn pkcs1_block(name: &str, digest: &[u8], size: usize) -> Option<Vec<u8>> {
    let oid = encode_oid(HASHES.iter().find(|h| h.0 == name)?.1);
    let mut info = vec![0x30, (oid.len() + digest.len() + 8) as u8, 0x30, (oid.len() + 4) as u8, 0x06, oid.len() as u8];
    info.extend(&oid);
    info.extend([0x05, 0x00, 0x04, digest.len() as u8]);
    info.extend(digest);
    let mut block = vec![0x00, 0x01];
    block.resize(size.checked_sub(info.len() + 1).filter(|n| *n >= 10)?, 0xff);
    block.push(0x00);
    block.extend(info);
    Some(block)
}

/// (hash, hash of MGF1, salt length) of RSASSA-PSS-params (RFC 4055 3.1), with its defaults.
pub fn pss_params(params: &Option<Tlv>) -> Option<(&'static str, &'static str, usize)> {
    let named = |t: &Tlv| -> Option<&'static str> {
        let oid = oid_of(&Reader::new(t.content).expect(0x06)?)?;
        HASHES.iter().find(|h| h.1 == oid).map(|h| h.0)
    };
    let (mut digest, mut mask, mut salt) = ("SHA1", "SHA1", 20usize);
    let given = params.as_ref().filter(|t| t.tag == 0x30)?;
    let mut r = Reader::new(given.content);
    if let Some(t) = r.optional(0xa0)? {
        digest = named(&single(t.content, 0x30)?)?;
    }
    if let Some(t) = r.optional(0xa1)? {
        let mgf = single(t.content, 0x30)?;
        let mut m = Reader::new(mgf.content);
        if oid_of(&m.expect(0x06)?)? != "1.2.840.113549.1.1.8" {
            return None;
        }
        mask = named(&m.expect(0x30)?)?;
    }
    if let Some(t) = r.optional(0xa2)? {
        let n = single(t.content, 0x02)?;
        if n.content.len() > 2 || n.content.first()? & 0x80 != 0 {
            return None;
        }
        salt = n.content.iter().fold(0, |n, b| n << 8 | *b as usize);
    }
    if let Some(t) = r.optional(0xa3)? {
        if single(t.content, 0x02)?.content != [1] {
            return None;
        }
    }
    r.is_empty().then_some((digest, mask, salt))
}

/// EMSA-PSS-VERIFY (RFC 8017 9.1.2) of the opened signature, for a modulus of `bits` bits.
pub fn pss_ok(opened: &[u8], bits: usize, message: &[u8], (name, mask_name, salt): (&str, &str, usize)) -> bool {
    let digest = hash(name, message);
    let length = (bits - 1).div_ceil(8);
    let em = &opened[opened.len() - length..];
    if opened[..opened.len() - length].iter().any(|b| *b != 0) || length < digest.len() + salt + 2 || em[length - 1] != 0xbc {
        return false;
    }
    let (masked, rest) = em.split_at(length - digest.len() - 1);
    let h = &rest[..digest.len()];
    let spare = 8 * length - (bits - 1);
    if spare > 0 && masked[0] >> (8 - spare) != 0 {
        return false;
    }
    let mut mask = vec![];
    for n in 0u32.. {
        if mask.len() >= masked.len() {
            break;
        }
        mask.extend(hash(mask_name, &[h, &n.to_be_bytes()].concat()));
    }
    let mut block: Vec<u8> = masked.iter().zip(mask).map(|(a, b)| a ^ b).collect();
    block[0] &= 0xffu8 >> spare;
    let at = block.len() - salt - 1;
    block[..at].iter().all(|b| *b == 0) && block[at] == 1 && hash(name, &[&[0; 8], digest.as_slice(), &block[at + 1..]].concat()) == h
}
