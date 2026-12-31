//! What qrp-mcp asks of `cryptography` 51 (the version in the reference venv), done by hand:
//! `x509.load_der_x509_certificate` (a strict DER parse of the certificate structure),
//! `public_key()`, `Name.rfc4514_string()`, `verify_directly_issued_by` (RSA PKCS#1 v1.5,
//! ECDSA, DSA), `load_pem_private_key` / `load_der_private_key` / `load_pem_public_key`,
//! the CSR and CRL loaders, and PKCS#7 certificate bundles.
//!
//! Where `cryptography` would succeed and this does not (a key type or signature scheme not
//! listed here), the difference is named in OTCHET-M1R2.md rather than guessed at.

use crate::der::{Reader, Tlv, integer_ok, oid_of, read_tlv, single, uint};
use crate::ec;
use crate::sigcheck;
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, Zero};

pub const RSA: &str = "1.2.840.113549.1.1.1";
pub const RSA_PSS: &str = "1.2.840.113549.1.1.10";
pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const DSA: &str = "1.2.840.10040.4.1";
pub const DH_X942: &str = "1.2.840.10046.2.1";
pub const DH_PKCS3: &str = "1.2.840.113549.1.3.1";
pub const X25519: &str = "1.3.101.110";
pub const X448: &str = "1.3.101.111";
pub const ED25519: &str = "1.3.101.112";
pub const ED448: &str = "1.3.101.113";

/// `_key_info`: family, size, curve, parameter set of a key object.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KeyInfo {
    pub algorithm: String,
    pub size: Option<u64>,
    pub curve: Option<String>,
    pub parameter_set: Option<String>,
}

/// The curve of an EC key: its name where the parameters name one the table knows or spell one out, and its size.
struct EcCurve {
    name: Option<&'static str>,
    size: Option<u64>,
}

impl EcCurve {
    /// The arithmetic, for a curve this module can check points on.
    fn arith(&self) -> Option<&'static ec::Curve> {
        self.name.and_then(ec::any_curve)
    }
    fn info(&self) -> KeyInfo {
        KeyInfo { algorithm: "EC".into(), size: self.size, curve: self.name.map(str::to_string), parameter_set: None }
    }
}

/// ECParameters (RFC 3279 2.3.5): a named curve, or a curve spelled out (derread.py `_curve`).
fn ec_curve(p: &Tlv) -> Option<EcCurve> {
    if p.tag == 0x06 {
        let named = crate::certificates::curve_oid(&oid_of(p)?);
        return Some(EcCurve { name: named.map(|c| c.0), size: named.map(|c| c.1) });
    }
    if p.tag != 0x30 {
        return None;
    }
    let mut r = Reader::new(p.content);
    r.expect(0x02)?;
    let (field, equation, base) = (r.expect(0x30)?, r.expect(0x30)?, r.expect(0x04)?);
    let order = r.expect(0x02)?;
    let mut f = Reader::new(field.content);
    let kind = oid_of(&f.expect(0x06)?)?;
    let value = f.any()?;
    let mut e = Reader::new(equation.content);
    let (a, b) = (e.expect(0x04)?.content, e.expect(0x04)?.content);
    let name = |field: BigUint| name_of(field, a, b, base.content, order.content);
    if kind == "1.2.840.10045.1.1" && value.tag == 0x02 {
        let prime = BigUint::from_bytes_be(value.content);
        return Some(EcCurve { size: Some(prime.bits()), name: name(prime) });
    }
    if value.tag != 0x30 {
        return None;
    }
    let mut parts = Reader::new(value.content);
    let degree = number(parts.expect(0x02)?.content)?;
    Some(EcCurve { name: polynomial(&mut parts, degree).and_then(name), size: Some(degree) })
}

fn number(bytes: &[u8]) -> Option<u64> {
    bytes.iter().try_fold(0u64, |n, b| n.checked_mul(256).map(|n| n + *b as u64))
}

/// The reduction polynomial of a binary field (X9.62: a trinomial or a pentanomial), after its degree.
fn polynomial(parts: &mut Reader, degree: u64) -> Option<BigUint> {
    parts.any()?;
    let basis = parts.any()?;
    let mut powers = vec![];
    match basis.tag {
        0x02 => powers.push(number(basis.content)?),
        0x30 => {
            let mut r = Reader::new(basis.content);
            for _ in 0..3 {
                powers.push(number(r.expect(0x02)?.content)?);
            }
        }
        _ => return None,
    }
    if !parts.is_empty() || degree > 1000 || powers.iter().any(|n| *n == 0 || *n >= degree) {
        return None;
    }
    Some(powers.iter().fold((BigUint::one() << degree) + BigUint::one(), |sum, n| sum + (BigUint::one() << *n)))
}

struct Spelled {
    name: &'static str,
    /// The field, a, b and the order.
    of: [BigUint; 4],
    /// The base point, compressed, and its y.
    base: Vec<u8>,
    y: BigUint,
}

/// derread.py `_name_of`: the name of a curve by its parameters. All of them must be the curve's own: a curve with another base
/// point is another one (CVE-2020-0601).
fn name_of(field: BigUint, a: &[u8], b: &[u8], base: &[u8], order: &[u8]) -> Option<&'static str> {
    static T: std::sync::OnceLock<Vec<Spelled>> = std::sync::OnceLock::new();
    let table = T.get_or_init(|| {
        static JSON: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
        let doc = JSON.get_or_init(|| serde_json::from_str(include_str!("../rules/curves.json")).unwrap());
        doc["curves"].as_array().unwrap().iter().map(|row| {
            let hex = |i: usize| BigUint::parse_bytes(row[i].as_str().unwrap().as_bytes(), 16).unwrap();
            let point = row[4].as_str().unwrap();
            Spelled {
                name: row[0].as_str().unwrap(),
                of: [hex(1), hex(2), hex(3), hex(6)],
                base: (0..point.len() / 2).map(|i| u8::from_str_radix(&point[2 * i..2 * i + 2], 16).unwrap()).collect(),
                y: hex(5),
            }
        }).collect()
    });
    let of = [field, BigUint::from_bytes_be(a), BigUint::from_bytes_be(b), BigUint::from_bytes_be(order)];
    let c = table.iter().find(|c| c.of == of)?;
    let width = c.base.len() - 1;
    let whole = base.len() == 1 + 2 * width && (base[0] == 4 || base[0] == c.base[0] + 4) && base[1..1 + width] == c.base[1..] && BigUint::from_bytes_be(&base[1 + width..]) == c.y;
    (whole || base == c.base).then_some(c.name)
}

/// The point where the curve's arithmetic is here (None inside where only its presence is known);
/// for any other curve the form and length of SEC 1 2.3.3 alone.
fn ec_point(curve: &EcCurve, point: &[u8]) -> Option<Option<(BigUint, BigUint)>> {
    if let Some(c) = curve.arith() {
        return ec_point_ok(c, point);
    }
    let width = curve.size.map(|s| (s as usize).div_ceil(8));
    let ok = match point.first()? {
        2 | 3 => width.is_none_or(|w| point.len() == 1 + w),
        4 => width.is_none_or(|w| point.len() == 1 + 2 * w),
        _ => false,
    };
    ok.then_some(None)
}

/// An uncompressed or compressed point that OpenSSL would accept on this curve.
fn ec_point_ok(c: &ec::Curve, point: &[u8]) -> Option<Option<(BigUint, BigUint)>> {
    let size = c.size();
    match point.first()? {
        0x04 if point.len() == 1 + 2 * size => {
            let x = BigUint::from_bytes_be(&point[1..1 + size]);
            let y = BigUint::from_bytes_be(&point[1 + size..]);
            c.on_curve(&x, &y).then_some(Some((x, y)))
        }
        0x02 | 0x03 if point.len() == 1 + size => {
            let x = BigUint::from_bytes_be(&point[1..]);
            if x >= c.p {
                return None;
            }
            let rhs = (&x * &x * &x + &c.a * &x + &c.b) % &c.p;
            if !c.p.bit(1) {
                // P-224, p = 1 mod 4: whether there is a point (Euler), not which one.
                let square = rhs.modpow(&(&c.p >> 1u32), &c.p);
                return (square.is_zero() || square.is_one()).then_some(None);
            }
            // p = 3 mod 4 for every other curve here: y = rhs^((p+1)/4).
            let y = rhs.modpow(&((&c.p + BigUint::one()) >> 2u32), &c.p);
            if (&y * &y) % &c.p != rhs {
                return None;
            }
            let odd = point[0] == 0x03;
            let y = if y.bit(0) == odd { y } else { &c.p - y };
            Some(Some((x, y)))
        }
        _ => None,
    }
}

fn bit_string<'a>(t: &Tlv<'a>) -> Option<&'a [u8]> {
    let c = t.content;
    if t.tag != 0x03 || c.is_empty() || c[0] > 7 || (c.len() == 1 && c[0] != 0) {
        return None;
    }
    if c[0] != 0 && c.last()? & ((1u8 << c[0]) - 1) != 0 {
        return None;
    }
    Some(&c[1..])
}

/// The bytes of a BIT STRING with no unused bits (keys and signatures).
fn whole_bits<'a>(t: &Tlv<'a>) -> Option<&'a [u8]> {
    let c = t.content;
    (t.tag == 0x03 && !c.is_empty() && c[0] == 0).then(|| &c[1..])
}

pub struct AlgId<'a> {
    pub oid: String,
    pub params: Option<Tlv<'a>>,
    pub raw: &'a [u8],
}

fn alg_id<'a>(t: &Tlv<'a>) -> Option<AlgId<'a>> {
    if t.tag != 0x30 {
        return None;
    }
    let mut r = Reader::new(t.content);
    let oid = oid_of(&r.expect(0x06)?)?;
    let params = if r.is_empty() { None } else { Some(r.any()?) };
    if !r.is_empty() {
        return None;
    }
    Some(AlgId { oid, params, raw: t.raw })
}

fn null_or_absent(p: &Option<Tlv>) -> bool {
    match p {
        None => true,
        Some(t) => t.tag == 0x05 && t.content.is_empty(),
    }
}

/// The parameter checks rust-asn1 makes for the identifiers it knows (AlgorithmParameters).
fn params_ok(a: &AlgId) -> bool {
    match a.oid.as_str() {
        RSA | "1.2.840.113549.1.1.4" | "1.2.840.113549.1.1.5" | "1.2.840.113549.1.1.11" | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13" | "1.2.840.113549.1.1.14" => null_or_absent(&a.params),
        "1.2.840.10045.4.1" | "1.2.840.10045.4.3.1" | "1.2.840.10045.4.3.2" | "1.2.840.10045.4.3.3" | "1.2.840.10045.4.3.4" => {
            null_or_absent(&a.params)
        }
        ED25519 | ED448 | X25519 | X448 => a.params.is_none(),
        EC_PUBLIC_KEY => a.params.as_ref().is_some_and(|p| matches!(p.tag, 0x06 | 0x05 | 0x30)),
        DSA => a.params.as_ref().is_none_or(|p| p.tag == 0x30),
        _ => true,
    }
}

/// `public_key()` then `_key_info`, from a SubjectPublicKeyInfo. None where `cryptography`
/// would raise (or return a key `_key_info` gives nothing for).
pub fn spki_key_info(spki: &[u8]) -> Option<KeyInfo> {
    let t = single(spki, 0x30)?;
    let mut r = Reader::new(t.content);
    let alg = alg_id(&r.any()?)?;
    let key = whole_bits(&r.expect(0x03)?)?;
    if !r.is_empty() {
        return None;
    }
    public_key_info(&alg, key)
}

fn rsa_public(key: &[u8]) -> Option<KeyInfo> {
    let t = single(key, 0x30)?;
    let mut r = Reader::new(t.content);
    let n = uint(r.expect(0x02)?.content)?;
    let e = uint(r.expect(0x02)?.content)?;
    // RFC 8017 3.1: 3 <= e < n, and e is prime to the even p - 1.
    if !r.is_empty() || e < BigUint::from(3u8) || e >= n || !e.bit(0) {
        return None;
    }
    Some(KeyInfo { algorithm: "RSA".into(), size: Some(n.bits()), ..Default::default() })
}

fn dsa_params(p: &Tlv) -> Option<(BigUint, BigUint, BigUint)> {
    let mut r = Reader::new(p.content);
    let pp = uint(r.expect(0x02)?.content)?;
    let q = uint(r.expect(0x02)?.content)?;
    let g = uint(r.expect(0x02)?.content)?;
    r.is_empty().then_some((pp, q, g))
}

fn public_key_info(alg: &AlgId, key: &[u8]) -> Option<KeyInfo> {
    let fixed = |name: &str, size: u64, len: usize| {
        (key.len() == len && alg.params.is_none())
            .then(|| KeyInfo { algorithm: name.into(), size: Some(size), ..Default::default() })
    };
    match alg.oid.as_str() {
        RSA => null_or_absent(&alg.params).then(|| rsa_public(key)).flatten(),
        RSA_PSS => rsa_public(key),
        EC_PUBLIC_KEY => {
            let curve = ec_curve(alg.params.as_ref()?)?;
            ec_point(&curve, key)?;
            Some(curve.info())
        }
        DSA => {
            let (p, _, _) = dsa_params(alg.params.as_ref()?)?;
            let y = single(key, 0x02)?;
            integer_ok(y.content).then_some(())?;
            Some(KeyInfo { algorithm: "DSA".into(), size: Some(p.bits()), ..Default::default() })
        }
        DH_X942 | DH_PKCS3 => {
            let mut r = Reader::new(alg.params.as_ref()?.content);
            let p = uint(r.expect(0x02)?.content)?;
            single(key, 0x02)?;
            Some(KeyInfo { algorithm: "DH".into(), size: Some(p.bits()), ..Default::default() })
        }
        ED25519 => fixed("Ed25519", 256, 32),
        ED448 => fixed("Ed448", 456, 57),
        X25519 => fixed("X25519", 256, 32),
        X448 => fixed("X448", 448, 56),
        // cryptography 46+: MLDSA44/65/87PublicKey (FIPS 204 public key sizes); no size.
        oid => ml_dsa_set(oid).filter(|(_, pk)| key.len() == *pk && alg.params.is_none()).map(|(set, _)| ml_dsa(set)),
    }
}

/// The ML-DSA parameter set of an OID (2.16.840.1.101.3.4.3.17-19) and its public key length.
fn ml_dsa_set(oid: &str) -> Option<(&'static str, usize)> {
    match oid {
        "2.16.840.1.101.3.4.3.17" => Some(("44", 1312)),
        "2.16.840.1.101.3.4.3.18" => Some(("65", 1952)),
        "2.16.840.1.101.3.4.3.19" => Some(("87", 2592)),
        _ => None,
    }
}

fn ml_dsa(set: &str) -> KeyInfo {
    KeyInfo { algorithm: "ML-DSA".into(), parameter_set: Some(format!("ML-DSA-{set}")), ..Default::default() }
}

// -- Names ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum AttrValue {
    Text(String),
    Bytes(Vec<u8>),
}

pub struct Attr {
    pub oid: String,
    pub value: Result<AttrValue, ()>,
}

pub type Rdn = Vec<Attr>;

fn parse_name(t: &Tlv) -> Option<Vec<Rdn>> {
    if t.tag != 0x30 {
        return None;
    }
    let mut out = vec![];
    let mut r = Reader::new(t.content);
    while !r.is_empty() {
        let set = r.expect(0x31)?;
        let mut rdn = vec![];
        let mut s = Reader::new(set.content);
        while !s.is_empty() {
            let atv = s.expect(0x30)?;
            let mut a = Reader::new(atv.content);
            let oid = oid_of(&a.expect(0x06)?)?;
            let v = a.any()?;
            if !a.is_empty() {
                return None;
            }
            rdn.push(Attr { oid, value: decode_value(&v) });
        }
        if rdn.is_empty() {
            return None;
        }
        out.push(rdn);
    }
    Some(out)
}

fn decode_value(v: &Tlv) -> Result<AttrValue, ()> {
    match v.tag {
        0x03 => Ok(AttrValue::Bytes(v.content.to_vec())),
        0x1e => {
            if v.content.len() % 2 != 0 {
                return Err(());
            }
            let units = v.content.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
            char::decode_utf16(units).collect::<Result<String, _>>().map(AttrValue::Text).map_err(|_| ())
        }
        0x1c => {
            if v.content.len() % 4 != 0 {
                return Err(());
            }
            v.content
                .chunks_exact(4)
                .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])).ok_or(()))
                .collect::<Result<String, _>>()
                .map(AttrValue::Text)
        }
        _ => std::str::from_utf8(v.content).map(|s| AttrValue::Text(s.to_string())).map_err(|_| ()),
    }
}

fn short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}

/// `_escape_dn_value`
fn escape_dn(v: &AttrValue) -> String {
    match v {
        AttrValue::Bytes(b) => {
            if b.is_empty() {
                return String::new();
            }
            format!("#{}", hex(b))
        }
        AttrValue::Text(s) => {
            if s.is_empty() {
                return String::new();
            }
            let mut val = s.replace('\\', "\\\\");
            for (from, to) in [("\"", "\\\""), ("+", "\\+"), (",", "\\,"), (";", "\\;"), ("<", "\\<"), (">", "\\>"), ("\0", "\\00")] {
                val = val.replace(from, to);
            }
            let first = val.chars().next().unwrap();
            if first == '#' || (first == ' ' && val.chars().count() > 1) {
                val.insert(0, '\\');
            }
            if val.ends_with(' ') {
                val.pop();
                val.push_str("\\ ");
            }
            val
        }
    }
}

/// `Name.rfc4514_string()`; Err where an attribute value does not decode.
pub fn rfc4514(name: &[Rdn]) -> Result<String, ()> {
    let mut parts = vec![];
    for rdn in name.iter().rev() {
        let mut attrs = vec![];
        for a in rdn {
            let v = a.value.as_ref().map_err(|_| ())?;
            let key = short_name(&a.oid).map(str::to_string).unwrap_or_else(|| a.oid.clone());
            attrs.push(format!("{key}={}", escape_dn(v)));
        }
        parts.push(attrs.join("+"));
    }
    Ok(parts.join(","))
}

/// `_cn`: the first common name, None if absent or unreadable.
pub fn common_name(name: &[Rdn]) -> Result<Option<String>, ()> {
    for rdn in name {
        for a in rdn {
            if a.oid == "2.5.4.3" {
                return match &a.value {
                    Ok(AttrValue::Text(s)) => Ok(Some(s.clone())),
                    // str(bytes) in Python: b'...'
                    Ok(AttrValue::Bytes(b)) => Ok(Some(py_bytes_repr(b))),
                    Err(_) => Err(()),
                };
            }
        }
    }
    Ok(None)
}

fn py_bytes_repr(b: &[u8]) -> String {
    let mut s = String::from("b'");
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'\'' => s.push_str("\\'"),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(c as char),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s.push('\'');
    s
}

/// `Name.__eq__`: RDN by RDN, each as a set of (oid, value). Err where a value does not decode.
pub fn names_equal(a: &[Rdn], b: &[Rdn]) -> Result<bool, ()> {
    if a.len() != b.len() {
        // Every value is still decoded when the lists are built.
        for rdn in a.iter().chain(b) {
            for x in rdn {
                x.value.as_ref().map_err(|_| ())?;
            }
        }
        return Ok(false);
    }
    let mut equal = true;
    for (ra, rb) in a.iter().zip(b) {
        let mut sa = vec![];
        let mut sb = vec![];
        for x in ra {
            sa.push((x.oid.clone(), x.value.clone().map_err(|_| ())?));
        }
        for x in rb {
            sb.push((x.oid.clone(), x.value.clone().map_err(|_| ())?));
        }
        let key = |v: &(String, AttrValue)| format!("{}\u{0}{:?}", v.0, v.1);
        let mut ka: Vec<String> = sa.iter().map(key).collect();
        let mut kb: Vec<String> = sb.iter().map(key).collect();
        ka.sort();
        ka.dedup();
        kb.sort();
        kb.dedup();
        if ka != kb {
            equal = false;
        }
    }
    Ok(equal)
}

// -- Time ------------------------------------------------------------------------------------------

/// (year, month, day, hour, minute, second), UTC.
pub type Moment = (i64, u32, u32, u32, u32, u32);

fn digits(s: &[u8]) -> Option<u32> {
    if s.iter().all(u8::is_ascii_digit) { std::str::from_utf8(s).ok()?.parse().ok() } else { None }
}

fn parse_time(t: &Tlv) -> Option<Moment> {
    let c = t.content;
    let (year, rest) = match t.tag {
        0x17 if c.len() == 13 => {
            let yy = digits(&c[0..2])? as i64;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &c[2..])
        }
        0x18 if c.len() == 15 => (digits(&c[0..4])? as i64, &c[4..]),
        _ => return None,
    };
    if rest[10] != b'Z' {
        return None;
    }
    let (mo, d, h, mi, s) = (digits(&rest[0..2])?, digits(&rest[2..4])?, digits(&rest[4..6])?, digits(&rest[6..8])?, digits(&rest[8..10])?);
    if !(1..=12).contains(&mo) || d == 0 || d > days_in_month(year, mo) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some((year, mo, d, h, mi, s))
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 { 29 } else { 28 }
        }
    }
}

/// Days since 1970-01-01 (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn epoch_seconds(t: &Moment) -> i64 {
    days_from_civil(t.0, t.1, t.2) * 86400 + (t.3 * 3600 + t.4 * 60 + t.5) as i64
}

pub fn from_epoch(secs: i64) -> Moment {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400) as u32;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// `_iso`
pub fn iso(t: &Moment) -> String {
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", t.0, t.1, t.2, t.3, t.4, t.5)
}

// -- Certificates ------------------------------------------------------------------------------------

pub struct Certificate<'a> {
    pub raw: &'a [u8],
    pub tbs_raw: &'a [u8],
    pub serial: BigInt,
    pub inner_sig: AlgId<'a>,
    pub issuer: Vec<Rdn>,
    pub subject: Vec<Rdn>,
    pub not_before: Moment,
    pub not_after: Moment,
    pub spki_raw: &'a [u8],
    pub spki_alg: String,
    pub sig_alg: AlgId<'a>,
    pub signature: &'a [u8],
    /// The contents of `[3] Extensions` (qrp-mcp 0.61.0, row 989: basicConstraints).
    pub extensions: Option<&'a [u8]>,
}

fn extensions_ok(t: &Tlv) -> bool {
    let Some(seq) = single(t.content, 0x30) else { return false };
    let mut r = Reader::new(seq.content);
    while !r.is_empty() {
        let Some(ext) = r.expect(0x30) else { return false };
        let mut e = Reader::new(ext.content);
        if e.expect(0x06).and_then(|o| oid_of(&o)).is_none() {
            return false;
        }
        if e.peek_tag() == Some(0x01) {
            let b = e.any().unwrap();
            // DER: TRUE is 0xff; FALSE is the DEFAULT and may not be written.
            if b.content != [0xff] {
                return false;
            }
        }
        if e.expect(0x04).is_none() || !e.is_empty() {
            return false;
        }
    }
    true
}

/// `x509.load_der_x509_certificate`
pub fn load_certificate(der: &[u8]) -> Option<Certificate<'_>> {
    let cert = single(der, 0x30)?;
    let mut r = Reader::new(cert.content);
    let tbs = r.expect(0x30)?;
    let sig_alg = alg_id(&r.any()?)?;
    let sig = r.expect(0x03)?;
    bit_string(&sig)?;
    if !r.is_empty() || !params_ok(&sig_alg) {
        return None;
    }
    let mut t = Reader::new(tbs.content);
    if let Some(v) = t.optional(0xa0)? {
        let n = single(v.content, 0x02)?;
        if !integer_ok(n.content) {
            return None;
        }
        // cert_version: 0 (v1, which DER may not write: it is the DEFAULT) or 2 (v3).
        if n.content != [2] {
            return None;
        }
    }
    let serial_t = t.expect(0x02)?;
    if !integer_ok(serial_t.content) {
        return None;
    }
    let serial = BigInt::from_signed_bytes_be(serial_t.content);
    let inner_sig = alg_id(&t.any()?)?;
    if !params_ok(&inner_sig) {
        return None;
    }
    let issuer = parse_name(&t.expect(0x30)?)?;
    let validity = t.expect(0x30)?;
    let mut v = Reader::new(validity.content);
    let nb = parse_time(&v.any()?)?;
    let na = parse_time(&v.any()?)?;
    if !v.is_empty() {
        return None;
    }
    let subject = parse_name(&t.expect(0x30)?)?;
    let spki = t.expect(0x30)?;
    let mut s = Reader::new(spki.content);
    let spki_alg = alg_id(&s.any()?)?;
    if !params_ok(&spki_alg) {
        return None;
    }
    bit_string(&s.expect(0x03)?)?;
    if !s.is_empty() {
        return None;
    }
    for tag in [0x81u8, 0x82] {
        if let Some(u) = t.optional(tag)? {
            let c = u.content;
            if c.is_empty() || c[0] > 7 {
                return None;
            }
        }
    }
    let mut extensions = None;
    if let Some(ext) = t.optional(0xa3)? {
        if !extensions_ok(&ext) {
            return None;
        }
        extensions = Some(ext.content);
    }
    if !t.is_empty() {
        return None;
    }
    let signature = bit_string(&sig)?;
    let spki_alg_oid = spki_alg.oid.clone();
    Some(Certificate {
        raw: cert.raw,
        tbs_raw: tbs.raw,
        serial,
        inner_sig,
        issuer,
        subject,
        not_before: nb,
        not_after: na,
        spki_raw: spki.raw,
        spki_alg: spki_alg_oid,
        sig_alg,
        signature,
        extensions,
    })
}

/// Row 989 (qrp-mcp 0.61.0, `_basic_constraints`): basicConstraints as `cert.extensions` gives it.
/// Ok(None) where the extension is absent; Err where `cryptography` would raise on the extensions:
/// the same extension twice, or a basicConstraints that is not DER (`cA` FALSE written out, a path
/// length with `cA` FALSE, a negative or non-minimal integer). Other extensions' contents are not
/// parsed here (a malformed keyUsage would raise there too -- not ported).
pub fn basic_constraints(cert: &Certificate) -> Result<Option<(bool, Option<u64>)>, ()> {
    let Some(content) = cert.extensions else { return Ok(None) };
    let seq = single(content, 0x30).ok_or(())?;
    let mut r = Reader::new(seq.content);
    let mut seen = std::collections::HashSet::new();
    let mut found = None;
    while !r.is_empty() {
        let ext = r.expect(0x30).ok_or(())?;
        let mut e = Reader::new(ext.content);
        let oid = e.expect(0x06).and_then(|o| oid_of(&o)).ok_or(())?;
        if !seen.insert(oid.clone()) {
            return Err(());
        }
        if e.peek_tag() == Some(0x01) {
            e.any();
        }
        let value = e.expect(0x04).ok_or(())?;
        if oid == "2.5.29.19" {
            found = Some(value.content);
        }
    }
    let Some(value) = found else { return Ok(None) };
    let bc = single(value, 0x30).ok_or(())?;
    let mut b = Reader::new(bc.content);
    let mut ca = false;
    if b.peek_tag() == Some(0x01) {
        let t = b.any().ok_or(())?;
        if t.content != [0xff] {
            return Err(());
        }
        ca = true;
    }
    let mut path = None;
    if b.peek_tag() == Some(0x02) {
        let t = b.any().ok_or(())?;
        if !integer_ok(t.content) || t.content[0] & 0x80 != 0 || t.content.len() > 8 {
            return Err(());
        }
        path = Some(t.content.iter().fold(0u64, |n, &c| (n << 8) | c as u64));
    }
    if !b.is_empty() || (!ca && path.is_some()) {
        return Err(());
    }
    Ok(Some((ca, path)))
}

/// `format(cert.serial_number, "x")`
pub fn serial_hex(n: &BigInt) -> String {
    n.to_str_radix(16)
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(data))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `_self_signed`: (issuer is subject and the signature does not refute it, checked).
/// Err where `cert.issuer != cert.subject` itself raises (a value that does not decode).
pub fn self_signed(cert: &Certificate) -> Result<(bool, Option<bool>), ()> {
    if !names_equal(&cert.issuer, &cert.subject)? {
        return Ok((false, None));
    }
    Ok(match verify_self(cert) {
        Some(true) => (true, Some(true)),
        Some(false) => (false, Some(false)),
        None => (true, None),
    })
}

/// verify_directly_issued_by(cert) on itself: Some(ok) where checkable, None where
/// `cryptography` raises something other than InvalidSignature (or the scheme is not here).
fn verify_self(cert: &Certificate) -> Option<bool> {
    if cert.inner_sig.raw != cert.sig_alg.raw {
        return None;
    }
    let spki = single(cert.spki_raw, 0x30)?;
    let mut r = Reader::new(spki.content);
    let alg = alg_id(&r.any()?)?;
    let key = whole_bits(&r.expect(0x03)?)?;
    public_key_info(&alg, key)?;
    let sig_oid = cert.sig_alg.oid.as_str();
    // Ed25519, Ed448 and ML-DSA sign the TBS itself (RFC 8410, RFC 9881; ML-DSA with the empty
    // context): any failure, a signature of the wrong length included, is InvalidSignature.
    if alg.oid == ED25519 && sig_oid == ED25519 {
        return Some(ed25519_verify(key, cert.tbs_raw, cert.signature));
    }
    if alg.oid == ED448 && sig_oid == ED448 {
        return Some(ed448_verify(key, cert.tbs_raw, cert.signature));
    }
    if let Some((set, _)) = ml_dsa_set(&alg.oid).filter(|_| alg.oid == sig_oid) {
        return Some(ml_dsa_verify(set, key, cert.tbs_raw, cert.signature));
    }
    // RSASSA-PSS names its hashes in its parameters, every other scheme in its identifier.
    let pss = if sig_oid == RSA_PSS { Some(sigcheck::pss_params(&cert.sig_alg.params)?) } else { None };
    let name = pss.map(|p| p.0).or_else(|| sigcheck::signature_hash(sig_oid))?;
    let hash = sigcheck::hash(name, cert.tbs_raw);
    let last: u32 = sig_oid.strip_prefix("2.16.840.1.101.3.4.3.").and_then(|n| n.parse().ok()).unwrap_or(0);
    let is_rsa_sig = sig_oid.starts_with("1.2.840.113549.1.1.") || (13..=16).contains(&last);
    let is_ecdsa_sig = sig_oid.starts_with("1.2.840.10045.4.") || (9..=12).contains(&last);
    let is_dsa_sig = sig_oid == "1.2.840.10040.4.3" || (1..=2).contains(&last);
    match alg.oid.as_str() {
        RSA | RSA_PSS if is_rsa_sig => {
            let t = single(key, 0x30)?;
            let mut k = Reader::new(t.content);
            let n = uint(k.expect(0x02)?.content)?;
            let e = uint(k.expect(0x02)?.content)?;
            let size = (n.bits() as usize).div_ceil(8);
            if cert.signature.len() != size {
                return Some(false);
            }
            let s = BigUint::from_bytes_be(cert.signature);
            if s >= n {
                return Some(false);
            }
            let m = s.modpow(&e, &n).to_bytes_be();
            let mut em = vec![0u8; size - m.len()];
            em.extend(m);
            if let Some(p) = pss {
                return Some(sigcheck::pss_ok(&em, n.bits() as usize, cert.tbs_raw, p));
            }
            Some(sigcheck::pkcs1_block(name, &hash, size).is_some_and(|want| em == want))
        }
        EC_PUBLIC_KEY if is_ecdsa_sig => {
            let curve = ec_curve(alg.params.as_ref()?)?;
            if alg.params.as_ref()?.tag == 0x30 && matches!(curve.name, Some("secp192r1" | "secp224r1")) {
                return None; // `cryptography` loads no certificate key that spells these out
            }
            let c = curve.arith()?;
            let q = ec_point_ok(c, key)??;
            let Some(sig) = single(cert.signature, 0x30) else { return Some(false) };
            let mut s = Reader::new(sig.content);
            let (Some(rt), Some(st)) = (s.expect(0x02), s.expect(0x02)) else { return Some(false) };
            let (Some(rr), Some(ss)) = (uint(rt.content), uint(st.content)) else { return Some(false) };
            if !s.is_empty() {
                return Some(false);
            }
            Some(c.ecdsa_verify(&q, &hash, &rr, &ss))
        }
        DSA if is_dsa_sig => {
            let (p, q, g) = dsa_params(alg.params.as_ref()?)?;
            let y = uint(single(key, 0x02)?.content)?;
            let Some(sig) = single(cert.signature, 0x30) else { return Some(false) };
            let mut s = Reader::new(sig.content);
            let (Some(rt), Some(st)) = (s.expect(0x02), s.expect(0x02)) else { return Some(false) };
            let (Some(r1), Some(s1)) = (uint(rt.content), uint(st.content)) else { return Some(false) };
            if r1.is_zero() || s1.is_zero() || r1 >= q || s1 >= q {
                return Some(false);
            }
            let w = s1.modpow(&(&q - BigUint::from(2u8)), &q);
            let mut z = BigUint::from_bytes_be(&hash);
            let (qb, hb) = (q.bits(), (hash.len() * 8) as u64);
            if hb > qb {
                z >>= (hb - qb) as usize;
            }
            let u1 = (&z * &w) % &q;
            let u2 = (&r1 * &w) % &q;
            let v = ((g.modpow(&u1, &p) * y.modpow(&u2, &p)) % &p) % &q;
            Some(v == r1)
        }
        // A key that does not match the signature's scheme: ValueError, not InvalidSignature.
        _ => None,
    }
}

/// Ed25519 verification (ed25519-dalek).
fn ed25519_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::Verifier;
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sig)) else { return false };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else { return false };
    vk.verify(msg, &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

/// Ed448 verification, pure Ed448 with the empty context (RFC 8032 5.2; ed448-goldilocks).
fn ed448_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <[u8; 57]>::try_from(pk) else { return false };
    let Ok(vk) = ed448_goldilocks::VerifyingKey::from_bytes(&pk) else { return false };
    let Ok(sig) = ed448_goldilocks::Signature::from_slice(sig) else { return false };
    vk.verify_raw(&sig, msg).is_ok()
}

/// ML-DSA verification with the empty context (RustCrypto ml-dsa), by parameter set.
fn ml_dsa_verify(set: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    fn v<P: ml_dsa::MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let Ok(enc) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk) else { return false };
        let vk = ml_dsa::VerifyingKey::<P>::decode(&enc);
        let Ok(s) = ml_dsa::Signature::<P>::try_from(sig) else { return false };
        vk.verify_with_context(msg, &[], &s)
    }
    match set {
        "44" => v::<ml_dsa::MlDsa44>(pk, msg, sig),
        "65" => v::<ml_dsa::MlDsa65>(pk, msg, sig),
        _ => v::<ml_dsa::MlDsa87>(pk, msg, sig),
    }
}

/// `x509.load_der_x509_csr` / `load_der_x509_crl` (`_other_x509`): the structure parses.
pub fn is_csr_or_crl(der: &[u8]) -> bool {
    let csr = || -> Option<()> {
        let t = single(der, 0x30)?;
        let mut r = Reader::new(t.content);
        let info = r.expect(0x30)?;
        alg_id(&r.any()?)?;
        bit_string(&r.expect(0x03)?)?;
        r.is_empty().then_some(())?;
        let mut i = Reader::new(info.content);
        let v = i.expect(0x02)?;
        integer_ok(v.content).then_some(())?;
        parse_name(&i.expect(0x30)?)?;
        let spki = i.expect(0x30)?;
        let mut s = Reader::new(spki.content);
        alg_id(&s.any()?)?;
        bit_string(&s.expect(0x03)?)?;
        i.expect(0xa0)?;
        i.is_empty().then_some(())
    };
    let crl = || -> Option<()> {
        let t = single(der, 0x30)?;
        let mut r = Reader::new(t.content);
        let tbs = r.expect(0x30)?;
        alg_id(&r.any()?)?;
        bit_string(&r.expect(0x03)?)?;
        r.is_empty().then_some(())?;
        let mut i = Reader::new(tbs.content);
        i.optional(0x02)?;
        alg_id(&i.any()?)?;
        parse_name(&i.expect(0x30)?)?;
        parse_time(&i.any()?)?;
        if matches!(i.peek_tag(), Some(0x17 | 0x18)) {
            parse_time(&i.any()?)?;
        }
        i.optional(0x30)?;
        i.optional(0xa0)?;
        i.is_empty().then_some(())
    };
    csr().is_some() || crl().is_some()
}

/// `pkcs7.load_der_pkcs7_certificates`: the certificates of a SignedData, in order.
pub fn load_pkcs7_certificates(der: &[u8]) -> Option<Vec<Certificate<'_>>> {
    let ci = single(der, 0x30)?;
    let mut r = Reader::new(ci.content);
    let ct = oid_of(&r.expect(0x06)?)?;
    if ct != "1.2.840.113549.1.7.2" {
        return None;
    }
    let content = r.expect(0xa0)?;
    let sd = single(content.content, 0x30)?;
    let mut s = Reader::new(sd.content);
    s.expect(0x02)?;
    s.expect(0x31)?;
    s.expect(0x30)?;
    let certs = s.optional(0xa0)??;
    let mut out = vec![];
    let mut c = Reader::new(certs.content);
    while !c.is_empty() {
        let t = c.any()?;
        out.push(load_certificate(t.raw)?);
    }
    (!out.is_empty()).then_some(out)
}

// -- Private and public keys -----------------------------------------------------------------------

/// Why a private key did not load: `TypeError` (a password is needed) or anything else.
#[derive(Debug, PartialEq)]
pub enum KeyError {
    Password,
    NotAKey,
}

fn rsa_private(der: &[u8]) -> Option<KeyInfo> {
    let t = single(der, 0x30)?;
    let mut r = Reader::new(t.content);
    let v = r.expect(0x02)?;
    if v.content != [0] && v.content != [1] {
        return None;
    }
    let mut ints = vec![];
    for _ in 0..8 {
        ints.push(uint(r.expect(0x02)?.content)?);
    }
    if v.content == [1] {
        r.optional(0x30)?;
    }
    if !r.is_empty() {
        return None;
    }
    let (n, e, d, p, q, dp, dq, qi) = (&ints[0], &ints[1], &ints[2], &ints[3], &ints[4], &ints[5], &ints[6], &ints[7]);
    // RSA_check_key's arithmetic (not its primality test): n = pq, d inverts e modulo p-1 and
    // q-1, and the CRT values are d mod p-1, d mod q-1 and q^-1 mod p.
    let one = BigUint::one();
    if p <= &one || q <= &one || &(p * q) != n {
        return None;
    }
    let (p1, q1) = (p - &one, q - &one);
    if (e * d) % &p1 != &one % &p1 || (e * d) % &q1 != &one % &q1 {
        return None;
    }
    if dp != &(d % &p1) || dq != &(d % &q1) || (qi * q) % p != &one % p {
        return None;
    }
    Some(KeyInfo { algorithm: "RSA".into(), size: Some(n.bits()), ..Default::default() })
}

fn sec1_private(der: &[u8], given: Option<&Tlv>) -> Option<KeyInfo> {
    let t = single(der, 0x30)?;
    let mut r = Reader::new(t.content);
    if r.expect(0x02)?.content != [1] {
        return None;
    }
    let k = r.expect(0x04)?;
    let inside = match r.optional(0xa0)? {
        Some(p) => Some(read_tlv(p.content).filter(|(_, rest)| rest.is_empty())?.0),
        None => None,
    };
    if let (Some(a), Some(b)) = (given, &inside) {
        if a.raw != b.raw {
            return None;
        }
    }
    let public = r.optional(0xa1)?;
    if !r.is_empty() {
        return None;
    }
    let curve = ec_curve(given.or(inside.as_ref())?)?;
    let scalar = BigUint::from_bytes_be(k.content);
    let point = match public {
        Some(p) => Some(ec_point(&curve, whole_bits(&single(p.content, 0x03)?)?)?),
        None => None,
    };
    if scalar.is_zero() || curve.size.is_some_and(|s| scalar.bits() > s + 1) {
        return None;
    }
    if let Some(c) = curve.arith() {
        if scalar >= c.n {
            return None;
        }
        // EC_KEY_check_key: the public point, given or computed, is the private scalar times G.
        let computed = c.mul(&scalar, &(c.gx.clone(), c.gy.clone()))?;
        if point.flatten().is_some_and(|p| p != computed) {
            return None;
        }
    }
    Some(curve.info())
}

fn dsa_private(der: &[u8]) -> Option<KeyInfo> {
    let t = single(der, 0x30)?;
    let mut r = Reader::new(t.content);
    if r.expect(0x02)?.content != [0] {
        return None;
    }
    let p = uint(r.expect(0x02)?.content)?;
    for _ in 0..4 {
        uint(r.expect(0x02)?.content)?;
    }
    r.is_empty().then(|| KeyInfo { algorithm: "DSA".into(), size: Some(p.bits()), ..Default::default() })
}

fn pkcs8_private(der: &[u8]) -> Option<KeyInfo> {
    let t = single(der, 0x30)?;
    let mut r = Reader::new(t.content);
    let v = r.expect(0x02)?;
    if v.content != [0] && v.content != [1] {
        return None;
    }
    let alg = alg_id(&r.any()?)?;
    let key = r.expect(0x04)?;
    r.optional(0xa0)?;
    r.optional(0x81)?;
    if !r.is_empty() {
        return None;
    }
    let fixed = |name: &str, size: u64, len: usize| -> Option<KeyInfo> {
        let inner = single(key.content, 0x04)?;
        (inner.content.len() == len && alg.params.is_none())
            .then(|| KeyInfo { algorithm: name.into(), size: Some(size), ..Default::default() })
    };
    match alg.oid.as_str() {
        RSA | RSA_PSS => rsa_private(key.content),
        EC_PUBLIC_KEY => {
            sec1_private(key.content, Some(alg.params.as_ref()?))
        }
        DSA => {
            let (p, _, _) = dsa_params(alg.params.as_ref()?)?;
            single(key.content, 0x02)?;
            Some(KeyInfo { algorithm: "DSA".into(), size: Some(p.bits()), ..Default::default() })
        }
        DH_X942 | DH_PKCS3 => {
            let mut pr = Reader::new(alg.params.as_ref()?.content);
            let p = uint(pr.expect(0x02)?.content)?;
            single(key.content, 0x02)?;
            Some(KeyInfo { algorithm: "DH".into(), size: Some(p.bits()), ..Default::default() })
        }
        ED25519 => fixed("Ed25519", 256, 32),
        ED448 => fixed("Ed448", 456, 57),
        X25519 => fixed("X25519", 256, 32),
        X448 => fixed("X448", 448, 56),
        // cryptography 46+: an ML-DSA private key in its seed form ([0] IMPLICIT 32 bytes).
        // cryptography 50: ML-KEM-768 and ML-KEM-1024 in their seed form ([0] IMPLICIT 64
        // bytes) load as MLKEM768/1024PrivateKey, which `_key_info` does not name: a key with
        // no family (ML-KEM-512 is an unsupported algorithm there).
        "2.16.840.1.101.3.4.4.2" | "2.16.840.1.101.3.4.4.3" => {
            let seed = single(key.content, 0x80)?;
            (seed.content.len() == 64 && alg.params.is_none()).then(KeyInfo::default)
        }
        oid => {
            let (set, _) = ml_dsa_set(oid)?;
            let seed = single(key.content, 0x80)?;
            (seed.content.len() == 32 && alg.params.is_none()).then(|| ml_dsa(set))
        }
    }
}

/// `serialization.load_der_private_key(raw, None)`: PKCS#8, then the traditional forms.
pub fn load_der_private_key(der: &[u8]) -> Option<KeyInfo> {
    if single(der, 0x30).is_none() {
        return None;
    }
    pkcs8_private(der).or_else(|| rsa_private(der)).or_else(|| sec1_private(der, None)).or_else(|| dsa_private(der))
}

struct Pem {
    label: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// The first PEM block of `text` as the `pem` crate reads it: BEGIN and END labels equal,
/// `Name: value` header lines before the base64, the base64 strict with whitespace removed.
fn parse_pem(text: &str) -> Option<Pem> {
    let start = text.find("-----BEGIN ")?;
    let after = &text[start + 11..];
    let label_end = after.find("-----")?;
    let label = &after[..label_end];
    if label.contains('\n') || label.contains('\r') {
        return None;
    }
    let rest = &after[label_end + 5..];
    let end_marker = format!("-----END {label}-----");
    let end = rest.find(&end_marker)?;
    let inner = &rest[..end];
    let mut headers = vec![];
    let mut body = String::new();
    let mut in_headers = true;
    for (n, line) in inner.split('\n').enumerate() {
        let line = line.trim_end_matches('\r');
        // The rest of the BEGIN line is neither a header nor base64 (empty in any real block).
        if n == 0 && line.trim().is_empty() {
            continue;
        }
        if in_headers {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
                continue;
            }
            if line.trim().is_empty() && !headers.is_empty() {
                in_headers = false;
                continue;
            }
            in_headers = false;
        }
        body.extend(line.chars().filter(|c| !c.is_whitespace()));
    }
    let body = crate::der::b64decode_strict(body.as_bytes())?;
    Some(Pem { label: label.to_string(), headers, body })
}

/// EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }, nothing after.
/// PBES2's parameters must be its two AlgorithmIdentifiers; another algorithm's are any.
fn encrypted_pkcs8_ok(der: &[u8]) -> bool {
    let Some(t) = single(der, 0x30) else { return false };
    let mut r = Reader::new(t.content);
    let Some(alg) = r.expect(0x30) else { return false };
    if r.expect(0x04).is_none() || !r.is_empty() {
        return false;
    }
    let mut a = Reader::new(alg.content);
    let Some(oid) = a.expect(0x06).and_then(|o| oid_of(&o)) else { return false };
    if oid == "1.2.840.113549.1.5.13" {
        let Some(p) = a.expect(0x30) else { return false };
        let mut q = Reader::new(p.content);
        return q.expect(0x30).is_some() && q.expect(0x30).is_some() && q.is_empty() && a.is_empty();
    }
    if !a.is_empty() {
        a.any();
    }
    a.is_empty()
}

/// `serialization.load_pem_private_key(pem, None)`
pub fn load_pem_private_key(text: &str) -> Result<KeyInfo, KeyError> {
    let pem = parse_pem(text).ok_or(KeyError::NotAKey)?;
    let encrypted = pem.headers.iter().any(|(k, v)| k == "Proc-Type" && v.replace(' ', "") == "4,ENCRYPTED");
    let info = match pem.label.as_str() {
        "PRIVATE KEY" => pkcs8_private(&pem.body),
        // TypeError (no password given) only once the body parses as EncryptedPrivateKeyInfo;
        // anything else is a ValueError (cryptography 50).
        "ENCRYPTED PRIVATE KEY" => return Err(if encrypted_pkcs8_ok(&pem.body) { KeyError::Password } else { KeyError::NotAKey }),
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" if encrypted => return Err(KeyError::Password),
        "RSA PRIVATE KEY" => rsa_private(&pem.body),
        "EC PRIVATE KEY" => sec1_private(&pem.body, None),
        "DSA PRIVATE KEY" => dsa_private(&pem.body),
        _ => None,
    };
    info.ok_or(KeyError::NotAKey)
}

/// `serialization.load_pem_public_key(pem)` then `_key_info`.
pub fn load_pem_public_key(text: &str) -> Option<KeyInfo> {
    let pem = parse_pem(text)?;
    match pem.label.as_str() {
        "PUBLIC KEY" => spki_key_info(&pem.body),
        "RSA PUBLIC KEY" => rsa_public(&pem.body),
        _ => None,
    }
}

/// `serialization.load_der_public_key` then `_key_info` (byte-array public keys).
pub fn load_der_public_key(der: &[u8]) -> Option<KeyInfo> {
    spki_key_info(der).or_else(|| rsa_public(der))
}

pub fn read_first_tlv(blob: &[u8]) -> Option<Tlv<'_>> {
    read_tlv(blob).map(|(t, _)| t)
}

#[allow(dead_code)]
fn sign_of(n: &BigInt) -> Sign {
    n.sign()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn civil_dates_round_trip() {
        for t in [(1, 1, 1, 0, 0, 0), (1970, 1, 1, 0, 0, 0), (2026, 12, 10, 0, 0, 0), (2048, 3, 30, 7, 42, 1), (9999, 12, 31, 23, 59, 59)] {
            assert_eq!(from_epoch(epoch_seconds(&t)), t);
        }
        assert_eq!(epoch_seconds(&(2026, 12, 10, 0, 0, 0)), 1796860800);
    }
    #[test]
    fn rfc4514_escapes_as_cryptography() {
        let name = vec![
            vec![Attr { oid: "2.5.4.6".into(), value: Ok(AttrValue::Text("US".into())) }],
            vec![Attr { oid: "2.5.4.10".into(), value: Ok(AttrValue::Text("Venafi, Inc.".into())) }],
            vec![Attr { oid: "1.2.840.113549.1.9.1".into(), value: Ok(AttrValue::Text(" a ".into())) }],
        ];
        assert_eq!(rfc4514(&name).unwrap(), "1.2.840.113549.1.9.1=\\ a\\ ,O=Venafi\\, Inc.,C=US");
    }
}
