//! `components.py` (algorithm names as components of library identifiers) and the identifier
//! half of `registry.py` (`identifiers`, `_carried`, `stands_alone`, `CRYPTO_IMPORT`).

use crate::pyre;
use crate::pyre::Regex as FRegex;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const MAC_OR_KDF_NOTE: &str = "a quantum computer does not break it";

struct C {
    family: HashMap<&'static str, &'static str>,
    sized: Regex,
    part: FRegex,
    params_glue: Regex,
    dsa_digits: Regex,
    gate: pyre::Fancy,
    ident: Regex,
    module_api: Regex,
    vendor_shape: Regex,
    des_ede: Regex,
    name_string: pyre::Fancy,
    // registry
    r_ident: FRegex,
    r_member: FRegex,
    hint: FRegex,
    word: Regex,
    crypto_import: Regex,
}

const PREFIXES: &[&str] = &[
    "GNUTLS_", "gnutls_", "GCRY_", "gcry_", "LIBSSH2_", "libssh2_", "MBEDTLS_", "mbedtls_", "PSA_WANT_", "PSA_ALG_",
    "PSA_KEY_TYPE_", "psa_", "OPENSSL_NO_", "NID_", "SN_", "LN_", "OBJ_", "EVP_", "PEM_", "d2i_", "i2d_", "OSSL_",
    "PROV_NAMES_", "ENGINE_", "ERR_R_", "BN_", "SEC_OID_", "CKK_", "CKM_", "CKA_", "WC_", "wc_", "WOLFSSL_", "wolfSSL_",
    "CTC_", "PKCS5_", "PKCS12_", "Curl_", "curl_",
];

fn c() -> &'static C {
    static S: OnceLock<C> = OnceLock::new();
    S.get_or_init(|| {
        let family: HashMap<&str, &str> = [
            ("RSA", "RSA"), ("RSASSA", "RSA"), ("RSAES", "RSA"), ("DSA", "DSA"), ("DSS", "DSA"), ("DH", "DH"),
            ("DHE", "DH"), ("DHM", "DH"), ("DHX", "DH"), ("FFDH", "DH"), ("DHPARAM", "DH"), ("DHPARAMS", "DH"),
            ("EC", "EC"), ("ECC", "EC"), ("ECP", "EC"), ("ECPK", "EC"), ("ECDSA", "ECDSA"), ("ECDH", "ECDH"),
            ("ECDHE", "ECDH"), ("ECDH1", "ECDH"), ("ECDHX", "ECDH"), ("FFDHE", "DH"), ("MD5", "MD5"), ("SHA1", "SHA1"),
            ("SHA224", "SHA224"), ("SHA3_224", "SHA3-224"), ("DES", "DES"), ("DES2", "3DES"), ("DES3", "3DES"),
            ("3DES", "3DES"), ("TDES", "3DES"), ("RC4", "RC4"), ("ARC4", "RC4"), ("ARCFOUR", "RC4"),
            ("X25519", "X25519"), ("CURVE25519", "X25519"), ("X448", "X448"), ("CURVE448", "X448"),
            ("ED25519", "Ed25519"), ("ED448", "Ed448"), ("EDDSA", "EdDSA"), ("EDEC", "EdDSA"), ("ECEDWARDS", "EdDSA"),
        ]
        .into_iter()
        .collect();
        let prefixes = PREFIXES.iter().map(|p| regex::escape(p)).collect::<Vec<_>>().join("|");
        let vendor = r"SSL_(?:CTX_)?[a-z]|[A-Z][A-Z0-9]{1,7}_[RF]_[A-Z]";
        let gate = format!(
            r"(?<![A-Za-z0-9_])(?:{prefixes}|{vendor}|(?:RSA|DSA|DH|DES|EC|SHA1|SHA224|MD5|RC4|DHparams|DSAparams)_)"
        );
        C {
            family,
            sized: Regex::new(r"^(FFDHE|RSA|DSA|DHE|DH)\d{3,5}$").unwrap(),
            part: pyre::compile(r"[A-Z0-9]+(?=[A-Z][a-z])|[A-Z][a-z]+[0-9]*|[A-Z0-9]+|[a-z]+[0-9]*", "").unwrap(),
            params_glue: Regex::new(r"([A-Z]{2,})(param)").unwrap(),
            dsa_digits: Regex::new(r"^DSA\d+$").unwrap(),
            gate: pyre::Fancy::new(&gate, ""),
            ident: Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*").unwrap(),
            module_api: Regex::new(concat!(
                r"^(RSA|DSA|DH|DES|EC|SHA1|SHA224|MD5|RC4|DHparams|DSAparams)(?:",
                r"(?:_(?:SIG|GROUP|KEY|POINT|METHOD|OAEP_PARAMS|PSS_PARAMS))?_(?:[a-z]|[A-Z][a-z])\w*\s*\(|",
                r"_[RF]_[A-Z])"
            ))
            .unwrap(),
            vendor_shape: Regex::new(&format!("^(?:{vendor})")).unwrap(),
            des_ede: Regex::new(r"^DES_(?:ede|ecb3)").unwrap(),
            name_string: pyre::Fancy::new(r#"(?<![A-Za-z0-9_])["']([A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*)["']"#, ""),
            r_ident: pyre::compile(r"(?<![A-Za-z0-9_$.@-])[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_@-])", "").unwrap(),
            r_member: pyre::compile(r"(?<![A-Za-z0-9_$@-])[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_@-])", "").unwrap(),
            hint: pyre::compile(
                r"(?i:rsa|dsa|dss|md5|sha|rc4|arcfour|25519|448|ffdh|tdes|edec)|(?<![A-Za-z])(?i:ec|dh|des)|(?<=[a-z0-9])(?:EC|DH|DES)|(?<=[A-Za-z0-9])(?:Ec|Dh|Des)",
                "",
            )
            .unwrap(),
            word: Regex::new(r"[A-Za-z]+").unwrap(),
            crypto_import: Regex::new(concat!(
                r#"(?m)#\s*include\s*[<"](?:openssl|mbedtls|psa|wolfssl|gnutls|nettle|botan|bearssl|cryptopp|"#,
                r"libssh2?|nss|sodium|gcrypt|tomcrypt|polarssl|libressl|boringssl)[/._]|",
                r"^\s*(?:from|import)\s+(?:hashlib|ssl|cryptography|Crypto|Cryptodome|nacl|OpenSSL|jwt|jose|",
                r"josepy|paramiko|rsa|ecdsa|ed25519|hmac)\b|",
                r#"["'](?:crypto/\w+|golang\.org/x/crypto[\w/]*|node:crypto|crypto|node-forge|jose|"#,
                r#"@noble/\w+|tweetnacl|elliptic|jsrsasign)["']|"#,
                r"^\s*import\s+(?:static\s+)?(?:java\.security|javax\.crypto|org\.bouncycastle)\b|",
                r"^\s*use\s+(?:ring|openssl|rsa|p256|p384|ed25519_dalek|x25519_dalek|rustls|sha1|md5|",
                r"aws_lc_rs)\b|",
                r"^\s*using\s+System\.Security\.Cryptography\b|",
                r"^\s*Imports\s+System\.Security\.Cryptography\b"
            ))
            .unwrap(),
        }
    })
}

pub fn family_of(component: &str) -> Option<&'static str> {
    c().family.get(component).copied()
}

fn sized_family(p: &str) -> Option<&'static str> {
    let s = c();
    match s.sized.captures(p) {
        Some(cap) => s.family.get(cap.get(1).unwrap().as_str()).copied(),
        None => s.family.get(p).copied(),
    }
}

/// `components.components`: the upper-cased components of a name, the two-part spellings joined.
pub fn components(name: &str) -> Vec<String> {
    let s = c();
    let name = s.params_glue.replace_all(name, "${1}_${2}");
    let mut parts = vec![];
    for piece in name.split(['_', '-']) {
        for m in s.part.find_iter(piece).filter_map(Result::ok) {
            parts.push(m.as_str().to_uppercase());
        }
    }
    let mut out: Vec<String> = vec![];
    for mut p in parts {
        let last = out.last().cloned().unwrap_or_default();
        if s.dsa_digits.is_match(&p) && ["EC", "ML", "SLH", "FN", "ED"].contains(&last.as_str()) {
            p = "DSA".into();
        }
        if last == "C" && out.len() >= 2 && out[out.len() - 2] == "E" && ["DH", "DHE", "DSA"].contains(&p.as_str()) {
            let n = out.len();
            out.truncate(n - 2);
            out.push(format!("EC{p}"));
            continue;
        }
        if last == "SHA" && (p == "1" || p == "224") {
            *out.last_mut().unwrap() = format!("SHA{p}");
        } else if last == "SHA3" && p == "224" {
            *out.last_mut().unwrap() = "SHA3_224".into();
        } else if last == "DES" && ["EDE", "EDE2", "EDE3"].contains(&p.as_str()) {
            *out.last_mut().unwrap() = "DES3".into();
        } else if (last == "EC" || last == "ECC") && ["DH", "DHE", "DSA"].contains(&p.as_str()) {
            *out.last_mut().unwrap() = format!("EC{p}");
        } else if ["ML", "SLH", "FN", "ED"].contains(&last.as_str()) && p == "DSA" {
            *out.last_mut().unwrap() = format!("{last}{p}");
        } else if last == "EC" && p == "EDWARDS" {
            *out.last_mut().unwrap() = "ECEDWARDS".into();
        } else if last == "ED" && p == "EC" {
            *out.last_mut().unwrap() = "EDEC".into();
        } else {
            out.push(p);
        }
    }
    out
}

/// `components.families`: (family, use) for each algorithm component, in order.
pub fn families(parts: &[String]) -> Vec<(&'static str, Option<&'static str>)> {
    let mut out: Vec<(&'static str, Option<&'static str>)> = vec![];
    let has = |w: &str| parts.iter().any(|p| p == w);
    for (i, p) in parts.iter().enumerate() {
        let mut family = sized_family(p);
        if family == Some("DH") && has("SINGLE") && has("PASS") {
            family = Some("ECDH");
        }
        let Some(family) = family else { continue };
        if out.iter().any(|(f, _)| *f == family) {
            continue;
        }
        if family == "DSA" && parts.iter().any(|q| ["MLDSA", "SLHDSA", "FNDSA", "XOF"].contains(&q.as_str())) {
            continue;
        }
        if family == "DH"
            && parts.iter().any(|q| {
                q == "KEM" || q.starts_with("MLKEM") || q.starts_with("KYBER")
                    || matches!(family_of(q), Some("ECDH") | Some("X25519") | Some("X448"))
            })
        {
            continue;
        }
        let near: HashSet<&str> = parts[i.saturating_sub(2)..(i + 3).min(parts.len())].iter().map(String::as_str).collect();
        let mac = ["HMAC", "MAC", "CMAC", "PRF"].iter().any(|w| near.contains(w));
        let kdf = ["KDF", "PBKDF", "PBKDF1", "PBKDF2", "PBE", "PBES1", "PBES2"].iter().any(|w| near.contains(w));
        let mut use_ = None;
        if ["MD5", "SHA1", "SHA224", "SHA3-224"].contains(&family) {
            use_ = if mac { Some("MAC") } else if kdf { Some("KDF") } else { None };
        } else if (family == "DES" || family == "3DES") && mac {
            use_ = Some("MAC");
        }
        out.push((family, use_));
    }
    out
}

fn describe(family: &str, use_: Option<&str>, name: &str) -> String {
    match use_ {
        Some(u) => format!("{family} used in a {u} ({name}); {MAC_OR_KDF_NOTE}"),
        None => format!("{family} named as a component of {name}"),
    }
}

/// `components.scan`: (family, byte position, description) for algorithms inside library names.
pub fn scan(line: &str) -> Vec<(&'static str, usize, String)> {
    let s = c();
    let mut out = vec![];
    for (start, _) in s.gate.spans(line) {
        let name = s.ident.find(&line[start..]).map(|m| m.as_str()).unwrap_or("");
        if !(PREFIXES.iter().any(|p| name.starts_with(p)) || s.vendor_shape.is_match(name)) {
            let Some(module) = s.module_api.captures(&line[start..]) else { continue };
            let word = module.get(1).unwrap().as_str();
            let family = match word {
                "DHparams" => "DH",
                "DSAparams" => "DSA",
                w => s.family[w],
            };
            if family == "DES" && s.des_ede.is_match(name) {
                continue;
            }
            out.push((family, start, describe(family, None, name)));
            continue;
        }
        for (family, use_) in families(&components(name)) {
            out.push((family, start, describe(family, use_, name)));
        }
    }
    if line.contains('\'') || line.contains('"') {
        out.extend(names(line));
    }
    out
}

const SUITE_PARTS: &[&str] = &["AES", "CBC", "GCM", "CCM", "CAMELLIA", "ARIA", "CHACHA", "POLY1305", "SEED", "IDEA",
    "NULL", "EXP", "ADH", "AECDH", "PSK", "SRP", "KRB5"];
const PUBLIC_KEY: &[&str] = &["RSA", "DSA", "DH", "EC", "ECDSA", "ECDH", "X25519", "X448", "Ed25519", "Ed448", "EdDSA"];

/// `components._names`: X.509 / PKIX algorithm names as a whole string.
fn names(line: &str) -> Vec<(&'static str, usize, String)> {
    let s = c();
    let mut out = vec![];
    for g in s.name_string.groups(line) {
        let (ms, me) = g[1].unwrap();
        let name = &line[ms..me];
        let parts = components(name);
        if parts.len() < 2 {
            continue;
        }
        let found = families(&parts);
        let shaped = parts.iter().any(|p| ["ENCRYPTION", "WITH", "AGREEMENT"].contains(&p.as_str()))
            || name.starts_with("id-")
            || parts.iter().any(|p| p == "PUBLIC")
            || ["sha256RSA", "sha384RSA", "sha512RSA"].contains(&name); // the friendly names of Windows and .NET
        let public_key = found.iter().any(|(f, _)| PUBLIC_KEY.contains(f));
        if found.is_empty() || (!shaped && (found.len() == 1 || !public_key)) {
            continue;
        }
        if ["TLS", "SSL", "TLS1", "SSL3"].contains(&parts[0].as_str())
            || parts.iter().any(|p| SUITE_PARTS.iter().any(|sp| p.starts_with(sp)))
        {
            continue;
        }
        for (family, use_) in found {
            let said = if use_.is_some() {
                describe(family, use_, name)
            } else {
                format!("{family} named by the algorithm name {name}")
            };
            out.push((family, ms, said));
        }
    }
    out
}

// --- registry.py, identifiers --------------------------------------------------------------

const CRYPTO_WORDS: &[&str] = &["KEY", "KEYS", "KEYPAIR", "PUBKEY", "PRIVKEY", "PUB", "PRIV", "PUBLIC", "PRIVATE",
    "SIGN", "SIG", "SIGS", "SIGNATURE", "VERIFY", "CERT", "GRP", "GROUP", "PARAM", "PARAMS", "PARAMETERS", "KEX",
    "KEYGEN", "GEN", "GENERATE", "SECRET", "SHARED", "POINT", "CURVE", "BITS", "MODULUS", "PRIME", "ENCRYPT",
    "DECRYPT", "CIPHER", "DERIVE", "AGREE", "COMPUTE", "NISTP", "EXCHANGE"];
const SHORT: &[&str] = &["EC", "DH", "DES", "DSS"];
const DENIAL_PARTS: &[&str] = &["NO", "NOT", "NON", "DISABLE", "DISABLED", "DENY", "DENIED", "REJECT", "REJECTED",
    "REJECTS", "REFUSE", "REFUSED", "REFUSES", "BAN", "BANNED", "BLOCK", "BLOCKED", "BLOCKLIST", "FORBID", "FORBIDDEN",
    "UNSUPPORTED", "REMOVED", "WITHOUT", "DISALLOW", "DISALLOWED", "PROHIBITED"];
const PROSE: &[&str] = &["is", "are", "was", "were", "be", "the", "by", "of", "for", "with", "this", "that", "it", "not",
    "and", "or", "to", "an", "a"];
const ALONE_FAMILIES: &[&str] = &["RSA", "DSA", "ECDSA", "ECDH", "Ed25519", "Ed448", "EdDSA", "X25519", "X448"];
const ALONE_WORDS: &[&str] = &["GENERATE", "GEN", "KEYGEN", "SIGN", "SIG", "SIGNATURE", "VERIFY", "ENCRYPT", "DECRYPT",
    "DERIVE", "AGREE", "COMPUTE", "EXCHANGE", "KEX", "CREATE", "OAEP", "PSS", "PKCS1", "MGF1"];

pub fn might_carry_a_family(code: &str) -> bool {
    hint(code)
}

/// `registry._HINT` by hand (the same answer, tested against the pattern below):
/// `(?i:rsa|dsa|dss|md5|sha|rc4|arcfour|25519|448|ffdh|tdes|edec)`, or `ec`/`dh`/`des` in any
/// case after a non-letter, or `EC|DH|DES` after `[a-z0-9]`, or `Ec|Dh|Des` after `[A-Za-z0-9]`.
fn hint(code: &str) -> bool {
    if !code.is_ascii() {
        return c().hint.is_match(code).unwrap_or(false);
    }
    let low = code.to_ascii_lowercase();
    const WORDS: &[&str] = &["rsa", "dsa", "dss", "md5", "sha", "rc4", "arcfour", "25519", "448", "ffdh", "tdes", "edec"];
    if WORDS.iter().any(|w| low.contains(w)) {
        return true;
    }
    let b = code.as_bytes();
    let l = low.as_bytes();
    for i in 0..b.len() {
        let rest = &l[i..];
        if !(rest.starts_with(b"ec") || rest.starts_with(b"dh") || rest.starts_with(b"des")) {
            continue;
        }
        let prev = if i == 0 { None } else { Some(b[i - 1]) };
        if prev.is_none_or(|p| !p.is_ascii_alphabetic()) {
            return true;
        }
        let p = prev.unwrap();
        let exact = &b[i..];
        let upper = exact.starts_with(b"EC") || exact.starts_with(b"DH") || exact.starts_with(b"DES");
        let capital = exact.starts_with(b"Ec") || exact.starts_with(b"Dh") || exact.starts_with(b"Des");
        if upper && (p.is_ascii_lowercase() || p.is_ascii_digit()) {
            return true;
        }
        if capital && p.is_ascii_alphanumeric() {
            return true;
        }
    }
    false
}

pub fn crypto_import(text: &str) -> bool {
    c().crypto_import.is_match(text)
}

/// `registry._carried`: (family, description) for each family one identifier carries; the same
/// name recurs throughout a tree, so it is decided once per thread (Python: lru_cache).
pub fn carried(name: &str) -> Vec<(&'static str, String)> {
    thread_local! {
        static MEMO: std::cell::RefCell<HashMap<String, Vec<(&'static str, String)>>> = std::cell::RefCell::new(HashMap::new());
    }
    if let Some(hit) = MEMO.with(|m| m.borrow().get(name).cloned()) {
        return hit;
    }
    let out = carried_uncached(name);
    MEMO.with(|m| m.borrow_mut().insert(name.to_string(), out.clone()));
    out
}

fn carried_uncached(name: &str) -> Vec<(&'static str, String)> {
    let parts = components(name);
    let found = families(&parts);
    let upper: HashSet<&str> = parts.iter().map(String::as_str).collect();
    if found.is_empty() || parts.len() < 2 || DENIAL_PARTS.iter().any(|d| upper.contains(d)) {
        return vec![];
    }
    if upper.contains("RANDOM") && (upper.contains("ARC4") || upper.contains("RC4")) {
        return vec![];
    }
    let crypto = CRYPTO_WORDS.iter().any(|w| upper.contains(w));
    let mut out = vec![];
    for (family, use_) in found {
        let words: Vec<&str> = parts.iter().map(String::as_str).filter(|p| sized_family(p) == Some(family)).collect();
        if words.iter().any(|w| SHORT.contains(w)) && !crypto {
            continue;
        }
        // The DES of NewTripleDESCipher and New3DESCipher (the part is New3) is triple DES's.
        let tripled = |i: usize| i > 0 && (parts[i - 1] == "TRIPLE" || parts[i - 1].ends_with('3') && parts[i - 1] != "SHA3");
        let family = if family == "DES" && (0..parts.len()).filter(|i| words.contains(&parts[*i].as_str())).all(tripled) { "3DES" } else { family };
        if family == "DSA" && upper.contains("SIGNATURE") {
            let only_dss = !words.is_empty() && words.iter().all(|w| *w == "DSS");
            let codec = ["ENCODE", "DECODE", "RAW", "DER", "CONVERT"].iter().any(|w| upper.contains(w));
            if (only_dss && codec) || upper.contains("FORMAT") {
                continue;
            }
        }
        out.push((
            family,
            match use_ {
                Some(u) => format!("{family} used in a {u} ({name}); {MAC_OR_KDF_NOTE}"),
                None => format!("{family} carried by the identifier {name}"),
            },
        ));
    }
    out
}

/// `registry.stands_alone`
pub fn stands_alone(name: &str) -> bool {
    let parts = components(name);
    if !parts.iter().any(|p| ALONE_WORDS.contains(&p.as_str())) {
        return false;
    }
    carried(name).iter().any(|(f, _)| ALONE_FAMILIES.contains(f))
}

/// `registry.identifiers`: (family, byte position, description, the identifier).
pub fn identifiers(code: &str, members: bool) -> Vec<(&'static str, usize, String, String)> {
    let s = c();
    if s.word.find_iter(code).filter(|w| PROSE.contains(&w.as_str())).count() >= 3 {
        return vec![];
    }
    let mut out = vec![];
    for (start, name) in idents(code, members) {
        if name.len() < 3 || !hint(name) {
            continue;
        }
        for (family, said) in carried(name) {
            out.push((family, start, said, name.to_string()));
        }
    }
    out
}

/// `registry._IDENT` / `_MEMBER` matches, by hand: a maximal run of [A-Za-z0-9_] that starts
/// with a letter or `_`, not after `$ . @ -` (`_MEMBER`: not after `$ @ -`) and not before `@ -`.
/// The same matches as the look-around patterns (tested against them below), without a
/// backtracking search at every position.
pub fn idents(code: &str, members: bool) -> Vec<(usize, &str)> {
    let b = code.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if !word(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && word(b[i]) {
            i += 1;
        }
        let first_ok = b[start].is_ascii_alphabetic() || b[start] == b'_';
        let prev_ok = start == 0 || !matches!(b[start - 1], b'$' | b'@' | b'-') && (members || b[start - 1] != b'.');
        let next_ok = i >= b.len() || !matches!(b[i], b'@' | b'-');
        if first_ok && prev_ok && next_ok {
            out.push((start, &code[start..i]));
        }
    }
    out
}

/// All `_MEMBER` identifiers of a line.
pub fn members(code: &str) -> Vec<String> {
    idents(code, true).into_iter().map(|(_, n)| n.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn components_split_as_python() {
        assert_eq!(components("RSAPrivateKey"), vec!["RSA", "PRIVATE", "KEY"]);
        assert_eq!(components("sha1WithRSAEncryption"), vec!["SHA1", "WITH", "RSA", "ENCRYPTION"]);
        assert_eq!(components("CKM_SHA_1_HMAC"), vec!["CKM", "SHA1", "HMAC"]);
        assert_eq!(components("DES_EDE3"), vec!["DES3"]);
        assert_eq!(components("eCDsa"), vec!["ECDSA"]);
        assert_eq!(components("DHparams"), vec!["DH", "PARAMS"]);
    }
    #[test]
    fn hand_identifier_scan_equals_the_patterns() {
        let s = c();
        for line in ["a.b c$d e@f g-h _x9 9ab rsa_key(RSA.x) foo-bar @baz q", "KeyUtils.RSA_ALGORITHM x", "é_rsa ab"] {
            for (members, re) in [(false, &s.r_ident), (true, &s.r_member)] {
                let want: Vec<(usize, &str)> =
                    re.find_iter(line).filter_map(Result::ok).map(|m| (m.start(), m.as_str())).collect();
                assert_eq!(idents(line, members), want, "{line} members={members}");
            }
        }
    }
    #[test]
    fn hand_hint_equals_the_pattern() {
        for w in ["xEC", "aEc", "Ecx", "ec", "codes", "checkDH", "check_dh", "xDes", "xdes", "9DES", "DEScription",
                  "secp", "eDh", "AEC", "sha", "x448", "plain", "Edec", "_ec", "dEs", "aDes"] {
            assert_eq!(hint(w), c().hint.is_match(w).unwrap(), "{w}");
        }
    }
    #[test]
    fn relaxed_is_a_superset_on_the_rule_table() {
        // Every exported rule: where the original matches a probe, the relaxed one must too.
        let probes = ["rsa.generate_private_key(public_exponent=65537, key_size=2048)", "ECDSA secp256k1 x25519",
                      "keytype: EC256", "KeyPairGenerator.getInstance(\"RSA\")", "--key-type rsa", "id_rsa ssh-rsa AAAA",
                      "DH dhparam ffdhe2048", "ML-KEM-768 mlkem768x25519", "Ed25519 ed448", "MD5 SHA1 RC4 DES 3DES"];
        for p in crate::rules::tables()["patterns"].as_array().unwrap() {
            let (pat, fl) = (p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap());
            let Some(pre) = crate::pyre::relaxed(pat, fl) else { continue };
            let re = crate::pyre::compile(pat, fl).unwrap();
            for probe in probes {
                if re.is_match(probe).unwrap() {
                    assert!(pre.is_match(probe), "{pat} on {probe}");
                }
            }
        }
    }
    #[test]
    fn identifiers_carry_families() {
        assert_eq!(carried("SecureDESKey").len(), 1);
        assert!(carried("NO_RSA").is_empty());
        assert!(stands_alone("generate_rsa_keys"));
        assert!(!stands_alone("rsaKey"));
    }
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = c();
}
