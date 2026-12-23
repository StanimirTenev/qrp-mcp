//! `tlspolicy.py` (qrp-mcp 0.58.0, rows 789 and 790): the smallest RSA key a peer may present
//! (`key_size_floor`, `weak_floor` below 2048, and an RSA source row of that size), and insecure
//! (legacy) renegotiation allowed. Read over the whole file, not behind the line gate; each row
//! is a TLS place (evidence.protocols). The patterns are qrp-mcp's, compiled through `pyre`.

use crate::pyre;
use crate::text::{py_rstrip, py_strip, take_chars};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

/// Every match below holds one of these: the file is read only when it has one.
pub const BYTES: &[&[u8]] = &[
    b"min_bitlen", b"MinimumKeyLength", b"MinRsaKey", b"MIN_RSA_BITS", b"minKeyLength", b"keySize",
    b"rsa1024min", b"RENEGOTIATION", b"UnsafeLegacy", b"LEGACY_SERVER_CONNECT", b"InsecureRenegotiation",
    b"allowUnsafeRenegotiation", b"AllowInsecureReneg", b"SECLEVEL", b"security_level",
];

const RSA_MINIMUM: i64 = 2048;

/// The smallest RSA key OpenSSL accepts at a security level (SSL_CTX_set_security_level(3)).
pub fn seclevel_floor(level: u32) -> i64 {
    [0, 1024, 2048, 3072, 7680, 15360][level as usize]
}

const INT: &str = r"(\d{3,5})";
const SKIP_START: &[&str] = &["//", "/*", "*", "--", ";", "<!--"];

struct P {
    floors: Vec<(&'static str, Regex)>,
    java_list: Regex,
    java_rsa_size: Regex,
    go_rsa1024min: Regex,
    go_word: Regex,
    renegotiation: Vec<(&'static str, Regex)>,
    clears: Regex,
    define: Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let c = |pat: String, flags: &str| pyre::compile(&pat, flags).unwrap();
        P {
            floors: vec![
                ("rsa_min_bitlen (mbed TLS certificate profile)", c(format!(r"\brsa_min_bitlen\s*=\s*{INT}\b"), "")),
                (
                    "TLSConfiguration_setMinimumKeyLength",
                    c(format!(r"\bTLSConfiguration_setMinimumKeyLength\s*\(\s*[\w>.\-]+\s*,\s*{INT}\s*\)"), ""),
                ),
                ("wolfSSL SetMinRsaKey_Sz", c(format!(r"\bwolfSSL_(?:CTX_)?SetMinRsaKey_Sz\s*\(\s*[\w>.\-]+\s*,\s*{INT}\s*\)"), "")),
                ("WOLFSSL_MIN_RSA_BITS", c(format!(r"(?:\b|(?<=-D))WOLFSSL_MIN_RSA_BITS\b(?:\s*=\s*|\s+){INT}\b"), "")),
                ("minKeyLengthInBits", c(format!(r"\bminKeyLengthInBits\s*=\s*{INT}\s*;"), "")),
            ],
            java_list: c(r"^(?:\s*jdk\.(tls|certpath)\.disabledAlgorithms\s*[=:])".into(), ""),
            java_rsa_size: c(r"\bRSA\s+keySize\s*(<=?)\s*(\d{3,5})\b".into(), ""),
            go_rsa1024min: c(r"\brsa1024min\s*=\s*0\b".into(), ""),
            go_word: c(r"godebug|GODEBUG|go:debug".into(), ""),
            renegotiation: vec![
                ("MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION", c(r"\b(?:MBEDTLS_)?SSL_LEGACY_ALLOW_RENEGOTIATION\b".into(), "")),
                ("SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION", c(r"\b(?:SSL_)?OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION\b".into(), "")),
                ("SSL_OP_LEGACY_SERVER_CONNECT", c(r"\b(?:SSL_)?OP_LEGACY_SERVER_CONNECT\b".into(), "")),
                ("Options UnsafeLegacyRenegotiation", c(r"(?<![-\w])UnsafeLegacyRenegotiation\b".into(), "")),
                ("Options UnsafeLegacyServerConnect", c(r"(?<![-\w])UnsafeLegacyServerConnect\b".into(), "")),
                ("SSLInsecureRenegotiation on", c(r"^\s*SSLInsecureRenegotiation\s+on\b".into(), "i")),
                ("%UNSAFE_RENEGOTIATION", c(r"%UNSAFE_RENEGOTIATION\b".into(), "")),
                (
                    "sun.security.ssl.allowUnsafeRenegotiation",
                    c(r#"\bsun\.security\.ssl\.allowUnsafeRenegotiation\s*[=:,]?\s*["']?\s*true\b"#.into(), "i"),
                ),
                ("SCHANNEL AllowInsecureReneg", c(r#"\bAllowInsecureRenego(?:Clients|Servers)\b"?\s*=\s*(?:dword:)?0*1\b"#.into(), "i")),
            ],
            clears: c(r"clear_?options|&\s*=?\s*~|\bdisable\w*\s*\(".into(), "i"),
            define: c(r"^(?:#\s*define\s)".into(), ""),
        }
    })
}

fn is(re: &Regex, s: &str) -> bool {
    re.is_match(s).unwrap_or(false)
}

/// `_code_lines`: (number, line, is a #define) of the lines that are not a comment or another
/// preprocessor line.
fn code_lines(lines: &[String]) -> Vec<(usize, &str, bool)> {
    let mut out = vec![];
    let mut block = false;
    for (i, line) in lines.iter().enumerate() {
        let stripped = py_strip(line);
        if block {
            if stripped.contains("*/") {
                block = false;
            }
            continue;
        }
        if stripped.starts_with("/*") && !stripped.contains("*/") {
            block = true;
            continue;
        }
        if stripped.is_empty() || SKIP_START.iter().any(|s| stripped.starts_with(s)) {
            continue;
        }
        if is(&p().define, stripped) {
            out.push((i + 1, line.as_str(), true));
            continue;
        }
        if stripped.starts_with('#') {
            continue;
        }
        out.push((i + 1, line.as_str(), false));
    }
    out
}

fn floor_row(setting: &str, floor: i64, said: &str, number: usize, excerpt: &str) -> Map<String, Value> {
    let weak = floor < RSA_MINIMUM;
    let shown = if floor != 0 { format!("{floor} bits") } else { "no floor".into() };
    let tail = if weak {
        format!("RSA keys shorter than {RSA_MINIMUM} bits are accepted here.")
    } else {
        "It bounds the keys a peer may present; it names no algorithm in use.".into()
    };
    let mut m = Map::new();
    m.insert("protocol".into(), json!("tls"));
    m.insert("version".into(), Value::Null);
    m.insert("basis".into(), json!("key_size_floor"));
    m.insert("deprecated".into(), json!(false));
    m.insert("setting".into(), json!(setting));
    m.insert("key_size_floor".into(), json!(floor));
    m.insert("weak_floor".into(), json!(weak));
    m.insert("description".into(), json!(format!("Minimum accepted RSA key size: {shown} ({said}). {tail}")));
    m.insert("line".into(), json!(number));
    m.insert("excerpt".into(), json!(excerpt));
    m
}

fn source(number: usize, floor: i64, setting: &str, excerpt: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("line".into(), json!(number));
    m.insert("algorithm".into(), json!("RSA"));
    m.insert("key_size".into(), json!(floor));
    m.insert("description".into(), json!(format!("RSA keys from {floor} bits are accepted here: a minimum key size set by {setting}")));
    m.insert("excerpt".into(), json!(excerpt));
    m.insert("evidence_kind".into(), json!("declaration"));
    m.insert("key_size_floor".into(), json!(floor));
    m
}

/// `scan`: (protocol rows, RSA source rows) of the key-size floors and renegotiation settings in
/// a file. Rows carry `line` and `excerpt`; the caller adds the path.
pub fn scan(lines: &[String]) -> (Vec<Map<String, Value>>, Vec<Map<String, Value>>) {
    let p = p();
    let mut protocols = vec![];
    let mut sources = vec![];
    let mut java: Option<String> = None;
    for (number, line, define) in code_lines(lines) {
        let excerpt = take_chars(py_strip(line), 200);
        if define {
            let (setting, re) = &p.floors[3];
            if let Ok(Some(m)) = re.captures(line) {
                if let Ok(floor) = m.get(1).unwrap().as_str().parse::<i64>() {
                    protocols.push(floor_row(setting, floor, "a wolfSSL build setting", number, &excerpt));
                    if floor < RSA_MINIMUM {
                        sources.push(source(number, floor, setting, &excerpt));
                    }
                }
            }
            continue;
        }
        if let Ok(Some(head)) = p.java_list.captures(line) {
            java = Some(head.get(1).unwrap().as_str().to_string());
        }
        if let Some(list) = java.clone() {
            for m in p.java_rsa_size.captures_iter(line).filter_map(Result::ok) {
                let op = m.get(1).unwrap().as_str();
                let n = m.get(2).unwrap().as_str();
                let Ok(value) = n.parse::<i64>() else { continue };
                let floor = value + if op == "<=" { 1 } else { 0 };
                let said = format!("`RSA keySize {op} {n}` in jdk.{list}.disabledAlgorithms");
                protocols.push(floor_row(&format!("jdk.{list}.disabledAlgorithms"), floor, &said, number, &excerpt));
            }
            if !py_rstrip(line).ends_with('\\') {
                java = None;
            }
            continue;
        }
        for (setting, re) in &p.floors {
            for m in re.captures_iter(line).filter_map(Result::ok) {
                let Ok(floor) = m.get(1).unwrap().as_str().parse::<i64>() else { continue };
                protocols.push(floor_row(setting, floor, &format!("set by {setting}"), number, &excerpt));
                if floor < RSA_MINIMUM {
                    sources.push(source(number, floor, setting, &excerpt));
                }
            }
        }
        // The protocols row is assets::scan_security_level's (row 633); a level that accepts RSA
        // keys below the minimum gives the RSA row of that size here.
        for level in crate::assets::seclevel_levels(line) {
            let floor = seclevel_floor(level);
            if 0 < floor && floor < RSA_MINIMUM {
                sources.push(source(number, floor, "the OpenSSL security level", &excerpt));
            }
        }
        if is(&p.go_rsa1024min, line) && is(&p.go_word, line) {
            protocols.push(floor_row("GODEBUG rsa1024min=0", 0, "Go accepts RSA keys smaller than 1024 bits", number, &excerpt));
        }
        if is(&p.clears, line) {
            continue;
        }
        for (setting, re) in &p.renegotiation {
            if is(re, line) {
                let mut m = Map::new();
                m.insert("protocol".into(), json!("tls"));
                m.insert("version".into(), Value::Null);
                m.insert("basis".into(), json!("insecure_renegotiation"));
                m.insert("deprecated".into(), json!(false));
                m.insert("setting".into(), json!(setting));
                m.insert("insecure_renegotiation".into(), json!(true));
                m.insert(
                    "description".into(),
                    json!(format!(
                        "Insecure (legacy) TLS renegotiation is allowed here ({setting}): a peer without the RFC 5746 extension may renegotiate, the condition of the renegotiation splice attack."
                    )),
                );
                m.insert("line".into(), json!(number));
                m.insert("excerpt".into(), json!(excerpt));
                protocols.push(m);
                break;
            }
        }
    }
    (protocols, sources)
}
