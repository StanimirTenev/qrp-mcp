//! qrp-mcp 0.60.0 per-file passes the port did not carry, found by the parity run on the final
//! pair (the parity harness): detectors.py `_pq_operations` (row 494),
//! `size_constants` / `_size_through_a_name` / `_jca_initialised_later` (closure zatv-a, rows
//! 180, 393, 395), `_go_ecdh_point_validation` (row 703) and `scan_openssl3_names`.

use crate::detect::{FileCtx, Finding};
use crate::pyre;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn rx(cell: &'static OnceLock<Regex>, pattern: &str, flags: &str) -> &'static Regex {
    cell.get_or_init(|| pyre::compile(pattern, flags).unwrap())
}

fn dyn_rx(pattern: &str) -> Regex {
    pyre::compile(pattern, "").unwrap()
}

fn hit(re: &Regex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

/// `re.escape`, enough for an identifier (`\w+`): nothing to escape but what is not a word char.
fn escape(name: &str) -> String {
    name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c.to_string() } else { format!("\\{c}") }).collect()
}

fn str_field<'a>(f: &'a Finding, k: &str) -> Option<&'a str> {
    f.extra.get(k).and_then(Value::as_str)
}

fn no_size(f: &Finding) -> bool {
    match f.extra.get("key_size") {
        None => true,
        Some(v) => v.as_str() == Some("undetermined"),
    }
}

fn is_decimal(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

// -- row 494: `_pq_operations` -----------------------------------------------------------------

const KEM: &[&str] = &["ML-KEM", "Kyber", "FrodoKEM", "Classic McEliece", "NTRU", "BIKE", "HQC", "SIKE", "SMAUG-T", "CSIDH/CTIDH", "MIKE"];
pub(crate) const SIG: &[&str] = &["AIMer", "CROSS", "Dilithium round 3", "FAEST", "Falcon", "Generalized XMSS", "HAETAE", "HAWK", "HSS/LMS", "MAYO",
    "ML-DSA", "ML-DSA-44-Ed25519 experimental", "MQOM", "QR-UOV", "Rainbow", "SDitH", "SLH-DSA", "SNOVA", "SPHINCS+ round 3", "SQIsign",
    "UOV", "XMSS"];

struct Ops {
    any: Regex,
    calls: Vec<(Regex, &'static [&'static str])>,
    call_before: Regex,
    typed_argument: Regex,
    block_comment: Regex,
    sodium_header: Regex,
    sodium_call: Regex,
}

fn ops() -> &'static Ops {
    static O: OnceLock<Ops> = OnceLock::new();
    O.get_or_init(|| Ops {
        any: pyre::compile(r"crypto_kem_|crypto_sign|OQS_KEM_|OQS_SIG_|mlkem(?:512|768|1024)", "i").unwrap(),
        calls: vec![
            (dyn_rx(r"\b\w*?crypto_kem_(keypair|enc|dec)(?:_derand)?\s*\("), KEM),
            (dyn_rx(r"\bOQS_KEM_(?:\w+?_)?(keypair|encaps|decaps)(?:_derand)?\s*\("), KEM),
            (pyre::compile(r"\b\w*?MLKEM(?:512|768|1024)(?:_\w+?)?_(keypair|enc|dec)(?:_derand)?\s*\(", "i").unwrap(), KEM),
            (dyn_rx(r"\b\w*?crypto_sign(?:_(keypair|signature|verify|open))?\s*\("), SIG),
            (dyn_rx(r"\bOQS_SIG_(?:\w+?_)?(keypair|sign|verify)(?:_with_ctx_str)?\s*\("), SIG),
        ],
        call_before: dyn_rx(r"(?:^|[=(,!{;?:&|.]|->|\breturn|\(\s*\w+\s*\**\s*\))$"),
        typed_argument: dyn_rx(r"\b(?:u?int\d+_t|size_t|char|void|OQS_KEM|OQS_SIG|unsigned)\b[\s*]*\w+\s*[,)\[]|\b\w+\s+\*+\s*\w+\s*[,)]"),
        block_comment: dyn_rx(r"/\*.*?\*/"),
        sodium_header: pyre::compile(r#"^\s*#\s*include\s*[<"]sodium\.h[>"]"#, "m").unwrap(),
        sodium_call: dyn_rx(r"(?<![\w.>])crypto_sign(?:_keypair|_open)?\s*\("),
    })
}

fn operation_name(g: Option<&str>) -> &'static str {
    match g {
        None => "sign",
        Some("keypair") => "keygen",
        Some("enc") | Some("encaps") => "encapsulate",
        Some("dec") | Some("decaps") => "decapsulate",
        Some("signature") | Some("sign") => "sign",
        Some("verify") | Some("open") => "verify",
        Some(_) => "sign",
    }
}

/// `_pq_operations`: `operation` on a call into a post-quantum KEM or signature API; a line with
/// no row of such a family gets one of the one family the file names elsewhere.
pub fn pq_operations(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let o = ops();
    let lines = ctx.lines;
    if !hit(&o.any, &lines.join("\n")) {
        return findings;
    }
    let mut added: Vec<Finding> = vec![];
    let sodium = hit(&o.sodium_header, &lines.join("\n"));
    let shown = crate::literals::without_comments(&lines.join("\n"), &crate::preproc::suffix_lower(ctx.rel_path));
    for ((index, line), shown) in lines.iter().enumerate().zip(shown.split('\n')) {
        let stripped = line.trim_start();
        if !hit(&o.any, shown) || ["//", "/*", "*", "#"].iter().any(|p| stripped.starts_with(p)) {
            continue;
        }
        let blanked = o.block_comment.replace_all(shown, |c: &fancy_regex::Captures<'_, str>| " ".repeat(c[0].chars().count()));
        let code = blanked.split("//").next().unwrap_or("").to_string();
        for (pattern, schemes) in &o.calls {
            let Ok(Some(m)) = pattern.captures(code.as_str()) else { continue };
            let whole = m.get(0).unwrap();
            if !hit(&o.call_before, code[..whole.start()].trim_end()) || hit(&o.typed_argument, &code[whole.end()..]) {
                break;
            }
            let operation = operation_name(m.get(1).map(|g| g.as_str()));
            let line_no = index + 1;
            let mut here = false;
            for f in findings.iter_mut() {
                if f.line == line_no && schemes.contains(&f.algorithm.as_str()) && f.evidence_kind != "comment" && f.evidence_kind != "ban" {
                    here = true;
                    f.extra.entry("operation").or_insert(json!(operation));
                }
            }
            if here {
                break;
            }
            let mut named: Vec<(String, Vec<usize>)> = vec![];
            for (i, f) in findings.iter().enumerate() {
                if schemes.contains(&f.algorithm.as_str()) && f.evidence_kind != "ban" {
                    match named.iter_mut().find(|(a, _)| *a == f.algorithm) {
                        Some((_, v)) => v.push(i),
                        None => named.push((f.algorithm.clone(), vec![i])),
                    }
                }
            }
            if named.len() != 1 {
                break;
            }
            let (family, rows) = named.pop().unwrap();
            let uses: Vec<usize> = rows.iter().copied().filter(|&i| findings[i].evidence_kind != "comment" && findings[i].evidence_kind != "identifier").collect();
            let basis = &findings[*uses.first().unwrap_or(&rows[0])];
            let mut extra = Map::new();
            extra.insert("operation".into(), json!(operation));
            extra.insert("family_named_at".into(), json!(format!("{}:{}", ctx.rel_path, basis.line)));
            let mut kind = "call".to_string();
            if uses.is_empty() {
                kind = basis.evidence_kind.clone();
                let rule = str_field(basis, "not_a_use_rule").map(str::to_string).unwrap_or_else(|| kind.clone());
                extra.insert("not_a_use_rule".into(), json!(rule));
                // The call runs; its family is not proven. libsodium's Ed25519 is not this: `_sodium_signatures`.
                if !(sodium && hit(&o.sodium_call, &code)) {
                    extra.insert("family_named_by".into(), json!(kind));
                    extra.insert("not_a_use_rule".into(), json!(crate::rows060::FAMILY_NOT_PROVEN));
                }
            }
            let mut sets: Vec<String> = vec![];
            for &i in &rows {
                for s in crate::post::parameter_sets_in(&family, &findings[i].excerpt) {
                    if !sets.contains(&s) {
                        sets.push(s);
                    }
                }
            }
            if sets.len() == 1 {
                extra.insert("parameter_set".into(), json!(sets.pop().unwrap()));
            }
            added.push(Finding {
                path: ctx.rel_path.to_string(),
                line: line_no,
                algorithm: family.clone(),
                description: format!("{family} {operation} call"),
                excerpt: take_chars(py_strip(line), 200),
                evidence_kind: kind,
                in_test_code: ctx.in_test_code,
                extra,
            });
            break;
        }
    }
    if added.is_empty() {
        return findings;
    }
    findings.extend(added);
    findings.sort_by_key(|f| f.line);
    findings
}

// -- closure zatv-a: sizes through a name, and a JCA generator initialised later ----------------

pub(crate) const EC_FIELD_SIZES: &[i64] = &[160, 163, 192, 193, 224, 233, 239, 256, 283, 384, 409, 521, 571];

fn modulus_size(n: i64) -> bool {
    crate::sizes::is_size(n)
}

/// `_changed_later`: the name is changed after it is set, or its address goes to a call that
/// may write it (OSSL_PARAM_construct_* only reads it).
pub(crate) fn changed_later(name: &str, text: &str) -> bool {
    let n = escape(name);
    if hit(&dyn_rx(&format!(r"(?<![\w.]){n}\s*(?:[-+*/%&|^]|<<|>>)=|(?:\+\+|--)\s*{n}\b|(?<![\w.]){n}\s*(?:\+\+|--)")), text) {
        return true;
    }
    let call = dyn_rx(r"(\w+)\s*\([^()]*$");
    for m in dyn_rx(&format!(r"&\s*{n}\b")).find_iter(text).filter_map(Result::ok) {
        // text[max(0, start - 200):start], in characters as Python counts them
        let before = &text[..m.start()];
        let from = before.char_indices().rev().nth(199).map(|(i, _)| i).unwrap_or(0);
        let window = &before[from..];
        match call.captures(window) {
            Ok(Some(c)) if c[1].starts_with("OSSL_PARAM_construct_") => {}
            _ => return true,
        }
    }
    false
}

/// `size_constants`: the names this file gives one key size, assigned exactly once.
pub fn size_constants(lines: &[String]) -> Vec<(String, i64)> {
    static SIZE_CONSTANT: OnceLock<Regex> = OnceLock::new();
    let re = rx(&SIZE_CONSTANT, r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+\(?\s*(\d{3,5})\s*\)?\s*(?://.*|/\*.*)?$|(?:^|[\s(;{])(?:(?:static|final|const|constexpr|private|public|protected|internal|unsigned|signed|long|short|int|Int|Long|size_t|uint32_t|uint16_t|word32|var|val|let|auto)\s+)+([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*\(?\s*(\d{3,5})\s*\)?\s*;?\s*(?://.*)?$", "");
    let mut found: Vec<(String, Vec<i64>)> = vec![];
    for line in lines {
        if !(line.contains('=') || line.contains("define")) {
            continue;
        }
        let line = crate::sizes::fold_sizes(line, false);
        let Ok(Some(m)) = re.captures(&line) else { continue };
        let (name, value) = match m.get(1) {
            Some(g) => (g.as_str().to_string(), m[2].to_string()),
            None => (m[3].to_string(), m[4].to_string()),
        };
        let v: i64 = value.parse().unwrap();
        match found.iter_mut().find(|(k, _)| *k == name) {
            Some((_, vs)) => vs.push(v),
            None => found.push((name, vec![v])),
        }
    }
    let text = lines.join("\n");
    let mut out = vec![];
    for (name, values) in found {
        if values.len() != 1 || !(modulus_size(values[0]) || EC_FIELD_SIZES.contains(&values[0])) {
            continue;
        }
        let n = escape(&name);
        let count = |p: String| dyn_rx(&p).find_iter(&text).filter(|m| m.is_ok()).count();
        let assigned = count(format!(r"(?<![\w.]){n}\s*=(?!=)"));
        let declared = count(format!(r"\b(?:int|Int|long|Long|size_t|unsigned|short|uint32_t|word32)\s+{n}\b|\b{n}\s*:\s*(?:Int|Long)\b"));
        let defined = count(format!(r"#\s*define\s+{n}\b"));
        if assigned + defined == 1 && declared <= 1 && !changed_later(&name, &text) {
            out.push((name, values[0]));
        }
    }
    out
}

/// `resolve_size_names`: each constant, where it is an argument, replaced by its number.
fn resolve_size_names(line: &str, constants: &[(String, i64)]) -> String {
    if constants.is_empty() {
        return line.to_string();
    }
    let alt: Vec<String> = constants.iter().map(|(k, _)| escape(k)).collect();
    let re = dyn_rx(&format!(r"(?<![\w.&])({})\b(?!\s*[(=.])", alt.join("|")));
    re.replace_all(line, |c: &fancy_regex::Captures<'_, str>| constants.iter().find(|(k, _)| k == &c[1]).unwrap().1.to_string()).into_owned()
}

/// `_size_through_a_name`: the size argument written as a name the file gives one number.
pub fn size_through_a_name(findings: &mut [Finding], lines: &[String]) {
    let mut constants: Option<Vec<(String, i64)>> = None;
    for f in findings.iter_mut() {
        if !matches!(f.algorithm.as_str(), "RSA" | "DSA" | "DH") || !no_size(f) || f.evidence_kind == "comment" || f.evidence_kind == "ban" || f.line == 0 || f.line > lines.len() {
            continue;
        }
        let c = constants.get_or_insert_with(|| size_constants(lines));
        if let Some(size) = crate::sizes::key_size_on_line(&resolve_size_names(&lines[f.line - 1], c), &f.algorithm) {
            f.extra.insert("key_size".into(), json!(size));
        }
    }
}

/// `_jca_initialised_later`: the size a JCA generator is initialised with on a later line.
pub fn jca_initialised_later(findings: &mut [Finding], lines: &[String]) {
    static GEN: OnceLock<Regex> = OnceLock::new();
    let generator = rx(&GEN, r"\b([A-Za-z_]\w*)\s*(?::\s*[\w.]+\s*)?=\s*(?:new\s+)?(?:java\.security\.)?(KeyPairGenerator|AlgorithmParameterGenerator)\.getInstance\s*\(", "");
    let mut constants: Option<Vec<(String, i64)>> = None;
    for f in findings.iter_mut() {
        if !matches!(f.algorithm.as_str(), "RSA" | "DSA" | "DH" | "EC") || !no_size(f) || f.evidence_kind == "comment" || f.evidence_kind == "ban" || f.line == 0 || f.line > lines.len() {
            continue;
        }
        let at = f.line - 1;
        let here = generator.captures(lines[at].as_str()).ok().flatten();
        let (m, start) = match here {
            Some(m) => (m, at),
            None => {
                if at == 0 || lines[at - 1].trim_end().ends_with(';') {
                    continue;
                }
                match generator.captures(lines[at - 1].as_str()).ok().flatten() {
                    Some(m) => (m, at - 1),
                    None => continue,
                }
            }
        };
        let name = m[1].to_string();
        let verb = if &m[2] == "KeyPairGenerator" { "initialize" } else { "init" };
        let end = m.get(0).unwrap().end();
        let n = escape(&name);
        let call = dyn_rx(&format!(r"(?<![\w.]){n}\.{verb}\s*\(\s*(\w+)\s*[,)]"));
        let again = dyn_rx(&format!(r"(?<![\w.]){n}\s*=(?!=)"));
        let mut calls: Vec<String> = vec![];
        for i in start..(start + 40).min(lines.len()) {
            let text = if i == start { &lines[i][end..] } else { lines[i].as_str() };
            if i > start && hit(&again, text) {
                break;
            }
            let text = &*crate::sizes::fold_sizes(text, false);
            calls.extend(call.captures_iter(text).filter_map(Result::ok).map(|c| c[1].to_string()));
        }
        if calls.len() != 1 {
            continue;
        }
        let value = if is_decimal(&calls[0]) {
            calls[0].clone()
        } else {
            let c = constants.get_or_insert_with(|| size_constants(lines));
            c.iter().find(|(k, _)| *k == calls[0]).map(|(_, v)| v.to_string()).unwrap_or_default()
        };
        if !is_decimal(&value) || value.len() >= 10 {
            continue;
        }
        let size: i64 = value.parse().unwrap();
        let ok = if f.algorithm == "EC" { EC_FIELD_SIZES.contains(&size) } else { modulus_size(size) };
        if ok {
            f.extra.insert("key_size".into(), json!(size));
        }
    }
}

// -- row 703: `_go_ecdh_point_validation` ------------------------------------------------------

pub const GO_ECDH_VALIDATION: &str = "EC public key validated with Go crypto/ecdh (NewPublicKey; the file generates no key and calls no ECDH)";

/// A Go file that imports crypto/ecdh only to validate a point: its EC and ECDH rows on the
/// ecdh lines are one EC row per line, said so.
pub fn go_ecdh_point_validation(findings: Vec<Finding>, lines: &[String], rel_path: &str) -> Vec<Finding> {
    static LINE: OnceLock<Regex> = OnceLock::new();
    static EXCHANGE: OnceLock<Regex> = OnceLock::new();
    if !rel_path.ends_with(".go") || !lines.iter().any(|l| l.contains("ecdh.")) {
        return findings;
    }
    let text = lines.join("\n");
    let exchange = rx(&EXCHANGE, r"\.(?:GenerateKey|NewPrivateKey|ECDH)\s*\(|\becdh\.PrivateKey\b", "");
    if !text.contains("\"crypto/ecdh\"") || hit(exchange, &text) {
        return findings;
    }
    let line_re = rx(&LINE, r#"\becdh\.(?:P256|P384|P521|X25519)\s*\(\s*\)|\becdh\.Curve\b|\.NewPublicKey\s*\(|"crypto/ecdh""#, "");
    let marked: std::collections::HashSet<usize> = lines.iter().enumerate().filter(|(_, l)| hit(line_re, l)).map(|(i, _)| i + 1).collect();
    let mut kept: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(findings.len());
    for mut f in findings {
        if marked.contains(&f.line) && (f.algorithm == "EC" || f.algorithm == "ECDH") && !matches!(f.evidence_kind.as_str(), "comment" | "ban" | "identifier") {
            if !kept.insert(f.line) {
                continue;
            }
            f.algorithm = "EC".into();
            f.description = GO_ECDH_VALIDATION.into();
        }
        out.push(f);
    }
    out
}

// -- `scan_openssl3_names` ---------------------------------------------------------------------

/// Families named as a string argument to an OpenSSL 3 fetch or keygen call (position, family).
pub fn scan_openssl3_names(line: &str) -> Vec<(&'static str, usize)> {
    static FETCH: OnceLock<Regex> = OnceLock::new();
    if !line.contains("EVP_") {
        return vec![];
    }
    let re = rx(&FETCH, r#"\bEVP_(?:PKEY_Q_keygen|PKEY_CTX_new_from_name|PKEY_is_a|PKEY_CTX_is_a|SIGNATURE_fetch|KEYMGMT_fetch|KEM_fetch|KEYEXCH_fetch|MD_fetch|CIPHER_fetch|ASYM_CIPHER_fetch)\s*\([^)\n]*?["']([A-Za-z0-9][A-Za-z0-9._\-]*)["']"#, "");
    let mut out = vec![];
    for c in re.captures_iter(line).filter_map(Result::ok) {
        let family = match c[1].to_uppercase().as_str() {
            "RSA" | "RSA-PSS" | "RSASSA-PSS" => "RSA",
            "EC" => "EC",
            "ECDSA" => "ECDSA",
            "ECDH" => "ECDH",
            "SM2" => "SM2",
            "ED25519" => "Ed25519",
            "ED448" => "Ed448",
            "X25519" => "X25519",
            "X448" => "X448",
            "DSA" => "DSA",
            "DH" | "DHX" => "DH",
            "ML-KEM" | "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" => "ML-KEM",
            "ML-DSA" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => "ML-DSA",
            "SLH-DSA" => "SLH-DSA",
            "LMS" => "HSS/LMS",
            "XMSS" => "XMSS",
            "SHA1" | "SHA-1" => "SHA1",
            "MD5" => "MD5",
            "DES-EDE3-CBC" | "DES-EDE3" => "3DES",
            "DES-CBC" => "DES",
            "RC4" => "RC4",
            _ => continue,
        };
        out.push((family, c.get(0).unwrap().start()));
    }
    out
}

// -- row 555: `scan._mark_standalone_pqc` ------------------------------------------------------

/// `scan._standalone_on_line`: why ML-KEM stands alone on this line (no classical half), or None.
pub fn standalone_on_line(path: &str, excerpt: &str) -> Option<String> {
    static GO: OnceLock<Regex> = OnceLock::new();
    static PURE: OnceLock<Regex> = OnceLock::new();
    static VALUE: OnceLock<Regex> = OnceLock::new();
    static SPLIT: OnceLock<regex::Regex> = OnceLock::new();
    if crate::detect::excerpt_is_comment(path, excerpt) {
        return None;
    }
    if path.ends_with(".go") {
        let go = rx(&GO, r"\bmlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(?:768|1024)\b|\btls\.MLKEM(?:512|768|1024)\b", "");
        let m = go.find(excerpt).ok().flatten()?;
        return Some(format!(
            "{} uses ML-KEM as a KEM of its own on this line, with no classical half; a classical KEM combined with it by hand elsewhere in the code is not read",
            m.as_str()
        ));
    }
    let (_, end, setting) = crate::assets::group_setting(excerpt)?;
    // _GROUP_VALUE.match(excerpt, setting.end())
    let value = rx(&VALUE, r#"^[\s=:("']*([^\s;"')]+)"#, "");
    let raw = value.captures(&excerpt[end..]).ok().flatten().map(|c| c[1].to_string()).unwrap_or_default();
    let split = SPLIT.get_or_init(|| regex::Regex::new(r"[:,/]").unwrap());
    let names: Vec<String> = split.split(&raw).filter(|n| !n.is_empty() && !n.starts_with(['-', '!'])).map(|n| n.trim_start_matches('*').to_string()).collect();
    let pure_re = rx(&PURE, r"mlkem(?:512|768|1024)", "i");
    let pure: Vec<&String> = names
        .iter()
        .filter(|n| {
            let s = n.replace(['-', '_'], "");
            pure_re.find(&s).ok().flatten().is_some_and(|m| m.start() == 0 && m.end() == s.len())
        })
        .collect();
    let first = pure.first()?;
    let where_ = setting.replace('=', " ").split_whitespace().collect::<Vec<_>>().join(" ");
    Some(format!("{first} is offered in {where_} as a group of its own: ML-KEM with no classical half, so this key exchange rests on ML-KEM alone"))
}

// -- row 185: `scan._read_order` --------------------------------------------------------------

const TLS_ORDER_NOTE: &str = "position in the configured group list; whether this side's order decides the group is set by the TLS library and its server-preference option, which is not read";

/// `scan._ssh_side`.
fn ssh_side(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.starts_with("sshd_config") {
        Some("server")
    } else if name.starts_with("ssh_config") || path.ends_with(".ssh/config") {
        Some("client")
    } else {
        None
    }
}

fn ssh_order_note(side: Option<&str>) -> &'static str {
    match side {
        Some("server") => "server's list (sshd_config): under RFC 4253 Sec. 7.1 the client's order chooses among the algorithms both sides support, so this order does not by itself decide what a connection uses",
        Some("client") => "client's list (ssh_config): under RFC 4253 Sec. 7.1 the first algorithm on this list that the server also supports is chosen",
        _ => "whose list this is is not known from the file name; under RFC 4253 Sec. 7.1 the client's order chooses",
    }
}

/// `scan._order_on_line`: where the first ML-KEM entry stands in an SSH KexAlgorithms or TLS
/// group list on this line.
pub fn order_on_line(path: &str, excerpt: &str) -> Option<Value> {
    static SSH: OnceLock<Regex> = OnceLock::new();
    static VALUE: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    static SPLIT: OnceLock<regex::Regex> = OnceLock::new();
    if crate::detect::excerpt_is_comment(path, excerpt) {
        return None;
    }
    let ssh = rx(&SSH, r#"\bKexAlgorithms\b\s*(?:=\s*|\s+)([^\s"']+)"#, "i");
    if let Ok(Some(c)) = ssh.captures(excerpt) {
        let value = c.get(1).unwrap().as_str();
        let prefix = value.chars().next().filter(|ch| "+-^".contains(*ch));
        let names: Vec<&str> = value.trim_start_matches(['+', '-', '^']).split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
        let at = names.iter().position(|n| n.to_lowercase().contains("mlkem"));
        let at = match at {
            Some(a) if prefix != Some('-') => a,
            _ => return None,
        };
        let note = ssh_order_note(ssh_side(path));
        return Some(match prefix {
            Some('+') => json!({"setting": "KexAlgorithms", "position": null, "of": null, "first": null, "preferred": null,
                "note": format!("appended after the default list, which this line does not name: the position is not established; {note}")}),
            Some('^') => json!({"setting": "KexAlgorithms", "position": at + 1, "of": names.len(), "first": names[0], "preferred": at == 0,
                "note": format!("placed at the head of the default list; {note}")}),
            _ => json!({"setting": "KexAlgorithms", "position": at + 1, "of": names.len(), "first": names[0], "preferred": at == 0, "note": note}),
        });
    }
    let (_, end, setting) = crate::assets::group_setting(excerpt)?;
    let value = rx(&VALUE, r#"^[\s=:("']*([^\s;"')]+)"#, "");
    let raw = value.captures(&excerpt[end..]).ok().flatten().map(|c| c[1].to_string()).unwrap_or_default();
    let split = SPLIT.get_or_init(|| regex::Regex::new(r"[:,/]").unwrap());
    let token = rx(&TOKEN, r"^[A-Za-z][A-Za-z0-9_-]*$", "");
    let names: Vec<String> = split
        .split(&raw)
        .filter(|n| !n.is_empty() && !n.starts_with(['-', '!']))
        .map(|n| n.trim_start_matches('*').to_string())
        .filter(|n| token.is_match(n).unwrap_or(false))
        .collect();
    let at = names.iter().position(|n| n.to_lowercase().contains("mlkem"))?;
    let where_ = setting.replace('=', " ").split_whitespace().collect::<Vec<_>>().join(" ");
    Some(json!({"setting": where_, "position": at + 1, "of": names.len(), "first": names[0], "preferred": at == 0, "note": TLS_ORDER_NOTE}))
}

// -- row 522: `assets.scan_ike_proposals` (strongSwan classical proposals) ------------------------

fn classical_ike_group(w: &str) -> Option<&'static str> {
    Some(match w {
        "ecp192" | "ecp224" | "ecp256" | "ecp384" | "ecp521" | "ecp224bp" | "ecp256bp" | "ecp384bp" | "ecp512bp" => "ECDH",
        "modp768" | "modp1024" | "modp1536" | "modp2048" | "modp3072" | "modp4096" | "modp6144" | "modp8192" | "modp1024s160"
        | "modp2048s224" | "modp2048s256" => "DH",
        "x25519" | "curve25519" => "X25519",
        "x448" | "curve448" => "X448",
        _ => return None,
    })
}

/// `assets.scan_ike_proposals`: classical key exchanges a strongSwan proposal line can negotiate
/// with no post-quantum one.
pub fn scan_ike_proposals(line: &str) -> Vec<Map<String, Value>> {
    static SETTING: OnceLock<Regex> = OnceLock::new();
    static ADDITIONAL: OnceLock<Regex> = OnceLock::new();
    let setting = rx(&SETTING, r"^\s*(?:[\w.-]+\s*\{\s*)*((?:esp_|ah_)?proposals|ike|esp|ah)\s*=\s*([^#\n}]+)", "i");
    let Ok(Some(c)) = setting.captures(line) else { return vec![] };
    let additional_re = rx(&ADDITIONAL, r"^ke([1-7])_(\w+)$", "i");
    let mut out = vec![];
    let mut seen: Vec<String> = vec![];
    for proposal in c.get(2).unwrap().as_str().split(',') {
        let proposal = py_strip(proposal).trim_end_matches('!');
        let words: Vec<String> = proposal.split('-').map(str::to_lowercase).collect();
        let groups: Vec<&String> = words.iter().filter(|w| classical_ike_group(w).is_some()).collect();
        let mut additional: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for w in &words {
            if let Ok(Some(m)) = additional_re.captures(w.as_str()) {
                additional.entry(m[1].to_string()).or_default().push(m[2].to_lowercase());
            }
        }
        if groups.is_empty()
            || !additional.values().all(|ms| ms.iter().any(|x| x == "none") || ms.iter().any(|x| classical_ike_group(x).is_some()))
        {
            continue;
        }
        let why = if additional.is_empty() {
            "it names no additional key exchange".to_string()
        } else {
            let named: Vec<String> = additional
                .iter()
                .flat_map(|(n, ms)| ms.iter().filter(|x| *x == "none" || classical_ike_group(x).is_some()).map(move |x| format!("ke{n}_{x}")))
                .collect();
            format!("each additional key exchange it names can be none or classical ({})", named.join(", "))
        };
        for group in groups {
            if seen.contains(group) {
                continue;
            }
            seen.push(group.clone());
            let mut m = Map::new();
            m.insert("group".into(), json!(group));
            m.insert("family".into(), json!(classical_ike_group(group).unwrap()));
            m.insert("setting".into(), json!(&c[1]));
            m.insert("proposal".into(), json!(proposal));
            m.insert("offered".into(), json!("alone"));
            m.insert("basis".into(), json!("configured_ike"));
            m.insert("description".into(), json!(format!("{group} is offered here as a key exchange of its own, without a post-quantum one: the proposal {proposal} can be negotiated classical, since {why}. Which proposal an SA uses is chosen with the peer and is not stated by this line.")));
            out.push(m);
        }
    }
    out
}

// -- IaC: `scan_iac_file`'s rules, `_merge`, `_beside_in_block` (rows 201, 209, 211) -----------

fn indent_of(s: &str) -> usize {
    s.chars().count() - s.trim_start().chars().count()
}

/// `_in_block`: the first line of the same block, at the same indent, that the pattern matches
/// (below, then above).
fn in_block<'a>(lines: &'a [String], index: usize, pattern: &Regex) -> Option<fancy_regex::Captures<'a, str>> {
    let indent = indent_of(&lines[index]);
    for step in [1isize, -1] {
        let mut j = index as isize + step;
        while j >= 0 && (j as usize) < lines.len() {
            let text = lines[j as usize].as_str();
            let t = text.trim();
            if !t.is_empty() {
                let here = indent_of(text);
                if here < indent || t == "}" || t == "{" || (text.trim_start().starts_with('[') && text.trim_end().ends_with(']')) {
                    break;
                }
                if here == indent {
                    if let Ok(Some(m)) = pattern.captures(text) {
                        if m.get(0).unwrap().start() == 0 {
                            return Some(m);
                        }
                    }
                }
            }
            j += step;
        }
    }
    None
}

fn iac_key_size(lines: &[String], index: usize) -> Option<i64> {
    static SIZE: OnceLock<Regex> = OnceLock::new();
    let re = rx(&SIZE, r#"^\s*["']?(?:key_?size|key_?length|keySize|keyLength|rsa_bits|key_bits|bits|size)["']?\s*[:=]\s*["']?(\d{3,5})["']?\s*,?\s*(?:#.*)?$"#, "i");
    in_block(lines, index, re).and_then(|m| m.get(1).unwrap().as_str().parse().ok())
}

fn iac_key_use(lines: &[String], index: usize) -> Option<String> {
    static USE: OnceLock<Regex> = OnceLock::new();
    static CA: OnceLock<Regex> = OnceLock::new();
    let re = rx(&USE, r#"^\s*["']?(key_usage|key_opts|key_ops)["']?\s*[:=]\s*(.+?)\s*,?\s*(?:#.*)?$"#, "i");
    if let Some(m) = in_block(lines, index, re) {
        return Some(format!("{} {}", m.get(1).unwrap().as_str(), m.get(2).unwrap().as_str()));
    }
    let ca = rx(&CA, r#"^\s*resource\s+"(vault_pki_secret_backend_(?:root_cert|intermediate_cert_request|root_sign_intermediate))""#, "");
    let indent = indent_of(&lines[index]);
    for j in (0..index).rev() {
        let text = &lines[j];
        if !text.trim().is_empty() && indent_of(text) < indent {
            return ca.captures(text.as_str()).ok().flatten().filter(|m| m.get(0).unwrap().start() == 0).map(|m| format!("{}: a CA key, which signs certificates", m.get(1).unwrap().as_str()));
        }
    }
    None
}

/// `IAC_ALGORITHM_PATTERNS` over the file (`scan_iac_file`'s algorithm rows): path, line,
/// algorithm, description, excerpt and the size, as qrp-mcp builds them (no evidence_kind).
pub fn iac_algorithm_rows(rel_path: &str, lines: &[String], in_test: bool) -> Vec<Finding> {
    static RSA: OnceLock<Regex> = OnceLock::new();
    static ECDSA: OnceLock<Regex> = OnceLock::new();
    let rules: [(&str, &str, &Regex); 2] = [
        ("RSA", "RSA key algorithm declared in IaC", rx(&RSA, r#"algorithm\s*[:=]\s*"?RSA"?|customer_master_key_spec\s*=\s*"RSA_\d+"|key_algorithm\s*[:=]\s*"?RSA"?"#, "i")),
        ("ECDSA", "ECDSA key algorithm declared in IaC", rx(&ECDSA, r#"algorithm\s*[:=]\s*"?ECDSA"?|customer_master_key_spec\s*=\s*"ECC_\w+""#, "i")),
    ];
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        for (algorithm, description, re) in &rules {
            if !hit(re, line) {
                continue;
            }
            let mut m = Map::new();
            m.insert("path".into(), json!(rel_path));
            m.insert("line".into(), json!(i + 1));
            m.insert("algorithm".into(), json!(algorithm));
            m.insert("description".into(), json!(description));
            m.insert("excerpt".into(), json!(take_chars(py_strip(line), 200)));
            let size = (if *algorithm == "RSA" { crate::sizes::key_size_on_line(line, algorithm) } else { None }).or_else(|| iac_key_size(lines, i));
            if let Some(size) = size {
                m.insert("key_size".into(), json!(size));
            }
            out.push(crate::scan::finding(m, in_test));
        }
    }
    out
}

/// `_merge`: append the rows not already reported for the same file, line and algorithm.
pub fn merge(into: &mut Vec<Finding>, extra: Vec<Finding>) {
    let mut seen: std::collections::HashSet<(String, usize, String)> = into.iter().map(|f| (f.path.clone(), f.line, f.algorithm.clone())).collect();
    for f in extra {
        if seen.insert((f.path.clone(), f.line, f.algorithm.clone())) {
            into.push(f);
        }
    }
}

/// `_beside_in_block`: the size and the use set beside the algorithm in an IaC block.
pub fn beside_in_block(items: &mut [Finding], lines: &[String]) {
    for item in items.iter_mut() {
        if item.line == 0 || item.line > lines.len() {
            continue;
        }
        let index = item.line - 1;
        let has_size = item.extra.get("key_size").is_some_and(|v| !(v.is_null() || v == &json!(0) || v == &json!("") || v == &json!(false)));
        if matches!(item.algorithm.as_str(), "RSA" | "DSA" | "DH" | "EC" | "ECDSA") && !has_size {
            if let Some(size) = iac_key_size(lines, index) {
                if item.algorithm == "EC" || item.algorithm == "ECDSA" {
                    if matches!(size, 256 | 384 | 521) {
                        item.extra.insert("key_size".into(), json!(size));
                        item.extra.entry("curve").or_insert(json!(format!("P-{size}")));
                    }
                } else {
                    item.extra.insert("key_size".into(), json!(size));
                }
            }
        }
        if (item.algorithm == "RSA" || item.algorithm == "EC") && !item.extra.contains_key("key_use_in_block") {
            if let Some(u) = iac_key_use(lines, index) {
                item.extra.insert("key_use_in_block".into(), json!(u));
            }
        }
    }
}

// -- `_drop_signatures_covered_by_a_call` -------------------------------------------------------

fn family_group(a: &str) -> &str {
    match a {
        "ECDSA" | "ECDH" => "EC",
        "3DES" => "DES",
        "EdDSA" | "Ed448" => "Ed25519",
        other => other,
    }
}

/// A Go signature is not a second row when a call of the same family group follows within two
/// lines (`_SIGNATURE_REACH`).
pub fn drop_signatures_covered_by_a_call(findings: Vec<Finding>, signature_lines: &std::collections::HashSet<usize>) -> Vec<Finding> {
    if signature_lines.is_empty() {
        return findings;
    }
    let calls: Vec<(usize, String)> = findings.iter().filter(|f| f.evidence_kind == "call").map(|f| (f.line, family_group(&f.algorithm).to_string())).collect();
    findings
        .into_iter()
        .filter(|f| {
            !(signature_lines.contains(&f.line)
                && f.evidence_kind == "reference"
                && calls.iter().any(|(line, group)| *line > f.line && line - f.line <= 2 && group == family_group(&f.algorithm)))
        })
        .collect()
}

// -- row 495: `_wrapped_key` -------------------------------------------------------------------

/// An RSA row inside an OAEP encrypt of a plain name says what it wraps.
pub fn wrapped_key(findings: &mut [Finding], lines: &[String]) {
    static OAEP: OnceLock<Regex> = OnceLock::new();
    let oaep = rx(&OAEP, r"\.encrypt\(\s*([A-Za-z_]\w*)\s*,[^;]{0,300}?\bOAEP\b", "");
    let sources: [(&str, i64, &str); 4] = [
        (r"\bgenerate_key\(\s*(?:bit_length\s*=\s*)?(\d+)\s*\)", 1, "generate_key(bit_length=N) (pyca AESGCM, AESCCM, AESOCB3, AESSIV, ChaCha20Poly1305)"),
        (r"\bos\.urandom\(\s*(\d+)\s*\)", 8, "os.urandom(n), n bytes"),
        (r"\btoken_bytes\(\s*(\d+)\s*\)", 8, "secrets.token_bytes(n), n bytes"),
        (r"\bget_random_bytes\(\s*(\d+)\s*\)", 8, "get_random_bytes(n), n bytes"),
    ];
    for f in findings.iter_mut() {
        if f.algorithm != "RSA" || f.evidence_kind == "comment" || f.evidence_kind == "ban" || f.line == 0 || f.line > lines.len() {
            continue;
        }
        let first = f.line.saturating_sub(4);
        let window = lines[first..(f.line + 3).min(lines.len())].join("\n");
        let row_at: usize = lines[first..f.line - 1].iter().map(|l| l.len() + 1).sum();
        let row_end = row_at + lines[f.line - 1].len();
        let found = oaep.captures_iter(window.as_str()).filter_map(Result::ok).find(|m| {
            let w = m.get(0).unwrap();
            w.start() <= row_end && w.end() >= row_at && window[w.start()..w.end()].matches('\n').count() <= 3
        });
        let Some(m) = found else { continue };
        let name = m.get(1).unwrap().as_str().to_string();
        let assign = dyn_rx(&format!(r"^\s*{}\s*(?::[^=]*)?=(?!=)\s*(.*)$", escape(&name)));
        let assigned: Vec<(usize, String)> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| assign.captures(l.as_str()).ok().flatten().map(|a| (i + 1, a.get(1).unwrap().as_str().to_string())))
            .collect();
        let mut wraps = Map::new();
        wraps.insert("what".into(), json!("not read"));
        wraps.insert("name".into(), json!(name));
        let mut basis = format!(
            "the value passed to an RSA-OAEP encrypt on this line; what it is is not read (assigned {})",
            if assigned.is_empty() { "nowhere in the file".to_string() } else { format!("{} times in the file", assigned.len()) }
        );
        if assigned.len() == 1 {
            let (line_no, value) = &assigned[0];
            let mut matched = false;
            for (pattern, unit, said) in sources {
                if let Ok(Some(g)) = dyn_rx(pattern).captures(value.as_str()) {
                    let n: i64 = g.get(1).unwrap().as_str().parse().unwrap_or(0);
                    wraps.insert("what".into(), json!("symmetric key"));
                    wraps.insert("key_size".into(), json!(n * unit));
                    wraps.insert("assigned_at".into(), json!(line_no));
                    basis = format!("the value passed to an RSA-OAEP encrypt on this line, assigned once in the file, at line {line_no}, by {said}");
                    matched = true;
                    break;
                }
            }
            if !matched {
                basis = format!("the value passed to an RSA-OAEP encrypt on this line, assigned once in the file, at line {line_no}, by a call not read as a key generator");
            }
        }
        wraps.insert("basis".into(), json!(basis));
        f.extra.insert("wraps".into(), Value::Object(wraps));
    }
}

// -- `_mark_non_security_use`, `_drop_ecdh_named_only_by_the_setting` (row 172(a), 492) --------

/// A hash given `usedforsecurity=False` on its line is not a security use.
pub fn mark_non_security_use(findings: &mut [Finding], lines: &[String]) {
    static NOT_FOR_SECURITY: OnceLock<Regex> = OnceLock::new();
    let re = rx(&NOT_FOR_SECURITY, r"\busedforsecurity\s*=\s*False\b", "");
    for f in findings.iter_mut() {
        if ["MD2", "MD4", "MD5", "SHA1", "SHA224", "SHA3-224"].contains(&f.algorithm.as_str())
            && f.evidence_kind != "ban"
            && f.evidence_kind != "comment"
            && f.line >= 1
            && f.line <= lines.len()
            && hit(re, &lines[f.line - 1])
        {
            f.extra.insert("role".into(), json!("non_security_use"));
        }
    }
}

/// On a group setting whose values name no classical EC group of the ECDH family, the ECDH
/// row the directive's name made goes.
pub fn drop_ecdh_named_only_by_the_setting(findings: Vec<Finding>) -> Vec<Finding> {
    static CLASSICAL: OnceLock<Regex> = OnceLock::new();
    static PQ: OnceLock<Regex> = OnceLock::new();
    static ECDH: OnceLock<Regex> = OnceLock::new();
    static LIST: OnceLock<Regex> = OnceLock::new();
    let classical = rx(&CLASSICAL, r"x25519|x448|secp|sect|p-?256|p-?384|p-?521|prime\d|brainpool|curvep|curvesm2", "i");
    let pq = rx(&PQ, r"mlkem|ml-kem|kyber|frodo|hqc|bike|mceliece", "i");
    let ecdh = rx(&ECDH, r"secp|sect|p-?256|p-?384|p-?521|prime\d|brainpool|curvep", "i");
    let list = rx(&LIST, r#"^\s*["']?[?*]?[A-Za-z]"#, "");
    let named_only = |f: &Finding| -> bool {
        if f.algorithm != "ECDH" || f.excerpt.chars().count() >= 200 {
            return false;
        }
        let Some((_, end, _)) = crate::assets::group_setting(&f.excerpt) else { return false };
        let values = &f.excerpt[end..];
        if hit(pq, values) && !hit(classical, values) {
            return true;
        }
        hit(list, values) && hit(classical, values) && !hit(ecdh, values)
    };
    findings.into_iter().filter(|f| !named_only(f)).collect()
}

// -- row 464: `assets.scan_openssl_cnf_keys` ----------------------------------------------------

/// (source rows, protocol assets) an openssl.cnf sets: `default_bits` in [req], `default_md`,
/// `MinProtocol` / `MaxProtocol`.
pub fn scan_openssl_cnf_keys(rel_path: &str, lines: &[String]) -> (Vec<Map<String, Value>>, Vec<Map<String, Value>>) {
    static SECTION: OnceLock<Regex> = OnceLock::new();
    static SETTING: OnceLock<Regex> = OnceLock::new();
    static PROTOCOL: OnceLock<Regex> = OnceLock::new();
    let section = rx(&SECTION, r"^\s*\[\s*([^\]\s]+)\s*\]", "");
    let setting = rx(&SETTING, r##"^\s*([A-Za-z0-9_.]+)\s*=\s*"?([^"#]*?)"?\s*(?:#.*)?$"##, "");
    let protocol = rx(&PROTOCOL, r"^(?:D?TLSv1(?:\.([0-3]))?|SSLv3)$", "");
    let digest = |v: &str| match v.to_lowercase().as_str() {
        "sha1" => Some("SHA1"),
        "md5" => Some("MD5"),
        "md4" => Some("MD4"),
        "md2" => Some("MD2"),
        "sha224" => Some("SHA224"),
        _ => None,
    };
    let mut rows = vec![];
    let mut protocols = vec![];
    let mut current = String::new();
    for (i, text) in lines.iter().enumerate() {
        let number = i + 1;
        if let Ok(Some(h)) = section.captures(text.as_str()) {
            current = h.get(1).unwrap().as_str().to_lowercase();
            continue;
        }
        let Ok(Some(s)) = setting.captures(text.as_str()) else { continue };
        let name = s.get(1).unwrap().as_str();
        let value = py_strip(s.get(2).unwrap().as_str());
        let excerpt = take_chars(py_strip(text), 200);
        let base = |m: &mut Map<String, Value>| {
            m.insert("path".into(), json!(rel_path));
            m.insert("line".into(), json!(number));
            m.insert("excerpt".into(), json!(excerpt));
            m.insert("evidence_kind".into(), json!("declaration"));
        };
        if name == "default_bits" && current == "req" && is_decimal(value) && value.len() < 10 {
            let mut m = Map::new();
            base(&mut m);
            m.insert("algorithm".into(), json!("RSA"));
            m.insert("key_size".into(), json!(value.parse::<i64>().unwrap()));
            m.insert("description".into(), json!("RSA key size `openssl req` uses when none is given (req(1) default_bits)"));
            rows.push(m);
        } else if name == "default_md" && digest(value).is_some() {
            let mut m = Map::new();
            base(&mut m);
            m.insert("algorithm".into(), json!(digest(value).unwrap()));
            m.insert("description".into(), json!(format!("{value} as the signing digest of `openssl {}` (default_md, req(1) and ca(1))", if current == "req" { "req" } else { "ca" })));
            rows.push(m);
        } else if (name == "MinProtocol" || name == "MaxProtocol") && hit(protocol, value) {
            let g = protocol.captures(value).ok().flatten().unwrap();
            let version = if value == "SSLv3" {
                "SSLv3".to_string()
            } else {
                format!("{}v1.{}", if value.starts_with('D') { "DTLS" } else { "TLS" }, g.get(1).map(|x| x.as_str()).unwrap_or("0"))
            };
            let bound = if name == "MinProtocol" { "lowest" } else { "highest" };
            let mut m = Map::new();
            m.insert("path".into(), json!(rel_path));
            m.insert("line".into(), json!(number));
            m.insert("excerpt".into(), json!(excerpt));
            m.insert("protocol".into(), json!("tls"));
            m.insert("version".into(), json!(version));
            m.insert("banned".into(), json!(false));
            m.insert("basis".into(), json!("configured_protocol"));
            m.insert("deprecated".into(), json!(["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"].contains(&version.as_str())));
            m.insert("description".into(), json!(format!("{version} is the {bound} version allowed here ({name}, SSL_CONF_cmd(3)). Which algorithms it negotiates is not stated by the version.")));
            protocols.push(m);
        }
    }
    (rows, protocols)
}
