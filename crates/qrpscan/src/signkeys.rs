//! The key each signing step names, joined to what the scan read (qrp-mcp 0.57.0):
//! `detectors._generated_type` / `_generated_keys` (rows 605, 675, 677, 725),
//! `_link_signing_keys` with `_generated_lookup` and `_key_location` (rows 482, 500, 604),
//! `_link_recipient_key` and `_recipient_file` (row 479).

use crate::tlsnames::t2c;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

/// A pattern of the 2c export by its qrp-mcp name.
pub fn rx(name: &str) -> &'static Regex {
    static C: OnceLock<HashMap<String, Regex>> = OnceLock::new();
    let all = C.get_or_init(|| {
        t2c()["rx"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), crate::pyre::compile(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).unwrap()))
            .collect()
    });
    &all[name]
}

/// Whether a pattern of the 2c export can match `s` at all: its lookaround-free form
/// (pyre::relaxed) in the `regex` crate, asked before the backtracking search.
pub fn possible(name: &str, s: &str) -> bool {
    static C: OnceLock<HashMap<String, Option<regex::Regex>>> = OnceLock::new();
    let all = C.get_or_init(|| {
        t2c()["rx"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), crate::pyre::relaxed(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap())))
            .collect()
    });
    all.get(name).and_then(|r| r.as_ref()).is_none_or(|r| r.is_match(s))
}

fn table(name: &str) -> &'static Value {
    &t2c()["tables"][name]
}

fn text(name: &str) -> &'static str {
    t2c()["texts"][name].as_str().unwrap()
}

/// (start, end) captures of the first `re.search` match.
pub fn search<'a>(re: &Regex, s: &'a str) -> Option<fancy_regex::Captures<'a, str>> {
    re.captures(s).ok().flatten()
}

/// `re.match`: a search that must start at 0. Every pattern used with it here starts with `^`
/// or is tried on a whole value, so a match found elsewhere is no match.
pub fn at_start<'a>(re: &Regex, s: &'a str) -> Option<fancy_regex::Captures<'a, str>> {
    search(re, s).filter(|c| c.get(0).unwrap().start() == 0)
}

fn g<'a>(c: &fancy_regex::Captures<'a, str>, i: usize) -> Option<&'a str> {
    c.get(i).map(|m| m.as_str())
}

fn strip_quotes(s: &str) -> &str {
    s.trim_matches(|c| c == '"' || c == '\'')
}

/// `posixpath.normpath`
pub fn normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let initial = if path.starts_with("//") && !path.starts_with("///") {
        2
    } else if path.starts_with('/') {
        1
    } else {
        0
    };
    let mut parts: Vec<&str> = vec![];
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (initial == 0 && parts.is_empty()) || parts.last() == Some(&"..") {
            parts.push(comp);
        } else if !parts.is_empty() {
            parts.pop();
        }
    }
    let joined = parts.join("/");
    let out = format!("{}{}", "/".repeat(initial), joined);
    if out.is_empty() { ".".into() } else { out }
}

/// `posixpath.dirname`
pub fn dirname(path: &str) -> String {
    match path.rfind('/') {
        None => String::new(),
        Some(i) => {
            let head = &path[..i + 1];
            let trimmed = head.trim_end_matches('/');
            if trimmed.is_empty() { head.to_string() } else { trimmed.to_string() }
        }
    }
}

/// `posixpath.join(a, b)`
pub fn join(a: &str, b: &str) -> String {
    if b.starts_with('/') || a.is_empty() {
        b.to_string()
    } else if a.ends_with('/') {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    }
}

/// `_gpg_algo`: (family, size, curve).
pub(crate) fn gpg_algo(word: &str) -> Option<(String, Option<i64>, Option<String>)> {
    let low = word.to_lowercase();
    if let Some(c) = at_start(rx("_GPG_ALGO"), &low) {
        let family = match g(&c, 1).unwrap() {
            "rsa" => "RSA",
            "dsa" => "DSA",
            _ => "ElGamal",
        };
        return Some((family.into(), g(&c, 2).and_then(|s| s.parse().ok()), None));
    }
    table("gpg_curves").get(&low).map(|v| (v[0].as_str().unwrap().to_string(), v[1].as_i64(), v[2].as_str().map(str::to_string)))
}

/// `_GPG_CURVES[name]`: (family, size, curve).
pub(crate) fn gpg_curve(name: &str) -> Option<(String, Option<i64>, Option<String>)> {
    table("gpg_curves").get(name).map(|v| (v[0].as_str().unwrap().to_string(), v[1].as_i64(), v[2].as_str().map(str::to_string)))
}

/// `s.isdecimal() and len(s) < 10`, for the ASCII digits (`isdecimal` is false for `²`, which
/// `char::is_numeric` takes; a non-ASCII decimal digit, which int() would read, is not taken).
fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.chars().count() < 10 && s.chars().all(|c| c.is_ascii_digit())
}

/// `_keytool_generation`: (family, size, curve, keystore, alias).
pub(crate) fn keytool_generation(line: &str) -> Option<(String, Option<i64>, Option<String>, String, String)> {
    let m = search(rx("_KEYTOOL_GEN"), line)?;
    let alg = g(&m, 1).unwrap().to_lowercase();
    let entry = table("keytool_algs").get(&alg)?;
    let family = entry[0].as_str().unwrap().to_string();
    let mut size = entry[1].as_i64();
    let mut given: HashMap<String, String> = HashMap::new();
    for c in rx("_KEYTOOL_OPTION").captures_iter(line).filter_map(Result::ok) {
        given.insert(g(&c, 1).unwrap().into(), g(&c, 2).unwrap().into());
    }
    let keysize = given.get("keysize").cloned().unwrap_or_default();
    let mut curve = None;
    if family == "EC" {
        if let Some(named) = table("keytool_curves").get(given.get("groupname").cloned().unwrap_or_default().to_lowercase()) {
            curve = named[0].as_str().map(str::to_string);
            size = named[1].as_i64();
        } else if is_digits(&keysize) {
            let s: i64 = keysize.parse().unwrap_or(0);
            size = Some(s);
            curve = match s {
                256 => Some("P-256".into()),
                384 => Some("P-384".into()),
                521 => Some("P-521".into()),
                _ => None,
            };
        } else {
            curve = Some("P-384".into());
        }
    } else if is_digits(&keysize) && size.is_some_and(|s| s != 0) {
        size = keysize.parse().ok();
    }
    Some((family, size, curve, given.get("keystore").cloned().unwrap_or_default(), given.get("alias").cloned().unwrap_or_else(|| "mykey".into())))
}

/// `_cosign_generation`: the key file a `cosign generate-key-pair` writes.
pub(crate) fn cosign_generation(line: &str) -> Option<String> {
    static KMS: OnceLock<Regex> = OnceLock::new();
    static PREFIX: OnceLock<Regex> = OnceLock::new();
    let m = search(rx("_COSIGN_GEN"), line)?;
    let rest = g(&m, 1).unwrap_or("");
    if KMS.get_or_init(|| Regex::new(r"--kms\b|(?<![\w+.-])[a-z][a-z0-9+.-]*://").unwrap()).is_match(rest).unwrap_or(false) {
        return None;
    }
    let prefix = search(PREFIX.get_or_init(|| Regex::new(r#"--output-key-prefix(?:\s+|=)["']?([^\s"']+)"#).unwrap()), rest);
    Some(format!("{}.key", prefix.as_ref().and_then(|c| g(c, 1)).unwrap_or("cosign")))
}

fn first_group(pattern: &str, s: &str) -> Option<String> {
    search(&Regex::new(pattern).unwrap(), s).and_then(|c| g(&c, 1).map(str::to_string))
}

/// `_generated_type`: (path as written, what is generated, tool).
pub fn generated_type(line: &str) -> Option<(String, String, String)> {
    if let Some((family, size, curve, keystore, alias)) = keytool_generation(line) {
        if !keystore.is_empty() {
            let what = match (&curve, size) {
                (Some(c), _) if family == "EC" => format!("EC {c}"),
                (_, Some(s)) if s != 0 && ["RSA", "DSA", "DH"].contains(&family.as_str()) => format!("{family}-{s}"),
                _ => family.clone(),
            };
            return Some((format!("{keystore}#{alias}"), what, "keytool -genkeypair".into()));
        }
    }
    if let Some(c) = cosign_generation(line) {
        return Some((c, "ECDSA P-256".into(), "cosign generate-key-pair".into()));
    }
    if let Some(m) = search(rx("_GPG_QUICK_UID"), line) {
        if let Some((family, size, curve)) = gpg_algo(g(&m, 2).unwrap()) {
            let what = match (size, curve) {
                (Some(s), _) if s != 0 => format!("{family}-{s}"),
                (_, Some(c)) if !c.is_empty() => format!("EC {c}"),
                _ => family,
            };
            return Some((format!("{}{}", text("GPG_UID"), strip_quotes(g(&m, 1).unwrap())), what, "gpg --quick-generate-key".into()));
        }
    }
    if let Some(m) = search(rx("_GEN_IMGTOOL"), line) {
        if let Some(t) = table("imgtool_types").get(g(&m, 2).unwrap().to_lowercase()) {
            return Some((g(&m, 1).unwrap().into(), t.as_str().unwrap().into(), "imgtool keygen".into()));
        }
    }
    if let Some(m) = search(rx("_GEN_GENPKEY"), line) {
        let alg = g(&m, 1).unwrap().to_uppercase();
        let bits = first_group(r"rsa_keygen_bits:(\d+)", line);
        let curve = first_group(r"ec_paramgen_curve:([\w-]+)", line);
        let what = match (alg.as_str(), bits, curve) {
            ("RSA", Some(b), _) => format!("RSA-{b}"),
            ("EC", _, Some(c)) => format!("EC {c}"),
            ("ED25519", ..) => "Ed25519".into(),
            ("ED448", ..) => "Ed448".into(),
            ("X25519", ..) => "X25519".into(),
            ("X448", ..) => "X448".into(),
            _ => alg.clone(),
        };
        return Some((g(&m, 2).unwrap().into(), what, "openssl genpkey".into()));
    }
    if let Some(m) = search(rx("_GEN_GENRSA"), line) {
        let bits = first_group(r"\s(\d{3,5})\s*$", line.split('#').next().unwrap());
        return Some((g(&m, 1).unwrap().into(), bits.map(|b| format!("RSA-{b}")).unwrap_or_else(|| "RSA".into()), "openssl genrsa".into()));
    }
    if let Some(m) = search(rx("_GEN_ECPARAM"), line) {
        // Row 912: the NIST name beside OpenSSL's (`EC prime256v1 (P-256)`).
        let curve = g(&m, 1).unwrap();
        let nist = match curve.to_lowercase().as_str() {
            "prime256v1" | "secp256r1" => Some("P-256"),
            "secp384r1" => Some("P-384"),
            "secp521r1" => Some("P-521"),
            _ => None,
        };
        let what = match nist {
            Some(n) => format!("EC {curve} ({n})"),
            None => format!("EC {curve}"),
        };
        return Some((g(&m, 2).unwrap().into(), what, "openssl ecparam -genkey".into()));
    }
    if let Some(m) = search(rx("_GEN_REQ_NEWKEY"), line) {
        let kind = g(&m, 1).unwrap().to_lowercase();
        let what = if let Some(bits) = kind.strip_prefix("rsa:") {
            format!("RSA-{bits}")
        } else if kind == "ed25519" {
            "Ed25519".into()
        } else {
            "Ed448".into()
        };
        return Some((g(&m, 2).unwrap().into(), what, "openssl req -newkey".into()));
    }
    if let Some(m) = search(rx("_GEN_SSH"), line) {
        if let Some(t) = table("ssh_types").get(g(&m, 1).unwrap().to_lowercase()) {
            let what = t.as_str().unwrap();
            let bits = first_group(r"\s-b\s+(\d{3,5})\b", line);
            let what = match bits {
                Some(b) if what == "RSA" => format!("{what}-{b}"),
                _ => what.to_string(),
            };
            return Some((g(&m, 2).unwrap().into(), what, "ssh-keygen -t".into()));
        }
    }
    None
}

/// `_generated_keys`: normalised path -> what was generated there, and where.
/// Row 912 (`_NAMED_VARIABLE`): a whole named variable, not `$1` or `$@`.
fn named_variable(s: &str) -> bool {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| crate::pyre::compile(r"^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\}|\$\([A-Za-z_]\w*\))$", "").unwrap()).is_match(s).unwrap_or(false)
}

fn variable_key(path: &str, written: &str) -> String {
    format!("{path}\0{written}")
}

/// Row 912 (`_TOOL_FAMILY`): the tools that sign with one algorithm whatever the key.
fn tool_family(command_type: &str) -> Option<&'static str> {
    match command_type {
        "usign_sign" => Some("Ed25519, the only algorithm usign signs with"),
        "signify_sign" => Some("Ed25519, the only algorithm signify signs with"),
        "ucert_sign" => Some("Ed25519, through usign, the only algorithm it signs with"),
        _ => None,
    }
}

/// `_link_fwtool_signatures` (row 912): `fwtool -S FILE` appends the signature a usign or ucert
/// step of the same file wrote to FILE, at or before it; the step's key is that signature's.
pub fn link_fwtool_signatures(ci: &mut [Map<String, Value>]) {
    let mut made: HashMap<(String, String), Vec<(i64, String)>> = HashMap::new();
    for step in ci.iter() {
        let kind = step.get("command_type").and_then(Value::as_str).unwrap_or("");
        if let Some(w) = step.get("_signature_file").and_then(Value::as_str).filter(|w| !w.is_empty()) {
            if kind != "fwtool_sign" {
                let path = step["path"].as_str().unwrap_or("").to_string();
                let line = step["line"].as_i64().unwrap_or(0);
                let tool = kind.split('_').next().unwrap_or("");
                made.entry((path.clone(), w.to_string())).or_default().push((line, format!("Ed25519, the {tool} signature written at {path}:{line}")));
            }
        }
    }
    for step in ci.iter_mut() {
        let read = step.shift_remove("_signature_file");
        if step.get("command_type").and_then(Value::as_str) != Some("fwtool_sign") {
            continue;
        }
        let read = read.and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let path = step["path"].as_str().unwrap_or("").to_string();
        let line = step["line"].as_i64().unwrap_or(0);
        if let Some((_, said)) = made.get(&(path, read)).and_then(|v| v.iter().filter(|(l, _)| *l <= line).last()) {
            step.insert("key_algorithm".into(), json!(said));
            step.insert("key_algorithm_basis".into(), json!("signature_file"));
        }
    }
}

pub fn generated_keys(rows: &[(String, i64, String)]) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    let mut seen = std::collections::HashSet::new();
    for (path, line, excerpt) in rows {
        if excerpt.is_empty() || !seen.insert((path.clone(), *line)) {
            continue;
        }
        let Some((written, what, tool)) = generated_type(excerpt) else { continue };
        let written = strip_quotes(&written).to_string();
        let said = format!("{what}, generated at {path}:{line} by `{tool}`");
        if named_variable(&written) {
            // Row 912: a key written to a named variable is the key a step of the same file
            // names by the same variable.
            out.entry(variable_key(path, &written)).or_insert(said);
            continue;
        }
        if written.is_empty() || written.contains('$') || written.contains('{') {
            continue;
        }
        if written.starts_with(text("GPG_UID")) {
            out.entry(written).or_insert(said);
            continue;
        }
        let here = dirname(path);
        for c in [normpath(&written), normpath(&join(&here, &written))] {
            out.entry(c).or_insert_with(|| said.clone());
        }
    }
    out
}

/// `_recipient_file`: the key or certificate file an encrypting command encrypts to.
pub fn recipient_file(command_type: &str, segment: &str) -> Option<String> {
    let tokens: Vec<&str> = segment.split_whitespace().collect();
    for i in 0..tokens.len().saturating_sub(1) {
        let t = tokens[i];
        if (command_type == "openssl_pkeyutl_encrypt" && t == "-inkey")
            || (command_type == "openssl_smime_encrypt" && t == "-recip")
            || (command_type == "age_encrypt" && (t == "-R" || t == "--recipients-file"))
        {
            return Some(strip_quotes(tokens[i + 1]).to_string());
        }
    }
    if command_type == "openssl_smime_encrypt" {
        let files: Vec<&str> = tokens
            .iter()
            .enumerate()
            .filter(|(i, t)| !t.starts_with('-') && !(*i > 0 && at_start(rx("_OPTION_WITH_VALUE"), tokens[i - 1]).is_some()))
            .map(|(_, t)| strip_quotes(t))
            .filter(|t| search(rx("_KEY_FILE"), t).is_some())
            .collect();
        return files.last().map(|s| s.to_string());
    }
    None
}

/// `_link_recipient_key`
fn link_recipient_key(step: &mut Map<String, Value>, key_files: &BTreeMap<String, Vec<String>>) {
    let Some(written) = step.remove("_recipient").and_then(|v| v.as_str().map(str::to_string)) else { return };
    if written.is_empty() || written.contains('$') || written.contains('{') || written.contains('%') {
        return;
    }
    let here = dirname(step["path"].as_str().unwrap_or(""));
    let found = [normpath(&written), normpath(&join(&here, &written))].into_iter().find(|c| key_files.contains_key(c));
    if let Some(found) = found {
        let algs = &key_files[&found];
        step.insert("recipient_key".into(), json!({"path": found, "in_tree": true, "algorithms": algs}));
        step.insert("description".into(), json!(format!("public-key encryption to the key in {found} ({})", algs.join(", "))));
    } else {
        step.insert("recipient_key".into(), json!({"path": normpath(&written), "in_tree": false}));
    }
}

/// `_cert_signing_key`
fn cert_signing_key(excerpt: &str) -> Vec<String> {
    let is_ca = Regex::new(r"\bopenssl\s+ca(?=\s|$)").unwrap().is_match(excerpt).unwrap_or(false);
    let mut given: HashMap<String, String> = HashMap::new();
    let all: Vec<_> = rx("_CERT_KEY_OPTION").captures_iter(excerpt).filter_map(Result::ok).collect();
    for c in all.iter().rev() {
        given.insert(g(c, 1).unwrap().into(), g(c, 2).unwrap().into());
    }
    for option in table("cert_key_order").as_array().unwrap().iter().map(|v| v.as_str().unwrap()) {
        if let Some(v) = given.get(option) {
            if !(is_ca && ["key", "signkey", "CA"].contains(&option)) {
                return vec![v.clone()];
            }
        }
    }
    vec![]
}

/// `_generated_lookup`
fn generated_lookup(step: &Map<String, Value>) -> Option<String> {
    let excerpt = step.get("excerpt").and_then(Value::as_str).unwrap_or("");
    let ct = step.get("command_type").and_then(Value::as_str).unwrap_or("");
    if ct == "gpg_sign" {
        return search(rx("_GPG_SIGNER_UID"), excerpt).map(|c| format!("{}{}", text("GPG_UID"), strip_quotes(g(&c, 1).unwrap())));
    }
    if ct != "jarsigner" {
        return None;
    }
    let store = search(rx("_JARSIGNER_KEYSTORE"), excerpt);
    // excerpt[excerpt.find("jarsigner"):], -1 when absent (the last character).
    let from = match excerpt.find("jarsigner") {
        Some(i) => &excerpt[i..],
        None => excerpt.char_indices().last().map(|(i, _)| &excerpt[i..]).unwrap_or(""),
    };
    let segment = from.split(['|', ';', '&']).next().unwrap_or("");
    let tokens: Vec<&str> = segment.split_whitespace().skip(1).collect();
    let valued: Vec<&str> = table("jarsigner_valued").as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    let positional: Vec<&str> =
        tokens.iter().enumerate().filter(|(i, t)| !t.starts_with('-') && !(*i > 0 && valued.contains(&tokens[i - 1]))).map(|(_, t)| *t).collect();
    let store = store?;
    if positional.len() < 2 {
        return None;
    }
    Some(format!("{}#{}", normpath(g(&store, 1).unwrap()), strip_quotes(positional.last().unwrap())))
}

/// `_key_location`
fn key_location(step: &Map<String, Value>, uri: &str) -> String {
    let ct = step.get("command_type").and_then(Value::as_str).unwrap_or("");
    if ct == "tpm2_sign" {
        return "tpm".into();
    }
    if ct == "pkcs11_tool_sign" {
        return "pkcs11_token".into();
    }
    let scheme = if uri.is_empty() { String::new() } else { uri.split(':').next().unwrap().to_lowercase() };
    if scheme == "pkcs11" {
        return "pkcs11_token".into();
    }
    if table("kms_schemes").as_array().unwrap().iter().any(|s| s == scheme.as_str()) {
        return "kms".into();
    }
    let excerpt = step.get("excerpt").and_then(Value::as_str).unwrap_or("");
    let engine = search(rx("_KEY_ENGINE"), excerpt);
    if search(rx("_JAVA_PKCS11"), excerpt).is_some() {
        return "pkcs11_token".into();
    }
    if let Some(e) = engine {
        return if g(&e, 1).unwrap().to_lowercase() == "pkcs11" { "pkcs11_token".into() } else { "tpm".into() };
    }
    if let Some(p) = step.get("signing_key").and_then(|k| k.get("path")).and_then(Value::as_str) {
        if !p.is_empty() && uri.is_empty() && at_start(rx("_WHOLE_VARIABLE"), p).is_none() {
            return "file".into();
        }
    }
    text("KEY_LOCATION_UNKNOWN").into()
}

/// `_link_signing_keys`
pub fn link_signing_keys(ci: &mut [Map<String, Value>], key_files: &BTreeMap<String, Vec<String>>, generated: &HashMap<String, String>) {
    for step in ci.iter_mut() {
        let excerpt = step.get("excerpt").and_then(Value::as_str).unwrap_or("").to_string();
        let ct = step.get("command_type").and_then(Value::as_str).unwrap_or("").to_string();
        if step.get("operation").and_then(Value::as_str) == Some("public_key_encryption") {
            link_recipient_key(step, key_files);
            if ct == "gpg_encrypt" {
                if let Some(uid) = search(rx("_GPG_RECIPIENT_UID"), &excerpt) {
                    let who = strip_quotes(g(&uid, 1).unwrap());
                    if let Some(said) = generated.get(&format!("{}{}", text("GPG_UID"), who)) {
                        step.insert("description".into(), json!(format!("public-key encryption to {who}: {said}")));
                    }
                }
            }
            continue;
        }
        let values: Vec<String> = if ct == "ssh_keygen_sign" {
            rx("_SSH_SIGN_KEY").captures_iter(excerpt.as_str()).filter_map(Result::ok).map(|c| g(&c, 1).unwrap().to_string()).collect()
        } else if ct == "openssl_cert_sign" {
            cert_signing_key(&excerpt)
        } else if ct == "apk_sign" {
            // Row 912: apk's `--sign KEY` / `--sign-key KEY`, read in scan_ci_file.
            step.shift_remove("_key_written").and_then(|v| v.as_str().map(str::to_string)).filter(|v| !v.is_empty()).into_iter().collect()
        } else if tool_family(&ct).is_some() {
            vec![]
        } else {
            rx("_SIGNING_KEY_ARG")
                .captures_iter(excerpt.as_str())
                .filter_map(Result::ok)
                .map(|c| g(&c, 1).or(g(&c, 2)).unwrap_or("").to_string())
                .collect()
        };
        let mut written = values.iter().find(|v| !v.starts_with('-')).map(|v| strip_quotes(v).to_string()).unwrap_or_default();
        let mut found: Option<String> = None;
        let uri = at_start(rx("_KEY_URI"), &written).is_some();
        if uri {
            let before_query = written.split('?').next().unwrap().to_string();
            written = rx("_PIN_ATTRIBUTE").replace_all(&before_query, "").into_owned();
            step.insert("signing_key".into(), json!({"path": written, "in_tree": false}));
        } else if !written.is_empty() && (written.contains('$') || written.contains('{') || written.contains('%')) {
            if at_start(rx("_WHOLE_VARIABLE"), &written).is_some() {
                step.insert("signing_key".into(), json!({"path": written, "in_tree": false}));
            }
        } else if !written.is_empty() {
            let here = dirname(step["path"].as_str().unwrap_or(""));
            found = [normpath(&written), normpath(&join(&here, &written))].into_iter().find(|c| key_files.contains_key(c));
            if let Some(f) = &found {
                step.insert("signing_key".into(), json!({"path": f, "in_tree": true, "algorithms": key_files[f]}));
            } else {
                step.insert("signing_key".into(), json!({"path": normpath(&written), "in_tree": false}));
            }
        }
        if found.is_none() {
            let named = search(rx("_SIGNING_ALGO_ARG"), &excerpt);
            let mut key_algorithm = match &named {
                Some(n) => format!(
                    "{}-{}, named on the line ({},{}{})",
                    g(n, 2).unwrap().to_uppercase(),
                    g(n, 3).unwrap(),
                    g(n, 1).unwrap(),
                    g(n, 2).unwrap(),
                    g(n, 3).unwrap()
                ),
                None => text("KEY_NOT_READ").into(),
            };
            let scheme = if ct == "tpm2_sign" { search(rx("_TPM2_SCHEME"), &excerpt) } else { None };
            let mechanism = if ct == "pkcs11_tool_sign" { search(rx("_P11_MECHANISM"), &excerpt) } else { None };
            let family: Option<String> = if let Some(s) = &scheme {
                table("tpm2_family").get(g(s, 1).unwrap().to_lowercase()).and_then(Value::as_str).map(str::to_string)
            } else if let Some(m) = &mechanism {
                let up = g(m, 1).unwrap().to_uppercase();
                [("ECDSA", "ECDSA"), ("EDDSA", "EdDSA"), ("RSA", "RSA")].iter().find(|(w, _)| up.contains(w)).map(|(_, f)| f.to_string())
            } else {
                None
            };
            if let Some(f) = &family {
                let said = g(scheme.as_ref().or(mechanism.as_ref()).unwrap(), 1).unwrap();
                key_algorithm = format!("{f}, named on the line ({said})");
            }
            let mut path = step.get("signing_key").and_then(|k| k.get("path")).and_then(Value::as_str).map(str::to_string);
            if let Some(p) = generated_lookup(step) {
                path = Some(p);
            }
            let mut basis: Option<&str> = None;
            let step_path = step["path"].as_str().unwrap_or("").to_string();
            if let Some(said) = path.as_ref().filter(|p| !p.is_empty() && !generated.is_empty() && named.is_none() && family.is_none() && !uri).and_then(|p| generated.get(p)) {
                key_algorithm = said.clone();
                basis = Some("generated_in");
            } else if let Some(said) = path.as_ref().filter(|p| !generated.is_empty() && !p.is_empty() && named_variable(p)).and_then(|p| generated.get(&variable_key(&step_path, p))) {
                // Row 912: a key generated into the same named variable in the same file.
                key_algorithm = said.clone();
                basis = Some("generated_in");
            }
            if let Some(f) = tool_family(&ct) {
                // Row 912: the tool signs with one algorithm only.
                key_algorithm = f.to_string();
                basis = Some("the_tool");
            }
            step.insert("key_algorithm".into(), json!(key_algorithm));
            if let Some(b) = basis {
                step.insert("key_algorithm_basis".into(), json!(b));
            }
        }
        let loc = key_location(step, if uri { &written } else { "" });
        step.insert("key_location".into(), json!(loc));
    }
}

#[cfg(test)]
mod tests_912 {
    use super::*;

    #[test]
    fn ecparam_says_the_nist_name_and_a_make_variable_is_keyed_by_file() {
        let (written, what, _) = generated_type("openssl ecparam -name prime256v1 -genkey -out $(BUILD_KEY_APK_SEC)").unwrap();
        assert_eq!(what, "EC prime256v1 (P-256)");
        let keys = generated_keys(&[("package/Makefile".into(), 78, format!("openssl ecparam -name prime256v1 -genkey -out {written}"))]);
        assert!(keys.contains_key(&variable_key("package/Makefile", "$(BUILD_KEY_APK_SEC)")));
    }

    #[test]
    fn fwtool_takes_the_nearest_earlier_signature() {
        let rows = crate::ci::scan_ci_file("image-commands.mk", &["\tusign -S -m $@ -s key -x $@.sig ; fwtool -S $@.sig $@".to_string()]);
        let mut rows = rows;
        link_signing_keys(&mut rows, &BTreeMap::new(), &HashMap::new());
        link_fwtool_signatures(&mut rows);
        let fw = rows.iter().find(|r| r["command_type"] == "fwtool_sign").unwrap();
        assert_eq!(fw["key_algorithm_basis"], "signature_file");
        assert!(!fw.contains_key("_signature_file"));
        let us = rows.iter().find(|r| r["command_type"] == "usign_sign").unwrap();
        assert_eq!(us["key_algorithm_basis"], "the_tool");
    }
}
