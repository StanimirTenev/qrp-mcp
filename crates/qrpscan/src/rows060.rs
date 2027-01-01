//! qrp-mcp 0.60.0's new passes, each named by its ZA-OPRAVYANE row.
//!
//! The file-level passes run in `detectors.scan_source_file`'s order, after `_name_not_a_use_rules`
//! (qrpscan has no `_contract_function_names` or `_sodium_signatures`; they sit between the two in
//! qrp-mcp and touch none of these rows): 982 `_nist_sign_api`, 987 `_kyber_names_in_ml_kem_code`,
//! 983 `_capi_provider_type_alone`, 980 `_des_names_shared_with_3des`, 985/778
//! `_detection_rule_file`, 781 `_own_package_name`, 782 the `.d.ts` declarations, 984
//! `_sage_elliptic_curve` and `_own_ec_names`. The scan-level ones are 776(1)
//! `_row_key_size_status`, 780 `_build_output` and 772 `_tls13_off` (scan.py).

use crate::detect::Finding;
use crate::pyre;
use crate::pyre::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const FILE_NAME_IN_A_STRING: &str = "file_name_in_a_string";
pub const DETECTION_RULE: &str = "detection_rule";
pub const OWN_PACKAGE_NAME: &str = "own_package_name";
/// `crypto_kem_keypair(pk, sk)` under `/* Kyber */`: the line is a call and not the comment that names its family.
pub const FAMILY_NOT_PROVEN: &str = "call_of_unproven_family";

fn rx(cell: &'static OnceLock<Regex>, pattern: &str, flags: &str) -> &'static Regex {
    cell.get_or_init(|| pyre::compile(pattern, flags).unwrap())
}

fn hit(re: &Regex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

/// `re.sub(pattern, " ", text)`.
fn blank(re: &Regex, text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for m in re.find_iter(text).filter_map(Result::ok) {
        out.push_str(&text[at..m.start()]);
        out.push(' ');
        at = m.end();
    }
    out.push_str(&text[at..]);
    out
}

fn line_of<'a>(f: &Finding, lines: &'a [String]) -> Option<&'a str> {
    (f.line >= 1 && f.line <= lines.len()).then(|| lines[f.line - 1].as_str())
}

fn set_rule(f: &mut Finding, rule: &str) {
    f.extra.insert("not_a_use_rule".into(), json!(rule));
}

/// The file-level passes, in qrp-mcp's order.
pub fn file_passes(findings: Vec<Finding>, lines: &[String], rel_path: &str, ext: &str) -> Vec<Finding> {
    let findings = nist_sign_api(findings, lines);
    let mut findings = findings;
    kyber_names_in_ml_kem_code(&mut findings, lines, rel_path);
    let findings = capi_provider_type_alone(findings, lines);
    let mut findings = des_names_shared_with_3des(findings, lines);
    detection_rule_file(&mut findings, lines, ext);
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    own_package_name(&mut findings, lines, name);
    if [".d.ts", ".d.mts", ".d.cts"].iter().any(|s| name.ends_with(s)) {
        // Row 782: a declaration file holds no code that runs.
        for f in findings.iter_mut().filter(|f| f.evidence_kind == "call") {
            f.evidence_kind = "declaration".into();
        }
    }
    let findings = sage_elliptic_curve(findings, lines, ext);
    own_ec_names(findings)
}

// -- 982 ---------------------------------------------------------------------------------------

const BARE_SODIUM_SIGN: &str = r"crypto_sign_(?:detached|verify_detached|seed_keypair|init|update|final_create|final_verify|state|statebytes)\b";

/// `_nist_sign_api`: a file that defines, declares or `#define`s a bare libsodium signing name
/// implements a signature API; there those names are not Ed25519.
fn nist_sign_api(findings: Vec<Finding>, lines: &[String]) -> Vec<Finding> {
    static BARE: OnceLock<Regex> = OnceLock::new();
    static DEFINES: OnceLock<Regex> = OnceLock::new();
    if !findings.iter().any(|f| f.algorithm == "Ed25519") {
        return findings;
    }
    let defines = rx(&DEFINES, &format!(
        r"^\s*(?:#\s*define\s+{n}|(?:(?:static|extern|inline|const|unsigned|signed|struct)\s+)*(?!(?:return|else|case|goto|sizeof)\b)[A-Za-z_]\w*(?:[ \t]*\*+[ \t]*|[ \t]+|[ \t]*\*?[ \t]*\n){n}\s*\()",
        n = BARE_SODIUM_SIGN
    ), "m");
    if !hit(defines, &lines.join("\n")) {
        return findings;
    }
    let bare = rx(&BARE, &format!(r"(?<![\w.]){BARE_SODIUM_SIGN}"), "");
    let rule = crate::detect::rule_regex(|_, desc| desc == "Ed25519 usage").into_iter().next().expect("the Ed25519 rule");
    findings
        .into_iter()
        .filter(|f| f.algorithm != "Ed25519" || line_of(f, lines).is_none_or(|l| hit(rule, &blank(bare, l))))
        .collect()
}

// -- 987 ---------------------------------------------------------------------------------------

const KYBER_BY_NAME_ONLY: &str = "Kyber named without an identifier (round-3 Kyber, or an old name for ML-KEM)";
const KYBER_NAME_IN_ML_KEM: &str = "ML-KEM under its round-3 name Kyber (ML-KEM code, by its directory or namespace)";

/// `_kyber_names_in_ml_kem_code`: a bare Kyber name in ML-KEM code is ML-KEM under its old name.
fn kyber_names_in_ml_kem_code(findings: &mut [Finding], lines: &[String], rel_path: &str) {
    static DIR: OnceLock<Regex> = OnceLock::new();
    static NS: OnceLock<Regex> = OnceLock::new();
    let bare = |f: &Finding| f.algorithm == "Kyber" && f.description == KYBER_BY_NAME_ONLY;
    if !findings.iter().any(bare) {
        return;
    }
    if !(hit(rx(&DIR, r"(?:^|/)ml[-_]?kem[^/]*/", "i"), rel_path) || hit(rx(&NS, r"\bPQCLEAN_MLKEM\d", ""), &lines.join("\n"))) {
        return;
    }
    for f in findings.iter_mut().filter(|f| bare(f)) {
        f.algorithm = "ML-KEM".into();
        f.description = KYBER_NAME_IN_ML_KEM.into();
    }
}

// -- 983 ---------------------------------------------------------------------------------------

/// `_capi_provider_type_alone`: a CryptoAPI provider type in a file with no key operation.
fn capi_provider_type_alone(findings: Vec<Finding>, lines: &[String]) -> Vec<Finding> {
    static TYPE: OnceLock<Regex> = OnceLock::new();
    static OP: OnceLock<Regex> = OnceLock::new();
    let ty = rx(&TYPE, r"carried by the identifier PROV_(?:RSA_FULL|RSA_AES|RSA_SIG|RSA_SCHANNEL|DSS|DSS_DH|DH_SCHANNEL|EC_ECDSA_SIG|EC_ECNRA_SIG|EC_ECDSA_FULL|EC_ECNRA_FULL)$", "");
    if !findings.iter().any(|f| hit(ty, &f.description)) {
        return findings;
    }
    let op = rx(&OP, r"\bCrypt(?:GenKey|ImportKey|ExportKey|GetUserKey|SignHash[AW]?|VerifySignature[AW]?|Encrypt|Decrypt)\b", "");
    if hit(op, &lines.join("\n")) {
        return findings;
    }
    findings.into_iter().filter(|f| !hit(ty, &f.description)).collect()
}

// -- 980 ---------------------------------------------------------------------------------------

/// `_des_names_shared_with_3des`: crypto/des's (and RustCrypto des's) shared names are not single
/// DES in a file that builds triple DES only.
fn des_names_shared_with_3des(findings: Vec<Finding>, lines: &[String]) -> Vec<Finding> {
    static SHARED: OnceLock<Regex> = OnceLock::new();
    static TRIPLE: OnceLock<Regex> = OnceLock::new();
    static SINGLE: OnceLock<Regex> = OnceLock::new();
    if !findings.iter().any(|f| f.algorithm == "DES") {
        return findings;
    }
    let text = lines.join("\n");
    if !hit(rx(&TRIPLE, r"\bdes\.NewTripleDESCipher\b|\bTdes(?:Ede|Eee)[23]\b", ""), &text)
        || hit(rx(&SINGLE, r"\bdes\.NewCipher\b|\bdes::Des\b|(?<![\w:])Des::new", ""), &text)
    {
        return findings;
    }
    let shared = rx(&SHARED, r"\bdes\.(?:BlockSize|KeySizeError)\b|\bdes::WeakKeyError\b|crypto/des\b|(?<![\w:])WeakKeyError\b", "");
    let rules = crate::detect::rule_regex(|alg, _| alg == "DES");
    findings
        .into_iter()
        .filter(|f| {
            let Some(l) = line_of(f, lines) else { return true };
            !(f.algorithm == "DES" && f.evidence_kind != "identifier" && hit(shared, l) && !rules.iter().any(|r| hit(r, &blank(shared, l))))
        })
        .collect()
}

// -- 985, 778 ----------------------------------------------------------------------------------

/// `_detection_rule_file`: another scanner's detection rules name every algorithm they look for.
fn detection_rule_file(findings: &mut [Finding], lines: &[String], ext: &str) {
    static SHAPES: OnceLock<Vec<(&'static str, Vec<Vec<regex::Regex>>)>> = OnceLock::new();
    let shapes = SHAPES.get_or_init(|| {
        let c = |ps: &[&str]| ps.iter().map(|p| regex::Regex::new(&format!("(?m){p}")).unwrap()).collect::<Vec<_>>();
        let yaml = || {
            vec![
                c(&[r"^\s*(?:-\s+)?id\s*:", r"^\s*(?:-\s+)?pattern(?:s|-either|-inside|-not|-not-inside|-regex|-sources|-sinks)?\s*:"]),
                c(&[r"^match\s*:\s*$", r"^\s*-\s*(?:call|ref|import|new|api)\s*:"]),
                c(&[r"^detectors\s*:", r"^\s*(?:regex|keywords)\s*:"]),
            ]
        };
        vec![
            (".yaml", yaml()),
            (".toml", vec![c(&[r"^\[\[rules\]\]", r"^\s*regex\s*="]), c(&[r"^\[(?:rules\.)?allowlists?\]", r"^\s*stopwords\s*="])]),
            (".yml", yaml()),
        ]
    });
    let Some((_, shapes)) = shapes.iter().find(|(e, _)| *e == ext) else { return };
    let named = |f: &Finding| matches!(f.evidence_kind.as_str(), "comment" | "ban");
    if !findings.iter().any(|f| !named(f)) {
        return;
    }
    let text = lines.join("\n");
    if !shapes.iter().any(|shape| shape.iter().all(|p| p.is_match(&text))) {
        return;
    }
    for f in findings.iter_mut().filter(|f| !named(f)) {
        f.evidence_kind = "comment".into();
        set_rule(f, DETECTION_RULE);
    }
}

/// `_is_prose` (row 985): three words or more, two of them lower-case words, one a prose word.
fn is_prose(text: &str) -> bool {
    let words: Vec<&str> = text.split(crate::text::is_py_space).filter(|w| !w.is_empty()).collect();
    let lower: Vec<&str> = words
        .iter()
        .map(|w| w.trim_matches(|c| ".,;:()".contains(c)))
        .filter(|w| !w.is_empty() && w.chars().all(char::is_alphabetic) && w.chars().any(char::is_lowercase) && !w.chars().any(char::is_uppercase))
        .collect();
    words.len() >= 3 && lower.len() >= 2 && lower.iter().any(|w| crate::detect::PROSE_WORDS.contains(w))
}

const YAML_SCRIPT_KEYS: &[&str] = &["run", "script", "scripts", "command", "commands", "cmd", "args", "entrypoint", "before_script", "after_script", "shell", "exec", "steps", "inline", "code", "source", "template", "body"];

/// `_yaml_prose` (row 985): line index -> the byte span of its prose, for the YAML lines whose value
/// is prose (a block scalar's text, or a plain value that reads as a sentence), never under a key
/// that holds a script.
pub fn yaml_prose(lines: &[String]) -> std::collections::HashMap<usize, (usize, usize)> {
    static KEY: OnceLock<regex::Regex> = OnceLock::new();
    static OPENER: OnceLock<regex::Regex> = OnceLock::new();
    let key_re = KEY.get_or_init(|| regex::Regex::new(r"^(\s*)(?:-\s+)?([\w.-]+)\s*:(?:\s+|$)").unwrap());
    let opener = OPENER.get_or_init(|| regex::Regex::new(r"^[>|][-+]?\d*\s*(?:#.*)?$").unwrap());
    let mut out = std::collections::HashMap::new();
    let mut block_indent: Option<usize> = None;
    let mut block_is_text = false;
    for (index, line) in lines.iter().enumerate() {
        let stripped = crate::text::py_strip(line);
        let lead = line.len() - crate::text::py_lstrip(line).len();
        let indent = line[..lead].chars().count();
        if let Some(b) = block_indent {
            if stripped.is_empty() || indent > b {
                if block_is_text && !stripped.is_empty() && is_prose(stripped) {
                    out.insert(index, (lead, line.len()));
                }
                continue;
            }
            block_indent = None;
        }
        let Some(key) = key_re.captures(line) else { continue };
        let end = key.get(0).unwrap().end();
        let name = key.get(2).unwrap().as_str().to_lowercase();
        let value = &line[end..];
        let v = crate::text::py_strip(value);
        if opener.is_match(v) {
            block_indent = Some(key.get(1).unwrap().as_str().chars().count());
            block_is_text = !YAML_SCRIPT_KEYS.contains(&name.as_str());
        } else if !YAML_SCRIPT_KEYS.contains(&name.as_str())
            && !v.is_empty()
            && !"[{&*!|>".contains(v.chars().next().unwrap())
            && is_prose(value.split(" #").next().unwrap_or(""))
        {
            out.insert(index, (end, line.len()));
        }
    }
    out
}

// -- 978 ---------------------------------------------------------------------------------------

/// `_key_file_path_spans`: the string literals on this line that are only a key or certificate
/// file's path.
pub fn key_file_path_spans(code: &str) -> crate::detect::Spans {
    static PATH: OnceLock<regex::Regex> = OnceLock::new();
    let path = PATH.get_or_init(|| regex::Regex::new(r"(?i)^[\w.~/\\:+-]+\.(?:pem|crt|cer|der|key|p12|pfx|jks|pub|csr|p8|pk8)$").unwrap());
    crate::detect::string_literal_spans(code)
        .into_iter()
        .filter(|&(s, e)| e >= s + 2 && path.is_match(&code[s + 1..e - 1]))
        .collect()
}

// -- 781 ---------------------------------------------------------------------------------------

/// `_own_package_name`: a package's own manifest names the package itself.
fn own_package_name(findings: &mut [Finding], lines: &[String], name: &str) {
    static NAME: OnceLock<regex::Regex> = OnceLock::new();
    static SELF_LINK: OnceLock<regex::Regex> = OnceLock::new();
    static URL_KEYS: OnceLock<regex::Regex> = OnceLock::new();
    if !["package.json", "package-lock.json", "typedoc.json", "jsr.json", "bower.json"].contains(&name) || findings.is_empty() {
        return;
    }
    let name_re = NAME.get_or_init(|| regex::Regex::new(r#"^\s*"name"\s*:\s*"([^"]+)""#).unwrap());
    let Some(own) = lines.iter().take(40).find_map(|l| name_re.captures(l).map(|c| c[1].to_string())) else { return };
    let self_link = SELF_LINK.get_or_init(|| regex::Regex::new(r#"^\s*"([^"]+)"\s*:\s*"(?:\.|\./|file:\.?/?|link:\.?/?|workspace:\*?)"\s*,?\s*$"#).unwrap());
    let url_keys = URL_KEYS.get_or_init(|| regex::Regex::new(r#"^\s*"(?:url|homepage|bugs|repository)"\s*:"#).unwrap());
    for f in findings.iter_mut() {
        if matches!(f.evidence_kind.as_str(), "comment" | "ban") {
            continue;
        }
        let Some(line) = line_of(f, lines) else { continue };
        if !line.contains(own.as_str()) {
            continue;
        }
        let link = self_link.captures(line).is_some_and(|c| c[1] == *own);
        if name_re.is_match(line) || url_keys.is_match(line) || link {
            f.evidence_kind = "comment".into();
            set_rule(f, OWN_PACKAGE_NAME);
        }
    }
}

// -- 984 ---------------------------------------------------------------------------------------

/// `_sage_elliptic_curve`: SageMath's `EllipticCurve(...)` in Python is not the Java class.
fn sage_elliptic_curve(findings: Vec<Finding>, lines: &[String], ext: &str) -> Vec<Finding> {
    static ECKEY: OnceLock<Regex> = OnceLock::new();
    if ![".py", ".sage", ".pyx", ".ipynb"].contains(&ext) || lines.join("\n").contains("cryptography") {
        return findings;
    }
    let eckey = rx(&ECKEY, r"\bECKey(?:PairGenerator)?\b", "");
    findings
        .into_iter()
        .filter(|f| !(f.description == "EC named by a Java/Bouncy Castle class" && line_of(f, lines).is_some_and(|l| !hit(eckey, l))))
        .collect()
}

/// `_own_ec_names`: a lower-case `ec_` name is a project's own curve code; EC only beside other
/// EC evidence.
fn own_ec_names(findings: Vec<Finding>) -> Vec<Finding> {
    let own = |f: &Finding| f.algorithm == "EC" && f.description.starts_with("EC carried by the identifier ec_");
    if !findings.iter().any(own) {
        return findings;
    }
    if findings.iter().any(|f| {
        matches!(f.algorithm.as_str(), "EC" | "ECDSA" | "ECDH")
            && !f.description.starts_with("EC carried by the identifier ec_")
            && !matches!(f.evidence_kind.as_str(), "identifier" | "comment" | "ban")
    }) {
        return findings;
    }
    findings.into_iter().filter(|f| !own(f)).collect()
}

// -- 776(1) ------------------------------------------------------------------------------------

/// `_row_key_size_status`: each source-code row with a key size of a sized family says its own
/// status, and `weak_key` where it is below the minimum.
pub fn row_key_size_status(rows: &mut [Value]) {
    for row in rows.iter_mut() {
        let Some(m) = row.as_object_mut() else { continue };
        let Some(size) = m.get("key_size").and_then(Value::as_i64) else { continue };
        let Some(family) = m.get("algorithm").and_then(Value::as_str).map(str::to_string) else { continue };
        if let Some((status, _)) = crate::classifier::classical_status(&family, Some(size)) {
            let weak = matches!(status.as_str(), "disallowed" | "broken_in_public");
            m.insert("key_size_status".into(), json!(status));
            if weak {
                m.insert("weak_key".into(), json!(true));
            }
        }
    }
}

// -- 772 ---------------------------------------------------------------------------------------

const TLS13_OFF: &str = "TLS 1.3 is not enabled here. The post-quantum hybrid groups (X25519MLKEM768 and the others) are defined for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05), so none can be negotiated on what this setting governs.";

/// `_tls13_off`: where TLS 1.3 is struck out or not among the versions set, no post-quantum
/// hybrid group can be negotiated.
pub fn tls13_off(doc: &mut Value) {
    static LISTED: OnceLock<Regex> = OnceLock::new();
    let listed_re = rx(&LISTED, r"(?:^|\s)(?:\w*ssl_protocols|SSL(?:Proxy)?Protocol(?![^#\n]*\ball\b)|ssl-max-ver|max-ver)\s", "i");
    let Some(rows) = doc["evidence"].get_mut("protocols").and_then(Value::as_array_mut) else { return };
    let mut by_line: BTreeMap<(String, i64), Vec<usize>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        if row.get("protocol").and_then(Value::as_str) == Some("tls") && row.get("version").is_some_and(Value::is_string) {
            if let (Some(p), Some(l)) = (row.get("path").and_then(Value::as_str), row.get("line").and_then(Value::as_i64)) {
                by_line.entry((p.to_string(), l)).or_default().push(i);
            }
        }
    }
    let truthy = |v: Option<&Value>| match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        _ => true,
    };
    let mut places = vec![];
    for ((path, line), idx) in by_line {
        let banned = idx.iter().any(|&i| truthy(rows[i].get("banned")) && rows[i]["version"] == "TLSv1.3");
        let enabled: BTreeSet<&str> = idx.iter().filter(|&&i| !truthy(rows[i].get("banned"))).filter_map(|&i| rows[i]["version"].as_str()).collect();
        let excerpt = match rows[idx[0]].get("excerpt") {
            Some(v) if truthy(Some(v)) => match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            },
            _ => String::new(),
        };
        let listed = !enabled.is_empty() && !enabled.contains("TLSv1.3") && hit(listed_re, &format!(" {excerpt}"));
        if !(banned || listed) {
            continue;
        }
        for &i in &idx {
            let m = rows[i].as_object_mut().unwrap();
            m.insert("post_quantum_key_exchange".into(), json!("not_negotiable"));
            m.insert("post_quantum_key_exchange_basis".into(), json!(TLS13_OFF));
        }
        places.push(json!({"path": path, "line": line, "how": if banned { "TLS 1.3 struck out" } else { "TLS 1.3 not among the versions set" }}));
    }
    if !places.is_empty() {
        doc["summary"]["tls13_off"] = json!(places);
    }
}

// -- 780 ---------------------------------------------------------------------------------------

/// `_build_output`: the directories a tsconfig*.json with `rootDir` compiles into (`outDir`);
/// each row under one says so (`in_build_output`). Nothing is removed or recounted.
pub fn build_output(doc: &mut Value, root: &std::path::Path) {
    static TSCONFIG: OnceLock<regex::Regex> = OnceLock::new();
    static OUT_DIR: OnceLock<regex::Regex> = OnceLock::new();
    static ROOT_DIR: OnceLock<regex::Regex> = OnceLock::new();
    let tsconfig = TSCONFIG.get_or_init(|| regex::Regex::new(r"(?:^|/)tsconfig[\w.-]*\.json$").unwrap());
    let out_dir = OUT_DIR.get_or_init(|| regex::Regex::new(r#""outDir"\s*:\s*"([^"]+)""#).unwrap());
    let root_dir = ROOT_DIR.get_or_init(|| regex::Regex::new(r#""rootDir"\s*:\s*"([^"]+)""#).unwrap());
    let mut by_dir: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut roots: BTreeSet<String> = BTreeSet::new();
    let files: Vec<String> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    for rel in &files {
        if !tsconfig.is_match(rel) {
            continue;
        }
        let Ok(raw) = std::fs::read(root.join(rel)) else { continue };
        let text = String::from_utf8_lossy(&raw);
        // PurePosixPath(rel).parent: "." for a file at the top.
        let base = match rel.rfind('/') {
            Some(i) => rel[..i].to_string(),
            None => ".".to_string(),
        };
        if root_dir.is_match(&text) {
            roots.insert(base.clone());
        }
        for m in out_dir.captures_iter(&text) {
            let out = format!("{base}/{}", &m[1]);
            let mut parts: Vec<&str> = vec![];
            for part in out.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    p => parts.push(p),
                }
            }
            if !parts.is_empty() {
                by_dir.entry(base.clone()).or_default().push((parts.join("/"), rel.clone()));
            }
        }
    }
    let dirs: BTreeSet<(String, String)> = by_dir.into_iter().filter(|(b, _)| roots.contains(b)).flat_map(|(_, outs)| outs).collect();
    if dirs.is_empty() {
        return;
    }
    doc["build_output"] = json!({
        "meaning": "directories a tsconfig*.json compiles its rootDir into (outDir): the rows under them are copies of the sources, marked in_build_output; nothing is removed or recounted",
        "directories": dirs.iter().map(|(d, rel)| json!({"path": d, "set_in": rel})).collect::<Vec<_>>(),
    });
    if let Some(evidence) = doc["evidence"].as_object_mut() {
        for items in evidence.values_mut() {
            let Some(items) = items.as_array_mut() else { continue };
            for item in items.iter_mut() {
                let Some(m) = item.as_object_mut() else { continue };
                let Some(path) = m.get("path").and_then(Value::as_str).map(str::to_string) else { continue };
                if let Some((_, rel)) = dirs.iter().find(|(d, _)| path.starts_with(&format!("{d}/"))) {
                    m.insert("in_build_output".into(), json!(rel));
                }
            }
        }
    }
}

// -- 775(a) ------------------------------------------------------------------------------------

/// `leading_der_length`: the length of the DER SEQUENCE the file starts with, where it fits in
/// the file.
pub fn leading_der_length(head: &[u8], size: usize) -> Option<usize> {
    if head.len() < 2 || head[0] != 0x30 {
        return None;
    }
    let first = head[1] as usize;
    let total = if first < 0x80 {
        2 + first
    } else {
        let count = first & 0x7f;
        if !(1..=3).contains(&count) || head.len() < 2 + count {
            return None;
        }
        2 + count + head[2..2 + count].iter().fold(0usize, |a, &b| (a << 8) | b as usize)
    };
    (total <= size).then_some(total)
}
