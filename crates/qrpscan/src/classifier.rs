//! `classifier.py` of qrp-mcp 0.57.0: `classify_algorithm`, `classical_status`,
//! `extract_findings` (the parts a repository scan feeds: explicit algorithms, CI signing
//! commands, embedded keys) and `summarize`. The tables are exported from qrp-mcp
//! (tools/export_pki.py, `classifier`).

use crate::certificates::{find_oid_family, pki_tables};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// `name in classifier._PQC_SCHEMES`.
pub fn is_pqc_scheme(name: &str) -> bool {
    t()["pqc_schemes"].get(name).is_some()
}

fn t() -> &'static Value {
    &pki_tables()["classifier"]
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub source: String,
    pub location: String,
    pub raw_value: String,
    pub algorithm_family: String,
    pub also_present: Vec<String>,
    pub pqc_family: Option<String>,
    pub pqc_status: Option<String>,
    pub classification: String,
    pub quantum_vulnerable: bool,
    /// None: not established (an unread size).
    pub weak_key: Option<bool>,
    pub severity: String,
    pub reason: String,
}

impl Finding {
    fn new(source: &str, location: &str, raw: &str, family: &str, classification: &str, severity: &str, reason: String) -> Finding {
        Finding {
            source: source.into(),
            location: location.into(),
            raw_value: raw.into(),
            algorithm_family: family.into(),
            also_present: vec![],
            pqc_family: None,
            pqc_status: None,
            classification: classification.into(),
            quantum_vulnerable: false,
            weak_key: Some(false),
            severity: severity.into(),
            reason,
        }
    }
    /// `Finding.model_dump()`
    pub fn dump(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("source".into(), json!(self.source));
        m.insert("location".into(), json!(self.location));
        m.insert("raw_value".into(), json!(self.raw_value));
        m.insert("algorithm_family".into(), json!(self.algorithm_family));
        m.insert("also_present".into(), json!(self.also_present));
        m.insert("pqc_family".into(), json!(self.pqc_family));
        m.insert("pqc_status".into(), json!(self.pqc_status));
        m.insert("classification".into(), json!(self.classification));
        // null: a public-key operation whose algorithm the file does not name (W25).
        let known = !crate::unnamed::UNNAMED.contains(&self.raw_value.as_str());
        m.insert("quantum_vulnerable".into(), json!(known.then_some(self.quantum_vulnerable)));
        m.insert("weak_key".into(), json!(self.weak_key));
        m.insert("severity".into(), json!(self.severity));
        m.insert("reason".into(), json!(self.reason));
        m
    }
}

/// `_squash`
pub fn squash(v: &str) -> String {
    v.to_uppercase().chars().filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit()).collect()
}

/// `_starts_a_word`
fn starts_a_word(raw: &str, token: &str) -> bool {
    let pattern: String = token.chars().map(|c| regex::escape(&c.to_string())).collect::<Vec<_>>().join(r"[-_ .+]*");
    let re = crate::pyre::compile(&pattern, "i").unwrap();
    let suffix = t()["wordlike_suffix"].get(token).and_then(Value::as_str);
    let chars: Vec<(usize, char)> = raw.char_indices().collect();
    for m in re.find_iter(raw).filter_map(Result::ok) {
        let start = m.start();
        if start > 0 {
            let prev = raw[..start].chars().next_back().unwrap();
            let cur = raw[start..].chars().next().unwrap();
            if prev.is_alphabetic() && !(prev.is_lowercase() && cur.is_uppercase()) {
                continue;
            }
        }
        if let Some(sfx) = suffix {
            if squash(raw) != token {
                let at = crate::pyre::compile(&format!(r"\A(?:{sfx})"), "i").unwrap();
                if !at.is_match(&raw[m.end()..]).unwrap_or(false) {
                    continue;
                }
            }
        }
        let _ = &chars;
        return true;
    }
    false
}

type Entry = [String; 4];

/// `_all_public_key_families`
pub fn all_public_key_families(squashed: &str, raw: &str) -> Vec<Entry> {
    if let Some(e) = find_oid_family(raw) {
        return vec![e.map(str::to_string)];
    }
    let mut hits: Vec<Entry> = t()["public_key_families"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let a = e.as_array().unwrap();
            [0, 1, 2, 3].map(|i| a[i].as_str().unwrap().to_string())
        })
        .filter(|e| squashed.contains(e[0].as_str()) && starts_a_word(raw, &e[0]))
        .collect();
    // sort(key=(is pqc_ready, len(token)), reverse=True): stable, descending.
    hits.sort_by(|a, b| ((b[2] == "pqc_ready"), b[0].len()).cmp(&((a[2] == "pqc_ready"), a[0].len())));
    let mut seen = BTreeSet::new();
    let mut unique: Vec<Entry> = vec![];
    for e in hits {
        if unique.iter().any(|k| k[0].contains(e[0].as_str())) || seen.contains(&e[1]) {
            continue;
        }
        seen.insert(e[1].clone());
        unique.push(e);
    }
    unique
}

fn find_weak_token(squashed: &str) -> Option<(String, String)> {
    t()["weak_tokens"].as_array().unwrap().iter().find_map(|e| {
        let tok = e[0].as_str().unwrap();
        squashed.contains(tok).then(|| (tok.to_string(), e[1].as_str().unwrap().to_string()))
    })
}

/// `classical_status`: (status, source), None where SP 800-131A sets no size for the family.
pub fn classical_status(family: &str, key_size: Option<i64>) -> Option<(String, String)> {
    let min = t()["min_bits"].get(family)?.as_i64()?;
    let where_ = format!("{}, {}", t()["sp800_131a"].as_str().unwrap(), t()["tables"][family].as_str().unwrap());
    let Some(k) = key_size.filter(|k| *k > 0) else {
        return Some(("undetermined".into(), format!("key size not read on the lines that name it; {where_} not applied")));
    };
    let broken = t()["broken_in_public_bits"].get(family).and_then(Value::as_i64).unwrap_or(0);
    if k <= broken {
        return Some((
            "broken_in_public".into(),
            format!(
                "{k} bits is at or below a size broken in public: {}; this key itself was not. Also below the {min}-bit minimum of {where_}",
                t()["record"].as_str().unwrap()
            ),
        ));
    }
    if k < min {
        return Some(("disallowed".into(), format!("below the {min}-bit minimum of {where_}")));
    }
    if family == "RSA" {
        return Some(("acceptable".into(), format!("len(n) >= 2048: {where_}")));
    }
    let unread = match family {
        "DH" => "len(q) and conformance to SP 800-56A are not read",
        "DSA" => "N and the (L, N) pair are not read",
        _ => "whether the curve is one SP 800-56A or SP 800-186 lists is not checked",
    };
    Some(("meets_minimum_length".into(), format!("meets the {min}-bit minimum length of {where_}; {unread}")))
}

/// The size a raw value carries: `RSA-1024` anywhere, `DSA-1024` / `DH-512` / `EC-256` whole.
fn size_in(raw: &str) -> Option<i64> {
    let re1 = crate::pyre::compile(r"(?:^|[^A-Za-z0-9])RSA[-_ ]?(\d{3,5})(?![0-9])", "i").unwrap();
    if let Ok(Some(c)) = re1.captures(raw) {
        return c.get(1).and_then(|m| m.as_str().parse().ok());
    }
    let re2 = regex::Regex::new(r"^(?:DSA|DH|EC|ECDSA|ECDH)-(\d{3,5})$").unwrap();
    re2.captures(crate::text::py_strip(raw)).and_then(|c| c[1].parse().ok())
}

/// `classify_algorithm`
pub fn classify_algorithm(raw: &str, source: &str, location: &str, key_size: Option<i64>) -> Finding {
    let squashed = squash(raw);
    let key_size = key_size.or_else(|| size_in(raw));
    let weak = find_weak_token(&squashed);
    let families = all_public_key_families(&squashed, raw);
    let also: Vec<String> = families.iter().skip(1).map(|e| e[1].clone()).collect();
    let alongside = if also.is_empty() { String::new() } else { format!(" The same value also names {}.", also.join(", ")) };
    if let Some(e) = families.first() {
        let family = e[1].as_str();
        let classification = e[2].as_str();
        let mut f = Finding::new(source, location, raw, family, "", "info", String::new());
        f.also_present = also.clone();
        if classification == "quantum_resistant_mechanism" {
            f.pqc_family = Some("preshared secret".into());
            f.pqc_status = Some("standardised".into());
            f.classification = classification.into();
            f.reason = format!(
                "RFC 8784 mixes a postquantum preshared key into IKEv2 key derivation, so the session resists a quantum adversary with no post-quantum algorithm present. This is not an algorithm and is not counted as one. Whether it actually holds depends on the entropy of the preshared key and on it being distributed out of band -- neither of which is visible from a file.{alongside}"
            );
            return f;
        }
        if classification == "unknown" {
            f.classification = "unknown".into();
            f.reason = format!(
                "Code that issues or verifies Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs). Not counted as post-quantum: an MTC's authentication rests on the signature algorithms of the CA and the cosigners, which this identifier does not name, and the leaf keeps an ordinary subject key (ECDSA-P256 in Cloudflare's experiment). It says this code handles MTCs, not that a service's authentication resists a quantum computer.{alongside}"
            );
            return f;
        }
        if classification == "pqc_ready" {
            let s = &t()["pqc_schemes"][family];
            let (pf, ps) = (s[0].as_str().unwrap().to_string(), s[1].as_str().unwrap().to_string());
            f.pqc_family = Some(pf.clone());
            f.pqc_status = Some(ps.clone());
            let unsafe_ = t()["pqc_unsafe"].as_array().unwrap().iter().any(|v| v == ps.as_str());
            if unsafe_ {
                f.classification = "deprecated_weak".into();
                f.severity = "high".into();
                let note = t()["broken_note"].get(family).and_then(Value::as_str).unwrap_or("");
                f.reason = format!("{family} is a post-quantum ({pf}) scheme that is {ps}; it must not be counted as quantum-resistant.{note}");
                return f;
            }
            if ps != "standardised" {
                f.classification = "pqc_pre_standard".into();
                let note = t()["pre_standard_note"].get(family).and_then(Value::as_str).unwrap_or("");
                f.reason = format!(
                    "{family} is a post-quantum {pf} scheme ({ps}) with no published standard behind it. Not counted as pqc_ready: an implementation of a pre-standard specification need not match, or interoperate with, the standard.{note}{alongside}"
                );
                return f;
            }
            f.classification = "pqc_ready".into();
            let lattice = if pf == "structured lattice" { " at its standardised parameters" } else { "" };
            let noted = t()["structured_lattice_noted"].as_array().unwrap().iter().any(|v| v == family);
            let note = if noted { t()["structured_lattice_note"].as_str().unwrap() } else { "" };
            f.reason = format!("{family} is a post-quantum {pf} scheme ({ps}); quantum-resistant{lattice}.{note}{alongside}");
            return f;
        }
        let status = classical_status(family, key_size);
        let mut weak_key = status.as_ref().is_some_and(|s| s.0 == "broken_in_public" || s.0 == "disallowed");
        let unread = status.as_ref().is_some_and(|s| s.0 == "undetermined");
        let mut severity = "high";
        let mut reasons = vec![format!("{family} is broken by a large-scale quantum computer (Shor's algorithm).")];
        let mut weak_out = Some(weak_key);
        if weak_key {
            severity = "critical";
            let s = status.as_ref().unwrap();
            reasons.push(format!("{family} key size {}: {}, {}.", key_size.unwrap(), s.0, s.1));
        }
        if let Some(w) = &weak {
            severity = "critical";
            reasons.push(format!("{}.", w.1));
        } else if unread && !weak_key {
            weak_key = false;
            weak_out = None;
            reasons.push(format!("Whether the {family} key is below the classical minimum is not established: {}.", status.as_ref().unwrap().1));
        }
        let _ = weak_key;
        f.classification = "classical_vulnerable".into();
        f.quantum_vulnerable = true;
        f.weak_key = weak_out;
        f.severity = severity.into();
        f.reason = reasons.join(" ");
        return f;
    }
    if let Some((tok, note)) = weak {
        let fam = t()["weak_family"].get(&tok).and_then(Value::as_str).map(str::to_string).unwrap_or(tok);
        return Finding::new(source, location, raw, &fam, "deprecated_weak", "high", format!("{note}."));
    }
    for e in t()["symmetric_tokens"].as_array().unwrap() {
        let (tok, label) = (e[0].as_str().unwrap(), e[1].as_str().unwrap());
        if squashed.contains(tok) {
            let note = t()["draft_notes"].get(label).and_then(Value::as_str).unwrap_or("");
            return Finding::new(
                source,
                location,
                raw,
                label,
                "symmetric_reduced",
                "low",
                format!("{label} is symmetric; Grover halves effective strength but does not break it.{note}"),
            );
        }
    }
    for e in t()["hash_tokens"].as_array().unwrap() {
        let (tok, label) = (e[0].as_str().unwrap(), e[1].as_str().unwrap());
        if squashed.contains(tok) {
            let note = t()["draft_notes"].get(label).and_then(Value::as_str).unwrap_or("");
            return Finding::new(source, location, raw, label, "hash", "info", format!("{label} hash is of acceptable strength.{note}"));
        }
    }
    if crate::unnamed::UNNAMED.contains(&raw) {
        let why = "A public-key operation is here and the file does not name its algorithm: whether a quantum computer breaks it is not established.";
        let mut f = Finding::new(source, location, raw, "unknown", "unknown", "low", why.into());
        f.weak_key = None;
        return f;
    }
    Finding::new(source, location, raw, "unknown", "unknown", "low", "Algorithm could not be classified; manual review recommended.".into())
}

/// `extract_findings` for a repository scan: the explicit algorithms, then the CI signing
/// commands, then the embedded keys.
pub fn extract_findings(algorithms: &[String], ci: &[Map<String, Value>], keys: &[Map<String, Value>]) -> Vec<Finding> {
    let mut out = vec![];
    for (i, a) in algorithms.iter().enumerate() {
        if !crate::text::py_strip(a).is_empty() {
            out.push(classify_algorithm(a, "explicit_algorithm", &format!("algorithms[{i}]"), None));
        }
    }
    let loc = |item: &Map<String, Value>| {
        let p = item.get("path").map(py_str).unwrap_or_else(|| "?".into());
        let l = item.get("line").map(py_str).unwrap_or_else(|| "?".into());
        format!("{p}:{l}")
    };
    for item in ci {
        let Some(ct) = item.get("command_type").and_then(Value::as_str).filter(|s| !crate::text::py_strip(s).is_empty()) else { continue };
        if item.get("operation").and_then(Value::as_str) == Some("public_key_encryption") {
            out.push(Finding::new(
                "repo_ci_pipeline",
                &loc(item),
                ct,
                "public_key_encryption",
                "unknown",
                "info",
                format!(
                    "Public-key encryption in a script: what it encrypts can be recorded now and opened by whoever later holds the recipient's private key (harvest now, decrypt later). {}",
                    item.get("description").and_then(Value::as_str).unwrap_or("")
                ),
            ));
            continue;
        }
        out.push(Finding::new(signing_source(item), &loc(item), ct, "signing_command", "unknown", "info", signing_reason(item)));
    }
    for item in keys {
        let raw = item.get("description").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("embedded private key material");
        let shared = item.get("key_material").and_then(Value::as_str) == Some("shared secret");
        let ppk = item.get("type").and_then(Value::as_str) == Some("strongSwan PPK secret");
        let kind = match item.get("type") {
            Some(Value::String(s)) => s.clone(),
            None | Some(Value::Null) => "None".into(),
            Some(v) => v.to_string(),
        };
        let mut f = Finding::new(
            "repo_embedded_key",
            &loc(item),
            raw,
            "private_key",
            "unknown",
            "critical",
            if ppk {
                "Postquantum preshared key (RFC 8784) committed to the repository: whoever has the tree has the secret the PPK adds to the key derivation; rotate it and remove it from version control history.".into()
            } else if shared {
                // Row 795: a framework's symmetric key or secret (framework_keys).
                format!("{kind} committed to the repository: whoever has the tree has the key; rotate it and remove it from version control history. A symmetric secret, not a quantum finding.")
            } else {
                "Embedded private key material committed to the repository; rotate the key and remove it from version control history.".into()
            },
        );
        f.weak_key = Some(true);
        out.push(f);
    }
    out
}

fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

fn rank(sev: &str) -> i64 {
    t()["severity_rank"].get(sev).and_then(Value::as_i64).unwrap_or(0)
}

pub struct Summary {
    pub total_findings: usize,
    pub quantum_vulnerable_count: usize,
    pub pqc_ready_count: usize,
    pub pqc_pre_standard_count: usize,
    pub broken_pqc_count: usize,
    pub weak_count: usize,
    pub highest_severity: String,
    pub pqc_readiness: String,
}

/// `summarize`
pub fn summarize(findings: &[&Finding], set_aside: &BTreeSet<String>, protected: Option<&BTreeSet<String>>) -> Summary {
    summarize_not_weak(findings, set_aside, protected, &BTreeSet::new())
}

/// `summarize(..., not_weak)`: `not_weak` names families kept out of weak_count (row 594: read
/// only before a verification).
pub fn summarize_not_weak(findings: &[&Finding], set_aside: &BTreeSet<String>, protected: Option<&BTreeSet<String>>, not_weak: &BTreeSet<String>) -> Summary {
    let unsafe_ = |s: &Option<String>| s.as_ref().is_some_and(|s| t()["pqc_unsafe"].as_array().unwrap().iter().any(|v| v == s.as_str()));
    let vulnerable = findings.iter().filter(|f| f.quantum_vulnerable).count();
    let pqc = findings.iter().filter(|f| f.classification == "pqc_ready" && !set_aside.contains(&f.algorithm_family)).count();
    let pre = findings.iter().filter(|f| f.classification == "pqc_pre_standard" && !set_aside.contains(&f.algorithm_family)).count();
    let broken = findings.iter().filter(|f| f.classification == "deprecated_weak" && unsafe_(&f.pqc_status) && !set_aside.contains(&f.algorithm_family)).count();
    let weak = findings.iter().filter(|f| (f.classification == "deprecated_weak" || f.weak_key == Some(true)) && !not_weak.contains(&f.algorithm_family)).count();
    let mut highest = "info".to_string();
    for f in findings {
        if rank(&f.severity) > rank(&highest) {
            highest = f.severity.clone();
        }
    }
    let crypto = findings.iter().any(|f| f.classification != "unknown");
    let mechanisms = findings.iter().filter(|f| f.classification == "quantum_resistant_mechanism" && !set_aside.contains(&f.algorithm_family)).count();
    let vuln_fams: BTreeSet<String> = findings.iter().filter(|f| f.quantum_vulnerable).map(|f| f.algorithm_family.clone()).collect();
    let readiness = if broken > 0 {
        "broken_pqc_present"
    } else if vulnerable > 0 && pqc > 0 {
        "hybrid_partial"
    } else if vulnerable > 0 && pre > 0 {
        "hybrid_pre_standard"
    } else if mechanisms > 0 && protected.is_none_or(|p| vuln_fams.is_subset(p)) {
        "mechanism_protected"
    } else if vulnerable > 0 {
        "classical_only"
    } else if pre > 0 {
        "pqc_pre_standard"
    } else if pqc > 0 {
        "pqc_ready"
    } else if crypto {
        "no_quantum_vulnerable_detected"
    } else {
        "unknown"
    };
    Summary {
        total_findings: findings.len(),
        quantum_vulnerable_count: vulnerable,
        pqc_ready_count: pqc,
        pqc_pre_standard_count: pre,
        broken_pqc_count: broken,
        weak_count: weak,
        highest_severity: highest,
        pqc_readiness: readiness.into(),
    }
}

/// The `kind` of each family (`known_algorithms`): the classifier's own column.
pub fn kind_of(family: &str) -> Option<String> {
    t()["public_key_families"].as_array().unwrap().iter().find(|e| e[1] == family).map(|e| e[3].as_str().unwrap().to_string())
}

/// `_signing_source` (row 737): a signing step in a test script outside a CI file is not in a
/// CI pipeline.
fn signing_source(item: &Map<String, Value>) -> &'static str {
    let path = item.get("path").and_then(Value::as_str).unwrap_or("");
    let in_test = match item.get("in_test_code") {
        Some(Value::Bool(b)) => *b,
        Some(_) => true,
        None => crate::claim::claim().in_test_code(path),
    };
    if in_test && !crate::claim::claim().is_ci_config_path(path) { "repo_test_script" } else { "repo_ci_pipeline" }
}

/// `_signing_reason` (rows 500, 724, 726).
fn signing_reason(item: &Map<String, Value>) -> String {
    let path = item.get("path").and_then(Value::as_str).unwrap_or("");
    let ci = crate::claim::claim().is_ci_config_path(path);
    let where_ = if ci { "CI/CD signing command detected" } else { "Signing command in a script detected" };
    let key_algorithm = match item.get("key_algorithm") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => py_str(v),
    };
    if key_algorithm.contains("named on the line") || matches!(item.get("key_algorithm_basis").and_then(Value::as_str), Some("generated_in" | "the_tool" | "signature_file")) {
        return format!("{where_}; key {key_algorithm}.");
    }
    if let Some(Value::Object(k)) = item.get("signing_key") {
        let in_tree = matches!(k.get("in_tree"), Some(Value::Bool(true)));
        if let (true, Some(Value::Array(a))) = (in_tree, k.get("algorithms")) {
            if !a.is_empty() {
                let path = k.get("path").map(py_str).unwrap_or_else(|| "None".into());
                return format!("{where_}; key {path}, read in the tree: {}.", a.iter().map(py_str).collect::<Vec<_>>().join(", "));
            }
        }
    }
    format!(
        "{where_}; the signing key's algorithm is not visible from the {} alone and should be reviewed manually.",
        if ci { "pipeline config" } else { "script" }
    )
}
