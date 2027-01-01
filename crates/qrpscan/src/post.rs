//! After the reading: what qrp-mcp 0.57.0 does with the rows in `detectors.scan_repo`'s tail and
//! in `scan.scan_directory` -- the inventory (`detected_algorithms`, `named_but_not_used`,
//! `algorithm_key_sizes`), the roles and operations (`_read_roles`), unread sizes
//! (`_mark_unread_sizes`), the findings (`classifier.fingerprint` with the notes
//! `_what_the_evidence_adds` gives for what is ported), the summary with `by_role`, and the
//! findings fingerprint. What is not ported is named in OTCHET-M1R2.md.

use crate::certificates::pki_tables;
use crate::classifier::{self, Finding as CFinding, classical_status, extract_findings, summarize};
use crate::detect::Finding;
use crate::scan::ScanResult;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

struct RolePatterns {
    signature: crate::pyre::Regex,
    key_establishment: crate::pyre::Regex,
    ike_proposal_line: crate::pyre::Regex,
    generic_rsa: crate::pyre::Regex,
    cipher_list: crate::pyre::Regex,
    operation: crate::pyre::Regex,
}

fn roles_t() -> &'static Value {
    &pki_tables()["roles"]
}

fn rp() -> &'static RolePatterns {
    static P: OnceLock<RolePatterns> = OnceLock::new();
    P.get_or_init(|| {
        let c = |k: &str| {
            let e = &roles_t()[k];
            crate::pyre::compile(e["pattern"].as_str().unwrap(), e["flags"].as_str().unwrap()).unwrap()
        };
        RolePatterns {
            signature: c("signature"),
            key_establishment: c("key_establishment"),
            ike_proposal_line: c("ike_proposal_line"),
            generic_rsa: c("generic_rsa"),
            cipher_list: c("cipher_list"),
            operation: c("operation"),
        }
    })
}

fn in_list(key: &str, v: &str) -> bool {
    roles_t()[key].as_array().unwrap().iter().any(|x| x == v)
}

fn get_str<'a>(f: &'a Finding, k: &str) -> Option<&'a str> {
    f.extra.get(k).and_then(Value::as_str)
}

/// `remediation.role_of`
fn role_of(f: &Finding) -> Option<&'static str> {
    if !in_list("role_families", &f.algorithm) {
        return None;
    }
    let p = rp();
    let excerpt = f.excerpt.as_str();
    if f.description.contains("crypto/ecdh (NewPublicKey") {
        return Some("undetermined");
    }
    if p.ike_proposal_line.is_match(excerpt).unwrap_or(false) {
        return Some("key_establishment");
    }
    let limit = roles_t()["excerpt_limit"].as_u64().unwrap() as usize;
    if excerpt.chars().count() >= limit && p.cipher_list.is_match(&excerpt.to_lowercase()).unwrap_or(false) {
        return Some("undetermined");
    }
    let description = f.description.replace(roles_t()["either_name"].as_str().unwrap(), "");
    let text = format!("{excerpt} {description} {}", get_str(f, "key_use_in_block").unwrap_or("")).to_lowercase();
    if p.generic_rsa.is_match(&text).unwrap_or(false) && text.contains("pss") {
        return Some("undetermined");
    }
    let sig = p.signature.is_match(&text).unwrap_or(false);
    let kex = p.key_establishment.is_match(&text).unwrap_or(false);
    Some(match (sig, kex) {
        (true, false) => "signature",
        (false, true) => "key_establishment",
        _ => "undetermined",
    })
}

/// `remediation.operation_of`
fn operation_of(f: &Finding) -> Option<String> {
    let pq = in_list("pq_signature_families", &f.algorithm);
    if !in_list("operation_families", &f.algorithm) && !pq {
        return None;
    }
    let said: BTreeSet<String> = rp()
        .operation
        .captures_iter(&f.excerpt)
        .filter_map(Result::ok)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_lowercase()))
        .collect();
    if pq && !said.iter().all(|s| s == "sign" || s == "verify") {
        return None;
    }
    (said.len() == 1).then(|| said.into_iter().next().unwrap())
}

/// The role and the operation the line of a finished row shows, those it shows.
pub(crate) fn role_and_operation(row: &Value) -> Vec<(String, Value)> {
    let said = |k: &str| row[k].as_str().unwrap_or("").to_string();
    let f = Finding {
        path: said("path"),
        line: 0,
        algorithm: said("algorithm"),
        description: said("description"),
        excerpt: said("excerpt"),
        evidence_kind: said("evidence_kind"),
        in_test_code: false,
        extra: row.as_object().cloned().unwrap_or_default(),
    };
    let role = role_of(&f).map(|r| ("role".to_string(), json!(r)));
    role.into_iter().chain(operation_of(&f).map(|o| ("operation".to_string(), json!(o)))).collect()
}

const SIZED: [&str; 6] = ["RSA", "DSA", "DH", "EC", "ECDSA", "ECDH"];

fn used(f: &Finding) -> bool {
    f.evidence_kind != "comment" && f.evidence_kind != "ban"
}

fn key_size_int(f: &Finding) -> Option<i64> {
    match f.extra.get("key_size") {
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    }
}

pub(crate) fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn tags() -> &'static Value {
    &pki_tables()["tags"]
}

fn tag_re(v: &Value) -> crate::pyre::Regex {
    crate::pyre::compile(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).unwrap()
}

struct TagPatterns {
    sets: Vec<(String, crate::pyre::Regex)>,
    nist: crate::pyre::Regex,
    nist_oid: crate::pyre::Regex,
    secp256k1: crate::pyre::Regex,
    secp256k1_only: crate::pyre::Regex,
    brainpool: crate::pyre::Regex,
    ecdsa_size: crate::pyre::Regex,
    dotnet: crate::pyre::Regex,
    acme: crate::pyre::Regex,
    ike: crate::pyre::Regex,
}

fn tp() -> &'static TagPatterns {
    static P: OnceLock<TagPatterns> = OnceLock::new();
    P.get_or_init(|| {
        let t = tags();
        TagPatterns {
            sets: t["parameter_sets"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), tag_re(v))).collect(),
            nist: tag_re(&t["nist_curve"]),
            nist_oid: tag_re(&t["nist_curve_oid"]),
            secp256k1: tag_re(&t["secp256k1"]),
            secp256k1_only: tag_re(&t["secp256k1_only"]),
            brainpool: tag_re(&t["brainpool"]),
            ecdsa_size: tag_re(&t["ecdsa_size_name"]),
            dotnet: tag_re(&t["dotnet_ec_size"]),
            acme: tag_re(&t["acme_value"]),
            ike: tag_re(&t["ike_keyword"]),
        }
    })
}

fn groups(re: &crate::pyre::Regex, s: &str) -> Vec<Vec<Option<String>>> {
    re.captures_iter(s)
        .filter_map(Result::ok)
        .map(|c| (0..c.len()).map(|i| c.get(i).map(|m| m.as_str().to_string())).collect())
        .collect()
}

/// `_PARAMETER_SETS[family][1]`: the parameter set one match names.
fn set_value(family: &str, g: &[Option<String>]) -> String {
    let s = |i: usize| g.get(i).cloned().flatten().unwrap_or_default();
    match family {
        "ML-KEM" => g[1].clone().or(g[2].clone()).unwrap_or_default(),
        "SLH-DSA" => format!("{}-{}{}", s(1).to_uppercase(), s(2), s(3).to_lowercase()),
        "NTRU" => format!("sntrup{}", s(1)),
        "FrodoKEM" => format!("{}{}-{}", if s(1).is_empty() { "" } else { "eFrodoKEM-" }, s(2), s(3).to_uppercase()),
        _ => s(1),
    }
}

/// `_curves_named`: every curve a line names, in the order named (NIST prime curves and their
/// OIDs, secp256k1, Brainpool).
pub(crate) fn curves_named(excerpt: &str) -> Vec<String> {
    let p = tp();
    let t = tags();
    let mut found: Vec<(usize, String)> = vec![];
    let starts = |re: &crate::pyre::Regex| -> Vec<(usize, Vec<Option<String>>)> {
        re.captures_iter(excerpt)
            .filter_map(Result::ok)
            .map(|c| (c.get(0).unwrap().start(), (0..c.len()).map(|i| c.get(i).map(|m| m.as_str().to_string())).collect()))
            .collect()
    };
    for (at, g) in starts(&p.nist) {
        found.push((at, format!("P-{}", g.iter().skip(1).flatten().find(|s| !s.is_empty()).cloned().unwrap_or_default())));
    }
    for (at, g) in starts(&p.nist_oid) {
        found.push((at, t["curve_of_oid"][g[1].as_deref().unwrap()].as_str().unwrap().to_string()));
    }
    for (at, _) in starts(&p.secp256k1) {
        found.push((at, "secp256k1".into()));
    }
    for (at, g) in starts(&p.brainpool) {
        found.push((at, format!("brainpoolP{}{}1", g[1].as_deref().unwrap(), g[2].as_deref().unwrap().to_lowercase())));
    }
    found.sort();
    let mut out: Vec<String> = vec![];
    for (_, name) in found {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// `_curves_set`: the excerpt as its curves are read: of a TLS group setting, without the comment behind its value.
fn curves_set(excerpt: &str) -> &str {
    crate::assets::group_setting(excerpt).map_or(excerpt, |(_, end, text)| crate::assets::before_its_comment(excerpt, end, &text))
}

/// `_split_named_values` (row 794, qrp-mcp b67277e): a line naming several curves, or several
/// parameter sets of one family, is one row per curve or set; a row whose curve or set is
/// already one the line does not name is left as it is. RSA sizes are not split.
fn split_named_values(items: &mut Vec<Finding>) {
    let p = tp();
    let mut out = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        let mut said: Vec<String> = vec![];
        let (values, field): (Vec<String>, &str) = if matches!(item.algorithm.as_str(), "EC" | "ECDSA" | "ECDH") {
            said = curves_named(curves_set(&item.excerpt));
            (if said.is_empty() { vec![] } else { curves_named(&item.excerpt) }, "curve") // the setting's comment alone names them
        } else if let Some((_, re)) = p.sets.iter().find(|(k, _)| *k == item.algorithm) {
            let mut v: Vec<String> = vec![];
            for g in groups(re, &item.excerpt) {
                let s = set_value(&item.algorithm, &g);
                if !v.contains(&s) {
                    v.push(s);
                }
            }
            (v, "parameter_set")
        } else {
            (vec![], "")
        };
        let current = if field.is_empty() { None } else { item.extra.get(field).filter(|v| truthy(Some(v))).map(py_text) };
        if values.len() < 2 || current.as_ref().is_some_and(|c| !values.contains(c)) {
            out.push(item);
            continue;
        }
        for value in values {
            let mut row = item.clone();
            row.extra.insert(field.into(), json!(value));
            if field == "curve" {
                if !said.contains(&value) {
                    row.evidence_kind = "comment".into();
                }
                row.extra.shift_remove("key_size");
                if let Some(size) = tags()["curve_size"].get(&value) {
                    row.extra.insert("key_size".into(), size.clone());
                } else if value == "secp256k1" {
                    row.extra.insert("key_size".into(), json!(256));
                }
            }
            out.push(row);
        }
    }
    *items = out;
}

/// `{rule[1](m) for m in rule[0].finditer(text)}` of `_PARAMETER_SETS[family]`, in the order
/// first named (`_pq_operations` reads it off the rows that name the family).
pub fn parameter_sets_in(family: &str, text: &str) -> Vec<String> {
    let p = tp();
    let Some((_, re)) = p.sets.iter().find(|(k, _)| k == family) else { return vec![] };
    let mut out: Vec<String> = vec![];
    for g in groups(re, text) {
        let v = set_value(family, &g);
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// Python's `str.splitlines()`: every line boundary it knows, a CRLF as one.
fn py_splitlines(text: &str) -> Vec<&str> {
    let mut out = vec![];
    let mut start = 0;
    let mut it = text.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if matches!(c, '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            out.push(&text[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' && it.peek().map(|(_, n)| *n) == Some('\n') {
                it.next();
                end += 1;
            }
            start = end;
        }
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// `scan._build_gates` (row 183): a post-quantum family OpenSSH builds only under a switch
/// (`BUILD_GATES`), every line naming the switch a preprocessor condition, none defining it.
fn build_gates(root: &std::path::Path, files_read: &[String], skipped: &[String], findings: &[CFinding]) -> Vec<(String, Value)> {
    const BUILD_GATES: [(&str, &str); 1] = [("XMSS", "WITH_XMSS")];
    static CONDITIONAL: OnceLock<regex::Regex> = OnceLock::new();
    let conditional = CONDITIONAL.get_or_init(|| regex::Regex::new(r"^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif)\b").unwrap());
    let families: BTreeSet<&str> = findings
        .iter()
        .filter(|f| f.classification == "pqc_ready" || f.classification == "pqc_pre_standard")
        .filter_map(|f| BUILD_GATES.iter().find(|(fam, _)| *fam == f.algorithm_family).map(|(fam, _)| *fam))
        .collect();
    let mut out = vec![];
    for family in families {
        let gate = BUILD_GATES.iter().find(|(f, _)| *f == family).unwrap().1;
        let rels: BTreeSet<&String> = files_read.iter().chain(skipped.iter()).collect();
        let mut conditions: Vec<String> = vec![];
        let mut other = false;
        for rel in rels {
            let Ok(data) = std::fs::read(root.join(rel)) else { continue };
            if memchr::memmem::find(&data, gate.as_bytes()).is_none() {
                continue;
            }
            let text = String::from_utf8_lossy(&data);
            for (n, line) in py_splitlines(&text).into_iter().enumerate() {
                if line.contains(gate) {
                    if conditional.is_match(line) {
                        conditions.push(format!("{rel}:{}", n + 1));
                    } else {
                        other = true;
                    }
                }
            }
        }
        if !conditions.is_empty() && !other {
            let first = &conditions[0];
            let k = conditions.len();
            out.push((family.to_string(), json!({
                "gate": gate,
                "conditions": k,
                "first_condition": first,
                "basis": format!("built only where {gate} is defined: {k} preprocessor conditions name it (first at {first}), and no other line in the files the scan read or skipped by type does -- no #define, -D{gate}, AC_DEFINE, CMake or meson line. OpenSSH puts every {family} file and key type under this switch (checked at V_9_9_P1), so a default build has no {family}. A builder can still pass -D{gate}; the files cannot show whether one does"),
            })));
        }
    }
    out
}

/// `_tag_named_in_a_path` (row 491): a row of a rule that matches only in the path of the
/// certificate or key a TLS server is told to load (nginx `ssl_certificate[_key]`, Apache
/// `SSLCertificate[Key]File`, HAProxy `crt` on a bind line) is marked; confidence.assess puts
/// it one step lower.
fn tag_named_in_a_path(rows: &mut [Finding]) {
    static SETTING: OnceLock<regex::Regex> = OnceLock::new();
    let setting = SETTING.get_or_init(|| {
        regex::Regex::new(r#"^\s*(?:(ssl_certificate(?:_key)?|SSLCertificate(?:Key)?File)\s+["']?([^\s;"']+)|bind\s.*?\bcrt\s+["']?([^\s;"']+))"#).unwrap()
    });
    for f in rows.iter_mut() {
        let Some(m) = setting.captures(&f.excerpt) else { continue };
        let g = m.get(2).or_else(|| m.get(3)).unwrap();
        let rest = format!("{} {}", &f.excerpt[..g.start()], &f.excerpt[g.end()..]);
        let rules = crate::detect::rule_regex(|alg, desc| alg == f.algorithm && desc == f.description);
        if rules.iter().any(|p| p.is_match(g.as_str()).unwrap_or(false)) && !rules.iter().any(|p| p.is_match(&rest).unwrap_or(false)) {
            f.extra.insert("named_in_a_path".into(), json!(true));
        }
    }
}

/// `statements._says`: what a row says beside its family, now and once its text is read.
pub(crate) fn says(f: &Finding) -> std::collections::BTreeMap<String, Value> {
    let mut row = [f.clone()];
    tag_rows(&mut row);
    let mut said = std::collections::BTreeMap::new();
    for k in ["parameter_set", "curve", "key_size"] {
        if let Some(v) = row[0].extra.get(k).filter(|v| !v.is_null() && v.as_str() != Some("undetermined")) {
            said.insert(k.to_string(), v.clone());
        }
    }
    if let Some(role) = role_of(&row[0]).filter(|r| *r != "undetermined") {
        said.insert("role".into(), json!(role));
    }
    if let Some(operation) = operation_of(&row[0]) {
        said.insert("operation".into(), json!(operation));
    }
    said
}

/// `_tag_parameter_sets`, `_acme_key_sizes`, `_tag_curves` (detectors.scan_repo's tail).
fn tag_rows(rows: &mut [Finding]) {
    let p = tp();
    for f in rows.iter_mut() {
        if let Some((_, re)) = p.sets.iter().find(|(k, _)| *k == f.algorithm) {
            let found: BTreeSet<String> = groups(re, &f.excerpt).into_iter().map(|g| set_value(&f.algorithm, &g)).collect();
            if found.len() == 1 {
                f.extra.insert("parameter_set".into(), json!(found.into_iter().next().unwrap()));
            }
        }
    }
    let acme_desc = tags()["acme_key_type"].as_str().unwrap();
    for f in rows.iter_mut() {
        if !f.description.ends_with(acme_desc) {
            continue;
        }
        let Some(g) = groups(&p.acme, &f.excerpt).into_iter().next() else { continue };
        if let Some(n) = &g[3] {
            f.extra.insert("key_size".into(), json!(n.parse::<i64>().unwrap()));
        } else if g[1].as_deref().map(str::to_lowercase).as_deref() == Some("rsa") {
            f.extra.insert("key_size".into(), json!(g[2].as_ref().unwrap().parse::<i64>().unwrap()));
        } else if let Some(n) = g[2].as_deref().filter(|n| matches!(*n, "256" | "384" | "521")) {
            f.extra.insert("curve".into(), json!(format!("P-{n}")));
            f.extra.insert("key_size".into(), json!(n.parse::<i64>().unwrap()));
        }
    }
    let t = tags();
    for f in rows.iter_mut() {
        if !matches!(f.algorithm.as_str(), "EC" | "ECDSA" | "ECDH") {
            continue;
        }
        let ex = f.excerpt.clone();
        if !truthy(f.extra.get("curve")) {
            let ex = if f.evidence_kind == "comment" { ex.as_str() } else { curves_set(&ex) };
            let mut found: BTreeSet<String> = groups(&p.nist, ex)
                .into_iter()
                .map(|g| format!("P-{}", g.iter().skip(1).flatten().next().cloned().unwrap_or_default()))
                .collect();
            for g in groups(&p.nist_oid, ex) {
                found.insert(t["curve_of_oid"][g[1].as_deref().unwrap()].as_str().unwrap().to_string());
            }
            if p.secp256k1.is_match(ex).unwrap_or(false)
                || (f.description == t["secp256k1_rule"].as_str().unwrap() && p.secp256k1_only.is_match(ex).unwrap_or(false))
            {
                found.insert("secp256k1".into());
            }
            if found.is_empty() {
                found = groups(&p.brainpool, ex)
                    .into_iter()
                    .map(|g| format!("brainpoolP{}{}1", g[1].as_deref().unwrap(), g[2].as_deref().unwrap().to_lowercase()))
                    .collect();
            }
            if found.len() == 1 {
                f.extra.insert("curve".into(), json!(found.into_iter().next().unwrap()));
            }
        }
        let curve = f.extra.get("curve").and_then(Value::as_str).unwrap_or("").to_string();
        if curve.starts_with("brainpoolP") && !f.extra.contains_key("key_size") {
            f.extra.insert("key_size".into(), json!(curve[10..13].parse::<i64>().unwrap_or(0)));
        }
        if !truthy(f.extra.get("curve")) && !f.extra.contains_key("key_size") {
            let found: BTreeSet<String> = groups(&p.ike, &ex)
                .into_iter()
                .filter_map(|g| t["strongswan_groups"].get(g[1].as_deref().unwrap().to_lowercase()).map(|n| n.to_string()))
                .collect();
            if found.len() == 1 {
                let g = &t["ike_groups"][found.iter().next().unwrap()];
                if g[0] == "ECDH" {
                    f.extra.insert("curve".into(), g[3].clone());
                    f.extra.insert("key_size".into(), g[2].clone());
                }
            }
        }
        if let Some(size) = f.extra.get("curve").and_then(Value::as_str).and_then(|c| t["curve_size"].get(c)).cloned() {
            if !f.extra.contains_key("key_size") {
                f.extra.insert("key_size".into(), size);
            }
        }
        for re in [&p.ecdsa_size, &p.dotnet] {
            if !truthy(f.extra.get("curve")) && !f.extra.contains_key("key_size") {
                let named: BTreeSet<String> = groups(re, &ex).into_iter().filter_map(|g| g[1].clone()).collect();
                if named.len() == 1 {
                    f.extra.insert("key_size".into(), json!(named.into_iter().next().unwrap().parse::<i64>().unwrap()));
                }
            }
        }
    }
}

/// detectors.scan_repo: where `_attach_owners` runs, then the row-521 fill of a missing
/// `in_test_code` on every row with a path. The owners are attached later (`tail::attach_owners`)
/// at the marked place, so each row's keys come in qrp-mcp's order. Protocol and dependency rows
/// are built without `in_test_code` in qrp-mcp: theirs moves to the fill's place.
fn mark_owner_point(r: &mut ScanResult) {
    use crate::detect::{LATE_TEST, OWNER_MARK};
    for f in r.source_findings.iter_mut().chain(r.iac_findings.iter_mut()) {
        f.extra.insert(OWNER_MARK.into(), Value::Null);
        if f.extra.shift_remove(LATE_TEST).is_some() {
            f.extra.insert("in_test_code".into(), json!(f.in_test_code));
        }
    }
    let fill = |rows: &mut Vec<Map<String, Value>>, moved: bool| {
        for m in rows.iter_mut() {
            let had = if moved { m.shift_remove("in_test_code") } else { None };
            m.insert(OWNER_MARK.into(), Value::Null);
            if let Some(v) = had {
                m.insert("in_test_code".into(), v);
            } else if !m.contains_key("in_test_code") {
                if let Some(p) = m.get("path").and_then(Value::as_str) {
                    let t = crate::claim::claim().in_test_code(p);
                    m.insert("in_test_code".into(), json!(t));
                }
            }
        }
    };
    fill(&mut r.protocols, true);
    fill(&mut r.dependencies, true);
    for rows in [&mut r.ci_rows, &mut r.embedded_keys, &mut r.tls_groups, &mut r.static_rsa, &mut r.ssh_kex, &mut r.weak_keys] {
        fill(rows, false);
    }
}

/// The inventory, the roles and the findings, as document sections.
pub fn finish(r: &mut ScanResult, block: &Value, root: &std::path::Path) -> (Map<String, Value>, Headline) {
    let mut doc = Map::new();
    // detectors.scan_repo: the key-generation rows out of the ci rows, then each signing step
    // joined to the key it names (_link_signing_keys), before the findings read them.
    let generations: Vec<Map<String, Value>> = r.ci_rows.iter().filter(|m| m.contains_key("_generation")).cloned().collect();
    r.ci_rows.retain(|m| !m.contains_key("_generation"));
    let place = |m: &Map<String, Value>| (m["path"].as_str().unwrap_or("").to_string(), m["line"].as_i64().unwrap_or(0), m.get("excerpt").and_then(Value::as_str).unwrap_or("").to_string());
    // generations + source_findings + ci_findings, in that order (the first place wins).
    let rows: Vec<(String, i64, String)> = generations
        .iter()
        .map(place)
        .chain(r.source_findings.iter().map(|f| (f.path.clone(), f.line as i64, f.excerpt.clone())))
        .chain(r.ci_rows.iter().map(place))
        .collect();
    let generated = crate::signkeys::generated_keys(&rows);
    let key_files: BTreeMap<String, Vec<String>> = r.key_files.iter().cloned().collect();
    crate::signkeys::link_signing_keys(&mut r.ci_rows, &key_files, &generated);
    crate::signkeys::link_fwtool_signatures(&mut r.ci_rows); // row 912
    // A macro, a constant or an entry of an enum, handed to the operation that takes it.
    let more = crate::handed::rows(&r.source_findings, &r.files_read, root, &|p| crate::claim::claim().in_test_code(p));
    crate::keyuse::settled(&mut r.source_findings, &more);
    r.source_findings.extend(more);
    mark_owner_point(r);
    // Row 787: Rust says test code in the file, by an attribute, where the path says nothing.
    let mut rust = crate::rusttests::RustTests::new(root, &r.files_read);
    for f in r.source_findings.iter_mut().chain(r.iac_findings.iter_mut()) {
        if !f.in_test_code && rust.covers(&f.path, Some(f.line as u64)) {
            f.in_test_code = true;
            if let Some(v) = f.extra.get_mut("in_test_code") {
                *v = json!(true);
            }
        }
    }
    for rows in [&mut r.ci_rows, &mut r.embedded_keys, &mut r.protocols, &mut r.dependencies, &mut r.tls_groups, &mut r.static_rsa, &mut r.ssh_kex, &mut r.ike_proposals, &mut r.weak_keys] {
        rows.iter_mut().for_each(|row| rust.mark(row));
    }
    for rows in [&mut r.cipher_suites, &mut r.oids_not_known] {
        rows.iter_mut().filter_map(Value::as_object_mut).for_each(|row| rust.mark(row));
    }
    // Row 1019: a word in a list, a description or a name is not a use.
    crate::notuse::mark(&mut r.source_findings, &mut r.iac_findings, &r.files_read, &r.skipped_files, root);
    crate::narrowed::numbers(&mut r.source_findings, root);
    crate::narrowed::numbers(&mut r.iac_findings, root);
    crate::configrows::join_pins(&mut r.source_findings, &r.pins);
    crate::configrows::join_pins(&mut r.iac_findings, &r.pins);
    split_named_values(&mut r.source_findings); // row 794
    split_named_values(&mut r.iac_findings);
    tag_rows(&mut r.source_findings);
    tag_rows(&mut r.iac_findings);
    tag_named_in_a_path(&mut r.source_findings);
    tag_named_in_a_path(&mut r.iac_findings);
    crate::configrows::join_fips(&mut r.source_findings, &r.fips_provider);
    crate::configrows::join_fips(&mut r.iac_findings, &r.fips_provider);
    // -- detectors.scan_repo's tail ------------------------------------------------------------
    let mut all: Vec<&Finding> = r.source_findings.iter().chain(r.iac_findings.iter()).collect();
    let detected: BTreeSet<String> = all.iter().filter(|f| used(f)).map(|f| f.algorithm.clone()).collect();
    let named: BTreeSet<String> = all.iter().map(|f| f.algorithm.clone()).collect();
    let mut sizes: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut size_order: Vec<String> = vec![];
    for f in all.iter().filter(|f| used(f)) {
        if let Some(k) = key_size_int(f) {
            if !sizes.contains_key(&f.algorithm) {
                size_order.push(f.algorithm.clone());
            }
            sizes.entry(f.algorithm.clone()).or_default().push(k);
        }
    }
    let closed: BTreeSet<String> = named
        .iter()
        .filter(|a| !all.iter().any(|f| &f.algorithm == *a && !matches!(f.evidence_kind.as_str(), "comment" | "ban" | "identifier")))
        .cloned()
        .collect();
    let nbnu_lines: Vec<Value> = all
        .iter()
        .filter(|f| closed.contains(&f.algorithm))
        .map(|f| {
            let rule = match f.extra.get("not_a_use_rule").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => s.to_string(),
                _ => if f.evidence_kind == "ban" { "ban list".into() } else { f.evidence_kind.clone() },
            };
            json!({"family": f.algorithm, "path": f.path, "line": f.line, "rule": rule})
        })
        .collect();
    all.clear();
    let algorithm_key_sizes: BTreeMap<String, i64> = sizes.iter().map(|(k, v)| (k.clone(), *v.iter().min().unwrap())).collect();
    let observed: BTreeMap<String, Vec<i64>> = sizes
        .iter()
        .map(|(k, v)| {
            let s: BTreeSet<i64> = v.iter().copied().collect();
            (k.clone(), s.into_iter().collect())
        })
        .collect();

    // -- scan.py: _read_roles, _mark_unread_sizes -----------------------------------------------
    let mut roles: Roles = BTreeMap::new();
    let mut roles_outside: Roles = BTreeMap::new(); // W17: of the rows outside test code
    // operation_of and role_of read the row alone: worked out across threads, applied in order.
    let worked: Vec<(Option<String>, Option<&'static str>)> = {
        let rows: Vec<&Finding> = r.source_findings.iter().chain(r.ci_findings.iter()).chain(r.iac_findings.iter()).collect();
        let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
        let size = rows.len().div_ceil(jobs).max(1);
        let carry = crate::pyre::Carry::default();
        let c = &carry;
        let worked = std::thread::scope(|scope| {
            let parts: Vec<_> = rows
                .chunks(size)
                .map(|part| scope.spawn(move || c.run(|| part.iter().map(|f| (operation_of(f), role_of(f))).collect::<Vec<_>>())))
                .collect();
            parts.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        carry.join();
        worked
    };
    // Row 692: the classical half of a hybrid named on its own line (strongSwan
    // `ecp521-ke1_mlkem768`, whose row is EC) is read for its role but not counted.
    let mut halves: BTreeMap<(String, i64), BTreeSet<String>> = BTreeMap::new();
    for h in &r.hybrid_names {
        let mut names: BTreeSet<String> =
            h["halves"].as_array().into_iter().flatten().filter_map(|p| p.get(0)).map(|n| n.as_str().map(str::to_string).unwrap_or_else(|| n.to_string())).collect();
        if names.contains("ECDH") {
            names.insert("EC".into());
        } else if names.contains("X25519") || names.contains("X448") {
            names.insert("ECDH".into());
        }
        halves.entry((h["path"].as_str().unwrap_or("").to_string(), h["line"].as_i64().unwrap_or(0))).or_default().extend(names);
    }
    let rows_mut = r.source_findings.iter_mut().chain(r.ci_findings.iter_mut()).chain(r.iac_findings.iter_mut());
    for (f, (op, role)) in rows_mut.zip(worked) {
        if let Some(op) = op {
            f.extra.entry("operation").or_insert(json!(op));
        }
        let Some(role) = role else { continue };
        f.extra.insert("role".into(), json!(role));
        if halves.get(&(f.path.clone(), f.line as i64)).is_some_and(|n| n.contains(&f.algorithm)) {
            continue;
        }
        if f.evidence_kind != "comment" && f.evidence_kind != "identifier" {
            for (counts, _) in [(&mut roles, true), (&mut roles_outside, !f.in_test_code)].into_iter().filter(|c| c.1) {
                let fam = counts.entry(f.algorithm.clone()).or_insert_with(|| {
                    [("signature", 0), ("key_establishment", 0), ("undetermined", 0)].into_iter().collect()
                });
                *fam.get_mut(role).unwrap() += 1;
            }
        }
    }
    // Embedded keys carry no algorithm field, so role_of gives them none.
    for f in r.source_findings.iter_mut().chain(r.iac_findings.iter_mut()) {
        if SIZED.contains(&f.algorithm.as_str())
            && !f.extra.contains_key("key_size")
            && !truthy(f.extra.get("curve"))
            && !truthy(f.extra.get("parameter_set"))
        {
            f.extra.insert("key_size".into(), json!("undetermined"));
        }
    }
    // scan.py, row 185 (_read_order): ML-KEM's place on a configured list.
    for f in r.source_findings.iter_mut().chain(r.iac_findings.iter_mut()) {
        if f.algorithm != "ML-KEM" || f.evidence_kind == "comment" || f.evidence_kind == "ban" {
            continue;
        }
        if let Some(order) = crate::passes060::order_on_line(&f.path, &f.excerpt) {
            f.extra.insert("order".into(), order);
        }
    }
    // scan.py, row 555 (_mark_standalone_pqc): ML-KEM with no classical half on its line.
    for f in r.source_findings.iter_mut().chain(r.iac_findings.iter_mut()) {
        if f.algorithm != "ML-KEM" || f.evidence_kind == "comment" || f.evidence_kind == "ban" {
            continue;
        }
        if let Some(basis) = crate::passes060::standalone_on_line(&f.path, &f.excerpt) {
            f.extra.insert("standalone_pqc".into(), json!(true));
            f.extra.insert("standalone_basis".into(), json!(basis));
        }
    }
    // scan.py, row 910 (batch 0.59.0): the preprocessor and build state of each row (preproc.py).
    crate::preproc::mark(&mut r.source_findings, &r.files_read, &r.skipped_files, root);

    // -- the findings ------------------------------------------------------------------------------
    let detected_v: Vec<String> = detected.iter().cloned().collect();
    let named_v: Vec<String> = detected_v
        .iter()
        .map(|a| match algorithm_key_sizes.get(a) {
            Some(s) => format!("{a}-{s}"),
            None => a.clone(),
        })
        .collect();
    let by_name: BTreeMap<String, String> = named_v.iter().cloned().zip(detected_v.iter().cloned()).collect();
    let ci_rows: Vec<Map<String, Value>> = r.ci_rows.clone();
    let mut findings = extract_findings(&named_v, &ci_rows, &r.embedded_keys);

    // _what_the_evidence_adds, for what this port reads: test-only families, recoverable keys.
    let family_of: BTreeMap<String, String> =
        findings.iter().filter_map(|f| by_name.get(&f.raw_value).map(|d| (d.clone(), f.algorithm_family.clone()))).collect();
    let pqc: BTreeSet<String> =
        findings.iter().filter(|f| f.classification == "pqc_ready" || f.classification == "pqc_pre_standard").map(|f| f.algorithm_family.clone()).collect();
    let mut notes: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut set_aside: BTreeSet<String> = BTreeSet::new();
    // Rows 41, 117: a post-quantum family whose every use is at a place a pinned image cannot
    // negotiate (set aside) or whose support is not established (named, not set aside).
    let in_use: BTreeMap<String, Vec<String>> = {
        let mut u: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for f in r.source_findings.iter().chain(r.iac_findings.iter()) {
            if used(f) && !f.algorithm.is_empty() {
                u.entry(f.algorithm.clone()).or_default().push(format!("{}:{}", f.path, f.line));
            }
        }
        u
    };
    let images_at = |pick: &dyn Fn(&Map<String, Value>) -> bool| -> BTreeMap<String, Vec<String>> {
        let mut at: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for item in r.library_support.iter().filter(|i| pick(i)) {
            for place in item.get("group_places").and_then(Value::as_array).into_iter().flatten() {
                at.entry(place.as_str().unwrap_or("").to_string()).or_default().push(format!(
                    "{} ({}:{})",
                    item["image"].as_str().unwrap_or(""),
                    item["path"].as_str().unwrap_or(""),
                    item["line"]
                ));
            }
        }
        at
    };
    let unable = images_at(&|i| truthy(i.get("not_negotiable")));
    for (name, places) in &in_use {
        let Some(family) = family_of.get(name) else { continue };
        if !pqc.contains(family) || unable.is_empty() {
            continue;
        }
        if places.iter().all(|p| unable.contains_key(p)) {
            let images: BTreeSet<&String> = places.iter().flat_map(|p| unable[p].iter()).collect();
            notes.entry(family.clone()).or_default().insert("not_negotiable_by".into(), json!(images.into_iter().collect::<Vec<_>>()));
            set_aside.insert(family.clone());
        }
    }
    // Row 99: a classical group or SSH key exchange offered alone on a line that also offers a
    // hybrid is the hybrid's classical fallback.
    let hybrid_lines: BTreeSet<(String, i64)> = r
        .hybrid_names
        .iter()
        .map(|h| (h["path"].as_str().unwrap_or("").to_string(), h["line"].as_i64().unwrap_or(0)))
        .collect();
    for item in r.tls_groups.iter().chain(r.ssh_kex.iter()).chain(r.ike_proposals.iter()) {
        let (path, line) = (item["path"].as_str().unwrap_or(""), item["line"].as_i64().unwrap_or(0));
        if hybrid_lines.contains(&(path.to_string(), line)) {
            let fam = item["family"].as_str().unwrap_or("");
            let family = family_of.get(fam).cloned().unwrap_or_else(|| fam.to_string());
            let place = format!("{path}:{line}");
            let places = notes.entry(family).or_default().entry("fallback_beside_hybrid").or_insert_with(|| json!([]));
            let a = places.as_array_mut().unwrap();
            if !a.iter().any(|p| p.as_str() == Some(place.as_str())) {
                a.push(json!(place));
            }
        }
    }
    // Row 555: the places where a post-quantum family stands with no classical half.
    for f in r.source_findings.iter().chain(r.iac_findings.iter()) {
        if truthy(f.extra.get("standalone_pqc")) {
            let family = family_of.get(&f.algorithm).cloned().unwrap_or_else(|| f.algorithm.clone());
            let place = format!("{}:{}", f.path, f.line);
            let places = notes.entry(family).or_default().entry("standalone_pqc").or_insert_with(|| json!([]));
            let a = places.as_array_mut().unwrap();
            if !a.iter().any(|p| p.as_str() == Some(place.as_str())) {
                a.push(json!(place));
                a.sort_by(|x, y| x.as_str().unwrap_or("").cmp(y.as_str().unwrap_or("")));
            }
        }
    }
    let unsure = images_at(&|i| i.get("support").and_then(Value::as_str) == Some("not_established"));
    for (name, places) in &in_use {
        let Some(family) = family_of.get(name) else { continue };
        if !pqc.contains(family) || set_aside.contains(family) || unsure.is_empty() {
            continue;
        }
        if places.iter().all(|p| unsure.contains_key(p)) {
            let images: BTreeSet<&String> = places.iter().flat_map(|p| unsure[p].iter()).collect();
            notes.entry(family.clone()).or_default().insert("negotiation_not_established_by".into(), json!(images.into_iter().collect::<Vec<_>>()));
        }
    }
    {
        let mut uses: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
        for f in r.source_findings.iter().chain(r.iac_findings.iter()) {
            if used(f) && !f.algorithm.is_empty() {
                uses.entry(f.algorithm.clone()).or_default().push(f);
            }
        }
        let mut by_family: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
        for (name, items) in &uses {
            if let Some(fam) = family_of.get(name) {
                by_family.entry(fam.clone()).or_default().extend(items.iter().copied());
            }
        }
        for (family, items) in &by_family {
            if items.iter().all(|i| i.in_test_code) {
                notes.entry(family.clone()).or_default().insert("in_test_code".into(), json!(true));
                if pqc.contains(family) {
                    set_aside.insert(family.clone());
                }
            }
        }
    }
    // Row 183 (scan._build_gates): present, and compiled only under a build switch nothing in
    // the tree turns on.
    for (family, said) in build_gates(root, &r.files_read, &r.skipped_files, &findings) {
        notes.entry(family.clone()).or_default().insert("not_enabled".into(), said);
        set_aside.insert(family);
    }
    // Row 910 (batch 0.59.0, scan._build_states): a post-quantum family none of whose rows is
    // active stays a finding, with its rows' states, and is not counted towards readiness.
    {
        let counts = crate::preproc::state_counts(r.source_findings.iter().chain(r.iac_findings.iter()));
        let mut names: Vec<(String, BTreeSet<String>)> = vec![];
        let mut pq: BTreeSet<String> = BTreeSet::new();
        for f in &findings {
            let name = by_name.get(&f.raw_value).cloned().unwrap_or_else(|| f.raw_value.clone());
            match names.iter_mut().find(|(fam, _)| *fam == f.algorithm_family) {
                Some((_, of)) => {
                    of.insert(name);
                }
                None => names.push((f.algorithm_family.clone(), [name].into_iter().collect())),
            }
            if post_quantum(f) {
                pq.insert(f.algorithm_family.clone());
            }
        }
        for (family, of) in &names {
            let mut total = [0usize; 3];
            for name in of {
                if let Some(c) = counts.get(name) {
                    for i in 0..3 {
                        total[i] += c[i];
                    }
                }
            }
            if total[1] > 0 || total[2] > 0 {
                let note = notes.entry(family.clone()).or_default();
                note.insert("build_states".into(), json!({"active": total[0], "conditional": total[1], "off": total[2]}));
                if pq.contains(family) && total[0] == 0 {
                    note.insert(
                        "not_built_by_default".into(),
                        json!(format!(
                            "{family} is named only on lines the build leaves out or builds only under a condition nothing in the tree sets ({} conditional, {} off: `#undef`, `#define … 0`, `#if 0`, `#ifdef X` with X unset, a Kconfig option with `default n` or no default, a CMake `if()` on such an option): not counted towards post-quantum readiness. Each row says its `build_state` and `build_gate`.",
                            total[1], total[2]
                        )),
                    );
                    set_aside.insert(family.clone());
                }
            }
        }
    }
    // Row 960 (qrp-mcp 0.59.1): a PKCS#11 constant's definition offers its mechanism, whatever the family.
    crate::preproc::mark_pkcs11_constants(&mut r.source_findings, root);
    // Batch 0.59.0 K1 part 2 (rows 851, 852, 892, scan._offered_only): a post-quantum family whose
    // every active row only offers it is available, not ready.
    let mut offered_names: Vec<(String, BTreeSet<String>)> = vec![];
    for f in &findings {
        if post_quantum(f) && !set_aside.contains(&f.algorithm_family) {
            let name = by_name.get(&f.raw_value).cloned().unwrap_or_else(|| f.raw_value.clone());
            match offered_names.iter_mut().find(|(fam, _)| *fam == f.algorithm_family) {
                Some((_, of)) => {
                    of.insert(name);
                }
                None => offered_names.push((f.algorithm_family.clone(), [name].into_iter().collect())),
            }
        }
    }
    if !offered_names.is_empty() {
        let all: std::collections::HashSet<String> = offered_names.iter().flat_map(|(_, of)| of.iter().cloned()).collect();
        crate::preproc::mark_offered(&mut r.source_findings, &all, &r.files_read, &r.skipped_files, root);
    }
    let mut uses: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in r.source_findings.iter().chain(r.iac_findings.iter()) {
        if used(f) && !f.algorithm.is_empty() {
            uses.entry(f.algorithm.clone()).or_default().push(f);
        }
    }
    for (family, of) in &offered_names {
        let active: Vec<&&Finding> = of
            .iter()
            .flat_map(|n| uses.get(n).into_iter().flatten())
            .filter(|i| i.extra.get("build_state").and_then(Value::as_str).unwrap_or("active") == "active")
            .collect();
        if !active.is_empty() && active.iter().all(|i| truthy(i.extra.get("offered"))) {
            let mut shapes: BTreeMap<String, usize> = BTreeMap::new();
            for i in &active {
                *shapes.entry(py_text(&i.extra["offered"])).or_default() += 1;
            }
            notes.entry(family.clone()).or_default().insert(
                "available_not_ready".into(),
                json!(format!(
                    "{family} is only offered on the active lines the scan read ({}): available, not used, so not counted towards post-quantum readiness. Each such row says `offered`.",
                    shapes.iter().map(|(shape, n)| format!("{n} {shape}")).collect::<Vec<_>>().join(", ")
                )),
            );
            set_aside.insert(family.clone());
        }
    }
    let mut recoverable: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut weak_places: BTreeMap<(String, i64), String> = BTreeMap::new();
    for w in &r.weak_keys {
        let said = format!("{}:{} ({}*G on {})", w["path"].as_str().unwrap(), w["line"], w["scalar"], w["curve"].as_str().unwrap());
        recoverable.entry(w["algorithm"].as_str().unwrap().to_string()).or_default().push(said.clone());
        weak_places.insert((w["path"].as_str().unwrap().to_string(), w["line"].as_i64().unwrap()), said);
    }
    for f in &r.source_findings {
        let Some(cert) = f.extra.get("certificate") else { continue };
        if let Some(said) = weak_places.get(&(f.path.clone(), f.line as i64)) {
            let in_sig = cert["signature_algorithm"]["families"].as_array().is_some_and(|a| a.iter().any(|x| x == f.algorithm.as_str()));
            if cert["self_signature_verified"] == json!(true) && in_sig && !recoverable.contains_key(&f.algorithm) {
                recoverable.insert(f.algorithm.clone(), vec![format!("{said}, the same key that signs this self-signed certificate")]);
            }
        }
    }
    for f in findings.iter_mut() {
        if let Some(d) = by_name.get(&f.raw_value) {
            if let Some(places) = recoverable.get(d) {
                f.weak_key = Some(true);
                f.severity = "critical".into();
                f.reason += &format!(" Private key recoverable from the public key at {}; see evidence.weak_keys.", places.join(", "));
            }
        }
    }
    // An RFC 8784 preshared key `protects` the families used in the files that configure it,
    // and nothing in a file where it is optional or off (rows 57, 58, 89, 92, 526).
    let mut protected: BTreeSet<String> = BTreeSet::new();
    {
        let mut uses: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
        for f in r.source_findings.iter().chain(r.iac_findings.iter()) {
            if used(f) && !f.algorithm.is_empty() {
                uses.entry(f.algorithm.clone()).or_default().push(f);
            }
        }
        let c = |p: &str| crate::pyre::compile(p, "i").unwrap();
        let not_required = c(r"(?<![A-Za-z])ppk(?:_required)?\s*=\s*(?:no|false|never)\b");
        let ppk_id = c(r"(?<![A-Za-z])ppk_id\s*=");
        let ppk_required = c(r"(?<![A-Za-z])ppk_required\s*=\s*(?:yes|true)\b");
        let libreswan = c(r"(?<![A-Za-z_])ppk\s*=\s*(\w+)");
        let mut ppk_files: BTreeMap<String, bool> = BTreeMap::new();
        let (mut with_id, mut required): (BTreeSet<String>, BTreeSet<String>) = (BTreeSet::new(), BTreeSet::new());
        for item in uses.get("PPK").map(Vec::as_slice).unwrap_or(&[]) {
            let excerpt = item.excerpt.as_str();
            let lib = libreswan.captures(excerpt).ok().flatten().map(|m| m[1].to_lowercase());
            let optional = not_required.is_match(excerpt).unwrap_or(false) || lib.is_some_and(|v| v != "insist");
            let e = ppk_files.entry(item.path.clone()).or_insert(false);
            *e = *e || optional;
            if ppk_id.is_match(excerpt).unwrap_or(false) {
                with_id.insert(item.path.clone());
            }
            if ppk_required.is_match(excerpt).unwrap_or(false) {
                required.insert(item.path.clone());
            }
        }
        for path in with_id.difference(&required) {
            ppk_files.insert(path.clone(), true);
        }
        if !ppk_files.is_empty() {
            for (name, items) in &uses {
                if name != "PPK" && family_of.contains_key(name) && items.iter().all(|i| ppk_files.get(&i.path) == Some(&false)) {
                    protected.insert(family_of[name].clone());
                }
            }
            if let Some(mechanism) = family_of.get("PPK") {
                let inline: Vec<String> = r
                    .embedded_keys
                    .iter()
                    .filter(|k| k.get("type").and_then(Value::as_str) == Some("strongSwan PPK secret"))
                    .map(|k| format!("{}:{}", k.get("path").and_then(Value::as_str).unwrap_or(""), k.get("line").map(|v| v.to_string()).unwrap_or_default()))
                    .collect();
                let note = notes.entry(mechanism.clone()).or_default();
                note.insert("protects".into(), json!(protected.iter().collect::<Vec<_>>()));
                note.insert("ppk_source".into(), json!(if !inline.is_empty() {
                    format!("in the files read: {} (a swanctl secrets ppk section holds the secret itself -- committed key material, see evidence.embedded_keys)", inline.join(", "))
                } else {
                    "not in the files read: the secret is configured elsewhere (a secrets file outside the tree, an include, a plugin) or fetched at run time, for instance from a QKD key management entity; where it comes from, and how it is distributed, is not read (a QKD client is out of scope)".to_string()
                }));
                if protected.is_empty() && ppk_files.values().all(|v| *v) {
                    set_aside.insert(mechanism.clone());
                    note.insert("reason".into(), json!("RFC 8784 postquantum preshared key, configured as optional or switched off (ppk_required = no): the exchange falls back to classical key derivation when the peer has no PPK, so it protects nothing here."));
                }
            }
        }
    }
    // classical_status, identifier_only.
    for f in &findings {
        let name = by_name.get(&f.raw_value);
        let size = name.and_then(|n| algorithm_key_sizes.get(n)).copied();
        if let Some((status, source)) = classical_status(&f.algorithm_family, size) {
            if f.classification == "classical_vulnerable" {
                notes.entry(f.algorithm_family.clone()).or_default().insert("classical_status".into(), json!({"status": status, "source": source}));
            }
        }
        // Row 185: where ML-KEM stands in a configured order, or that it was seen in code only.
        if f.algorithm_family == "ML-KEM" {
            let ordered: Vec<&&Finding> = name
                .and_then(|n| uses.get(n))
                .into_iter()
                .flatten()
                .filter(|i| truthy(i.extra.get("order")))
                .collect();
            let said = if ordered.is_empty() {
                json!({"configured_order_read": false, "statement": "seen in code only, or in a list this scan does not read as an order: whether it is negotiated is not established; no connection is made"})
            } else {
                let first = ordered.iter().filter(|i| truthy(i.extra.get("order").and_then(|o| o.get("preferred")))).count();
                json!({"configured_order_read": true, "places": ordered.len(), "first_in_list_at": first,
                       "statement": format!("named in {} configured list(s), first in {first}; see `order` on each occurrence for whose list it is. Configured, not negotiated: no connection is made", ordered.len())})
            };
            notes.entry(f.algorithm_family.clone()).or_default().insert("negotiation".into(), said);
        }
    }
    let by_name_only: BTreeSet<String> =
        uses.iter().filter(|(_, items)| items.iter().all(|i| i.evidence_kind == "identifier")).map(|(n, _)| n.clone()).collect();
    for f in &findings {
        if by_name.get(&f.raw_value).is_some_and(|n| by_name_only.contains(n)) {
            let note = notes.entry(f.algorithm_family.clone()).or_default();
            note.insert("identifier_only".into(), json!(true));
            if f.classification == "pqc_ready" || f.classification == "pqc_pre_standard" {
                note.insert("classification".into(), json!("identifier_only"));
                note.insert("classification_if_used".into(), json!(f.classification));
                note.insert(
                    "reason".into(),
                    json!(format!(
                        "{} is named only in identifiers this scan read as names, not uses (`mlkem_key`, `kyber_exchange`): not counted as post-quantum. Were it used, it would be {}. {}",
                        f.algorithm_family, f.classification, f.reason
                    )),
                );
            }
        }
    }
    // Row 690: a post-quantum family whose every row is, in Python, an import or a type
    // annotation and no call is set aside from the headline and by_role, and says so.
    for family in python_named_only(root, &uses) {
        for f in &findings {
            if by_name.get(&f.raw_value) == Some(&family) && (f.classification == "pqc_ready" || f.classification == "pqc_pre_standard") {
                notes.entry(f.algorithm_family.clone()).or_default().insert(
                    "named_without_a_call".into(),
                    json!(format!(
                        "{} is named only in Python import statements and type annotations, with no call anywhere in the tree: not counted towards post-quantum readiness.",
                        f.algorithm_family
                    )),
                );
                set_aside.insert(f.algorithm_family.clone());
            }
        }
    }
    // Row 594 (scan.py, verified_later): a family whose every row is a decode a verification
    // follows stays a finding, low, and is kept out of weak_count (not_weak, K26a).
    let verified_later: BTreeSet<String> =
        uses.iter().filter(|(_, items)| items.iter().all(|i| truthy(i.extra.get("verified_after")))).map(|(n, _)| n.clone()).collect();
    for f in findings.iter_mut() {
        if by_name.get(&f.raw_value).is_some_and(|n| verified_later.contains(n)) {
            f.severity = "low".into();
            notes.entry(f.algorithm_family.clone()).or_default().insert("verified_after_only".into(), json!(true));
        }
    }
    let headline = Headline {
        findings: findings.clone(),
        roles: roles.clone(),
        roles_outside,
        by_name: by_name.clone(),
        notes: notes.clone(),
        set_aside,
        protected,
        by_name_only,
        verified_later,
        named_at: uses.values().flatten().map(|i| (i.path.clone(), i.line.to_string())).collect(),
    };
    // scan.py: the providers, parameter sets and pinned provider versions the rows name, by
    // detector name; said on the finding (_with_providers) beside the replacement.
    let mut providers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut parameter_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut pins: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut fips: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for item in r.source_findings.iter().chain(r.iac_findings.iter()) {
        if let Some(places) = item.extra.get("fips_provider_configured_in").and_then(Value::as_array).filter(|a| !a.is_empty()) {
            fips.entry(item.algorithm.clone()).or_default().extend(places.iter().filter_map(Value::as_str).map(str::to_string));
        }
        if let Some(p) = item.extra.get("provider").filter(|v| truthy(Some(v))) {
            providers.entry(item.algorithm.clone()).or_default().insert(py_text(p));
        }
        if truthy(item.extra.get("parameter_set")) && item.evidence_kind != "comment" && item.evidence_kind != "ban" {
            parameter_sets.entry(item.algorithm.clone()).or_default().insert(py_text(&item.extra["parameter_set"]));
        }
        if let Some(pin) = item.extra.get("provider_pin").filter(|v| truthy(Some(v))) {
            let provider = item.extra.get("provider").map(py_text).unwrap_or_else(|| "None".into());
            pins.entry(item.algorithm.clone()).or_default().entry(provider).or_default().insert(format!("{} ({})", py_text(&pin["version"]), py_text(&pin["pinned_in"])));
        }
    }
    let findings_out: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut m = f.dump();
            let fam_roles = roles.get(&f.algorithm_family);
            if let Some(s) = crate::remediation::suggest(&m, fam_roles) {
                m.insert("replacement".into(), s);
            }
            if let Some(family) = by_name.get(&f.raw_value) {
                if let Some(p) = providers.get(family) {
                    m.insert("providers".into(), json!(p));
                }
                if let Some(ps) = parameter_sets.get(family) {
                    let mut v: Vec<&String> = ps.iter().collect();
                    v.sort_by(|a, b| (a.chars().count(), a.as_str()).cmp(&(b.chars().count(), b.as_str())));
                    m.insert("parameter_sets".into(), json!(v));
                }
                if let Some(by_provider) = pins.get(family) {
                    let pinned: Map<String, Value> =
                        by_provider.iter().filter(|(_, said)| said.len() == 1).map(|(n, said)| (n.clone(), json!(said.iter().next().unwrap()))).collect();
                    if !pinned.is_empty() {
                        m.insert("provider_pins".into(), Value::Object(pinned));
                    }
                }
                if let Some(places) = fips.get(family) {
                    let by_place = |w: &String| {
                        let (p, l) = w.rsplit_once(':').unwrap_or(("", w.as_str()));
                        (p.to_string(), if !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()) { l.parse::<u64>().unwrap_or(0) } else { 0 })
                    };
                    let mut v: Vec<&String> = places.iter().collect();
                    v.sort_by_key(|w| by_place(w));
                    m.insert("fips_provider_configured_in".into(), json!(v));
                }
            }
            if let Some(n) = notes.get(&f.algorithm_family) {
                for (k, v) in n {
                    m.insert(k.clone(), v.clone());
                }
            }
            Value::Object(m)
        })
        .collect();
    doc.insert("detected_algorithms".into(), json!(detected_v));
    // In the order each family first shows a size, as qrp-mcp's dicts are built.
    let in_order = |f: &dyn Fn(&String) -> Value| Value::Object(size_order.iter().map(|a| (a.clone(), f(a))).collect());
    doc.insert("algorithm_key_sizes".into(), in_order(&|a| json!(algorithm_key_sizes[a])));
    doc.insert("algorithm_key_sizes_observed".into(), in_order(&|a| json!(observed[a])));
    doc.insert("named_but_not_used".into(), json!(named.difference(&detected).collect::<Vec<_>>()));
    doc.insert("named_but_not_used_lines".into(), json!(nbnu_lines));
    doc.insert("findings".into(), json!(findings_out));
    doc.insert("replacement_profile".into(), json!("nist"));
    // scan.py's family_of (detector name -> family), for the suppression pass; taken out of the
    // document by coverage::document.
    doc.insert("_family_of".into(), json!(family_of));
    (doc, headline)
}

/// What the summary is counted from, once every row says whether it is a use.
pub struct Headline {
    findings: Vec<CFinding>,
    roles: Roles,
    roles_outside: Roles,
    by_name: BTreeMap<String, String>,
    notes: BTreeMap<String, Map<String, Value>>,
    pub(crate) set_aside: BTreeSet<String>,
    protected: BTreeSet<String>,
    by_name_only: BTreeSet<String>,
    verified_later: BTreeSet<String>,
    /// The lines that name a family in use.
    named_at: BTreeSet<(String, String)>,
}

type Roles = BTreeMap<String, BTreeMap<&'static str, i64>>;

impl Headline {
    /// `offers.is_ready_too`: a family set aside because its rows only name it is counted where its list is handed on.
    pub fn ready_too(&self, offered: &BTreeSet<String>, findings: &mut Value, set_aside: &mut BTreeSet<String>) {
        let families: BTreeSet<&String> = self.findings.iter().filter(|f| self.by_name.get(&f.raw_value).is_some_and(|n| offered.contains(n))).map(|f| &f.algorithm_family).collect();
        for finding in findings.as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut) {
            let family = finding.get("algorithm_family").and_then(Value::as_str).unwrap_or("").to_string();
            if families.contains(&family) && truthy(finding.shift_remove("available_not_ready").as_ref()) {
                set_aside.remove(&family);
            }
        }
    }
}

/// `_places_by_use`: by family, the places of its rows under `use`, `mention` and `not_established`.
pub type PlacesByUse = BTreeMap<String, BTreeMap<String, Vec<String>>>;

const SAYS_A_FAMILY: [&str; 8] = ["source_code", "iac", "tls_groups", "ssh_kex", "ike_proposals", "static_rsa_kex", "weak_keys", "embedded_keys"];
const USES: [&str; 3] = ["use", "mention", "not_established"];

fn place_of(item: &Value) -> String {
    format!("{}:{}", item["path"].as_str().unwrap_or(""), item["line"])
}

pub fn places_by_use(evidence: &Map<String, Value>, family_of: &BTreeMap<String, String>) -> PlacesByUse {
    let mut out = PlacesByUse::new();
    for category in SAYS_A_FAMILY {
        for item in evidence.get(category).and_then(Value::as_array).into_iter().flatten() {
            let name = ["algorithm", "family", "key_algorithm"].iter().filter_map(|k| item.get(*k).and_then(Value::as_str)).find(|n| !n.is_empty());
            if let Some(name) = name {
                let family = family_of.get(name).cloned().unwrap_or_else(|| name.to_string());
                out.entry(family).or_default().entry(item["use"].as_str().unwrap_or("").to_string()).or_default().push(place_of(item));
            }
        }
    }
    out
}

/// `_count_uses`: on each finding, how many of its rows are a use, a mention and not established.
pub fn count_uses(findings: &mut Value, evidence: &Map<String, Value>, places: &PlacesByUse) {
    let mut at: BTreeMap<String, BTreeMap<&str, usize>> = BTreeMap::new();
    for category in ["ci_pipeline", "embedded_keys"] {
        for item in evidence.get(category).and_then(Value::as_array).into_iter().flatten() {
            *at.entry(place_of(item)).or_default().entry(item["use"].as_str().unwrap_or("")).or_default() += 1;
        }
    }
    for f in findings.as_array_mut().into_iter().flatten() {
        let family = f["algorithm_family"].as_str().unwrap_or("");
        let count = |u: &str| {
            if f["source"].as_str().is_some_and(|s| s.starts_with("repo_")) {
                at.get(f["location"].as_str().unwrap_or("")).and_then(|c| c.get(u)).copied().unwrap_or(0)
            } else {
                places.get(family).and_then(|p| p.get(u)).map_or(0, Vec::len)
            }
        };
        let counts: Map<String, Value> = USES.iter().map(|u| (u.to_string(), json!(count(u)))).collect();
        f["use_counts"] = Value::Object(counts);
    }
}

/// `_by_use`: the findings that may decide the readiness, and the families of them whose use no row settles.
fn by_use<'a>(findings: &[&'a CFinding], places: &PlacesByUse) -> (Vec<&'a CFinding>, BTreeSet<String>) {
    let (mut counted, mut doubt) = (vec![], BTreeSet::new());
    for f in findings {
        let Some(said) = places.get(&f.algorithm_family).filter(|s| !s.contains_key("use")) else {
            counted.push(*f);
            continue;
        };
        if said.contains_key("not_established") {
            counted.push(*f);
            if f.quantum_vulnerable || post_quantum(f) || f.classification == "quantum_resistant_mechanism" {
                doubt.insert(f.algorithm_family.clone());
            }
        }
    }
    (counted, doubt)
}

/// `_outside_tests`: `by_use` of the tree without its test code: a family that only test code names is not in it.
fn outside_tests<'a>(findings: &[&'a CFinding], places: &PlacesByUse, rest: &PlacesByUse) -> (Vec<&'a CFinding>, BTreeSet<String>) {
    let kept: Vec<&CFinding> = findings.iter().copied().filter(|f| rest.contains_key(&f.algorithm_family) || !places.contains_key(&f.algorithm_family)).collect();
    by_use(&kept, rest)
}

/// Values that name something found in use: a doubt beside them takes nothing away.
const DECIDED: [&str; 4] = ["classical_only", "hybrid_partial", "hybrid_pre_standard", "broken_pqc_present"];

/// `_open`: what a decided value could read if the post-quantum families in doubt were used, or null.
fn open(findings: &[&CFinding], doubt: &BTreeSet<String>, set_aside: &BTreeSet<String>, protected: &BTreeSet<String>, places: &PlacesByUse, said: &str) -> Value {
    let pq: BTreeSet<&String> = findings.iter().filter(|f| post_quantum(f)).map(|f| &f.algorithm_family).filter(|f| doubt.contains(*f) && !set_aside.contains(*f)).collect();
    if pq.is_empty() {
        return Value::Null;
    }
    let with: Vec<&CFinding> = findings.iter().copied().filter(|f| !doubt.contains(&f.algorithm_family) || pq.contains(&f.algorithm_family)).collect();
    let could = summarize(&with, set_aside, Some(protected)).pqc_readiness;
    if could == said {
        return Value::Null;
    }
    let count: usize = pq.iter().map(|f| places[*f]["not_established"].len()).sum();
    json!({"could_read": could, "places": count, "because": pq.iter().map(|f| doubted(f, places)).collect::<Vec<_>>()})
}

/// `_settled`: the readiness of what is used and, where the families in doubt would change a value that names
/// nothing in use, what they would make of it.
fn settled(findings: &[&CFinding], doubt: &BTreeSet<String>, set_aside: &BTreeSet<String>, protected: &BTreeSet<String>, nothing: &str) -> (String, Option<String>) {
    let sure: Vec<&CFinding> = findings.iter().copied().filter(|f| !doubt.contains(&f.algorithm_family)).collect();
    let said = if sure.is_empty() { nothing.to_string() } else { summarize(&sure, set_aside, Some(protected)).pqc_readiness };
    if sure.len() == findings.len() || DECIDED.contains(&said.as_str()) {
        return (said, None);
    }
    let whole = summarize(findings, set_aside, Some(protected)).pqc_readiness;
    let changed = (whole != said).then_some(whole);
    (said, changed)
}

/// `_calls_of_no_proven_family`: `crypto_kem_keypair(pk, sk)` under `/* Kyber */` runs outside test code, and no code names its
/// family: what the tree could read with it, how many such calls and where.
fn calls_of_no_proven_family(evidence: &Map<String, Value>, counted: &[&CFinding], set_aside: &BTreeSet<String>, protected: &BTreeSet<String>) -> Option<(String, usize, Vec<String>)> {
    let mut at: BTreeMap<(&str, &str), Vec<String>> = BTreeMap::new();
    for item in ["source_code", "iac"].iter().filter_map(|c| evidence.get(*c)).flat_map(|v| v.as_array().into_iter().flatten()) {
        if let Some(by) = item["family_named_by"].as_str().filter(|_| item["use"] != "mention" && !truthy(item.get("in_test_code"))) {
            at.entry((item["algorithm"].as_str().unwrap(), by)).or_default().push(format!("{}:{}", item["path"].as_str().unwrap(), item["line"]));
        }
    }
    let found: BTreeMap<&str, CFinding> = at.iter().map(|((name, _), at)| (*name, crate::classifier::classify_algorithm(name, "repo_source", &at[0], None))).collect();
    let because = at.iter().map(|((name, by), at)| {
        let what = if crate::classifier::kind_of(&found[name].algorithm_family).as_deref() == Some("key_exchange") { "a key encapsulation" } else { "a signature scheme" };
        let more = if at.len() > 1 { format!(" and {} more", at.len() - 1) } else { String::new() };
        format!("{what} runs at {}{more}, and only {} gives its family, {name}", at[0], if *by == "comment" { "a comment" } else { "a name" })
    });
    let because: Vec<String> = because.collect();
    let all: Vec<&CFinding> = counted.iter().copied().chain(found.values()).collect();
    (!at.is_empty()).then(|| (summarize(&all, set_aside, Some(protected)).pqc_readiness, at.values().map(Vec::len).sum(), because))
}

fn doubted(family: &str, places: &PlacesByUse) -> String {
    let at = &places[family]["not_established"];
    let more = if at.len() > 1 { format!(" and {} more", at.len() - 1) } else { String::new() };
    format!("{family} is named at {}{more}, and no row settles that it is used", at[0])
}

/// `_summary`
#[allow(clippy::too_many_arguments)]
pub fn summary(h: &Headline, mut set_aside: BTreeSet<String>, r: &ScanResult, evidence: &Map<String, Value>, block: &Value, everywhere: &PlacesByUse, rest: &PlacesByUse) -> Value {
    let (by_name, by_name_only, verified_later, notes, protected) = (&h.by_name, &h.by_name_only, &h.verified_later, &h.notes, &h.protected);
    // Batch 0.59.0 K26a (rows 799, 783, 627, 446, 765): the summary and by_role are counted from
    // the findings the result lists; a post-quantum family named only by identifiers is set aside
    // (row 463), a classical one counts.
    let counted: Vec<&CFinding> = h.findings.iter().collect();
    let named_only_of = |f: &CFinding| by_name.get(&f.raw_value).is_some_and(|n| by_name_only.contains(n));
    for f in &counted {
        if named_only_of(f) && (f.classification == "pqc_ready" || f.classification == "pqc_pre_standard") {
            set_aside.insert(f.algorithm_family.clone());
        }
    }
    let named_only: BTreeSet<String> = counted.iter().filter(|f| named_only_of(f)).map(|f| f.algorithm_family.clone()).collect();
    let not_weak: BTreeSet<String> =
        counted.iter().filter(|f| by_name.get(&f.raw_value).is_some_and(|n| verified_later.contains(n))).map(|f| f.algorithm_family.clone()).collect();
    let s = crate::classifier::summarize_not_weak(&counted, &set_aside, Some(protected), &not_weak);
    // Task F (0.63.0): the counts above are of the findings listed; the readiness is of what is used.
    // A family named only in mentions says nothing of it, one whose use no row settles is a doubt.
    let outside = outside_tests(&counted, everywhere, rest);
    let (mut counted, mut doubt) = by_use(&counted, everywhere);
    let open_everywhere = doubt.clone();
    let (mut readiness, mut would_read) = settled(&counted, &doubt, &set_aside, protected, "unknown");
    let mut by_role = by_role(&counted, &doubt, (&h.roles, &h.roles_outside), by_name, &set_aside, protected, &named_only, &outside, everywhere);
    // W17: test code decides only where nothing else does.
    let (mut places, mut test_code) = (everywhere, None);
    let (said, would) = settled(&outside.0, &outside.1, &set_aside, protected, "unknown");
    if crate::headline::SAYS.contains(&said.as_str()) {
        if readiness != said {
            let sure = |(all, doubt): (&[&CFinding], &BTreeSet<String>)| -> BTreeSet<String> { all.iter().map(|f| f.algorithm_family.clone()).filter(|f| !doubt.contains(f)).collect() };
            let families: BTreeSet<String> = &sure((&counted, &doubt)) - &sure((&outside.0, &outside.1));
            test_code = Some(json!({"would_read": readiness, "families": families}));
        }
        (readiness, would_read, places) = (said, would, rest);
        (counted, doubt) = outside;
    }
    let fallbacks: Map<String, Value> =
        notes.iter().filter(|(_, n)| truthy(n.get("fallback_beside_hybrid"))).map(|(fam, n)| (fam.clone(), n["fallback_beside_hybrid"].clone())).collect();
    if !fallbacks.is_empty() {
        if let Some(part) = by_role.get_mut("key_establishment").and_then(Value::as_object_mut) {
            part.insert("fallback_beside_hybrid".into(), Value::Object(fallbacks.clone()));
            // Row 522: a classical proposal offered alone beside an IKE hybrid.
            if part.get("pqc_readiness").and_then(Value::as_str) == Some("pqc_ready") {
                part.insert("pqc_readiness".into(), json!("hybrid_partial"));
                let places: Vec<&str> = fallbacks.values().flat_map(|v| v.as_array().unwrap().iter().filter_map(Value::as_str)).collect();
                part.insert("because".into(), json!([format!("a classical key exchange is offered alone beside the hybrid: {}", places.join(", "))]));
            }
        }
    }
    let standalone: Map<String, Value> =
        notes.iter().filter(|(_, n)| truthy(n.get("standalone_pqc"))).map(|(fam, n)| (fam.clone(), n["standalone_pqc"].clone())).collect();
    if !standalone.is_empty() {
        if let Some(part) = by_role.get_mut("key_establishment").and_then(Value::as_object_mut) {
            part.insert("standalone_pqc".into(), Value::Object(standalone));
        }
    }
    // _withhold_reassurance
    let mut not_established = Value::Null;
    const REASSURING: [&str; 4] = ["pqc_ready", "pqc_pre_standard", "mechanism_protected", "no_quantum_vulnerable_detected"];
    if REASSURING.contains(&readiness.as_str()) {
        let mut because: Vec<String> = vec![];
        let scope = &block["scope"];
        let hidden = block["directories_not_entered"]["count"].as_u64().unwrap_or(0);
        if hidden > 0 {
            because.push(format!("{hidden} director{} could not be entered", if hidden == 1 { "y" } else { "ies" }));
        }
        let linked = block["symlinks_not_followed"]["directories"].as_u64().unwrap_or(0);
        if linked > 0 {
            because.push(format!("{linked} linked director{} not followed", if linked == 1 { "y was" } else { "ies were" }));
        }
        if block["accounts_for_every_file"] != json!(true) {
            because.push("the reasons given for files not read do not add up to the files present".into());
        }
        let reports: u64 = block["not_examined"].as_array().unwrap().iter().filter(|x| x["reason"] == "report_document").map(|x| x["count"].as_u64().unwrap()).sum();
        let unread = scope["files_not_examined"].as_u64().unwrap() - reports;
        if unread > 0 {
            because.push(format!(
                "{unread} of {} files were not read{}; see coverage.not_examined",
                scope["files_present"],
                scope["coverage_pct"].as_f64().map(|p| format!(" ({}% read)", crate::coverage::pct_text(p))).unwrap_or_default()
            ));
        }
        // Row 816: a template names what a file outside the tree would set.
        let named = crate::samples::naming(&r.samples);
        if named > 0 {
            because.push(format!(
                "{named} template{} of a file that is not known to run as written name{} cryptography; see templates",
                if named == 1 { "" } else { "s" },
                if named == 1 { "s" } else { "" }
            ));
        }
        // A zone signed with an algorithm number this scan gives no family (row 102). 0 is
        // DELETE, a signal and not an algorithm.
        for a in &r.protocols {
            match a.get("dnssec_algorithm") {
                None | Some(Value::Null) => {}
                Some(v) if v == &json!(0) => {}
                Some(v) => because.push(format!(
                    "DNSSEC algorithm {v} at {}:{} is not named by this scan",
                    a.get("path").and_then(Value::as_str).unwrap_or(""),
                    a.get("line").map(|l| l.to_string()).unwrap_or_default()
                )),
            }
        }
        let mut named_at = h.named_at.clone();
        // Row 526: a PPK's secret is a shared secret of a known kind, not a key of unknown family.
        for k in &r.embedded_keys {
            if k.get("key_material").and_then(Value::as_str) == Some("shared secret") {
                named_at.insert((k.get("path").and_then(Value::as_str).unwrap_or("").to_string(), k.get("line").map(|v| v.to_string()).unwrap_or_default()));
            }
        }
        for f in &h.findings {
            if f.algorithm_family == "private_key" && f.classification == "unknown" {
                let (path, line) = f.location.rsplit_once(':').unwrap_or(("", &f.location));
                if !named_at.contains(&(path.to_string(), line.to_string())) {
                    because.push(format!("a private key at {} whose algorithm was not determined", f.location));
                }
            }
        }
        if !because.is_empty() {
            not_established = json!({"would_read": readiness, "because": because});
            readiness = "not_established".into();
        }
    }
    // _unestablished_negotiation (row 117).
    let because: Vec<String> = notes
        .iter()
        .filter(|(family, n)| truthy(n.get("negotiation_not_established_by")) && !set_aside.contains(*family))
        .map(|(family, n)| {
            let images: Vec<String> = n["negotiation_not_established_by"].as_array().unwrap().iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
            format!("{} pinned beside {family}: whether that image can negotiate it is not established (evidence.library_support)", images.join(", "))
        })
        .collect();
    if !because.is_empty() {
        let mut changed = true;
        if readiness == "not_established" && !not_established.is_null() {
            not_established["because"].as_array_mut().unwrap().extend(because.into_iter().map(Value::from));
        } else if REASSURING.contains(&readiness.as_str()) || readiness == "hybrid_partial" {
            not_established = json!({"would_read": readiness, "because": because});
            readiness = "not_established".into();
        } else {
            changed = false;
        }
        if changed {
            let p = by_role["key_establishment"]["pqc_readiness"].as_str().unwrap_or("").to_string();
            if REASSURING.contains(&p.as_str()) || p == "hybrid_partial" {
                by_role["key_establishment"]["pqc_readiness"] = json!("not_established");
            }
        }
    }
    if !not_established.is_null() {
        for part in ["key_establishment", "signature"] {
            let p = by_role[part]["pqc_readiness"].as_str().unwrap().to_string();
            if REASSURING.contains(&p.as_str()) {
                by_role[part]["pqc_readiness"] = json!("not_established");
            }
        }
    }
    let mut open = if DECIDED.contains(&readiness.as_str()) { open(&counted, &doubt, &set_aside, protected, places, &readiness) } else { Value::Null };
    if let Some(whole) = would_read {
        let mut because = not_established["because"].as_array().cloned().unwrap_or_default();
        because.extend(doubt.iter().map(|family| json!(doubted(family, places))));
        not_established = json!({"would_read": whole, "because": because});
        readiness = "not_established".into();
    }
    if let Some((could, n, more)) = calls_of_no_proven_family(evidence, &counted, &set_aside, protected) {
        let mut because = open["because"].as_array().cloned().unwrap_or_default();
        because.extend(more.into_iter().map(Value::from));
        open = json!({"could_read": could, "places": open["places"].as_u64().unwrap_or(0) as usize + n, "because": because});
    }
    for part in by_role.as_object_mut().unwrap().values_mut().filter_map(Value::as_object_mut) {
        if part.shift_remove("in_doubt").is_some() {
            let mut because = part.get("because").and_then(Value::as_array).cloned().unwrap_or_default();
            because.extend(part["use_not_established"].as_array().unwrap().iter().map(|f| {
                let family = f.as_str().unwrap();
                json!(doubted(family, if open_everywhere.contains(family) { everywhere } else { rest }))
            }));
            part.insert("because".into(), json!(because));
        }
    }
    let mut parts = Map::new();
    for part in ["key_establishment", "signature", "vrf", "proof", "undetermined"] {
        if let Some(p) = by_role.get(part) {
            parts.insert(part.into(), p["pqc_readiness"].clone());
        }
    }
    let distinct: BTreeSet<String> = parts.values().map(|v| v.to_string()).collect();
    parts.insert("roles_differ".into(), json!(distinct.len() > 1));
    let deprecated_protocols: BTreeSet<String> = r
        .protocols
        .iter()
        .filter(|p| truthy(p.get("deprecated")) && !truthy(p.get("banned")) && truthy(p.get("version")))
        .filter_map(|p| p["version"].as_str().map(str::to_string))
        .collect();
    let mut out = json!({
        "total_findings": s.total_findings,
        "quantum_vulnerable_count": s.quantum_vulnerable_count,
        "pqc_ready_count": s.pqc_ready_count,
        "pqc_pre_standard_count": s.pqc_pre_standard_count,
        "broken_pqc_count": s.broken_pqc_count,
        "weak_count": s.weak_count,
        "highest_severity": s.highest_severity,
        "pqc_readiness": readiness,
        "readiness_by_role": parts,
        "readiness_not_established": not_established,
        "readiness_open": open,
        "deprecated_protocols": deprecated_protocols,
        "by_role": by_role,
    });
    if let Some(set) = test_code {
        out["test_code_set_aside"] = set;
    }
    out
}

/// `_post_quantum` (batch 0.59.0 P3 step 6): ready, pre-standard, or a scheme withdrawn, broken
/// or eliminated.
fn post_quantum(f: &CFinding) -> bool {
    f.classification == "pqc_ready"
        || f.classification == "pqc_pre_standard"
        || (matches!(f.pqc_status.as_deref(), Some("withdrawn" | "broken" | "eliminated")) && f.pqc_family.as_deref().is_some_and(|s| !s.is_empty()))
}

/// `_by_role`
fn by_role(
    findings: &[&CFinding],
    doubt: &BTreeSet<String>,
    (roles, roles_outside): (&Roles, &Roles),
    by_name: &BTreeMap<String, String>,
    set_aside: &BTreeSet<String>,
    protected: &BTreeSet<String>,
    named_only: &BTreeSet<String>,
    outside: &(Vec<&CFinding>, BTreeSet<String>),
    places: &PlacesByUse,
) -> Value {
    let mut parts: BTreeMap<&str, Vec<&CFinding>> = [("key_establishment", vec![]), ("signature", vec![])].into_iter().collect();
    let mut undetermined = BTreeSet::new();
    let mut vrf = vec![];
    let mut proof = vec![];
    for f in findings {
        let kind = classifier::kind_of(&f.algorithm_family);
        match kind.as_deref() {
            Some("vrf") => vrf.push(*f),
            Some("proof") => proof.push(*f),
            _ => {}
        }
        // K26a: a family named only by identifiers is counted, but a name does not say the role.
        if named_only.contains(&f.algorithm_family) {
            if matches!(kind.as_deref(), Some("key_exchange" | "signature" | "public_key")) {
                undetermined.insert(f.algorithm_family.clone());
            }
            continue;
        }
        match kind.as_deref() {
            Some("key_exchange") => parts.get_mut("key_establishment").unwrap().push(f),
            Some("signature") => parts.get_mut("signature").unwrap().push(f),
            Some("public_key") => {
                let name = by_name.get(&f.raw_value).cloned().unwrap_or(f.algorithm_family.clone());
                let empty = BTreeMap::new();
                let seen = roles.get(&name).unwrap_or(&empty);
                let g = |k: &str| seen.get(k).copied().unwrap_or(0);
                for part in ["key_establishment", "signature"] {
                    if g(part) > 0 {
                        parts.get_mut(part).unwrap().push(f);
                    }
                }
                if g("undetermined") > 0 || !(g("key_establishment") > 0 || g("signature") > 0) {
                    undetermined.insert(f.algorithm_family.clone());
                }
            }
            _ => {}
        }
    }
    let held: BTreeSet<&String> = outside.0.iter().map(|f| &f.algorithm_family).collect();
    let of_the_rest = |f: &CFinding, part: Option<&str>| -> bool {
        let Some(part) = part.filter(|_| classifier::kind_of(&f.algorithm_family).as_deref() == Some("public_key")) else { return true };
        roles_outside.get(by_name.get(&f.raw_value).unwrap_or(&f.algorithm_family)).and_then(|seen| seen.get(part)).is_some_and(|n| *n > 0)
    };
    let the_rest_says = crate::headline::SAYS.contains(&settled(&outside.0, &outside.1, set_aside, protected, "unknown").0.as_str());
    // `unsettled` (W22): the families of this role that only rows without proof name, and those whose role no row shows: what
    // the role could read with them, how many places that is and where.
    let unsettled = |said: &str, chosen: &[&CFinding], role: Option<&str>, open_here: &BTreeSet<String>| -> Option<Value> {
        let here: BTreeSet<&String> = chosen.iter().map(|f| &f.raw_value).collect();
        let maybe: Vec<&CFinding> = findings
            .iter()
            .copied()
            .filter(|f| {
                let family = &f.algorithm_family;
                open_here.contains(family) && !set_aside.contains(family)
                    && (here.contains(&f.raw_value) || role.is_some() && undetermined.contains(family) && classifier::kind_of(family).as_deref() == Some("public_key"))
            })
            .collect();
        let sure = chosen.iter().copied().filter(|f| !open_here.contains(&f.algorithm_family));
        let could = summarize(&sure.chain(maybe.iter().copied()).collect::<Vec<_>>(), set_aside, Some(protected)).pqc_readiness;
        let named: BTreeSet<&String> = maybe.iter().map(|f| &f.algorithm_family).collect();
        let count = |family: &str| places.get(family).and_then(|p| p.get("not_established")).map_or(0, |at| at.len());
        let at: Vec<&String> = named.into_iter().filter(|f| count(f) > 0).collect();
        (could != said && !at.is_empty())
            .then(|| json!({"could_read": could, "places": at.iter().map(|f| count(f)).sum::<usize>(), "because": at.iter().map(|f| doubted(f, places)).collect::<Vec<_>>()}))
    };
    let part = |chosen: &[&CFinding], role: Option<&str>| -> Value {
        let fams: BTreeSet<String> = chosen.iter().map(|f| f.algorithm_family.clone()).collect();
        let (mut said, mut would_read) = settled(chosen, doubt, set_aside, protected, "none_found");
        let (mut open_here, mut only_tests) = (doubt.clone(), None);
        let first: Vec<&CFinding> = chosen.iter().copied().filter(|f| held.contains(&f.algorithm_family) && of_the_rest(f, role)).collect();
        let first = settled(&first, &outside.1, set_aside, protected, "none_found");
        if crate::headline::SAYS.contains(&first.0.as_str()) || first.1.is_some() && (said != "classical_only" || the_rest_says) {
            (said, would_read) = first; // a doubt outside the tests stays one
            open_here.extend(outside.1.iter().cloned());
        } else if the_rest_says && !chosen.is_empty() && first.0 == "none_found" && !matches!(said.as_str(), "none_found" | "unknown") {
            only_tests = Some(crate::headline::only_tests(chosen.iter().map(|f| &f.algorithm_family)));
        }
        let unsure: Vec<&String> = fams.intersection(&open_here).collect();
        let mut out = json!({"families": fams, "pqc_readiness": if would_read.is_some() || only_tests.is_some() { "not_established" } else { said.as_str() }});
        if !unsure.is_empty() {
            out["use_not_established"] = json!(unsure);
        }
        if would_read.is_some() {
            out["in_doubt"] = json!(true);
        }
        if let Some(why) = only_tests {
            out["because"] = json!([why]);
        }
        if let Some(still) = unsettled(&said, chosen, role, &open_here) {
            out["readiness_open"] = still;
        }
        out
    };
    let mut out = Map::new();
    out.insert("key_establishment".into(), part(&parts["key_establishment"], Some("key_establishment")));
    out.insert("signature".into(), part(&parts["signature"], Some("signature")));
    if !vrf.is_empty() {
        out.insert("vrf".into(), part(&vrf, None));
    }
    if !proof.is_empty() {
        out.insert("proof".into(), part(&proof, None));
    }
    // Batch 0.59.0 K26a (rows 627, 446): a family whose role could not be read is a part of its own.
    if !undetermined.is_empty() {
        let chosen: Vec<&CFinding> = findings.iter().copied().filter(|f| undetermined.contains(&f.algorithm_family)).collect();
        out.insert("undetermined".into(), part(&chosen, None));
    }
    out.insert("role_not_determined".into(), json!(undetermined));
    Value::Object(out)
}

fn family_of_item(item: &Map<String, Value>) -> Value {
    for k in ["algorithm", "family", "type", "protocol", "command_type", "package"] {
        if truthy(item.get(k)) {
            return item[k].clone();
        }
    }
    Value::Null
}

fn order_key(v: &Value) -> (u8, u8, f64, String) {
    match v {
        Value::Null => (0, 0, 0.0, String::new()),
        Value::Number(n) => (1, 0, n.as_f64().unwrap(), String::new()),
        Value::Bool(b) => (1, 0, if *b { 1.0 } else { 0.0 }, String::new()),
        Value::String(s) => (1, 1, 0.0, s.clone()),
        other => (1, 1, 0.0, other.to_string()),
    }
}

/// `findings_fingerprint`: the SHA-256 of the normalised findings and occurrences.
pub fn fingerprint(findings: &[Value], evidence: &Map<String, Value>) -> String {
    let mut f: Vec<Vec<Value>> = findings
        .iter()
        .map(|f| ["algorithm_family", "raw_value", "classification", "severity"].iter().map(|k| f.get(*k).cloned().unwrap_or(Value::Null)).collect())
        .collect();
    f.sort_by(|a, b| {
        for (x, y) in a.iter().zip(b) {
            let o = order_key(x).partial_cmp(&order_key(y)).unwrap();
            if o != std::cmp::Ordering::Equal {
                return o;
            }
        }
        std::cmp::Ordering::Equal
    });
    let mut occ: Vec<Vec<Value>> = vec![];
    for (cat, items) in evidence {
        for item in items.as_array().into_iter().flatten() {
            let Some(m) = item.as_object() else { continue };
            occ.push(vec![
                json!(cat),
                m.get("path").cloned().unwrap_or(Value::Null),
                m.get("line").cloned().unwrap_or(Value::Null),
                family_of_item(m),
                m.get("role").cloned().unwrap_or(Value::Null),
                m.get("key_size").cloned().unwrap_or(Value::Null),
            ]);
        }
    }
    occ.sort_by(|a, b| {
        for (x, y) in a.iter().zip(b) {
            let o = order_key(x).partial_cmp(&order_key(y)).unwrap();
            if o != std::cmp::Ordering::Equal {
                return o;
            }
        }
        std::cmp::Ordering::Equal
    });
    // {"evidence": [...], "findings": [...]}, sorted keys, compact, UTF-8.
    let material = format!("{{\"evidence\":{},\"findings\":{}}}", serde_json::to_string(&occ).unwrap(), serde_json::to_string(&f).unwrap());
    crate::pki::sha256_hex(material.as_bytes())
}

/// `scan._python_named_only`: detector names whose every use is a row in a `.py` file on a
/// line of `pyast::spans`' names and not of its calls. A file that does not parse answers no.
fn python_named_only(root: &std::path::Path, uses: &BTreeMap<String, Vec<&Finding>>) -> BTreeSet<String> {
    // The files the loop below can open (those of families whose every row is in a .py file),
    // parsed first across threads: a parse depends on the file alone, so the answers are the
    // ones a parse on demand gives.
    let wanted: Vec<&String> = uses
        .values()
        .filter(|items| !items.is_empty() && items.iter().all(|i| i.path.ends_with(".py")))
        .flat_map(|items| items.iter().map(|i| &i.path))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let parsed: Vec<std::sync::Mutex<Option<Option<(BTreeSet<usize>, BTreeSet<usize>)>>>> =
        wanted.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..jobs.min(wanted.len()) {
            scope.spawn(|| loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if k >= wanted.len() {
                    break;
                }
                let got = std::fs::read(root.join(wanted[k])).ok().and_then(|raw| crate::pyast::spans(&raw));
                *parsed[k].lock().unwrap() = Some(got);
            });
        }
    });
    let mut cache: BTreeMap<String, Option<(BTreeSet<usize>, BTreeSet<usize>)>> = wanted
        .iter()
        .zip(parsed)
        .map(|(p, got)| ((*p).clone(), got.into_inner().unwrap().unwrap()))
        .collect();
    let mut out = BTreeSet::new();
    for (name, items) in uses {
        let mut all = !items.is_empty();
        for i in items {
            if !i.path.ends_with(".py") {
                all = false;
                break;
            }
            let got = cache
                .entry(i.path.clone())
                .or_insert_with(|| std::fs::read(root.join(&i.path)).ok().and_then(|raw| crate::pyast::spans(&raw)));
            if !got.as_ref().is_some_and(|(names, calls)| names.contains(&i.line) && !calls.contains(&i.line)) {
                all = false;
                break;
            }
        }
        // `alg: str = "ML-KEM-768"` chooses one (row 1017).
        let chosen = |i: &Finding| std::fs::read(root.join(&i.path)).is_ok_and(|raw| crate::declared::value_names(&crate::text::decode_text_replace(&raw), i.line, &i.algorithm));
        if all && !items.iter().any(|i| chosen(i)) {
            out.insert(name.clone());
        }
    }
    out
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = rp();
    let _ = tp();
}

/// `str(value)` for a scalar field.
fn py_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(b) => (if *b { "True" } else { "False" }).into(),
        other => other.to_string(),
    }
}
