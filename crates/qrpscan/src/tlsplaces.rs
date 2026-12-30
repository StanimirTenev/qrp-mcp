//! scan.py's TLS places after the evidence: `_library_default_key_exchange`,
//! `_authentication_not_read` (rows 164, 167, 175, 200) and `_tls_listeners` (row 490).

use crate::text::{decode_text_replace, py_lstrip, py_strip, splitlines};
use crate::tlsnames::t2c;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::OnceLock;

pub const REASSURING: [&str; 4] = ["pqc_ready", "pqc_pre_standard", "mechanism_protected", "no_quantum_vulnerable_detected"];

fn text(name: &str) -> &'static str {
    t2c()["texts"][name].as_str().unwrap()
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
    }
}

/// `_not_established`
pub fn not_established(summary: &mut Value, because: &[String]) {
    let readiness = summary["pqc_readiness"].as_str().unwrap_or("").to_string();
    if readiness == "not_established" && truthy(summary.get("readiness_not_established")) {
        let said = summary["readiness_not_established"]["because"].as_array_mut().unwrap();
        for b in because {
            if !said.iter().any(|s| s == b.as_str()) {
                said.push(json!(b));
            }
        }
    } else if readiness == "unknown" || REASSURING.contains(&readiness.as_str()) {
        summary["readiness_not_established"] = json!({"would_read": readiness, "because": because});
        summary["pqc_readiness"] = json!("not_established");
    }
}

/// `assets.nginx_statements`: the statements one line holds, the comment cut first.
pub fn nginx_statements(line: &str) -> Vec<&str> {
    let text = line.split('#').next().unwrap_or("");
    if text.matches(';').count() + text.matches('{').count() + text.matches('}').count() <= 1 {
        return vec![text];
    }
    let mut out = vec![];
    let mut start = 0;
    for (i, c) in text.char_indices() {
        if c == '}' {
            out.push(&text[start..i]);
            out.push("}");
            start = i + 1;
        } else if c == ';' || c == '{' {
            out.push(&text[start..i + 1]);
            start = i + 1;
        }
    }
    out.push(&text[start..]);
    out.into_iter().filter(|s| !py_strip(s).is_empty()).collect()
}

struct P {
    cert_file: Regex,
    server: Regex,
    listen: Regex,
    server_name: Regex,
    groups: Regex,
    mlkem: Regex,
}

fn p() -> &'static P {
    static X: OnceLock<P> = OnceLock::new();
    X.get_or_init(|| P {
        cert_file: Regex::new(r#"^\s*(?:(ssl_certificate(?:_key)?|SSLCertificate(?:Key)?File)\s+["']?([^\s;"']+)|bind\s.*?\bcrt\s+["']?([^\s;"']+))"#).unwrap(),
        server: Regex::new(r"^\s*server\s*\{").unwrap(),
        listen: Regex::new(r"^\s*listen\s+([^;]+);").unwrap(),
        server_name: Regex::new(r"^\s*server_name\s+([^;]+);").unwrap(),
        groups: Regex::new(r#"^\s*ssl_ecdh_curve\s+["']?([^;"'\s]+)"#).unwrap(),
        mlkem: Regex::new(r"^mlkem(512|768|1024)$").unwrap(),
    })
}

fn read_lines(root: &Path, rel: &str) -> Option<Vec<String>> {
    std::fs::read(root.join(rel)).ok().map(|raw| splitlines(&decode_text_replace(&raw)))
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `_library_default_key_exchange`
/// Asked of each server (row 1058, tlsservers.rs): while one has no group set, the key exchange of the
/// tree is not established, and the summary names that server.
pub fn library_default_key_exchange(doc: &mut Value, root: &Path) {
    if !truthy(doc.get("tls_termination")) {
        return;
    }
    let protocols: Vec<Value> = doc["evidence"]["protocols"].as_array().cloned().unwrap_or_default();
    let unknown: Vec<String> = protocols
        .iter()
        .filter(|a| a.get("policy_known") == Some(&json!(false)))
        .map(|a| {
            format!(
                "AWS TLS policy {} at {}:{} is not in this scan's table; what it negotiates is not determined",
                crate::tail::as_text(&a["policy"]),
                crate::tail::as_text(&a["path"]),
                crate::tail::as_text(&a["line"])
            )
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !unknown.is_empty() {
        not_established(&mut doc["summary"], &unknown);
    }
    let unpoliced = |a: &Value| a.get("protocol").and_then(Value::as_str) == Some("tls") && truthy(a.get("tls_termination")) && !truthy(a.get("policy"));
    let any_unpoliced = protocols.iter().any(unpoliced);
    let tls = &doc["tls_termination"];
    let group_set = tls["configured_in"].as_array().is_some_and(|a| a.iter().any(|p| p["basis"] == "configured_group"));
    let open_at = crate::tlsservers::not_settled(doc, root);
    if (group_set && open_at.is_empty()) || (!unknown.is_empty() && !any_unpoliced) {
        return;
    }
    let pinned: Vec<Value> = doc["evidence"]["dependencies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| truthy(d.get("version")))
        .map(|d| json!({"package": d["package"], "version": d["version"], "path": d["path"], "line": d["line"]}))
        .collect();
    doc["tls_termination"]["key_exchange"] =
        json!({"configured": if group_set { json!("in_part") } else { json!(false) },
            "statement": text(if group_set { "LIBRARY_DEFAULT_KEY_EXCHANGE_IN_PART" } else { "LIBRARY_DEFAULT_KEY_EXCHANGE" }),
            "not_settled": open_at.iter().map(|x| json!({"path": x.path, "line": x.line, "server": x.server})).collect::<Vec<_>>(),
            "libraries_pinned": pinned});
    if let Some(items) = doc["evidence"]["protocols"].as_array_mut() {
        for a in items.iter_mut() {
            let line = a["line"].as_u64().unwrap_or(0) as usize;
            if unpoliced(a) && (!group_set || !truthy(a.get("banned")) && open_at.iter().any(|x| a["path"] == x.path.as_str() && x.line <= line && line <= x.end)) {
                a["key_exchange"] = json!(text(if group_set { "KEY_EXCHANGE_NOT_SET_HERE" } else { "KEY_EXCHANGE_NOT_SET" }));
            }
        }
    }
    let holds_back = crate::headline::holds_back(&open_at, doc, root);
    let summary = &mut doc["summary"];
    // A family only named (`use_not_established`) answers for no server.
    let count = |k: &str| summary["by_role"]["key_establishment"][k].as_array().map_or(0, Vec::len);
    let doubted = count("use_not_established") > 0;
    let families = count("families") > count("use_not_established");
    let reads_ready = summary["by_role"]["key_establishment"]["pqc_readiness"].as_str().is_some_and(|r| r == "hybrid_partial" || REASSURING.contains(&r));
    // A group of another server, or a post-quantum family found elsewhere in the tree, does not answer
    // for a server that sets none.
    let beside = !open_at.is_empty() && (group_set || families && reads_ready);
    let because = if beside {
        let named: Vec<String> = open_at.iter().map(|x| format!("{} at {}:{}", x.server, x.path, x.line)).collect();
        let more = if named.len() > 10 { format!(" and {} more", named.len() - 10) } else { String::new() };
        vec![format!("{}{more}: TLS is configured and no key exchange is set for it in the files read: the TLS library's default applies and is not resolved (tls_termination.key_exchange)", named[..named.len().min(10)].join(", "))]
    } else if families {
        return;
    } else {
        vec!["TLS is configured and no key exchange is set in the files read: the TLS library's default applies and is not resolved (tls_termination.key_exchange)".to_string()]
    };
    if beside {
        if !holds_back && summary["by_role"]["key_establishment"]["pqc_readiness"] == "hybrid_partial" && summary["pqc_readiness"] == "hybrid_partial" {
            if !open_at.iter().all(|x| crate::claim::claim().in_test_code(&x.path)) {
                summary["tls_question_open"] = json!({"because": because});
            }
            return;
        }
        because_too(&mut summary["by_role"]["key_establishment"], doubted, &because);
    }
    if !families || reads_ready {
        summary["by_role"]["key_establishment"]["pqc_readiness"] = json!("not_established");
    }
    if beside && summary["pqc_readiness"] == "hybrid_partial" {
        // As with a pinned image, row 117.
        summary["readiness_not_established"] = json!({"would_read": "hybrid_partial", "because": because});
        summary["readiness_open"] = Value::Null;
        summary["pqc_readiness"] = json!("not_established");
    }
    not_established(summary, &because);
}

/// A part's reasons: after the ones it has, where a family of it is in doubt.
fn because_too(part: &mut Value, doubted: bool, because: &[String]) {
    let mut all = part.get("because").filter(|_| doubted).and_then(Value::as_array).cloned().unwrap_or_default();
    all.extend(because.iter().map(|b| json!(b)));
    part["because"] = json!(all);
}

/// `_authentication_not_read`
pub fn authentication_not_read(doc: &mut Value, root: &Path) {
    if !truthy(doc.get("tls_termination")) {
        return;
    }
    let names_read: HashSet<String> =
        doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|r| basename(r).to_string()).collect();
    let configs: BTreeSet<String> = doc["tls_termination"]["configured_in"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["path"].as_str().map(str::to_string))
        .collect();
    let mut places = vec![];
    for rel in &configs {
        let Some(lines) = read_lines(root, rel) else { continue };
        for (i, raw) in lines.iter().enumerate() {
            let statements = if raw.contains("ssl_cert") { nginx_statements(raw) } else { vec![raw.as_str()] };
            for st in statements {
                let Some(c) = p().cert_file.captures(st) else { continue };
                let named = c.get(2).or(c.get(3)).unwrap().as_str();
                if !names_read.contains(basename(named)) {
                    places.push(json!({"path": rel, "line": i + 1,
                        "setting": c.get(1).map(|m| m.as_str()).unwrap_or("crt"), "file": named}));
                }
            }
        }
    }
    if places.is_empty() {
        return;
    }
    let because = vec![format!(
        "TLS certificate or key named outside the files read: {} (tls_termination.authentication_not_read)",
        places.iter().map(|p| format!("{}:{}", p["path"].as_str().unwrap(), p["line"])).collect::<Vec<_>>().join(", ")
    )];
    doc["tls_termination"]["authentication_not_read"] = json!({
        "meaning": "certificates and keys a TLS server here is told to load, at paths that are not among the files read: what signs on these servers was not read",
        "count": places.len(), "places": places});
    let summary = &mut doc["summary"];
    let part = summary["by_role"]["signature"]["pqc_readiness"].as_str().unwrap_or("").to_string();
    let doubted = part == "not_established" && truthy(summary["by_role"]["signature"].get("use_not_established"));
    if doubted || part == "none_found" || REASSURING.contains(&part.as_str()) {
        summary["by_role"]["signature"]["pqc_readiness"] = json!("not_established");
        because_too(&mut summary["by_role"]["signature"], doubted, &because);
        not_established(summary, &because);
    }
}

/// `_group_entry`
pub fn group_entry(name: &str) -> Value {
    let low = name.to_lowercase();
    let key = low.replace(['-', '_'], "");
    if let Some(h) = t2c()["hybrids"].get(&low) {
        let halves = h[1].as_array().unwrap();
        let fams: Vec<String> = halves
            .iter()
            .map(|half| {
                let f = half[0].as_str().unwrap();
                match half[1].as_str().filter(|p| !p.is_empty()) {
                    Some(p) if f == "ML-KEM" || f == "Kyber" => format!("{f}-{p}"),
                    Some(p) => format!("{f} {p}"),
                    None => f.to_string(),
                }
            })
            .collect();
        let pq = halves.iter().any(|half| matches!(half[0].as_str(), Some("ML-KEM" | "Kyber" | "NTRU")));
        return json!({"name": name, "families": fams, "post_quantum": pq});
    }
    if let Some(f) = crate::assets::classical_group(&key) {
        return json!({"name": name, "families": [f], "post_quantum": false});
    }
    if let Some(c) = p().mlkem.captures(&key) {
        return json!({"name": name, "families": [format!("ML-KEM-{}", &c[1])], "post_quantum": true});
    }
    json!({"name": name, "families": [], "post_quantum": null})
}

/// `_row_algorithms`
fn row_algorithms(rows: &[&Value]) -> Vec<Value> {
    rows.iter()
        .filter(|r| truthy(r.get("algorithm")))
        .map(|r| {
            let mut m = Map::new();
            m.insert("family".into(), r["algorithm"].clone());
            for k in ["parameter_set", "key_size", "curve"] {
                if let Some(v) = r.get(k) {
                    m.insert(k.into(), v.clone());
                }
            }
            m.insert("confidence".into(), r.get("confidence").cloned().unwrap_or(Value::Null));
            m.insert("named_in_a_path".into(), json!(truthy(r.get("named_in_a_path"))));
            Value::Object(m)
        })
        .collect()
}

/// `str(Path(rel).parent / named)` as it reads on POSIX: the written path relative to the
/// file's directory, `.` parts dropped, joined with `/`. qrp-mcp 0.57.0 on Windows joins with
/// `\`, so there a certificate named relative to a config file in a subdirectory is never among
/// the files read (listed in OTCHET-M1R2C as a suspected qrp-mcp bug; not copied). The five
/// trees give the same output either way.
pub fn dir_join(rel: &str, named: &str) -> String {
    let mut parts: Vec<&str> = rel.split('/').collect();
    parts.pop();
    parts.extend(named.split('/'));
    let parts: Vec<&str> = parts.into_iter().filter(|p| !p.is_empty() && *p != ".").collect();
    if parts.is_empty() { ".".into() } else { parts.join("/") }
}

struct Block {
    line: usize,
    depth: i64,
    listen: Vec<Value>,
    server_name: Vec<String>,
    groups: Vec<(usize, String)>,
    certificates: Vec<(usize, String)>,
}

/// `_tls_listeners`
pub fn tls_listeners(doc: &Value, root: &Path) -> Value {
    let x = p();
    let mut rows: BTreeMap<(String, i64), Vec<&Value>> = BTreeMap::new();
    let mut parsed_in: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for cat in ["source_code", "iac"] {
        for r in doc["evidence"][cat].as_array().into_iter().flatten() {
            let path = r["path"].as_str().unwrap_or("").to_string();
            rows.entry((path.clone(), r["line"].as_i64().unwrap_or(0))).or_default().push(r);
            if r.get("certificate").and_then(|c| c.get("index")) == Some(&json!(1)) {
                parsed_in.entry(path).or_default().push(r);
            }
        }
    }
    let files_read: Vec<&str> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let read: HashSet<&str> = files_read.iter().copied().collect();
    let mut sorted_read: Vec<&str> = read.iter().copied().collect();
    sorted_read.sort();
    let mut places = vec![];
    for rel in &files_read {
        if !crate::tail::is_config(rel) {
            continue;
        }
        let Some(lines) = read_lines(root, rel) else { continue };
        if !lines.iter().any(|l| l.contains("server")) {
            continue;
        }
        let statements: Vec<(usize, &str)> = lines.iter().enumerate().flat_map(|(i, raw)| nginx_statements(raw).into_iter().map(move |s| (i + 1, s))).collect();
        if !statements.iter().any(|(_, s)| x.server.is_match(s)) {
            continue;
        }
        let mut blocks: Vec<Block> = vec![];
        let mut outside_groups: Vec<(usize, String)> = vec![];
        let mut outside_certs: Vec<(usize, String)> = vec![];
        let mut depth: i64 = 0;
        let mut current: Option<Block> = None;
        for &(n, line) in &statements {
            if current.is_none() && x.server.is_match(line) {
                current = Some(Block { line: n, depth, listen: vec![], server_name: vec![], groups: vec![], certificates: vec![] });
            }
            if let (Some(b), Some(c)) = (current.as_mut(), x.listen.captures(line)) {
                let words: Vec<&str> = c[1].split_whitespace().collect();
                if words.iter().skip(1).any(|w| *w == "ssl" || *w == "quic") {
                    let tail = if words[0].starts_with("unix:") { "" } else { words[0].rsplit(':').next().unwrap() };
                    let digit = !tail.is_empty() && tail.chars().all(|c| c.is_numeric());
                    b.listen.push(json!({"line": n, "port": if digit { json!(tail) } else { Value::Null }}));
                }
            }
            if let (Some(b), Some(c)) = (current.as_mut(), x.server_name.captures(line)) {
                b.server_name.extend(c[1].split_whitespace().map(str::to_string));
            }
            let kind = if x.groups.is_match(line) {
                Some(true)
            } else if x.cert_file.is_match(line) && !py_lstrip(line).starts_with("bind") {
                Some(false)
            } else {
                None
            };
            if let Some(is_groups) = kind {
                let entry = (n, line.to_string());
                match (current.as_mut(), is_groups) {
                    (Some(b), true) => b.groups.push(entry),
                    (Some(b), false) => b.certificates.push(entry),
                    (None, true) => outside_groups.push(entry),
                    (None, false) => outside_certs.push(entry),
                }
            }
            depth += line.matches('{').count() as i64 - line.matches('}').count() as i64;
            if current.as_ref().is_some_and(|b| depth <= b.depth) {
                blocks.push(current.take().unwrap());
            }
        }
        for block in blocks {
            if block.listen.is_empty() {
                continue;
            }
            let (mut group_lines, mut where_) = (&block.groups, "in this block");
            if group_lines.is_empty() && !outside_groups.is_empty() {
                group_lines = &outside_groups;
                where_ = "in this file, outside the server block: nginx applies it unless the block or an included file sets its own";
            }
            let groups = if let Some((at, t)) = group_lines.last() {
                let value = x.groups.captures(t).unwrap()[1].to_string();
                json!({"line": at, "set": where_, "groups": value.split(':').filter(|g| !g.is_empty()).map(group_entry).collect::<Vec<_>>()})
            } else {
                json!({"line": null, "groups": [], "set": "not in this file: an included file or the TLS library's default applies, not resolved"})
            };
            let (mut cert_lines, mut where_) = (&block.certificates, "in this block");
            if cert_lines.is_empty() && !outside_certs.is_empty() {
                cert_lines = &outside_certs;
                where_ = "in this file, outside the server block";
            }
            let mut certificates = vec![];
            for (at, t) in cert_lines {
                let c = x.cert_file.captures(t).unwrap();
                let named = c.get(2).map(|m| m.as_str()).unwrap_or("");
                let mut linked: Vec<String> = if named.starts_with('/') {
                    vec![]
                } else {
                    [named.to_string(), dir_join(rel, named)].into_iter().filter(|c| read.contains(c.as_str())).collect::<BTreeSet<_>>().into_iter().collect()
                };
                linked.sort();
                let same_name: Vec<&str> = sorted_read.iter().copied().filter(|f| basename(f) == basename(named) && !linked.iter().any(|l| l == f)).collect();
                let parsed: Vec<&Value> = if linked.len() == 1 { parsed_in.get(&linked[0]).cloned().unwrap_or_default() } else { vec![] };
                let source: Vec<&Value> = if !parsed.is_empty() { parsed.clone() } else { rows.get(&(rel.to_string(), *at as i64)).cloned().unwrap_or_default() };
                let mut algorithms = row_algorithms(&source);
                for (a, r) in algorithms.iter_mut().zip(parsed.iter()) {
                    let fams = &r["certificate"]["signature_algorithm"]["families"];
                    let in_sig = fams.as_array().is_some_and(|f| f.iter().any(|v| *v == a["family"]));
                    a["part"] = json!(if in_sig { "signature on the certificate" } else { "public key" });
                }
                let mut e = Map::new();
                e.insert("line".into(), json!(at));
                e.insert("setting".into(), json!(c.get(1).map(|m| m.as_str())));
                e.insert("set".into(), json!(where_));
                e.insert("file_read".into(), if parsed.is_empty() { json!([]) } else { json!(linked) });
                if !same_name.is_empty() {
                    e.insert("same_file_name_read".into(), json!({"paths": same_name, "linked": false, "basis": "same file name, not established"}));
                }
                e.insert("algorithms".into(), json!(algorithms));
                certificates.push(Value::Object(e));
            }
            places.push(json!({"path": rel, "line": block.line, "listen": block.listen, "server_name": block.server_name,
                "groups": groups, "certificates": certificates}));
        }
    }
    if places.is_empty() {
        return Value::Null;
    }
    json!({"meaning": text("LISTENERS_MEANING"), "count": places.len(), "places": places})
}

/// `_readiness_by_role` (row 200 a), after the passes above may have changed `by_role`: the
/// parts' values beside the headline.
pub fn readiness_by_role(doc: &mut Value) {
    let summary = &mut doc["summary"];
    let mut parts = Map::new();
    for part in ["key_establishment", "signature", "vrf", "proof", "undetermined"] {
        if let Some(p) = summary["by_role"].get(part) {
            parts.insert(part.into(), p["pqc_readiness"].clone());
        }
    }
    let distinct: BTreeSet<String> = parts.values().map(|v| v.to_string()).collect();
    parts.insert("roles_differ".into(), json!(distinct.len() > 1));
    summary["readiness_by_role"] = Value::Object(parts);
}
