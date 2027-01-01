//! The remaining top-level keys of scan.py's result: `test_code`, `oids_not_known`
//! (oids.not_known, row 477), `dependencies_not_in_table` (`_declared_not_known`, row 157) and
//! `layer_disagreements` (row 472).

use crate::tlsnames::t2c;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

fn s6(k: &str) -> &'static Value {
    &t2c()["step6"][k]
}

/// `test_code`, counted over the source and IaC rows as scan_repo counts them.
pub fn test_code(rows: &[&crate::detect::Finding]) -> Value {
    let in_test = rows.iter().filter(|f| f.in_test_code).count();
    json!({"rule": s6("TEST_PATH_RULE"), "meaning": "whether the finding sits in test code; named, not excluded",
        "findings_in_test_code": in_test, "findings_in_other_code": rows.len() - in_test})
}

/// `oids.not_known`: (OID, arc) for each OID one component under a watched arc the table lacks.
pub fn oids_not_known(line: &str) -> Vec<(String, String)> {
    static W: OnceLock<crate::pyre::Regex> = OnceLock::new();
    if !line.contains("5.5.7.6.") && !line.contains("101.3.4.3.") {
        return vec![];
    }
    let w = W.get_or_init(|| crate::pyre::Regex::new(r"(?<![\d.])(1\.3\.6\.1\.5\.5\.7\.6|2\.16\.840\.1\.101\.3\.4\.3)\.(\d+)(?![\d.])").unwrap());
    let oids = &crate::certificates::pki_tables()["oids"];
    w.captures_iter(line)
        .filter_map(Result::ok)
        .map(|c| (c.get(0).unwrap().as_str().to_string(), c.get(1).unwrap().as_str().to_string()))
        .filter(|(oid, _)| oids.get(oid).is_none())
        .collect()
}

/// The `oids_not_known` rows of one file.
pub fn oids_rows(rel: &str, lines: &[String], in_test: bool) -> Vec<Value> {
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        for (oid, arc) in oids_not_known(line) {
            out.push(json!({"path": rel, "line": i + 1, "oid": oid, "arc": arc, "statement": s6("OIDS_NOT_KNOWN"), "in_test_code": in_test}));
        }
    }
    out
}

/// `_declared_not_known`
pub fn declared_not_known(root: &std::path::Path, files_read: &[String]) -> Value {
    let mut packages = vec![];
    for rel in files_read {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        if !["requirements.txt", "pyproject.toml", "Pipfile", "package.json", "pom.xml", "build.gradle", "build.gradle.kts"].contains(&name) {
            continue;
        }
        let Ok(raw) = std::fs::read(root.join(rel)) else { continue };
        let lines = crate::text::splitlines(&crate::text::decode_text_replace(&raw));
        let parent = {
            let mut p: Vec<&str> = rel.split('/').collect();
            p.pop();
            p.last().copied().unwrap_or("")
        };
        for (p, n) in crate::deps::declared_not_known(name, parent, &lines) {
            packages.push(json!({"path": rel, "line": n, "package": p}));
        }
    }
    json!({"meaning": "packages declared in requirements.txt, pyproject.toml, Pipfile, package.json, pom.xml or build.gradle(.kts) that this scan's library table does not hold: whether they carry cryptography -- a provider's SDK doing TLS or signing inside -- is not determined",
        "count": packages.len(), "packages": packages})
}

/// `_layer_disagreements` (row 472)
pub fn layer_disagreements(doc: &Value) -> Value {
    let hybrid_groups: HashSet<&str> = s6("TLS_HYBRID_GROUPS").as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let in_use: HashSet<(String, i64)> = doc["evidence"]["source_code"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| !matches!(i.get("evidence_kind").and_then(Value::as_str), Some("comment" | "ban")) && i.get("in_test_code") != Some(&json!(true)))
        .map(|i| (i["path"].as_str().unwrap_or("").to_string(), i["line"].as_i64().unwrap_or(0)))
        .collect();
    let mut groups: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut order: Vec<String> = vec![];
    for h in doc["hybrid_names"].as_array().into_iter().flatten() {
        let (path, line) = (h["path"].as_str().unwrap_or("").to_string(), h["line"].as_i64().unwrap_or(0));
        if hybrid_groups.contains(h["name"].as_str().unwrap_or("")) && in_use.contains(&(path.clone(), line)) {
            let layer = groups.entry(path.clone()).or_insert_with(|| {
                order.push(path.clone());
                json!({"path": path, "line": line, "setting": "TLS group setting", "value": [], "post_quantum": true}).as_object().unwrap().clone()
            });
            layer.insert("post_quantum".into(), json!(true));
            layer.get_mut("value").unwrap().as_array_mut().unwrap().push(h["name"].clone());
        }
    }
    for g in doc["evidence"]["tls_groups"].as_array().into_iter().flatten() {
        if g.get("in_test_code") == Some(&json!(true)) {
            continue;
        }
        let path = g["path"].as_str().unwrap_or("").to_string();
        let layer = groups.entry(path.clone()).or_insert_with(|| {
            order.push(path.clone());
            let setting = g.get("setting").filter(|s| s.as_str().is_some_and(|x| !x.is_empty())).cloned().unwrap_or(json!("TLS group setting"));
            json!({"path": path, "line": g["line"], "setting": setting, "value": [], "post_quantum": false}).as_object().unwrap().clone()
        });
        let v = layer.get_mut("value").unwrap().as_array_mut().unwrap();
        if !v.contains(&g["group"]) {
            v.push(g["group"].clone());
        }
    }
    let claim = crate::claim::claim();
    let policies: Vec<Map<String, Value>> = doc["evidence"]["protocols"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p.get("protocol").and_then(Value::as_str) == Some("tls") && p.get("policy").is_some_and(|v| !v.is_null() && v != "") && p.get("post_quantum").is_some() && !claim.in_test_code(p["path"].as_str().unwrap_or("")))
        .map(|p| {
            let pq = p["post_quantum"].as_bool().unwrap_or(false);
            json!({"path": p["path"], "line": p["line"], "setting": "load balancer TLS policy", "value": [p["policy"]], "post_quantum": pq,
                "owners": p.get("owners").cloned().unwrap_or(Value::Null), "owners_source": p.get("owners_source").cloned().unwrap_or(Value::Null)})
            .as_object()
            .unwrap()
            .clone()
        })
        .collect();
    let layers: Vec<Map<String, Value>> = order.iter().map(|p| groups[p].clone()).chain(policies.iter().cloned()).collect();
    let kinds: BTreeSet<bool> = layers.iter().map(|l| l["post_quantum"].as_bool().unwrap_or(false)).collect();
    if policies.is_empty() || groups.is_empty() || kinds.len() < 2 {
        return json!([]);
    }
    let mut sorted = layers.clone();
    sorted.sort_by(|a, b| (a["path"].as_str(), a["line"].as_i64()).cmp(&(b["path"].as_str(), b["line"].as_i64())));
    let weaker = sorted.iter().find(|l| l["post_quantum"] != json!(true)).unwrap();
    let owner = policies.iter().find(|p| p.get("owners").is_some_and(|o| o.as_array().is_some_and(|a| !a.is_empty())));
    let group_paths: Vec<&String> = groups.keys().collect();
    let policy_paths: BTreeSet<&str> = policies.iter().filter_map(|p| p["path"].as_str()).collect();
    json!([{
        "status": "open",
        "question": "post-quantum key exchange",
        "layers": sorted.iter().map(|l| l.iter().filter(|(k, _)| *k != "owners" && *k != "owners_source").map(|(k, v)| (k.clone(), v.clone())).collect::<Map<String, Value>>()).collect::<Vec<_>>(),
        "weaker": {"path": weaker["path"], "line": weaker["line"], "value": weaker["value"], "post_quantum": false},
        "governs": s6("LAYERS_GOVERN"),
        "owners": owner.map(|o| o["owners"].clone()).unwrap_or(json!([])),
        "owners_source": owner.map(|o| o["owners_source"].clone()).unwrap_or(Value::Null),
        "link": {"established": false, "basis": format!("link not established: this version does not read which listener, target group or upstream joins {} to {}",
            group_paths.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "), policy_paths.into_iter().collect::<Vec<_>>().join(", "))},
    }])
}

/// `findings_fingerprint`'s rules and meaning beside the digest.
pub fn fingerprint_block(sha: &str) -> Value {
    json!({"sha256": sha, "format": "qrp-mcp findings fingerprint 1", "rules": s6("FINGERPRINT_RULES"),
        "meaning": "the same findings give the same fingerprint on every run and at every --level; the sha256 printed for the file is its integrity, which the read times change"})
}

/// `scan.coverage_fingerprint`: the SHA-256 of what was not read, and why.
pub fn coverage_fingerprint(coverage: &Value) -> Value {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let mut entries: Vec<Vec<String>> = vec![];
    for part in list(&coverage["not_examined"]) {
        let paths = list(&part["paths"]);
        entries.extend(paths.iter().map(|p| vec![text(&part["reason"]), text(p)]));
        let count = part["count"].as_u64().unwrap_or(0);
        if (paths.len() as u64) < count {
            entries.push(vec![text(&part["reason"]), String::new(), (count - paths.len() as u64).to_string()]);
        }
    }
    for (reason, part) in [
        ("directory_not_entered", "directories_not_entered"),
        ("symlink_not_followed", "symlinks_not_followed"),
        ("examined_without_result", "examined_without_result"),
    ] {
        entries.extend(list(&coverage[part]["paths"]).iter().map(|p| vec![reason.to_string(), text(p.get("path").unwrap_or(p))])); // a link is {path, kind, target, reason}
    }
    entries.extend(list(&coverage["examined_partly"]["items"]).iter().map(|i| vec![text(&i["reason"]), text(&i["path"]), text(&i["label"]), text(&i["line"])]));
    for left_out in list(&coverage["scope"]["files_excluded_before_counting"]["directories"]) {
        entries.extend(list(&left_out["paths"]).iter().map(|p| vec!["excluded directory".to_string(), text(p)]));
        if let Some(more) = left_out["paths_not_listed"].as_u64().filter(|n| *n > 0) {
            entries.push(vec!["excluded directory".to_string(), text(&left_out["directory"]), more.to_string(), text(&left_out["paths_not_listed_sha256"])]);
        }
    }
    if !coverage["passes_not_finished"].is_null() {
        entries.push(vec!["pass_not_finished".to_string(), String::new()]);
    }
    entries.sort();
    entries.dedup();
    json!({"sha256": crate::pki::sha256_hex(serde_json::to_string(&entries).unwrap().as_bytes()), "format": "qrp-mcp coverage fingerprint 1",
        "rules": s6("COVERAGE_FINGERPRINT_RULES"),
        "meaning": "two scans with the same value left out the same files for the same reasons; it does not say that they read the same content (`coverage.corpus.content_digest` does)"})
}
