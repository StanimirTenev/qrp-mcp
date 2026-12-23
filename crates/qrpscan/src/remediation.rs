//! `remediation.suggest` of qrp-mcp 0.57.0 under the default profile (nist): the replacement a
//! classical or weak finding gets. The tables are qrp-mcp's (`tools/export_pki.py`).

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

fn t() -> &'static Value {
    &crate::certificates::pki_tables()["remediation"]
}

/// `_cite`
fn cite(names: &Value) -> Value {
    let sources = &t()["sources"];
    json!(names
        .as_array()
        .into_iter()
        .flatten()
        .map(|n| {
            let s = &sources[n.as_str().unwrap_or("")];
            json!({"standard": n, "what": s[0], "url": s[1]})
        })
        .collect::<Vec<_>>())
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `suggest(finding, roles, "nist")`
pub fn suggest(finding: &Map<String, Value>, roles: Option<&BTreeMap<&'static str, i64>>) -> Option<Value> {
    let cls = finding.get("classification").and_then(Value::as_str);
    let fam = finding.get("algorithm_family").and_then(Value::as_str).unwrap_or("");
    let role_family = fam == "RSA" || fam == "EC";
    if cls == Some("classical_vulnerable") {
        if let Some(row) = t()["by_family"].get(fam) {
            let mut options: Vec<Value> = row["options"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|o| json!({"use": o["use"], "for": o["for"], "sources": cite(&o["standards"])}))
                .collect();
            let mut note = row["note"].as_str().unwrap_or("").to_string();
            let roles = roles.filter(|_| role_family);
            if let Some(roles) = roles {
                let get = |k: &str| roles.get(k).copied().unwrap_or(0);
                let undetermined = get("undetermined");
                let mut kept = vec![];
                for mut option in options {
                    let role = if option["for"].as_str().unwrap_or("").starts_with("key establishment") { "key_establishment" } else { "signature" };
                    let seen = get(role);
                    if seen != 0 || undetermined != 0 {
                        option["lines_with_this_role"] = json!(seen);
                        option["lines_undetermined"] = json!(undetermined);
                        kept.push(option);
                    }
                }
                options = kept;
                note = format!(
                    "Role read from each line of code: {} signature, {} key establishment, {undetermined} undetermined -- a key generated or declared on a line is used elsewhere, and one line cannot say how. {}",
                    get("signature"),
                    get("key_establishment"),
                    t()["hybrid"].as_str().unwrap()
                );
            }
            let mut out = Map::new();
            out.insert("kind".into(), json!("suggestion, not applied"));
            out.insert("options".into(), json!(options));
            out.insert("note".into(), json!(note));
            if let Some(roles) = roles {
                let seen: Map<String, Value> = ["signature", "key_establishment", "undetermined"]
                    .iter()
                    .filter_map(|k| roles.get(k).map(|n| (k.to_string(), json!(n))))
                    .collect();
                out.insert("roles_seen".into(), Value::Object(seen));
            }
            if !truthy(row.get("options")) {
                out.insert("sources".into(), cite(&row["standards"]));
            }
            if fam == "RSA" && truthy(finding.get("weak_key")) {
                out.insert("note".into(), json!(format!("{} {note}", t()["weak_rsa"].as_str().unwrap())));
                out.insert("sources_first_step".into(), cite(&json!(["SP 800-131A r2"])));
            }
            return Some(Value::Object(out));
        }
    }
    if cls == Some("deprecated_weak") {
        let row = if truthy(finding.get("pqc_family")) {
            &t()["unstandardised_pqc"]
        } else {
            t()["weak"].get(fam)?
        };
        return Some(json!({
            "kind": "suggestion, not applied",
            "options": [{"use": row["use"], "for": "replacement", "sources": cite(&row["standards"])}],
            "note": row["note"],
        }));
    }
    None
}
