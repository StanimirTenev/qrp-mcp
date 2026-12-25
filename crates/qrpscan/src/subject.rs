//! qrp-mcp 0.62.0 `subject.py` (row 1014): what the CBOM describes, as the person says it. The
//! forms are Python's (`rules/implied.json`, section `subject`).

use crate::implied::tables;
use serde_json::{json, Map, Value};

fn is_form(form: &str, identifier: &str) -> bool {
    let pattern = format!(r"\A(?:{})\z", tables()["subject"][form].as_str().unwrap());
    regex::Regex::new(&pattern).expect("subject form").is_match(identifier)
}

/// `subject.problem`: why this pair is refused, or None.
pub fn problem(kind: Option<&str>, identifier: Option<&str>) -> Option<String> {
    let types = tables()["subject"]["types"].as_array().unwrap();
    if let Some(k) = kind.filter(|k| !types.iter().any(|t| t == k)) {
        return Some(format!("subject type '{k}' is not one of product, deployment, service, system"));
    }
    let identifier = identifier?;
    let Some(kind) = kind else {
        return Some("a subject identifier needs a subject type (product, deployment, service or system): the type decides which form the identifier has".into());
    };
    if kind == "product" {
        (!is_form("purl", identifier)).then(|| format!("the identifier of a product is a package URL, such as pkg:generic/example@1.0; not one: '{identifier}'"))
    } else {
        (!is_form("tag", identifier))
            .then(|| format!("the identifier of a {kind} is a tag URI (RFC 4151), such as tag:example.org,2026:{kind}/example; not one: '{identifier}'"))
    }
}

/// `subject.fields`: what the pair adds to `metadata.component`.
pub fn fields(kind: Option<&str>, identifier: Option<&str>) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(kind) = kind else { return out };
    let mut properties = vec![json!({"name": "pkic:profile:subjectType", "value": kind})];
    match identifier {
        Some(id) if kind == "product" => {
            out.insert("purl".into(), json!(id));
        }
        Some(id) => properties.push(json!({"name": "pkic:profile:subjectIdentifier", "value": id})),
        None => {}
    }
    out.insert("properties".into(), json!(properties));
    out
}
