//! qrp-mcp 0.62.0 `implied.py` (row 1012): the algorithms a named protocol policy or profile
//! fixes. The tables, with their sources, are Python's (`rules/implied.json`, written by
//! `tools/export_implied.py`).

use serde_json::{json, Map, Value};
use std::sync::OnceLock;

const IMPLIED_JSON: &str = include_str!("../rules/implied.json");

pub fn tables() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(IMPLIED_JSON).expect("implied json"))
}

/// `implied.fixed`: what the policy or profile a protocol row names fixes; None where no source says.
pub fn fixed(asset: &Value) -> Option<&'static Value> {
    let on = |k: &str| asset.get(k).and_then(Value::as_bool).unwrap_or(false);
    // A mismatch row (row 793) is a place that does not do what the profile fixes.
    if on("banned") || on("profile_mismatch") {
        return None;
    }
    tables()["table"].as_object().unwrap().iter().find_map(|(field, table)| table.get(asset.get(field)?.as_str()?))
}

/// `implied.component`: an algorithm the document holds only because a policy fixes it.
pub fn component(name: &str, bom_ref: &str, implied_by: &[String], sources: &[String]) -> Value {
    let prop = |k: &str, v: &str| json!({"name": format!("qrp:{k}"), "value": v});
    let mut fields: Map<String, Value> = tables()["algorithms"][name].as_object().unwrap().clone();
    let family = fields.shift_remove("family");
    let mut properties = vec![prop("basis", "implied_by_protocol"), prop("seen_in_source", "false")];
    if let Some(f) = family.as_ref().and_then(Value::as_str) {
        properties.push(prop("family", f));
    }
    properties.push(prop("implied_by", &crate::cbom::dumps(&json!(implied_by), false, false)));
    properties.push(prop("implied_source", &sources.join("; ")));
    json!({
        "type": "cryptographic-asset", "bom-ref": bom_ref, "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": fields},
        "properties": properties,
    })
}
