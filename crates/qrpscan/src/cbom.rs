//! `cyclonedx.build` of qrp-mcp 0.57.0: the CycloneDX 1.6 CBOM from one scan document.
//!
//! A pure function of the scan JSON, ported function by function, so it can be checked on
//! qrp-mcp's own scan output (the transformation alone) as well as on qrpscan's. The tables
//! are qrp-mcp's (`tools/export_pki.py`, section `cbom`).

use crate::certificates::pki_tables;
use crate::claim::claim;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const NS: &str = "qrp:";

fn t() -> &'static Value {
    &pki_tables()["cbom"]
}

// -- Python's json.dumps, str() and repr() -----------------------------------------------------

fn py_number(n: &serde_json::Number) -> String {
    if n.is_i64() || n.is_u64() {
        return n.to_string();
    }
    let s = n.to_string();
    // repr(float): an exponent carries its sign ("1e+16"), and a whole number ".0".
    if let Some(i) = s.find('e') {
        if !s[i + 1..].starts_with('-') && !s[i + 1..].starts_with('+') {
            return format!("{}e+{}", &s[..i], &s[i + 1..]);
        }
        return s;
    }
    if !s.contains('.') { format!("{s}.0") } else { s }
}

fn dumps_str(s: &str, ensure_ascii: bool, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if ensure_ascii && (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn dumps_into(v: &Value, ensure_ascii: bool, sort_keys: bool, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&py_number(n)),
        Value::String(s) => dumps_str(s, ensure_ascii, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dumps_into(x, ensure_ascii, sort_keys, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            let mut keys: Vec<&String> = m.keys().collect();
            if sort_keys {
                keys.sort();
            }
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                dumps_str(k, ensure_ascii, out);
                out.push_str(": ");
                dumps_into(&m[k], ensure_ascii, sort_keys, out);
            }
            out.push('}');
        }
    }
}

/// `json.dumps(v, ensure_ascii=..., sort_keys=...)` with the default separators.
pub fn dumps(v: &Value, ensure_ascii: bool, sort_keys: bool) -> String {
    let mut s = String::new();
    dumps_into(v, ensure_ascii, sort_keys, &mut s);
    s
}

/// `str(value)` for a scalar.
fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => (if *b { "True" } else { "False" }).into(),
        Value::Number(n) => py_number(n),
        Value::String(s) => s.clone(),
        other => dumps(other, true, false),
    }
}

/// `repr(str)`.
fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(q);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == q => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(q);
    out
}

fn repr_opt(v: Option<&str>) -> String {
    v.map(py_repr).unwrap_or_else(|| "None".into())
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

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn is_int(v: Option<&Value>) -> bool {
    v.is_some_and(|v| v.is_i64() || v.is_u64())
}

fn sha256_hex(b: &[u8]) -> String {
    crate::pki::sha256_hex(b)
}

fn prop(name: &str, value: impl Into<String>) -> Value {
    json!({"name": format!("{NS}{name}"), "value": value.into()})
}

// -- small helpers -----------------------------------------------------------------------------

/// `_ref`
pub fn ref_(prefix: &str, name: &str) -> String {
    let low = name.to_lowercase();
    let mut out = String::new();
    let mut dash = false;
    for c in low.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
            dash = false;
        } else if !dash {
            out.push('-');
            dash = true;
        }
    }
    format!("{prefix}:{}", out.trim_matches('-'))
}

fn in_list(key: &str, v: &str) -> bool {
    t()[key].as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some(v)))
}

fn fixed_size(family: &str) -> Option<i64> {
    t()["fixed_size"].get(family).and_then(Value::as_i64)
}

/// `_primitive`
fn primitive(family: &str, items: Option<&[&Value]>) -> String {
    if family == "RSA" || family == "EC" {
        if let Some(items) = items {
            let roles: BTreeSet<Option<&str>> = items.iter().map(|i| i.get("role").and_then(Value::as_str)).collect();
            if roles.len() == 1 && roles.contains(&Some("signature")) {
                return "signature".into();
            }
            if roles.len() == 1 && roles.contains(&Some("key_establishment")) {
                return (if family == "RSA" { "pke" } else { "key-agree" }).into();
            }
            return (if family == "RSA" { "pke" } else { "unknown" }).into();
        }
    }
    if let Some(p) = t()["primitive_by_family"].get(family).and_then(Value::as_str) {
        return p.into();
    }
    if in_list("kem_families", family) {
        return "kem".into();
    }
    let kind = crate::classifier::kind_of(family).unwrap_or_default();
    t()["primitive_by_kind"].get(&kind).and_then(Value::as_str).unwrap_or("unknown").into()
}

/// `_classical_strength`
fn classical_strength(family: &str, sizes: &[i64]) -> Option<i64> {
    if let Some(v) = t()["fixed_strength"].get(family).and_then(Value::as_i64) {
        return Some(v);
    }
    if sizes.len() != 1 {
        return None;
    }
    if in_list("ifc_ffc", family) {
        return t()["ifc_ffc_strength"].get(sizes[0].to_string()).and_then(Value::as_i64);
    }
    if in_list("ecc", family) {
        return t()["ecc_strength"].as_array().unwrap().iter().find(|e| sizes[0] >= e[0].as_i64().unwrap()).map(|e| e[1].as_i64().unwrap());
    }
    None
}

fn pqc_lookup(table: &str, family: &str, set: Option<&str>) -> Option<Value> {
    let set = set?;
    t()[table].as_array()?.iter().find(|e| e[0][0].as_str() == Some(family) && e[0][1].as_str() == Some(set)).map(|e| e[1].clone())
}

/// `_m4_fields`: (fields, oid, the parameter sets when several).
fn m4_fields(family: &str, primitive: &str, sizes: &[i64], in_use: &[&Value]) -> (Map<String, Value>, Option<String>, Vec<String>) {
    let sets: Vec<String> = in_use
        .iter()
        .filter(|i| truthy(i.get("parameter_set")))
        .map(|i| py_str(&i["parameter_set"]))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let curves: Vec<String> = in_use
        .iter()
        .filter(|i| truthy(i.get("curve")))
        .flat_map(|i| py_str(&i["curve"]).split(',').map(|c| crate::text::py_strip(c).to_string()).filter(|c| !c.is_empty()).collect::<Vec<_>>())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let one_set = if sets.len() == 1 { Some(sets[0].as_str()) } else { None };
    let mut fields = Map::new();
    if sizes.len() != 1 {
        if let Some(o) = one_set {
            fields.insert("parameterSetIdentifier".into(), json!(o));
        }
    }
    let curve = t()["fixed_curve"].get(family).and_then(Value::as_str).map(str::to_string).or_else(|| (curves.len() == 1).then(|| curves[0].clone()));
    if let Some(c) = curve {
        fields.insert("curve".into(), json!(c));
    }
    let functions = t()["functions_by_family"].get(family).or_else(|| t()["functions_by_primitive"].get(primitive));
    if let Some(f) = functions.filter(|f| truthy(Some(f))) {
        fields.insert("cryptoFunctions".into(), f.clone());
    }
    if let Some(strength) = classical_strength(family, sizes) {
        fields.insert("classicalSecurityLevel".into(), json!(strength));
    }
    if in_list("shor_broken", family) {
        fields.insert("nistQuantumSecurityLevel".into(), json!(0));
    } else if let Some(c) = pqc_lookup("pqc_category", family, one_set) {
        fields.insert("nistQuantumSecurityLevel".into(), c);
    }
    let oid = t()["oid_by_family"]
        .get(family)
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| pqc_lookup_oid(family, one_set));
    (fields, oid, if sets.len() > 1 { sets } else { vec![] })
}

fn pqc_lookup_oid(family: &str, set: Option<&str>) -> Option<String> {
    let set = set?;
    pki_tables()["pqc_oid"].as_array()?.iter().find(|e| e[0][0].as_str() == Some(family) && e[0][1].as_str() == Some(set)).and_then(|e| e[1].as_str().map(str::to_string))
}

/// `_group_size`
fn group_size(name: &str) -> Option<String> {
    static R: std::sync::OnceLock<crate::pyre::Regex> = std::sync::OnceLock::new();
    let r = R.get_or_init(|| {
        let p = &t()["group_size"];
        crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()).unwrap()
    });
    let c = r.captures(crate::text::py_strip(name)).ok().flatten()?;
    if c.get(5).is_some() {
        return Some("256".into());
    }
    if c.get(6).is_some() {
        return Some("448".into());
    }
    if let Some(g) = c.get(7) {
        return t()["ssh_modp"].get(g.as_str()).map(py_str);
    }
    (1..=4).find_map(|i| c.get(i).map(|m| m.as_str().to_string()))
}

/// `_listener_algorithm`
fn listener_algorithm(a: &Value) -> String {
    let size = if truthy(a.get("parameter_set")) { a.get("parameter_set") } else { a.get("key_size") };
    let family = py_str(&a["family"]);
    let name = match size.filter(|v| truthy(Some(v))) {
        Some(sz) if ["ML-DSA", "ML-KEM", "SLH-DSA"].contains(&family.as_str()) => format!("{family}-{}", py_str(sz)),
        Some(sz) => format!("{family} {}", py_str(sz)),
        None => family,
    };
    let part = if truthy(a.get("part")) { format!(", {}", py_str(&a["part"])) } else { String::new() };
    let path = if truthy(a.get("named_in_a_path")) { " (named in a path)" } else { "" };
    format!("{name}{part}{path}")
}

/// `_protocol_label`
fn protocol_label(a: &Value) -> String {
    let g = |k: &str| a.get(k).map(py_str).unwrap_or_else(|| "None".into());
    if truthy(a.get("profile")) {
        return g("profile") + if truthy(a.get("profile_mismatch")) { " (profile does not match the algorithm)" } else { "" };
    }
    if a.get("basis").and_then(Value::as_str) == Some("key_size_floor") {
        let floor = if truthy(a.get("key_size_floor")) { g("key_size_floor") } else { "none".into() };
        return format!("TLS minimum RSA key size {floor} ({})", g("setting"));
    }
    if truthy(a.get("insecure_renegotiation")) {
        return format!("TLS insecure renegotiation allowed ({})", g("setting"));
    }
    if truthy(a.get("listener")) {
        return format!("TLS listener ({})", g("listener"));
    }
    if a.get("basis").and_then(Value::as_str) == Some("configured_pin") {
        let d = if truthy(a.get("pin_digest")) { g("pin_digest") } else { "digest not named".into() };
        return format!("TLS public-key pin ({d})");
    }
    if truthy(a.get("peer_verification")) {
        return format!("TLS peer verification {} ({})", g("peer_verification"), g("verification_setting"));
    }
    if a.get("basis").and_then(Value::as_str) == Some("firmware_defaults") {
        return format!("FortiOS firmware defaults ({})", g("firmware"));
    }
    if truthy(a.get("channel")) {
        return format!("IBM MQ channel {} ({})", g("channel"), g("setting"));
    }
    if truthy(a.get("tls_disabled")) {
        return format!("TLS disabled ({})", g("setting"));
    }
    if truthy(a.get("weak_crypto_allowed")) {
        return format!("Strong cryptography off ({})", g("setting"));
    }
    if truthy(a.get("security_policy")) {
        return format!("OPC UA SecurityPolicy {}", g("security_policy"));
    }
    if truthy(a.get("policy")) {
        return g("policy") + if truthy(a.get("default_applied")) { " (default: ssl_policy absent)" } else { "" };
    }
    if truthy(a.get("product")) {
        let v = if truthy(a.get("version")) { g("version") } else { "IKE".into() };
        return format!("{v} ({})", g("product"));
    }
    if a.get("dnssec_algorithm").is_some_and(|v| !v.is_null()) {
        return format!("DNSSEC algorithm {} (not named by this scan)", g("dnssec_algorithm"));
    }
    if a.get("basis").and_then(Value::as_str) == Some("encrypted_at_rest") {
        let head = if a["protocol"].as_str() == Some("age") { "age" } else { "OpenPGP" };
        let tail = if truthy(a.get("recipient_family")) { format!(" ({} recipient)", g("recipient_family")) } else { String::new() };
        return format!("{head} encryption at rest{tail}");
    }
    if truthy(a.get("version")) {
        return g("version");
    }
    g("protocol").to_uppercase()
}

fn family_of_item<'a>(family_of: &'a HashMap<String, String>, item: &'a Value) -> Option<&'a str> {
    let a = item.get("algorithm").and_then(Value::as_str)?;
    Some(family_of.get(a).map(String::as_str).unwrap_or(a))
}

/// `_OCCURRENCE_FIELDS` (row 1030): a field of the evidence row, the tag it puts before
/// `additionalContext`, the values that put it. The table is Python's; a field is added there.
fn occurrence_fields() -> impl Iterator<Item = (&'static str, Option<&'static str>, Option<&'static Vec<Value>>)> {
    t()["occurrence_fields"].as_array().unwrap().iter().map(|f| (s(&f[0]), f[1].as_str(), f[2].as_array()))
}

/// `_said_of_place`
fn said_of_place(item: &Value) -> Map<String, Value> {
    occurrence_fields()
        .filter_map(|(field, _, _)| {
            let own = item.get(field).filter(|v| truthy(Some(v)));
            let said = if field == "evidence_kind" { own.or(item.get("basis").filter(|v| truthy(Some(v)))) } else { own };
            said.map(|v| (field.to_string(), v.clone()))
        })
        .collect()
}

/// `_why_named`: why this row is no occurrence, or None where it is one. `use` decides (row 1031); a
/// row whose use is not established is for `set_apart`. Without the field (a scan written
/// before 0.63.0) the kind of evidence does.
fn why_named(item: &Value) -> Option<&str> {
    let of = |k: &str| item.get(k).and_then(Value::as_str);
    let kind = if truthy(item.get("banned")) { Some("ban") } else { of("evidence_kind") };
    let usage = of("use");
    let no_use = matches!(kind, Some("comment" | "ban"));
    // A call that runs, of a family only a comment names, is no sighting of the family either: it stands there with its operation.
    if usage == Some("mention") || (usage.is_none() || of("family_named_by").is_some()) && no_use {
        return match kind {
            Some("comment") => of("not_a_use_rule").filter(|r| !r.is_empty()).or(kind),
            Some("ban") => kind,
            _ => Some("mention"),
        };
    }
    if of("build_state") == Some("off") {
        return Some("build_off");
    }
    // The net of `unseen.rs` found what refers to the constant, or could not follow it: no "unused".
    (matches!(of("offered"), Some("constant" | "declared_only")) && usage == Some("not_established") && of("use_reason") != Some(crate::unseen::REASON)).then_some("unused_constant")
}

/// `_in_doubt`: the file does not settle whether this place is a use (row 1031).
fn in_doubt(occurrence: &Value) -> bool {
    occurrence["_row"]["use"] == "not_established"
}

/// `_family_said`: the family of an algorithm's component, or of a variant's.
fn family_said(c: &Value) -> Option<String> {
    let said = c["properties"].as_array().into_iter().flatten().find(|p| p["name"] == "qrp:family").and_then(|p| p["value"].as_str());
    said.or_else(|| c["name"].as_str().filter(|_| c["cryptoProperties"]["assetType"] == "algorithm")).map(str::to_string)
}

/// `_set_apart`: an occurrence is a place where the algorithm is used. Where a component has such a
/// place, the ones whose use is not established stand beside it, in `qrp:not_established`; where it has
/// none, they stay its occurrences and `qrp:use` says that all are in doubt. A library is left alone.
/// One line has one answer for one family: where another component of the family uses it on the same line, the open place
/// is counted and not listed.
fn set_apart(components: &mut [Value]) {
    let place = |o: &Value, family: &str| (o["location"].to_string(), o["line"].to_string(), family.to_string());
    let used: std::collections::HashSet<(String, String, String)> = components
        .iter()
        .filter_map(|c| family_said(c).map(|family| (c, family)))
        .flat_map(|(c, family)| c.pointer("/evidence/occurrences").and_then(Value::as_array).into_iter().flatten().filter(|o| !in_doubt(o)).map(move |o| place(o, &family)).collect::<Vec<_>>())
        .collect();
    for c in components.iter_mut().filter(|c| c["type"] == "cryptographic-asset") {
        let Some(places) = c.pointer("/evidence/occurrences").and_then(Value::as_array) else { continue };
        let (doubt, settled): (Vec<Value>, Vec<Value>) = places.iter().cloned().partition(in_doubt);
        if doubt.is_empty() {
            continue;
        }
        let family = family_said(c);
        let open: Vec<&Value> = doubt.iter().filter(|o| !family.as_ref().is_some_and(|f| used.contains(&place(o, f)))).collect();
        let listed: Vec<Value> = open
            .iter()
            .take(NAMED_LISTED)
            .map(|o| {
                let mut m = json!({"location": o["location"], "line": o["line"], "context": o["additionalContext"]});
                for k in ["operation", "use_reason", "build_gate"] {
                    if truthy(o["_row"].get(k)) {
                        m[k] = o["_row"][k].clone();
                    }
                }
                m
            })
            .collect();
        let mut more = vec![];
        if settled.is_empty() {
            more.push(prop("use", "not_established"));
            let evidence = c["evidence"].as_object_mut().unwrap();
            evidence.shift_remove("occurrences");
            if evidence.is_empty() {
                c.as_object_mut().unwrap().shift_remove("evidence");
            }
        } else {
            c["evidence"]["occurrences"] = json!(settled);
        }
        if open.len() < doubt.len() {
            more.push(prop("used_on_the_same_line:count", (doubt.len() - open.len()).to_string()));
        }
        if !open.is_empty() {
            more.extend(cut("not_established", open.len()));
            more.extend([prop("not_established", dumps(&json!(listed), false, false)), prop("not_established:count", open.len().to_string())]);
        }
        c["_apart"] = json!(doubt); // `reached_properties` reads them too
        c.as_object_mut().unwrap().entry("properties").or_insert_with(|| json!([])).as_array_mut().unwrap().extend(more);
    }
}

/// `_NOT_A_USE`: a comment or a ban, which the scan itself does not count.
fn not_a_use(item: &Value) -> bool {
    matches!(item.get("evidence_kind").and_then(Value::as_str), Some("comment" | "ban"))
}

/// `_context`
fn context(item: &Value) -> String {
    let text = if truthy(item.get("excerpt")) { py_str(&item["excerpt"]) } else { item.get("description").map(py_str).unwrap_or_default() };
    context_with(item, text)
}

fn context_with(item: &Value, text: String) -> String {
    let mut tags = String::new();
    for (field, tag, values) in occurrence_fields() {
        let value = item.get(field).filter(|v| truthy(Some(v)));
        if let (Some(tag), Some(value)) = (tag, value) {
            if values.is_none_or(|known| known.contains(value)) {
                tags.push_str(&tag.replace("{}", &py_str(value)));
            }
        }
    }
    if item.get("role").and_then(Value::as_str) == Some("non_security_use") {
        tags.push_str("[non_security_use]");
    }
    if truthy(item.get("key_location")) && item.get("command_type").is_none() {
        tags.push_str(&format!("[key: {}]", py_str(&item["key_location"])));
    }
    if truthy(item.get("owners")) {
        let owners: Vec<String> = item["owners"].as_array().unwrap().iter().map(py_str).collect();
        tags.push_str(&format!("[owners: {} per {}]", owners.join(" "), item.get("owners_source").map(py_str).unwrap_or_default()));
    } else if truthy(item.get("unowned_by")) {
        tags.push_str(&format!("[owners: none per {}]", py_str(&item["unowned_by"])));
    }
    if tags.is_empty() { text } else { format!("{tags} {text}") }
}

/// `_named_not_used` (row 977): where the family is named and not used. On one variant's component, a row
/// that names the family or another variant says which (row 1043).
fn named_not_used(located: &[&Value], family: &str, family_of: &HashMap<String, String>, variant: Option<&str>) -> Vec<Value> {
    located
        .iter()
        .filter(|i| family_of_item(family_of, i) == Some(family) && why_named(i).is_some())
        .map(|i| {
            let said = parameter(i).map(|p| p.0);
            let names = (variant.is_some() && said.as_deref() != variant).then(|| said.map(|l| format!("{family}-{l}")).unwrap_or_else(|| family.to_string()));
            named(i, None, names)
        })
        .collect()
}

/// `_named`: one entry of `qrp:named_not_used`.
fn named(item: &Value, text: Option<&str>, names: Option<String>) -> Value {
    let mut m = Map::new();
    m.insert("location".into(), item["path"].clone());
    m.insert("line".into(), item["line"].clone());
    m.insert("rule".into(), json!(why_named(item)));
    let own = || if truthy(item.get("excerpt")) { item["excerpt"].clone() } else { item.get("description").cloned().unwrap_or(json!("")) };
    m.insert("context".into(), text.filter(|t| !t.is_empty()).map(|t| json!(t)).unwrap_or_else(own));
    for k in ["operation", "use_reason", "build_gate"] {
        if truthy(item.get(k)) {
            m.insert(k.into(), item[k].clone());
        }
    }
    if let Some(n) = names {
        m.insert("names".into(), json!(n));
    }
    Value::Object(m)
}

/// `_evidence`: the places of one asset. The rows that use it are its occurrences, the others are named.
fn evidence(component: &mut Value, group: &[&Value], text: impl Fn(&Value) -> Option<String>) {
    let used: Vec<Value> = group
        .iter()
        .filter(|i| why_named(i).is_none())
        .map(|i| match text(i) {
            Some(t) => occurrence_with(i, &json!(t)),
            None => occurrence(i),
        })
        .collect();
    if !used.is_empty() {
        component["evidence"] = json!({"occurrences": used});
    }
    component["_named"] = group.iter().filter(|i| why_named(i).is_some()).map(|i| named(i, text(i).as_deref(), None)).collect();
}

/// `_cut`: said before a list that is cut, by the list's own name.
fn cut(name: &str, count: usize) -> Option<Value> {
    (count > NAMED_LISTED).then(|| {
        prop(&format!("{name}:not_listed"), format!("{} of {count} places are not in qrp:{name}; the scan's JSON has every one", count - NAMED_LISTED))
    })
}

/// `_NAMED_LISTED`: how many entries the property spells out; `qrp:named_not_used:count` has the whole number.
const NAMED_LISTED: usize = 50;

/// `NAMED_ONLY`: what a reader who knows none of our properties sees on an asset that is only named.
const NAMED_ONLY: &str = "Named in the files read; no place that uses it was found.";

/// `_named_only`: an asset with no place of use, only names, is `scope: excluded` with a description,
/// both the schema's own fields. Not one that an asset in use points to.
fn named_only(components: &mut [Value], dependencies: &[Value]) {
    fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::String(x) => out.push(x),
            Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            Value::Object(o) => o.values().for_each(|x| strings(x, out)),
            _ => {}
        }
    }
    let at: HashMap<&str, &Value> = components.iter().map(|c| (s(&c["bom-ref"]), c)).collect();
    let mut waiting: Vec<&str> = components.iter().filter(|c| c.get("evidence").is_some() || c.get("_named").and_then(Value::as_array).is_none_or(Vec::is_empty)).map(|c| s(&c["bom-ref"])).collect();
    let mut used: BTreeSet<String> = waiting.iter().map(|r| r.to_string()).collect();
    while let Some(r) = waiting.pop() {
        let mut to = vec![];
        strings(&at[r]["cryptoProperties"], &mut to);
        dependencies.iter().filter(|d| d["ref"] == r).for_each(|d| strings(&d["dependsOn"], &mut to));
        for x in to.into_iter().filter(|x| at.contains_key(x)) {
            if used.insert(x.to_string()) {
                waiting.push(x);
            }
        }
    }
    for c in components.iter_mut().filter(|c| !used.contains(s(&c["bom-ref"]))) {
        c["scope"] = json!("excluded");
        c["description"] = json!(NAMED_ONLY);
    }
}

/// `_named_properties`: the two properties of a component's places that name and do not use (`_named`).
fn named_properties(components: &mut [Value]) {
    for c in components.iter_mut() {
        let named = c.as_object_mut().unwrap().remove("_named").and_then(|n| n.as_array().cloned()).unwrap_or_default();
        if !named.is_empty() {
            let list = dumps(&json!(named[..named.len().min(NAMED_LISTED)]), false, false);
            c["properties"].as_array_mut().unwrap().extend(cut("named_not_used", named.len()));
            c["properties"].as_array_mut().unwrap().extend([prop("named_not_used", list), prop("named_not_used:count", named.len().to_string())]);
        }
    }
}

/// `_occurrence`: `_row` is the row itself, which `confidence_properties` reads and `build_for`
/// takes out (row 1043).
fn occurrence(item: &Value) -> Value {
    json!({"location": item["path"], "line": item["line"], "additionalContext": context(item), "_row": item})
}

/// The row with the basis of its asset, where it has none of its own.
fn with_basis(item: &Value, basis: &str) -> Value {
    let mut row = item.clone();
    row.as_object_mut().unwrap().entry("basis").or_insert(json!(basis));
    row
}

fn occurrence_with(item: &Value, text: &Value) -> Value {
    json!({"location": item["path"], "line": item["line"], "additionalContext": context_with(item, s(text).to_string()), "_row": item})
}

fn place(item: &Value) -> String {
    format!("{}:{}", py_str(&item["path"]), py_str(&item["line"]))
}

/// `_finding_properties`: what a finding says beyond its classification.
fn finding_properties(finding: &Value) -> Vec<Value> {
    let mut props = vec![];
    if truthy(finding.get("not_enabled")) {
        props.push(prop("not_enabled", py_str(&finding["not_enabled"]["basis"])));
    }
    // Row 991 (qrp-mcp 0.61.0): the family's rows by preprocessor state, and why it is not counted.
    if truthy(finding.get("build_states")) {
        props.push(prop("build_states", dumps(&finding["build_states"], true, false)));
    }
    if truthy(finding.get("not_built_by_default")) {
        props.push(prop("not_built_by_default", py_str(&finding["not_built_by_default"])));
    }
    if truthy(finding.get("available_not_ready")) {
        props.push(prop("available_not_ready", py_str(&finding["available_not_ready"])));
    }
    for (k, flag) in [("identifier_only", true), ("named_without_a_call", true), ("verified_after_only", true)] {
        if truthy(finding.get(k)) && flag {
            props.push(prop(k, "true"));
        }
    }
    if truthy(finding.get("classification_if_used")) {
        props.push(prop("classification_if_used", py_str(&finding["classification_if_used"])));
    }
    if truthy(finding.get("providers")) {
        props.push(prop("providers", dumps(&finding["providers"], false, false)));
        props.push(prop("provider_validation", s(&t()["provider_validation"])));
    }
    if truthy(finding.get("provider_pins")) {
        props.push(prop("provider_pins", dumps(&finding["provider_pins"], false, false)));
    }
    if truthy(finding.get("fips_provider_configured_in")) {
        let places: Vec<String> = finding["fips_provider_configured_in"].as_array().unwrap().iter().map(py_str).collect();
        props.push(prop(
            "provider_configuration",
            format!("FIPS provider activated in {}; whether the process running this code loads that configuration is not in the files", places.join(", ")),
        ));
    }
    for k in ["not_negotiable_by", "fallback_beside_hybrid", "standalone_pqc"] {
        if truthy(finding.get(k)) {
            props.push(prop(k, dumps(&finding[k], false, false)));
        }
    }
    props
}

/// `_FROM_ROWS`: a variant says these from its own rows only (row 1043).
const FROM_ROWS: [&str; 7] =
    ["build_states", "providers", "provider_pins", "fips_provider_configured_in", "not_negotiable_by", "fallback_beside_hybrid", "standalone_pqc"];

/// `_of_rows`: the finding as these rows alone say it.
fn of_rows(finding: &Value, rows: &[&Value], scan: &Value) -> Map<String, Value> {
    let mut out: Map<String, Value> = finding.as_object().unwrap().iter().filter(|(k, _)| !FROM_ROWS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    let places: BTreeSet<String> = rows.iter().map(|r| place(r)).collect();
    let used: Vec<&&Value> = rows.iter().filter(|r| !not_a_use(r)).collect();
    let state = |s: &str| used.iter().filter(|r| r.get("build_state").and_then(Value::as_str).unwrap_or("active") == s).count();
    if state("conditional") + state("off") > 0 {
        out.insert("build_states".into(), json!({"active": state("active"), "conditional": state("conditional"), "off": state("off")}));
    }
    let providers: BTreeSet<String> = rows.iter().filter(|r| truthy(r.get("provider"))).map(|r| py_str(&r["provider"])).collect();
    if !providers.is_empty() {
        out.insert("providers".into(), json!(providers));
    }
    let mut pins: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in rows.iter().filter(|r| truthy(r.get("provider_pin"))) {
        let pin = &r["provider_pin"];
        pins.entry(py_str(&r["provider"])).or_default().insert(format!("{} ({})", py_str(&pin["version"]), py_str(&pin["pinned_in"])));
    }
    let pins: Map<String, Value> = pins.into_iter().filter(|(_, said)| said.len() == 1).map(|(k, said)| (k, json!(said.first()))).collect();
    if !pins.is_empty() {
        out.insert("provider_pins".into(), Value::Object(pins));
    }
    let listed = |v: Option<&Value>| -> Vec<String> { v.and_then(Value::as_array).into_iter().flatten().map(py_str).collect() };
    let mut keep = |key: &str, values: Vec<String>| {
        if !values.is_empty() {
            out.insert(key.into(), json!(values));
        }
    };
    let fips: BTreeSet<String> = rows.iter().flat_map(|r| listed(r.get("fips_provider_configured_in"))).collect();
    keep("fips_provider_configured_in", listed(finding.get("fips_provider_configured_in")).into_iter().filter(|p| fips.contains(p)).collect());
    if truthy(finding.get("not_negotiable_by")) {
        let images: BTreeSet<String> = scan["evidence"]
            .get("library_support")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|s| truthy(s.get("not_negotiable")) && listed(s.get("group_places")).iter().any(|p| places.contains(p)))
            .map(|s| format!("{} ({})", py_str(&s["image"]), place(s)))
            .collect();
        keep("not_negotiable_by", images.into_iter().collect());
    }
    keep("fallback_beside_hybrid", listed(finding.get("fallback_beside_hybrid")).into_iter().filter(|p| places.contains(p)).collect());
    let alone: BTreeSet<String> = rows.iter().filter(|r| truthy(r.get("standalone_pqc"))).map(|r| place(r)).collect();
    keep("standalone_pqc", alone.into_iter().collect());
    if !used.is_empty() && used.iter().all(|r| r.get("evidence_kind").and_then(Value::as_str) == Some("identifier")) {
        out.insert("identifier_only".into(), json!(true));
    }
    if !used.is_empty() && used.iter().all(|r| truthy(r.get("verified_after"))) {
        out.insert("verified_after_only".into(), json!(true));
    }
    out
}

/// `_parameter`
fn parameter(item: &Value) -> Option<(String, Map<String, Value>)> {
    let mut f = Map::new();
    if truthy(item.get("parameter_set")) {
        let p = py_str(&item["parameter_set"]);
        f.insert("parameter_set".into(), json!(p));
        return Some((p, f));
    }
    if truthy(item.get("curve")) {
        let c = py_str(&item["curve"]);
        if !c.contains(',') {
            f.insert("curve".into(), json!(c));
            if is_int(item.get("key_size")) {
                f.insert("key_size".into(), item["key_size"].clone());
            }
            return Some((c, f));
        }
    }
    if is_int(item.get("key_size")) {
        f.insert("key_size".into(), item["key_size"].clone());
        return Some((py_str(&item["key_size"]), f));
    }
    None
}

/// `_size_and_status`
fn size_and_status(family: &str, finding: &Value, sizes: &[i64], curve: Option<&str>) -> Vec<Value> {
    let sized = pki_tables()["classifier"]["min_bits"].get(family).is_some();
    if !sized || finding.get("classification").and_then(Value::as_str) != Some("classical_vulnerable") {
        return vec![];
    }
    let (said, size): (String, Option<i64>) = if sizes.len() == 1 {
        (sizes[0].to_string(), Some(sizes[0]))
    } else if sizes.len() > 1 {
        ("several: see qrp:observedKeySizes".into(), sizes.iter().min().copied())
    } else if let Some(c) = curve.filter(|c| !c.is_empty()) {
        let key = c.to_lowercase().replace("nist ", "");
        (format!("set by the curve {c}"), t()["curve_bits"].get(&key).and_then(Value::as_i64))
    } else {
        ("undetermined".into(), None)
    };
    let mut out = vec![prop("key_size", said)];
    if let Some((mut status, mut source)) = crate::classifier::classical_status(family, size) {
        if sizes.len() > 1 {
            source = format!("for the smallest, {} bits: {source}", sizes.iter().min().unwrap());
            status = status.clone();
        }
        out.push(prop("classical_status", status));
        out.push(prop("classical_status_source", source));
    }
    out
}

type ByParameter<'a> = BTreeMap<String, (Map<String, Value>, Vec<&'a Value>)>;

/// `_parameter_components`
fn parameter_components(family: &str, finding: &Value, by_parameter: &ByParameter, family_by_ref: &mut HashMap<String, String>, scan: &Value, beside: bool) -> Vec<Value> {
    let mut labels: Vec<&String> = by_parameter.keys().collect();
    labels.sort_by(|a, b| {
        let ka = by_parameter[*a].0.get("key_size").and_then(Value::as_i64).unwrap_or(0);
        let kb = by_parameter[*b].0.get("key_size").and_then(Value::as_i64).unwrap_or(0);
        (ka, a.as_str()).cmp(&(kb, b.as_str()))
    });
    let mut out = vec![];
    for label in labels {
        let (fields, items) = &by_parameter[label];
        let sizes: Vec<i64> = fields.get("key_size").and_then(Value::as_i64).into_iter().collect();
        let prim = primitive(family, Some(items));
        let (m4, oid, _) = m4_fields(family, &prim, &sizes, items);
        let identifier = fields.get("parameter_set").map(py_str).or_else(|| (!sizes.is_empty()).then(|| sizes[0].to_string()));
        let name = fields.get("name").map_or_else(|| format!("{family}-{label}"), py_str);
        let mut ap = Map::new();
        ap.insert("primitive".into(), json!(prim));
        if let Some(i) = identifier {
            ap.insert("parameterSetIdentifier".into(), json!(i));
        }
        for (k, v) in m4 {
            ap.insert(k, v);
        }
        let mut cp = Map::new();
        cp.insert("assetType".into(), json!("algorithm"));
        cp.insert("algorithmProperties".into(), Value::Object(ap));
        if let Some(o) = oid {
            cp.insert("oid".into(), json!(o));
        }
        let mut props = vec![
            prop("classification", s(&finding["classification"])),
            prop("quantum_vulnerable", if truthy(finding.get("quantum_vulnerable")) { "true" } else { "false" }),
            prop("family", family),
        ];
        for key in ["pqc_family", "pqc_status"] {
            if truthy(finding.get(key)) {
                props.push(prop(key, py_str(&finding[key])));
            }
        }
        props.extend(size_and_status(family, finding, &sizes, fields.get("curve").and_then(Value::as_str)));
        let mut said = of_rows(finding, items, scan);
        if beside {
            // The family's own component is written, and counts the states of all.
            said.shift_remove("build_states");
            said.shift_remove("not_built_by_default");
        }
        props.extend(finding_properties(&Value::Object(said)));
        let mut c = Map::new();
        c.insert("type".into(), json!("cryptographic-asset"));
        c.insert("bom-ref".into(), json!(ref_("crypto", &name)));
        c.insert("name".into(), json!(name));
        c.insert("cryptoProperties".into(), Value::Object(cp));
        c.insert("properties".into(), json!(props));
        if items.iter().all(|i| truthy(i.get("in_test_code"))) {
            c.insert("scope".into(), json!("excluded"));
        }
        family_by_ref.insert(ref_("crypto", &name), family.to_string());
        let mut c = Value::Object(c);
        evidence(&mut c, items, |_| None);
        out.push(c);
    }
    out
}

/// `_key_components`
fn key_components(scan: &Value, components: &[Value], family_by_ref: &HashMap<String, String>) -> Vec<Value> {
    let mut at: HashMap<(String, String), Vec<String>> = HashMap::new();
    for c in components {
        if c.pointer("/cryptoProperties/assetType").and_then(Value::as_str) != Some("algorithm") {
            continue;
        }
        for o in c.pointer("/evidence/occurrences").and_then(Value::as_array).into_iter().flatten() {
            at.entry((py_str(&o["location"]), dumps(&o["line"], true, false))).or_default().push(s(&c["bom-ref"]).to_string());
        }
    }
    let mut keys: Vec<(&str, &Value)> = vec![];
    for k in scan["evidence"]["embedded_keys"].as_array().into_iter().flatten() {
        keys.push((if k.get("key_material").and_then(Value::as_str) == Some("shared secret") { "secret-key" } else { "private-key" }, k));
    }
    for k in scan["evidence"].get("source_code").and_then(Value::as_array).into_iter().flatten() {
        if k.get("key_material").and_then(Value::as_str) == Some("public key") {
            keys.push(("public-key", k));
        }
    }
    let mut out = vec![];
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (kind, k) in keys {
        let family = if kind == "private-key" { k.get("key_algorithm") } else { k.get("algorithm") };
        let family = family.filter(|v| truthy(Some(v))).map(py_str);
        let size = k.get("key_size").filter(|v| is_int(Some(v)));
        let mut rcm = Map::new();
        rcm.insert("type".into(), json!(kind));
        if let Some(f) = &family {
            let refs: Vec<&String> = at
                .get(&(py_str(&k["path"]), dumps(&k["line"], true, false)))
                .map(|v| v.iter().filter(|r| family_by_ref.get(*r) == Some(f)).collect())
                .unwrap_or_default();
            if refs.iter().collect::<BTreeSet<_>>().len() == 1 {
                rcm.insert("algorithmRef".into(), json!(refs[0]));
            }
        }
        if let Some(sz) = size {
            rcm.insert("size".into(), sz.clone());
        }
        let ppk = k.get("type").and_then(Value::as_str) == Some("strongSwan PPK secret");
        let name = if kind == "secret-key" {
            // Row 795: a framework's secret (ASP.NET machineKey, SECRET_KEY) by its own type.
            let label = if ppk { "PPK (RFC 8784) secret key".to_string() } else if truthy(k.get("type")) { py_str(&k["type"]) } else { "Secret key".into() };
            format!("{label}{}", size.map(|s| format!(", {} bits", py_str(s))).unwrap_or_default())
        } else if let Some(f) = &family {
            format!("{}{}", size.map(|s| format!("{f}-{}", py_str(s))).unwrap_or_else(|| f.clone()), if kind == "private-key" { " private key" } else { " public key" })
        } else {
            "Embedded private key material".into()
        };
        let mut place = format!("{kind}|{}|{}", py_str(&k["path"]), py_str(&k["line"]));
        if kind == "secret-key" && !ppk {
            // Row 795: two keys of one machineKey element.
            place += &format!("|{}", k.get("type").map(py_str).unwrap_or_else(|| "None".into()));
        }
        if !seen.insert(place.clone()) {
            continue;
        }
        let r = format!("{}-{}", ref_(kind, &format!("{}-{}", py_str(&k["path"]), py_str(&k["line"]))), &sha256_hex(place.as_bytes())[..8]);
        let mut props = vec![];
        if truthy(k.get("curve")) {
            props.push(prop("curve", py_str(&k["curve"])));
        }
        if truthy(k.get("key_unread")) {
            props.push(prop("key_unread", py_str(&k["key_unread"])));
        } else if kind == "private-key" && family.is_none() {
            props.push(prop("key_unread", "family_not_named"));
        }
        let ctx = if truthy(k.get("excerpt")) { py_str(&k["excerpt"]) } else { k.get("description").map(py_str).unwrap_or_default() };
        let mut c = Map::new();
        c.insert("type".into(), json!("cryptographic-asset"));
        c.insert("bom-ref".into(), json!(r));
        c.insert("name".into(), json!(name));
        c.insert("cryptoProperties".into(), json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm}));
        c.insert("evidence".into(), json!({"occurrences": [occurrence_with(&with_basis(k, "key_material"), &json!(ctx))]}));
        if truthy(k.get("in_test_code")) {
            c.insert("scope".into(), json!("excluded"));
        }
        if !props.is_empty() {
            c.insert("properties".into(), json!(props));
        }
        out.push(Value::Object(c));
    }
    out
}

/// `_certificate_components`
fn certificate_components(located: &[&Value], algorithm_refs: &BTreeSet<String>) -> Vec<Value> {
    let mut certs: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for item in located {
        if truthy(item.get("certificate")) && !not_a_use(item) {
            certs.entry(py_str(&item["certificate"]["sha256"])).or_default().push(item);
        }
    }
    let algorithm_ref = |family: Option<&str>, detail: Option<String>| -> Option<String> {
        let family = family?;
        // The parameter set, curve or size of this key first: that component holds its own row.
        let mut names = vec![];
        if let Some(d) = detail {
            names.push(format!("{family}-{d}"));
        }
        names.push(family.to_string());
        names.into_iter().map(|n| ref_("crypto", &n)).find(|r| algorithm_refs.contains(r))
    };
    let mut keys: BTreeSet<String> = BTreeSet::new();
    let mut out = vec![];
    for (digest, rows) in certs {
        let cert = &rows[0]["certificate"];
        let key = &cert["public_key"];
        let mut properties = Map::new();
        properties.insert("subjectName".into(), cert["subject"].clone());
        properties.insert("issuerName".into(), cert["issuer"].clone());
        properties.insert("notValidBefore".into(), cert["not_before"].clone());
        properties.insert("notValidAfter".into(), cert["not_after"].clone());
        let sig_fams: Vec<String> = cert["signature_algorithm"]["families"].as_array().map(|a| a.iter().map(py_str).collect()).unwrap_or_default();
        let detail = ["curve", "parameter_set", "size"].iter().find(|k| truthy(key.get(**k))).map(|k| py_str(&key[*k]));
        let self_checked = truthy(cert.get("self_signature_verified")) && !truthy(key.get("composite"));
        if let Some(r) = algorithm_ref(sig_fams.first().map(String::as_str), if self_checked { detail.clone() } else { None }) {
            properties.insert("signatureAlgorithmRef".into(), json!(r));
        }
        let mut nested = None;
        if truthy(key.get("algorithm")) && !truthy(key.get("composite")) {
            let alg = py_str(&key["algorithm"]);
            let key_ref = ref_("public-key", &match &detail {
                Some(d) => format!("{alg}-{d}"),
                None => alg.clone(),
            });
            if keys.insert(key_ref.clone()) {
                let mut material = Map::new();
                material.insert("type".into(), json!("public-key"));
                if let Some(r) = algorithm_ref(Some(&alg), detail.clone()) {
                    material.insert("algorithmRef".into(), json!(r));
                }
                if truthy(key.get("size")) {
                    material.insert("size".into(), key["size"].clone());
                }
                let mut cp = Map::new();
                cp.insert("assetType".into(), json!("related-crypto-material"));
                cp.insert("relatedCryptoMaterialProperties".into(), Value::Object(material));
                if truthy(key.get("oid")) {
                    cp.insert("oid".into(), key["oid"].clone());
                }
                let mut props = vec![prop("basis", "certificate_subject_key")];
                if truthy(key.get("curve")) {
                    props.push(prop("curve", py_str(&key["curve"])));
                }
                let name = [Some(alg.clone()), detail.clone()].into_iter().flatten().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ") + " public key";
                nested = Some(json!({
                    "type": "cryptographic-asset", "bom-ref": key_ref, "name": name,
                    "cryptoProperties": cp, "properties": props,
                }));
            }
            properties.insert("subjectPublicKeyRef".into(), json!(key_ref));
        }
        properties.insert("certificateFormat".into(), json!("X.509"));
        let mut seen = BTreeSet::new();
        let mut occurrences = vec![];
        for row in &rows {
            if seen.insert((py_str(&row["path"]), dumps(&row["line"], true, false))) {
                occurrences.push(occurrence(row));
            }
        }
        let sub_key: Vec<String> = ["algorithm", "size", "curve", "parameter_set"].iter().filter(|k| truthy(key.get(**k))).map(|k| py_str(&key[*k])).collect();
        let encodings: BTreeSet<String> = rows.iter().map(|r| py_str(&r["certificate"]["format"])).collect();
        let subject = py_str(&cert["subject"]);
        let mut c = Map::new();
        c.insert("type".into(), json!("cryptographic-asset"));
        c.insert("bom-ref".into(), json!(format!("certificate:{digest}")));
        c.insert("name".into(), json!(if !cert["subject"].as_str().unwrap_or("").is_empty() { subject } else { format!("certificate {} (empty subject)", &digest[..16.min(digest.len())]) }));
        c.insert("hashes".into(), json!([{"alg": "SHA-256", "content": digest}]));
        c.insert("cryptoProperties".into(), json!({"assetType": "certificate", "certificateProperties": properties}));
        // Row 989 (qrp-mcp 0.61.0): basicConstraints, three states (absent says nothing).
        let is_ca = match cert.get("is_ca") {
            Some(Value::Bool(true)) => "true".to_string(),
            Some(Value::Bool(false)) => "false".to_string(),
            _ => format!("not stated: {}", match cert.get("is_ca_not_stated").and_then(Value::as_str) {
                Some("no_basic_constraints") => "no basicConstraints",
                Some("extensions_unreadable") => "the extensions did not parse",
                _ => "not read",
            }),
        };
        let mut cert_props = vec![
            prop("basis", "parsed_certificate"),
            prop("serial", py_str(&cert["serial"])),
            prop("signatureAlgorithm", format!("{} ({})", py_str(&cert["signature_algorithm"]["name"]), py_str(&cert["signature_algorithm"]["oid"]))),
            prop("subjectPublicKey", sub_key.join(" ")),
            prop("selfSigned", if truthy(cert.get("self_signed")) { "true" } else { "false" }),
        ];
        // qrp-mcp 0.61.0: why a self-signature was not checked.
        if let Some(r) = cert.get("self_signature_not_checked").filter(|v| truthy(Some(v))) {
            cert_props.push(prop("selfSignatureNotChecked", py_str(r)));
        }
        cert_props.push(prop("isCA", is_ca));
        if let Some(p) = cert.get("path_length").filter(|v| !v.is_null()) {
            cert_props.push(prop("pathLenConstraint", py_str(p)));
        }
        cert_props.push(prop("encoding", encodings.into_iter().collect::<Vec<_>>().join(", ")));
        c.insert("properties".into(), json!(cert_props));
        c.insert("evidence".into(), json!({"occurrences": occurrences}));
        if rows.iter().all(|r| truthy(r.get("in_test_code"))) {
            c.insert("scope".into(), json!("excluded"));
        }
        if let Some(n) = nested {
            c.insert("components".into(), json!([n]));
        }
        out.push(Value::Object(c));
    }
    out
}

struct Links {
    groups: Vec<String>,
    hybrids: Vec<String>,
    suites: Vec<Value>,
}

/// `_supported` (rows 1027, 1028): what a protocol supports, as the PKI Consortium's profile reads it.
fn supported(protocol: &mut Value, what: &str, names: &[String]) {
    let props = protocol["properties"].as_array_mut().unwrap();
    let mut seen: Vec<&String> = vec![];
    for name in names {
        if !seen.contains(&name) {
            seen.push(name);
            props.push(json!({"name": format!("pkic:profile:{what}Supported"), "value": name}));
        }
    }
}

/// `_iana_group`: a classical TLS group by its IANA name; as written where the registry has none.
fn iana_group(written: &str) -> String {
    let constant = ["MBEDTLS_SSL_IANA_TLS_GROUP_", "WOLFSSL_ECC_", "SSL_GROUP_", "kx_group::"].iter().find_map(|p| written.strip_prefix(p));
    let key = constant.unwrap_or(written).to_lowercase().replace(['-', '_'], "");
    let tables = &t()["tls_groups"];
    match tables["iana"].get(&key).and_then(Value::as_str) {
        Some(name) => name.into(),
        None if tables["classical"].as_array().unwrap().iter().any(|k| *k == key.as_str()) => key,
        None => written.into(),
    }
}

/// `_tls_links`
fn tls_links(scan: &Value, hybrid_built: impl Fn(&Value) -> bool) -> BTreeMap<String, Links> {
    let mut out: BTreeMap<String, Links> = BTreeMap::new();
    let new = || Links { groups: vec![], hybrids: vec![], suites: vec![] };
    for item in scan["evidence"].get("tls_groups").and_then(Value::as_array).into_iter().flatten() {
        let l = out.entry(py_str(&item["path"])).or_insert_with(new);
        let r = ref_("tls-group", &format!("{}-offered-alone", py_str(&item["group"])));
        if !l.groups.contains(&r) {
            l.groups.push(r);
        }
    }
    let tls_hybrids: BTreeSet<&str> = t()["tls_hybrids"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    for item in scan.get("hybrid_names").and_then(Value::as_array).into_iter().flatten() {
        if tls_hybrids.contains(s(&item["name"])) && hybrid_built(item) {
            let l = out.entry(py_str(&item["path"])).or_insert_with(new);
            let r = ref_("hybrid", s(&item["name"]));
            if !l.hybrids.contains(&r) {
                l.hybrids.push(r);
            }
        }
    }
    for item in scan.get("cipher_suites").and_then(Value::as_array).into_iter().flatten() {
        let l = out.entry(py_str(&item["path"])).or_insert_with(new);
        for suite in item["suites"].as_array().into_iter().flatten() {
            if l.suites.iter().all(|x| x["name"] != suite["name"]) {
                l.suites.push(suite.clone());
            }
        }
    }
    out
}

/// `_link_for`
fn link_for(links: Option<&Links>, version: Option<&str>) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(l) = links else { return out };
    let tls13 = version.is_none() || version == Some("TLSv1.3");
    let groups: Vec<String> = if tls13 { l.hybrids.iter().chain(l.groups.iter()).cloned().collect() } else { l.groups.clone() };
    let suites: Vec<String> = l
        .suites
        .iter()
        .filter(|x| version.is_none() || x["tls13"].as_bool() == Some(version == Some("TLSv1.3")))
        .map(|x| py_str(&x["name"]))
        .collect();
    if !groups.is_empty() {
        out.insert("groups".into(), json!(groups));
    }
    if !suites.is_empty() {
        out.insert("suites".into(), json!(suites));
    }
    out
}

/// `_resolve_refs`
fn resolve_refs(wanted: &[String], refs: &BTreeSet<String>) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for r in wanted {
        let found: Vec<String> = if refs.contains(r) {
            vec![r.clone()]
        } else if r.starts_with("crypto:") {
            refs.iter().filter(|x| x.starts_with(&format!("{r}-"))).cloned().collect()
        } else {
            vec![]
        };
        for f in found {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

/// `_order_text`
fn order_text(order: &Value) -> String {
    let g = |k: &str| order.get(k).map(py_str).unwrap_or_else(|| "None".into());
    if order.get("position").is_none_or(Value::is_null) {
        return format!("offered in {}: {}", g("setting"), g("note"));
    }
    let head = if truthy(order.get("preferred")) { "preferred" } else { "offered" };
    format!("{head}: position {} of {} in {} (first: {}); {}", g("position"), g("of"), g("setting"), g("first"), g("note"))
}

/// `_confidence_properties`: each occurrence's entry is read from its own row (row 1043).
fn confidence_properties(components: &mut [Value], family_by_ref: &HashMap<String, String>) {
    let role_families: Vec<&str> = pki_tables()["roles"]["role_families"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let op_families: Vec<&str> = pki_tables()["roles"]["operation_families"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    for component in components.iter_mut() {
        let occurrences: Vec<Value> = component.pointer("/evidence/occurrences").and_then(Value::as_array).cloned().unwrap_or_default();
        if occurrences.is_empty() {
            continue;
        }
        let own = family_by_ref.get(s(&component["bom-ref"])).cloned().unwrap_or_else(|| py_str(&component["name"]));
        let rows: Vec<&Value> = occurrences.iter().map(|o| &o["_row"]).collect();
        let props = component.as_object_mut().unwrap().entry("properties").or_insert_with(|| json!([])).as_array_mut().unwrap();
        let mut say = |name: &str, values: Vec<Value>, ascii: bool| props.push(prop(name, dumps(&json!(values), ascii, false)));
        let said: Vec<Map<String, Value>> = rows.iter().map(|r| said_of_place(r)).collect();
        say("confidence", rows.iter().map(|r| r.get("confidence").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!("unknown"))).collect(), true);
        say("evidence_kind", said.iter().map(|x| x.get("evidence_kind").cloned().unwrap_or(json!("not graded"))).collect(), true);
        say("occurrence_evidence", said.into_iter().map(Value::Object).collect(), false); // row 1030
        let one_of = |key: &str, known: &[&str]| -> Vec<Value> {
            rows.iter().map(|r| json!(r.get(key).and_then(Value::as_str).filter(|v| known.contains(v)).unwrap_or("not read"))).collect()
        };
        if role_families.contains(&own.as_str()) {
            say("role", one_of("role", &["signature", "key_establishment", "undetermined"]), true);
        }
        if op_families.contains(&own.as_str()) || in_list("pq_operation_families", &own) {
            say("operation", one_of("operation", &["sign", "verify", "encrypt", "decrypt", "keygen", "encapsulate", "decapsulate"]), true);
        }
        let wraps: Vec<Value> = rows.iter().map(|r| r.get("wraps").filter(|w| w.is_object()).cloned().unwrap_or(Value::Null)).collect();
        if own == "RSA" && wraps.iter().any(|w| !w.is_null()) {
            say("wraps", wraps, false);
        }
        if rows.iter().any(|r| truthy(r.get("curve_basis"))) {
            say("curve_basis", rows.iter().map(|r| r.get("curve_basis").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!("read from the file"))).collect(), true);
        }
        // Row 991: one state per occurrence where any is not active ("not evaluated" outside the pass).
        let states: Vec<Value> = rows.iter().map(|r| r.get("build_state").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!("not evaluated"))).collect();
        if states.iter().any(|s| *s != "active" && *s != "not evaluated") {
            say("build_state", states, true);
            let gates: Vec<Value> = rows.iter().map(|r| r.get("build_gate").cloned().unwrap_or(Value::Null)).collect();
            if gates.iter().any(|g| truthy(Some(g))) {
                say("build_gate", gates, false);
            }
        }
        if own == "ML-KEM" {
            say(
                "negotiation",
                rows.iter()
                    .map(|r| {
                        json!(if truthy(r.get("order")) {
                            order_text(&r["order"])
                        } else {
                            "seen in code only, or in a list this scan does not read as an order: whether it is negotiated is not established".into()
                        })
                    })
                    .collect(),
                true,
            );
        }
    }
}

/// `_reached_properties`
fn reached_properties(components: &mut [Value]) {
    for c in components.iter_mut() {
        let mut found = Map::new();
        for o in [c.pointer("/evidence/occurrences"), c.get("_apart")].into_iter().flatten().filter_map(Value::as_array).flatten() {
            if truthy(o["_row"].get("reached_from")) {
                found.insert(format!("{}:{}", py_str(&o["location"]), py_str(&o["line"])), o["_row"]["reached_from"].clone());
            }
        }
        if !found.is_empty() {
            c.as_object_mut().unwrap().entry("properties").or_insert_with(|| json!([])).as_array_mut().unwrap().push(prop("reached_from", dumps(&Value::Object(found), false, false)));
        }
    }
}

// -- the document --------------------------------------------------------------------------------

/// `_flatten`
fn flatten(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::Object(m) => {
            for (k, v) in m {
                flatten(v, &if path.is_empty() { k.clone() } else { format!("{path}:{k}") }, out);
            }
        }
        Value::Array(a) => {
            let scalars = a.iter().all(|x| !x.is_object() && !x.is_array());
            if path.rsplit(':').next() == Some("paths") && scalars {
                out.push((path.into(), dumps(&json!(a.iter().map(py_str).collect::<Vec<_>>()), false, false)));
                return;
            }
            if a.is_empty() {
                out.push((path.into(), String::new()));
                return;
            }
            if scalars && !a.iter().any(|x| py_str(x).contains(',')) {
                out.push((path.into(), a.iter().map(py_str).collect::<Vec<_>>().join(",")));
                return;
            }
            for (i, x) in a.iter().enumerate() {
                flatten(x, &format!("{path}:{i}"), out);
            }
        }
        Value::Bool(b) => out.push((path.into(), (if *b { "true" } else { "false" }).into())),
        Value::Null => out.push((path.into(), String::new())),
        other => out.push((path.into(), py_str(other))),
    }
}

/// `_target_name`
fn target_name(coverage: &Value) -> String {
    let target = py_str(&coverage["corpus"]["target"]).replace('\\', "/");
    let target = target.trim_end_matches('/');
    let last = target.rsplit('/').next().unwrap_or("");
    if last.is_empty() { target.to_string() } else { last.to_string() }
}

/// `uuid.uuid5(uuid.NAMESPACE_URL, name)`
fn uuid5_url(name: &str) -> String {
    use sha1::{Digest, Sha1};
    let ns: [u8; 16] = [0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8];
    let mut h = Sha1::new();
    h.update(ns);
    h.update(name.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x: String = b.iter().map(|v| format!("{v:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &x[..8], &x[8..12], &x[12..16], &x[16..20], &x[20..])
}

fn or_reason(pin: &Value) -> String {
    if truthy(pin.get("commit")) {
        py_str(&pin["commit"])
    } else if truthy(pin.get("reason")) {
        py_str(&pin["reason"])
    } else {
        String::new()
    }
}

/// `_symmetric_variants`: a place the `symmetric` section names more closely than the family's own
/// component does -> (label, name) of that variant.
fn symmetric_variants(scan: &Value) -> HashMap<(String, String), (String, String)> {
    let mut out = HashMap::new();
    for row in scan.pointer("/symmetric/places").and_then(Value::as_array).into_iter().flatten() {
        let name = crate::standards::variant(row);
        let ecb = (row.get("mode").is_some_and(|m| m == "ecb")).then_some("AES-ECB");
        for family in [Some(s(&row["algorithm"])), ecb].into_iter().flatten().filter(|f| *f != name) {
            let label = name.strip_prefix(family).and_then(|x| x.strip_prefix('-')).unwrap_or(&name);
            out.insert((place(row), family.to_string()), (label.to_string(), name.clone()));
        }
    }
    out
}

/// `_symmetric_components`: one component per variant of the `symmetric` section, the algorithm's own
/// for the places that name none. A component the core has written already gets the proven places
/// added to it; an occurrence the core wrote stays as it is, and what the module knows of that line
/// is a property.
fn symmetric_components(scan: &Value, components: &mut Vec<Value>) {
    let mut grouped: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for row in scan.pointer("/symmetric/places").and_then(Value::as_array).into_iter().flatten() {
        grouped.entry(crate::standards::variant(row)).or_default().push(row);
    }
    let primitives = &crate::symuse::table()["primitives"];
    for (name, rows) in grouped {
        let (wanted, algorithm) = (ref_("crypto", &name), s(&rows[0]["algorithm"]));
        let primitive = primitives["algorithms"].get(algorithm).unwrap_or(&primitives["kinds"][s(&rows[0]["kind"])]);
        let fields = crate::standards::fields(&name, primitive, &rows);
        let at = if let Some(at) = components.iter().rposition(|c| c["bom-ref"] == wanted) {
            let own = components[at]["cryptoProperties"]["algorithmProperties"].as_object_mut().unwrap();
            for (k, v) in fields {
                own.entry(k).or_insert(v);
            }
            at
        } else {
            let mut props = vec![];
            if let Some(f) = scan["findings"].as_array().into_iter().flatten().rfind(|f| f["algorithm_family"] == algorithm) {
                props.push(prop("classification", s(&f["classification"])));
                props.push(prop("quantum_vulnerable", if truthy(f.get("quantum_vulnerable")) { "true" } else { "false" }));
            }
            if name != algorithm {
                props.push(prop("family", algorithm));
            }
            components.push(json!({
                "type": "cryptographic-asset", "bom-ref": wanted, "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": fields},
                "properties": props, "evidence": {"occurrences": []},
            }));
            components.len() - 1
        };
        let component = components[at].as_object_mut().unwrap();
        let mut names = component.get("_named").and_then(Value::as_array).cloned().unwrap_or_default();
        let at_named: BTreeSet<String> = names.iter().map(|o| format!("{}:{}", py_str(&o["location"]), py_str(&o["line"]))).collect();
        let evidence = component.entry("evidence").or_insert_with(|| json!({}));
        if evidence.get("occurrences").is_none() {
            evidence["occurrences"] = json!([]);
        }
        let occurrences = evidence["occurrences"].as_array_mut().unwrap();
        let held: BTreeSet<String> = occurrences.iter().map(|o| format!("{}:{}", py_str(&o["location"]), py_str(&o["line"]))).collect();
        let mut roles: BTreeMap<&str, i64> = BTreeMap::new();
        let mut listed = vec![];
        for row in rows {
            *roles.entry(s(&row["role"])).or_default() += 1;
            let mut said = format!("[{}][role: {}, {}]", s(&row["how"]), s(&row["role"]), s(&row["role_basis"]));
            for k in ["digest", "named", "mode", "bits", "padding"] {
                if let Some(v) = row.get(k) {
                    said.push_str(&format!("[{k}: {}]", s(v)));
                }
            }
            if let Some(v) = row.get("variants").and_then(Value::as_array) {
                said.push_str(&format!("[variants: {}]", v.iter().map(s).collect::<Vec<_>>().join(", ")));
            }
            if truthy(row.get("in_test_code")) {
                said.push_str("[test code]");
            }
            let mut o = json!({"location": row["path"], "line": row["line"], "symbol": row["symbol"], "additionalContext": said});
            if held.contains(&place(row)) {
                listed.push(o)
            } else if why_named(row).is_some() {
                // `use: mention`, as for a row of the core.
                if !at_named.contains(&place(row)) {
                    names.push(named(row, Some(&said), None))
                }
            } else {
                // `confidence_properties` has one entry per occurrence, this one's too.
                o["_row"] = json!({"basis": row["how"], "in_test_code": row.get("in_test_code"), "confidence": if row["how"] == "selected" { "medium" } else { "high" }});
                for k in ["use", "use_reason"] {
                    if let Some(v) = row.get(k) {
                        o["_row"][k] = v.clone();
                    }
                }
                occurrences.push(o)
            }
        }
        let unused = occurrences.is_empty();
        if unused {
            component.remove("evidence");
        }
        component.insert("_named".into(), json!(names));
        let mut more = vec![prop("proof", "name resolved to a library and using position"), prop("roles", dumps(&json!(roles), true, true))];
        if !listed.is_empty() {
            more.push(prop("proof:places_already_listed", dumps(&json!(listed), true, false)));
        }
        component.entry("properties").or_insert_with(|| json!([])).as_array_mut().unwrap().extend(more);
    }
}

/// `_symmetric_digest`: what the section adds to the serial number.
fn symmetric_digest(scan: &Value) -> Option<String> {
    let section = scan.get("symmetric")?;
    let rows = dumps(&json!([section["places"], section["algorithm_not_established"]]), true, false);
    Some(format!("symmetric {}", sha256_hex(rows.as_bytes())))
}

/// `_serial`
fn serial(coverage: &Value, findings_digest: &str) -> String {
    let empty = json!({});
    let corpus_pin = coverage["corpus"].get("pinned_at").filter(|v| truthy(Some(v))).unwrap_or(&empty);
    let tool_pin = coverage["instrument"].get("source_commit").filter(|v| truthy(Some(v))).unwrap_or(&empty);
    let seed = [or_reason(corpus_pin), py_str(&coverage["instrument"]["version"]), or_reason(tool_pin), findings_digest.to_string()].join("|");
    format!("urn:uuid:{}", uuid5_url(&seed))
}

/// `_timestamp`
fn timestamp(coverage: &Value) -> (Option<String>, String) {
    let epoch = std::env::var("SOURCE_DATE_EPOCH").unwrap_or_default();
    let epoch = epoch.trim();
    if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(secs) = epoch.parse::<i64>() {
            let (y, mo, d, h, mi, se) = crate::pki::from_epoch(secs);
            return (
                Some(format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{se:02}+00:00")),
                "SOURCE_DATE_EPOCH, set by whoever ran the scan".into(),
            );
        }
    }
    let empty = json!({});
    let pin = coverage["corpus"].get("pinned_at").filter(|v| truthy(Some(v))).unwrap_or(&empty);
    if truthy(pin.get("pinned")) && pin.get("dirty") == Some(&Value::Bool(false)) && truthy(pin.get("committed_at")) {
        return (
            Some(py_str(&pin["committed_at"]).replace('Z', "+00:00")),
            "the commit time of the scanned tree's commit (a clean checkout), not the time of the run".into(),
        );
    }
    (None, "not stated: the tree is not a clean checkout and SOURCE_DATE_EPOCH is not set, so nothing but the clock could give one".into())
}

/// `_findings_digest`
fn findings_digest(scan: &Value) -> String {
    let mut findings: Vec<(String, String)> =
        scan["findings"].as_array().into_iter().flatten().map(|f| (py_str(&f["algorithm_family"]), py_str(&f["classification"]))).collect();
    findings.sort();
    let mut evidence: Vec<(String, String, String)> = vec![];
    for items in scan["evidence"].as_object().unwrap().values() {
        for e in items.as_array().into_iter().flatten() {
            let what = ["algorithm", "command_type", "description"].iter().find_map(|k| e.get(*k).filter(|v| truthy(Some(v)))).map(py_str).unwrap_or_else(|| "None".into());
            evidence.push((e.get("path").map(py_str).unwrap_or_else(|| "None".into()), e.get("line").map(py_str).unwrap_or_else(|| "None".into()), what));
        }
    }
    evidence.sort();
    let scope = &scan["coverage"]["scope"];
    let material = json!({
        "evidence": evidence.into_iter().map(|(a, b, c)| json!([a, b, c])).collect::<Vec<_>>(),
        "findings": findings.into_iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
        "scope": {
            "files_examined": scope.get("files_examined").cloned().unwrap_or(Value::Null),
            "files_not_examined": scope.get("files_not_examined").cloned().unwrap_or(Value::Null),
            "files_present": scope.get("files_present").cloned().unwrap_or(Value::Null),
        },
    });
    sha256_hex(dumps(&material, true, true).as_bytes())
}

/// `cyclonedx.build`
/// `_said_by_name` (row 1012): which algorithms the policy fixes and by what source.
fn said_by_name(fixed: Option<&Value>, asset: &Value) -> Vec<Value> {
    let mut out = vec![];
    if truthy(asset.get("security_policy")) {
        out.push(prop(
            "algorithms",
            match fixed {
                None => "not established".to_string(),
                Some(f) => f.get("units").map(|u| dumps(u, true, false)).unwrap_or_else(|| "none".into()),
            },
        ));
    }
    if let Some(f) = fixed {
        let source = s(&f["source"]);
        out.push(prop(
            "linked_by",
            if f["algorithms"].as_array().unwrap().is_empty() {
                format!("the name: this policy fixes no algorithm, so its entry in cipherSuites links to nothing. Source: {source}")
            } else {
                format!("the name: the algorithms this policy or profile fixes; a component with qrp:basis implied_by_protocol was not seen in the files. Source: {source}")
            },
        ));
    }
    out
}

fn push_new<T: PartialEq>(list: &mut Vec<T>, value: T) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// `_by_installed_version`: the rows of one library, apart where lockfiles say that several versions of
/// it are installed. The key is the version as the bom-ref spells it, or nothing.
fn by_installed_version(rows: Vec<&Value>) -> Vec<(String, Vec<&Value>)> {
    let version = |d: &Value| d.get("version").and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_string);
    let installed: BTreeSet<String> = rows.iter().filter(|d| crate::deps::states_installed(s(&d["path"]))).filter_map(|d| version(d)).collect();
    if installed.len() < 2 {
        return vec![(String::new(), rows)];
    }
    let mut parts: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for d in rows {
        let key = version(d).filter(|v| installed.contains(v)).map_or(String::new(), |v| ref_("", &v));
        parts.entry(key).or_default().push(d);
    }
    parts.into_iter().collect()
}

/// `_library_purl`: the package URL the rows agree on; without a version where they name several.
fn library_purl(rows: &[&Value], versions: &[String]) -> Option<String> {
    let urls: Vec<String> = rows.iter().filter_map(|d| crate::deps::purl(d)).collect();
    let bases: BTreeSet<&str> = urls.iter().filter_map(|url| Some(url.rsplit_once('@')?.0)).collect();
    if bases.len() != 1 || rows.iter().any(|d| truthy(d.get("replaced_by"))) {
        return None;
    }
    Some(if versions.len() == 1 { urls[0].clone() } else { bases.first()?.to_string() })
}

/// `_library_links`: the algorithms the code takes from a declared library, as `provides`: what a row's
/// `provider` says, or a symbol of a Python file resolved to the package's own module.
fn library_links(components: &[Value], libraries: &BTreeMap<(String, String), Vec<String>>) -> Vec<Value> {
    let modules: HashMap<String, &(String, String)> =
        libraries.keys().filter(|(e, _)| e == "pypi").map(|k| (crate::reached::module_of(&k.1), k)).collect();
    let mut given: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for component in components {
        if component.pointer("/cryptoProperties/assetType").and_then(Value::as_str) != Some("algorithm") {
            continue;
        }
        for o in component.pointer("/evidence/occurrences").and_then(Value::as_array).into_iter().flatten() {
            let provider = o.pointer("/_row/provider").and_then(Value::as_str).and_then(crate::configrows::provider_package);
            let refs = match provider {
                Some((ecosystem, package)) => libraries.get(&(ecosystem.to_string(), package.to_string())),
                None if s(&o["location"]).ends_with(".py") => {
                    let symbol = o.get("symbol").and_then(Value::as_str).unwrap_or("");
                    modules.get(symbol.split('.').next().unwrap()).and_then(|k| libraries.get(*k))
                }
                None => None,
            };
            if let Some([one]) = refs.map(Vec::as_slice) {
                given.entry(one).or_default().insert(s(&component["bom-ref"]));
            }
        }
    }
    given.into_iter().map(|(r, refs)| json!({"ref": r, "provides": refs})).collect()
}

/// `_implied_components` (row 1012): link each policy to the algorithms it fixes; the components of
/// those the document does not hold from the scan's own evidence are returned. They are no finding:
/// no occurrence, no classification, and outside `compositions`. The links stand in `cipherSuites`,
/// never in `cryptoRefArray`, which the PKI Consortium's profile reads as in use.
///
/// Row 1028: and in the profile's two properties, by the names of the components linked to. Of a TLS
/// policy only its hybrid groups; an OPC UA policy without a key agreement sends the secret under RSA
/// encryption.
///
/// An algorithm the scan did see has one component, its own, whichever module made it: the suites
/// link to it and it gets `implied_by` and `implied_source`; its places stay the scan's.
fn implied_components(named: &[(usize, &Value, &str)], components: &mut [Value]) -> Vec<Value> {
    let tables = crate::implied::tables();
    let mut by: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    let mut seen_by: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    let names: HashMap<String, String> = components.iter().map(|c| (py_str(&c["bom-ref"]), py_str(&c["name"]))).collect();
    for (index, fixed, kind) in named {
        let protocol = py_str(&components[*index]["name"]);
        let mut refs: Vec<(String, String)> = vec![];
        for name in fixed["algorithms"].as_array().unwrap().iter().map(py_str) {
            let own = tables["held"].get(&name).and_then(Value::as_str).filter(|r| names.contains_key(*r)).map(str::to_string);
            let own = own.or_else(|| Some(ref_("crypto", &name)).filter(|r| names.get(r) == Some(&name)));
            let (policies, sources) = match &own {
                Some(r) => seen_by.entry(r.clone()).or_default(),
                None => by.entry(name.clone()).or_default(),
            };
            push_new(policies, protocol.clone());
            push_new(sources, py_str(&fixed["source"]));
            let target = own.unwrap_or_else(|| ref_("implied", &name));
            refs.push((name, target));
        }
        let pp = components[*index].pointer_mut("/cryptoProperties/protocolProperties").unwrap();
        let suites = fixed["suites"].as_array().unwrap();
        let mut out: Vec<Value> = suites
            .iter()
            .map(|suite| {
                    let mut algorithms: Vec<&str> = vec![];
                    for a in tables["suites"][s(suite)].as_array().unwrap() {
                        if let Some((_, target)) = refs.iter().find(|(n, _)| n == s(a)) {
                            push_new(&mut algorithms, target);
                        }
                    }
                    json!({"name": suite, "algorithms": algorithms})
                })
            .collect();
        // What no suite of its own holds stands under the policy's name.
        let placed: Vec<String> = out.iter().flat_map(|s| s["algorithms"].as_array().unwrap().iter().map(py_str)).collect();
        let mut rest: Vec<&str> = vec![];
        for (_, target) in refs.iter().filter(|(_, t)| !placed.contains(t)) {
            push_new(&mut rest, target);
        }
        if !rest.is_empty() || out.is_empty() {
            out.push(json!({"name": protocol, "algorithms": rest}));
        }
        pp["cipherSuites"] = json!(out);
        let of = |primitives: &[&str]| -> Vec<String> {
            refs.iter()
                .filter(|(a, _)| primitives.contains(&s(&tables["algorithms"][a.as_str()]["primitive"])))
                .map(|(a, r)| names.get(r).unwrap_or(a).clone())
                .collect()
        };
        if *kind == "tls" {
            supported(&mut components[*index], "keyExchange", &of(&["kem"]));
            continue;
        }
        let mut exchange = of(&["key-agree", "kem"]);
        if exchange.is_empty() && *kind == "opcua" {
            exchange = of(&["pke"]);
        }
        supported(&mut components[*index], "keyExchange", &exchange);
        supported(&mut components[*index], "authentication", &of(&["signature"]));
    }
    for component in components.iter_mut() {
        if let Some((policies, sources)) = component["bom-ref"].as_str().and_then(|r| seen_by.get(r)) {
            let said = [prop("implied_by", &dumps(&json!(policies), false, false)), prop("implied_source", &sources.join("; "))];
            match component.get_mut("properties").and_then(Value::as_array_mut) {
                Some(props) => props.extend(said),
                None => component["properties"] = json!(said),
            }
        }
    }
    by.iter().map(|(name, (policies, sources))| crate::implied::component(name, &ref_("implied", name), policies, sources)).collect()
}

/// `_link_same_line` (row 1012): an SSH or IKE row links to the algorithm components the scan found
/// in use on the row's own lines. Row 1028: and in the profile's two properties, a key exchange once, by
/// the name the line offers it under; an EC row (the key or the curve of the algorithm beside it) only
/// where nothing else is named.
fn link_same_line(
    protocols: &[usize],
    components: &mut [Value],
    family_by_ref: &HashMap<String, String>,
    in_use_at: &HashMap<(String, String, String), &Value>,
    offered_as: &HashMap<String, String>,
    halves: &[Value],
) {
    if protocols.is_empty() {
        return;
    }
    let place = |o: &Value| (py_str(&o["location"]), dumps(&o["line"], true, false));
    let occurrences = |c: &Value| c.pointer("/evidence/occurrences").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut at: HashMap<(String, String), Vec<(String, bool)>> = HashMap::new();
    // By ref: the name, the primitive and `qrp:family`.
    let mut said: HashMap<String, (String, String, Option<String>)> = HashMap::new();
    for c in components.iter().filter(|c| c.pointer("/cryptoProperties/assetType").and_then(Value::as_str) == Some("algorithm")) {
        let bom_ref = py_str(&c["bom-ref"]);
        let family = family_by_ref.get(&bom_ref);
        let own = c["properties"].as_array().into_iter().flatten().find(|p| p["name"] == "qrp:family").map(|p| py_str(&p["value"]));
        said.insert(bom_ref.clone(), (py_str(&c["name"]), py_str(&c["cryptoProperties"]["algorithmProperties"]["primitive"]), own));
        for o in occurrences(c) {
            let (path, line) = place(&o);
            if family.is_none_or(|f| in_use_at.contains_key(&(path.clone(), line.clone(), f.clone()))) {
                let signs = o.pointer("/_row/role").and_then(Value::as_str) == Some("signature");
                at.entry((path, line)).or_default().push((bom_ref.clone(), signs));
            }
        }
    }
    for index in protocols {
        let found: Vec<(String, bool)> = occurrences(&components[*index]).iter().filter_map(|o| at.get(&place(o))).flatten().cloned().collect();
        let refs: BTreeSet<&String> = found.iter().map(|(r, _)| r).collect();
        if refs.is_empty() {
            continue;
        }
        let name = components[*index]["name"].clone();
        components[*index].pointer_mut("/cryptoProperties/protocolProperties").unwrap()["cipherSuites"] = json!([{"name": name, "algorithms": refs}]);
        components[*index]["properties"].as_array_mut().unwrap().push(prop(
            "linked_by",
            "same line: the algorithms found on the lines of these occurrences; what the protocol uses besides them is not stated by those lines",
        ));
        let named: Vec<&String> = refs.iter().copied().filter(|r| offered_as.contains_key(*r)).collect();
        let mut parts: BTreeSet<&String> = named.iter().filter_map(|r| said[*r].2.as_ref()).collect();
        for d in halves.iter().filter(|d| named.iter().any(|r| d["ref"] == r.as_str())) {
            parts.extend(d["dependsOn"].as_array().into_iter().flatten().filter_map(|h| family_by_ref.get(s(h))));
        }
        let plain = |r: &String, primitives: &[&str]| family_by_ref.contains_key(r) && primitives.contains(&said[r].1.as_str());
        let names = |own: Vec<&String>| -> Vec<String> {
            let ec = |r: &&String| family_by_ref.get(*r).is_some_and(|f| f == "EC");
            let all_ec = own.iter().all(ec);
            own.into_iter().filter(|r| all_ec || !ec(r)).map(|r| offered_as.get(r).unwrap_or(&said[r].0).clone()).collect()
        };
        let mut exchange = named.clone();
        exchange.extend(refs.iter().copied().filter(|r| plain(r, &["key-agree", "kem"]) && !parts.contains(&family_by_ref[*r])));
        let signs = refs.iter().copied().filter(|r| plain(r, &["signature"]) || found.iter().any(|(f, signs)| *signs && f == *r)).collect();
        supported(&mut components[*index], "keyExchange", &names(exchange));
        supported(&mut components[*index], "authentication", &names(signs));
    }
}

pub fn build(scan: &Value) -> Value {
    build_for(scan, None, None)
}

/// `cyclonedx.build` with the subject the person named (row 1014); the caller has refused a pair
/// `subject::problem` refuses.
pub fn build_for(scan: &Value, subject_type: Option<&str>, subject_identifier: Option<&str>) -> Value {
    let coverage = &scan["coverage"];
    let scope = &coverage["scope"];
    let instrument = &coverage["instrument"];
    let empty: Vec<Value> = vec![];
    let ev = |k: &str| scan["evidence"].get(k).and_then(Value::as_array).unwrap_or(&empty);
    let located: Vec<&Value> = ev("source_code").iter().chain(ev("iac").iter()).collect();
    let not_alg: BTreeSet<&str> = t()["not_algorithms"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let mut by_family: BTreeMap<String, &Value> = BTreeMap::new();
    for f in scan["findings"].as_array().into_iter().flatten() {
        let fam = py_str(&f["algorithm_family"]);
        if !not_alg.contains(fam.as_str()) {
            by_family.insert(fam, f);
        }
    }
    // Row 981 (qrp-mcp 0.60.0): an EC row on a line where ECDSA or ECDH is used is that key's curve,
    // already on the ECDSA/ECDH component. Code only: a certificate's subject key (EC) and its
    // signature (ECDSA) are two assets. The scan result keeps both rows.
    let code = |i: &Value| {
        !truthy(i.get("certificate")) && {
            let name = i.get("path").map(py_str).unwrap_or_default();
            let name = name.rsplit('/').next().unwrap_or("").to_string();
            let suffix = match name.rfind('.') {
                Some(d) if d > 0 && d < name.len() - 1 => name[d..].to_lowercase(),
                _ => String::new(),
            };
            claim().source_ext.contains(&suffix)
        }
    };
    let at = |i: &Value| (i.get("path").map(|v| v.to_string()).unwrap_or_default(), i.get("line").map(|v| v.to_string()).unwrap_or_default());
    let keyed: Vec<&Value> = located
        .iter()
        .filter(|i| matches!(i.get("algorithm").and_then(Value::as_str), Some("ECDSA" | "ECDH")) && code(i) && !matches!(i.get("evidence_kind").and_then(Value::as_str), Some("comment" | "ban" | "identifier")))
        .copied()
        .collect();
    let keyed_lines: BTreeSet<(String, String)> = keyed.iter().map(|i| at(i)).collect();
    // A curve in use is not dropped for a name beside it that is not.
    let key_used: BTreeSet<(String, String)> = keyed.iter().filter(|i| why_named(i).is_none()).map(|i| at(i)).collect();
    let all_located = located.len();
    let ec_before = located.iter().any(|i| i.get("algorithm").and_then(Value::as_str) == Some("EC"));
    let located: Vec<&Value> = located
        .into_iter()
        .filter(|i| !(i.get("algorithm").and_then(Value::as_str) == Some("EC") && code(i) && if why_named(i).is_some() { &keyed_lines } else { &key_used }.contains(&at(i))))
        .collect();
    let ec_merged = all_located - located.len();
    if ec_before && by_family.contains_key("EC") && !located.iter().any(|i| i.get("algorithm").and_then(Value::as_str) == Some("EC")) {
        by_family.remove("EC");
    }
    let observed = scan.get("algorithm_key_sizes_observed").cloned().unwrap_or(json!({}));
    let mut family_of: HashMap<String, String> = HashMap::new();
    for f in scan["findings"].as_array().into_iter().flatten() {
        if truthy(f.get("raw_value")) && truthy(f.get("algorithm_family")) {
            family_of.insert(py_str(&f["raw_value"]), py_str(&f["algorithm_family"]));
        }
    }
    let mut signed_unsized: BTreeSet<String> = BTreeSet::new();
    for item in &located {
        let cert = item.get("certificate");
        if truthy(cert) && !not_a_use(item) {
            let cert = cert.unwrap();
            let signers = cert["signature_algorithm"]["families"].as_array().cloned().unwrap_or_default();
            if !signers.is_empty() && !(truthy(cert.get("self_signature_verified")) && !truthy(cert["public_key"].get("composite"))) {
                signed_unsized.insert(py_str(&signers[0]));
            }
        }
    }
    let fixed_size_family = |f: &str| fixed_size(f).is_some();
    let variant_at = symmetric_variants(scan);
    let general: BTreeSet<&str> = scan.pointer("/symmetric/places").and_then(Value::as_array).into_iter().flatten().map(|r| (s(&r["algorithm"]), crate::standards::variant(r))).filter(|(a, v)| a == v).map(|(a, _)| a).collect();

    let mut components: Vec<Value> = vec![];
    let mut family_by_ref: HashMap<String, String> = HashMap::new();
    for (family, finding) in &by_family {
        let family = family.as_str();
        let mut in_use: Vec<&Value> = located
            .iter()
            .copied()
            .filter(|i| family_of_item(&family_of, i) == Some(family) && !not_a_use(i))
            .collect();
        let mut by_parameter: ByParameter = BTreeMap::new();
        let mut routed: Vec<*const Value> = vec![];
        for item in &in_use {
            let said = match variant_at.get(&(place(item), family.to_string())) {
                Some((label, name)) => Some((label.clone(), Map::from_iter([("name".to_string(), json!(name))]))),
                None if fixed_size_family(family) => None,
                None => parameter(item),
            };
            if let Some((label, fields)) = said {
                by_parameter.entry(label).or_insert_with(|| (fields, vec![])).1.push(item);
                routed.push(*item as *const Value);
            }
        }
        if !by_parameter.is_empty() {
            in_use.retain(|i| !routed.contains(&(*i as *const Value)));
        }
        let family_sizes: Vec<i64> = if let Some(n) = fixed_size(family) {
            vec![n]
        } else if !by_parameter.is_empty() {
            vec![]
        } else {
            observed.get(family).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default()
        };
        let unnamed = finding["raw_value"].as_str().is_some_and(|raw| crate::unnamed::UNNAMED.contains(&raw)); // W25
        let does: BTreeSet<&str> = if unnamed {
            let used: BTreeSet<&str> = in_use.iter().filter(|i| why_named(i).is_none()).map(|i| crate::unnamed::kind(i)).collect();
            if used.is_empty() { in_use.iter().map(|i| crate::unnamed::kind(i)).collect() } else { used }
        } else {
            BTreeSet::new()
        };
        let prim = primitive(family, Some(&in_use));
        let (m4, oid, several_sets) = m4_fields(family, &prim, &family_sizes, &in_use);
        let mut ap = Map::new();
        ap.insert("primitive".into(), json!(prim));
        if family_sizes.len() == 1 {
            ap.insert("parameterSetIdentifier".into(), json!(family_sizes[0].to_string()));
        }
        for (k, v) in m4 {
            ap.insert(k, v);
        }
        // What the calls do says the primitive, and not the functions a key of it has.
        if !does.is_empty() && does.iter().all(|k| crate::unnamed::role(k) == Some("signature")) {
            ap.insert("primitive".into(), json!("signature"));
        } else if does.len() == 1 && does.contains("agrees on a key") {
            ap.insert("primitive".into(), json!("key-agree"));
        }
        let mut cp = Map::new();
        cp.insert("assetType".into(), json!("algorithm"));
        cp.insert("algorithmProperties".into(), Value::Object(ap));
        if let Some(o) = oid {
            cp.insert("oid".into(), json!(o));
        }
        let mut props = vec![
            prop("classification", s(&finding["classification"])),
            prop("quantum_vulnerable", if finding["quantum_vulnerable"].is_null() { "not_established" } else if truthy(finding.get("quantum_vulnerable")) { "true" } else { "false" }),
        ];
        if unnamed {
            props.push(prop("operations", dumps(&json!(does), false, false)));
        }
        if family_sizes.len() > 1 {
            props.push(prop("observedKeySizes", family_sizes.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")));
        }
        if !several_sets.is_empty() {
            props.push(prop("observedParameterSets", several_sets.join(", ")));
        }
        for key in ["pqc_family", "pqc_status"] {
            if truthy(finding.get(key)) {
                props.push(prop(key, py_str(&finding[key])));
            }
        }
        props.extend(size_and_status(family, finding, &family_sizes, None));
        // Row 1043: beside its variants, the family's own component says what the rows left to it say;
        // the count of states is the family's (row 991), and so is a fallback's place no variant has.
        let rest: Vec<&Value> = located.iter().copied().filter(|i| !routed.contains(&(*i as *const Value)) && family_of_item(&family_of, i) == Some(family)).collect();
        if by_parameter.is_empty() {
            props.extend(finding_properties(finding));
        } else {
            let mut said = of_rows(finding, &rest, scan);
            if truthy(finding.get("build_states")) {
                said.insert("build_states".into(), finding["build_states"].clone());
            }
            let theirs: BTreeSet<String> = by_parameter.values().flat_map(|(_, items)| items.iter().map(|i| place(i))).collect();
            let alone: Vec<&Value> = finding.get("fallback_beside_hybrid").and_then(Value::as_array).into_iter().flatten().filter(|p| !theirs.contains(s(p))).collect();
            if !alone.is_empty() {
                said.insert("fallback_beside_hybrid".into(), json!(alone));
            }
            props.extend(finding_properties(&Value::Object(said)));
        }
        // Rows 977, 1030, 1031: a row that names and does not use, or takes out, is not an occurrence; it is
        // named in `qrp:named_not_used`.
        let occurrences: Vec<Value> = rest.iter().filter(|i| why_named(i).is_none()).map(|i| occurrence(i)).collect();
        // The rows of this component the scan counts, a use or not: with none, it is not written.
        let counted: Vec<&Value> = rest.iter().copied().filter(|i| !not_a_use(i)).collect();
        let beside = !counted.is_empty() || signed_unsized.contains(family) || general.contains(family);
        let mut children = parameter_components(family, finding, &by_parameter, &mut family_by_ref, scan, beside);
        if !children.is_empty() && !beside {
            // A comment or a ban goes to the variant it names, else to the first.
            let labels: Vec<String> = children.iter().map(|c| s(&c["name"])[family.len() + 1..].to_string()).collect();
            for (n, child) in children.iter_mut().enumerate() {
                let theirs: Vec<&Value> = rest.iter().copied().filter(|i| parameter(i).and_then(|(l, _)| labels.iter().position(|x| *x == l)).unwrap_or(0) == n).collect();
                child["_named"].as_array_mut().unwrap().extend(named_not_used(&theirs, family, &family_of, Some(&labels[n])));
            }
            components.extend(children);
            continue;
        }
        let mut c = Map::new();
        c.insert("type".into(), json!("cryptographic-asset"));
        c.insert("bom-ref".into(), json!(ref_("crypto", family)));
        c.insert("name".into(), json!(if unnamed { crate::unnamed::NAME } else { family }));
        c.insert("cryptoProperties".into(), Value::Object(cp));
        c.insert("properties".into(), json!(props));
        c.insert("_named".into(), json!(named_not_used(&rest, family, &family_of, None)));
        if !occurrences.is_empty() {
            c.insert("evidence".into(), json!({"occurrences": occurrences}));
        }
        let mine: Vec<&Value> = if !counted.is_empty() {
            counted
        } else if rest.is_empty() { located.iter().copied().filter(|i| family_of_item(&family_of, i) == Some(family)).collect() } else { rest };
        if !mine.is_empty() && mine.iter().all(|i| truthy(i.get("in_test_code"))) {
            c.insert("scope".into(), json!("excluded"));
        }
        components.push(Value::Object(c));
        family_by_ref.insert(ref_("crypto", family), family.to_string());
        components.extend(children);
    }

    let keys = key_components(scan, &components, &family_by_ref);
    components.extend(keys);
    let refs: BTreeSet<String> = components.iter().map(|c| py_str(&c["bom-ref"])).collect();
    components.extend(certificate_components(&located, &refs));

    // Protocols.
    let protocols = ev("protocols");
    let mut in_use_at: HashMap<(String, String, String), &Value> = HashMap::new();
    for i in located.iter().filter(|i| !not_a_use(i)) {
        let fam = family_of_item(&family_of, i).unwrap_or("\u{0}None").to_string();
        let row = in_use_at.entry((i.get("path").map(py_str).unwrap_or_default(), i.get("line").map(|l| dumps(l, true, false)).unwrap_or_default(), fam)).or_insert(i);
        if why_named(row).is_some() && why_named(i).is_none() {
            *row = i;
        }
    }
    // The row of a half in use on the hybrid's line (row 1030: the place says of the hybrid what it says of it).
    // One that is a use where there is one.
    let half_row = |h: &Value| -> Option<&Value> {
        let rows: Vec<&Value> = h["halves"].as_array().into_iter().flatten().filter_map(|half| in_use_at.get(&(py_str(&h["path"]), dumps(&h["line"], true, false), py_str(&half[0]))).copied()).collect();
        rows.iter().copied().find(|r| why_named(r).is_none()).or(rows.first().copied())
    };
    let links = tls_links(scan, |h| half_row(h).is_some_and(|r| why_named(r).is_none()));
    let mut suite_by_name: HashMap<String, Value> = HashMap::new();
    for l in links.values() {
        for x in &l.suites {
            suite_by_name.insert(py_str(&x["name"]), x.clone());
        }
    }
    let protocol_fields: Vec<&str> = t()["protocol_fields"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    // (name, version, banned, said, linked) -> assets, sorted by str() of the tuple.
    let mut by_protocol: Vec<((String, Option<String>, bool, String, String), Vec<&Value>)> = vec![];
    for asset in protocols {
        let mut said_m = Map::new();
        for k in &protocol_fields {
            if let Some(v) = asset.get(*k) {
                said_m.insert(k.to_string(), v.clone());
            }
        }
        let said = dumps(&Value::Object(said_m.clone()), true, true);
        let plain = said_m.keys().all(|k| k == "key_exchange" || k == "included_by");
        let mut link = if asset["protocol"].as_str() == Some("tls") && !truthy(asset.get("banned")) && plain {
            link_for(links.get(&py_str(&asset["path"])), asset.get("version").and_then(Value::as_str))
        } else {
            Map::new()
        };
        if truthy(asset.get("key_exchange")) {
            link.shift_remove("groups"); // row 1058: the groups of the file are another server's
        }
        let linked = if link.is_empty() { String::new() } else { dumps(&Value::Object(link), true, true) };
        let key = (py_str(&asset["protocol"]), asset.get("version").filter(|v| !v.is_null()).map(py_str), truthy(asset.get("banned")), said, linked);
        match by_protocol.iter_mut().find(|(k, _)| *k == key) {
            Some((_, g)) => g.push(asset),
            None => by_protocol.push((key, vec![asset])),
        }
    }
    let tuple_str = |k: &(String, Option<String>, bool, String, String)| {
        format!("({}, {}, {}, {}, {})", py_repr(&k.0), repr_opt(k.1.as_deref()), if k.2 { "True" } else { "False" }, py_repr(&k.3), py_repr(&k.4))
    };
    by_protocol.sort_by_key(|(k, _)| tuple_str(k));
    let note = s(&t()["tls_setting_note"]).to_string();
    let cdx: BTreeSet<&str> = t()["cdx_protocols"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let mut linked_protocols: Vec<(usize, Map<String, Value>)> = vec![];
    // Row 1012: the protocols whose name fixes their algorithms, and the SSH and IKE rows.
    let mut named_protocols: Vec<(usize, &Value, &str)> = vec![];
    let mut line_protocols: Vec<usize> = vec![];
    for ((name, version, banned, said, linked), group) in &by_protocol {
        let label = protocol_label(group[0]) + if *banned { " (forbidden)" } else { "" };
        let mut props = vec![
            prop("basis", group[0].get("basis").map(py_str).unwrap_or_else(|| "configured_protocol".into())),
            prop("deprecated", if group.iter().any(|a| truthy(a.get("deprecated"))) { "true" } else { "false" }),
            prop("forbidden", if *banned { "true" } else { "false" }),
        ];
        if group.iter().any(|a| truthy(a.get("tls_termination"))) {
            props.push(prop("tls_termination", note.clone()));
        }
        let said_v: Map<String, Value> = serde_json::from_str(said).unwrap();
        let mut said_keys: Vec<&String> = said_v.keys().collect();
        said_keys.sort();
        for k in said_keys {
            let v = &said_v[k];
            let text = match v {
                Value::Array(_) | Value::Object(_) => dumps(v, true, false),
                Value::Bool(true) => "true".into(),
                Value::Bool(false) => "false".into(),
                other => py_str(other),
            };
            props.push(prop(k, text));
        }
        if !linked.is_empty() {
            props.push(prop("linked_by", "same file: the groups and cipher suites set in the file that pins this version; which of them a connection negotiates is not stated by the files"));
        }
        let fixed = crate::implied::fixed(group[0]);
        props.extend(said_by_name(fixed, group[0]));
        if name == "opcua" {
            // Row 1028: CycloneDX has no type for it, and `other` states no protocol.
            props.push(json!({"name": "pkic:profile:protocol", "value": "OPC UA"}));
        }
        let mut refname = label.clone();
        if said != "{}" {
            refname += &format!("-{}", &sha256_hex(said.as_bytes())[..8]);
        }
        if !linked.is_empty() {
            refname += &format!("-{}", &sha256_hex(linked.as_bytes())[..8]);
        }
        let mut pp = Map::new();
        pp.insert("type".into(), json!(if cdx.contains(name.as_str()) { name.as_str() } else { "other" }));
        if let Some(v) = version.as_ref().filter(|v| !v.is_empty()) {
            pp.insert("version".into(), json!(v));
        }
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": ref_("protocol", &refname),
            "name": label,
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
            "properties": props,
        }));
        evidence(components.last_mut().unwrap(), group, |a| Some(a.get("excerpt").and_then(Value::as_str).unwrap_or("").to_string()));
        if group.iter().all(|a| truthy(a.get("in_test_code"))) {
            components.last_mut().unwrap()["scope"] = json!("excluded");
        }
        if !linked.is_empty() {
            linked_protocols.push((components.len() - 1, serde_json::from_str(linked).unwrap()));
        }
        if let Some(f) = fixed {
            named_protocols.push((components.len() - 1, f, name.as_str()));
        } else if matches!(name.as_str(), "ssh" | "ike") && !banned {
            line_protocols.push(components.len() - 1);
        }
    }

    let grouped = |list: &[Value], key: &dyn Fn(&Value) -> String| -> BTreeMap<String, Vec<Value>> {
        let mut m: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for item in list {
            m.entry(key(item)).or_default().push(item.clone());
        }
        m
    };
    let excluded_if_all_test = |c: &mut Value, group: &[Value]| {
        if group.iter().all(|g| truthy(g.get("in_test_code"))) {
            c["scope"] = json!("excluded");
        }
    };
    // The name each group or key exchange is offered by, for `keyExchangeSupported`.
    let mut offered_as: HashMap<String, String> = HashMap::new();
    // TLS groups offered alone.
    for (r, group) in grouped(ev("tls_groups"), &|i| ref_("tls-group", &format!("{}-offered-alone", py_str(&i["group"])))) {
        let g0 = py_str(&group[0]["group"]);
        offered_as.insert(r.clone(), iana_group(&g0));
        let mut ap = Map::new();
        ap.insert("primitive".into(), json!("key-agree"));
        if let Some(sz) = group_size(&g0) {
            ap.insert("parameterSetIdentifier".into(), json!(sz));
        }
        let mut c = json!({
            "type": "cryptographic-asset", "bom-ref": r, "name": format!("{g0} (TLS group offered alone)"),
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
            "properties": [prop("basis", "configured_group"), prop("offered", "alone"), prop("family", py_str(&group[0]["family"])), prop("tls_termination", note.clone())],
            "evidence": {"occurrences": group.iter().map(occurrence).collect::<Vec<_>>()},
        });
        excluded_if_all_test(&mut c, &group);
        components.push(c);
    }
    // Static RSA key exchange.
    let static_rsa = ev("static_rsa_kex");
    if !static_rsa.is_empty() {
        let mut suites: Vec<String> = vec![];
        for item in static_rsa {
            for x in item["suites"].as_array().into_iter().flatten() {
                let x = py_str(x);
                if !suites.contains(&x) {
                    suites.push(x);
                }
            }
        }
        let bases: BTreeSet<String> = static_rsa.iter().map(|g| g.get("basis").map(py_str).unwrap_or_else(|| "configured_cipher_suite".into())).collect();
        let mut c = json!({
            "type": "cryptographic-asset", "bom-ref": ref_("tls-kex", "RSA-static"),
            "name": "RSA key exchange (static RSA cipher suites)",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}},
            "properties": [
                prop("basis", bases.into_iter().collect::<Vec<_>>().join(", ")), prop("family", "RSA"), prop("key_exchange", "RSA"),
                prop("suites", suites.join(", ")), prop("tls_termination", note.clone()),
            ],
            "evidence": {"occurrences": static_rsa.iter().map(occurrence).collect::<Vec<_>>()},
        });
        excluded_if_all_test(&mut c, static_rsa);
        components.push(c);
    }
    // Pinned images and their TLS library.
    for (image, group) in grouped(ev("library_support"), &|i| py_str(&i["image"])) {
        let first = &group[0];
        let mut props = vec![
            prop("basis", "pinned_image"),
            prop("support", py_str(&first["support"])),
            prop("groups", first["groups"].as_array().map(|a| a.iter().map(py_str).collect::<Vec<_>>().join(", ")).unwrap_or_default()),
        ];
        if truthy(first.get("tls_library")) {
            props.push(prop("tls_library", py_str(&first["tls_library"])));
            props.push(prop("not_negotiable", first.get("not_negotiable").and_then(Value::as_array).map(|a| a.iter().map(py_str).collect::<Vec<_>>().join(", ")).unwrap_or_default()));
        }
        components.push(json!({
            "type": "container", "bom-ref": ref_("image", &image), "name": image, "properties": props,
            "evidence": {"occurrences": group.iter().map(|g| occurrence_with(g, &g["description"])).collect::<Vec<_>>()},
        }));
    }
    // SSH and IKE key exchange offered alone.
    for (cat, prefix, label, basis, sized) in [
        ("ssh_kex", "ssh-kex", "SSH key exchange offered alone", "configured_kex", true),
        ("ike_proposals", "ike-ke", "IKE key exchange offered alone", "configured_ike", false),
    ] {
        for (r, group) in grouped(ev(cat), &|i| ref_(prefix, &format!("{}-offered-alone", py_str(&i["group"])))) {
            let g0 = py_str(&group[0]["group"]);
            offered_as.insert(r.clone(), g0.clone());
            let mut ap = Map::new();
            ap.insert("primitive".into(), json!("key-agree"));
            if sized {
                if let Some(sz) = group_size(&g0) {
                    ap.insert("parameterSetIdentifier".into(), json!(sz));
                }
            }
            let mut c = json!({
                "type": "cryptographic-asset", "bom-ref": r, "name": format!("{g0} ({label})"),
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
                "properties": [prop("basis", basis), prop("offered", "alone"), prop("family", py_str(&group[0]["family"]))],
                "evidence": {"occurrences": group.iter().map(occurrence).collect::<Vec<_>>()},
            });
            excluded_if_all_test(&mut c, &group);
            components.push(c);
        }
    }
    // Weak EC keys.
    for (r, group) in grouped(ev("weak_keys"), &|i| ref_("weak-key", &format!("{}-k{}", py_str(&i["curve"]), py_str(&i["scalar"])))) {
        let g = &group[0];
        let mut c = json!({
            "type": "cryptographic-asset", "bom-ref": r,
            "name": format!("EC key on {} with private scalar {}", py_str(&g["curve"]), py_str(&g["scalar"])),
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "public-key"}},
            "properties": [prop("basis", py_str(&g["basis"])), prop("curve", py_str(&g["curve"])), prop("scalar", py_str(&g["scalar"])), prop("bound", py_str(&g["bound"]))],
            "evidence": {"occurrences": group.iter().map(|x| occurrence_with(x, &x["description"])).collect::<Vec<_>>()},
        });
        excluded_if_all_test(&mut c, &group);
        components.push(c);
    }
    // Hybrids.
    let family_refs: BTreeSet<String> = components.iter().map(|c| py_str(&c["bom-ref"])).collect();
    let half_ref = |family: &str, pset: Option<&str>| -> Option<String> {
        let mut names = vec![];
        if let Some(p) = pset.filter(|p| !p.is_empty()) {
            names.push(format!("{family}-{p}"));
        }
        names.push(family.to_string());
        names.into_iter().map(|n| ref_("crypto", &n)).find(|r| family_refs.contains(r))
    };
    let mut by_hybrid: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for item in scan.get("hybrid_names").and_then(Value::as_array).into_iter().flatten() {
        if half_row(item).is_some() {
            by_hybrid.entry(py_str(&item["name"])).or_default().push(item);
        }
    }
    let composites = &t()["composites"];
    let mut hybrid_dependencies: Vec<Value> = vec![];
    for (name, group) in &by_hybrid {
        let halves: Vec<(String, Option<String>)> =
            group[0]["halves"].as_array().into_iter().flatten().map(|h| (py_str(&h[0]), h.get(1).filter(|v| !v.is_null()).map(py_str))).collect();
        let r = ref_("hybrid", name);
        offered_as.insert(r.clone(), name.clone());
        let held: Vec<String> = halves.iter().filter_map(|(f, p)| half_ref(f, p.as_deref())).collect();
        let missing: Vec<String> = halves.iter().filter(|(f, p)| half_ref(f, p.as_deref()).is_none()).map(|(f, _)| f.clone()).collect();
        let composite = composites.get(name.as_str());
        let mut props = vec![
            prop("basis", if composite.is_some() { "named_composite_signature" } else { "named_hybrid" }),
            prop(
                "halves",
                halves
                    .iter()
                    .map(|(f, p)| match p.as_deref().filter(|p| !p.is_empty()) {
                        Some(p) if ["ML-KEM", "Kyber", "ML-DSA"].contains(&f.as_str()) => format!("{f}-{p}"),
                        Some(p) => format!("{f} ({p})"),
                        None => f.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(" + "),
            ),
        ];
        if let Some(c) = composite {
            props.push(prop("prehash", py_str(&c[1])));
        }
        if !missing.is_empty() {
            props.push(prop("half_not_in_inventory", missing.join(", ")));
        }
        if let Some(kms) = group.iter().find_map(|g| g.get("kms_keys").filter(|v| truthy(Some(v)))) {
            let mut said: Vec<String> = kms["halves"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|h| format!("{} -> {} ({}, alias at {}, resolved at {})", py_str(&h["half"]), py_str(&h["key_at"]), py_str(&h["key_spec"]), py_str(&h["alias_at"]), py_str(&h["alias_resolved_at"])))
                .collect();
            said.extend(kms["not_linked"].as_array().into_iter().flatten().map(|n| format!("alias at {}: {}", py_str(&n["alias_at"]), py_str(&n["reason"]))));
            props.push(prop("kms_keys", format!("{}{}", if truthy(kms.get("linked")) { "linked: " } else { "not linked: " }, said.join("; "))));
        }
        let mut ap = Map::new();
        ap.insert("primitive".into(), json!("combiner"));
        ap.insert("cryptoFunctions".into(), json!(if composite.is_some() { ["keygen", "sign", "verify"] } else { ["keygen", "encapsulate", "decapsulate"] }));
        let mut cp = Map::new();
        cp.insert("assetType".into(), json!("algorithm"));
        cp.insert("algorithmProperties".into(), Value::Object(ap));
        if let Some(c) = composite {
            cp.insert("oid".into(), c[0].clone());
        }
        let halves_text = halves.iter().map(|(f, _)| f.clone()).collect::<Vec<_>>().join(" and ");
        let mut c = json!({
            "type": "cryptographic-asset", "bom-ref": r, "name": name, "cryptoProperties": cp, "properties": props,
        });
        evidence(&mut c, &group.iter().map(|g| half_row(g).unwrap()).collect::<Vec<_>>(), |_| Some(format!("{name}: hybrid of {halves_text}")));
        if group.iter().all(|g| claim().in_test_code(s(&g["path"]))) {
            c["scope"] = json!("excluded");
        }
        components.push(c);
        if !held.is_empty() {
            let mut h = held.clone();
            h.sort();
            hybrid_dependencies.push(json!({"ref": r, "dependsOn": h}));
        }
    }
    // Dependencies as libraries.
    let mut by_library: BTreeMap<(String, String), Vec<&Value>> = BTreeMap::new();
    for d in ev("dependencies") {
        by_library.entry((py_str(&d["ecosystem"]), ref_("dependency", s(&d["package"])))).or_default().push(d);
    }
    let by_library = by_library.into_iter().flat_map(|((ecosystem, _), rows)| {
        let package = rows.iter().map(|d| py_str(&d["package"])).min().unwrap();
        by_installed_version(rows).into_iter().map(move |(installed, group)| (ecosystem.clone(), package.clone(), installed, group))
    });
    let mut libraries: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (ecosystem, package, installed, group) in by_library {
        let library = ref_("dependency", &format!("{ecosystem}:{package}{installed}"));
        libraries.entry(crate::configrows::package_key(&ecosystem, &package)).or_default().push(library.clone());
        let mut families: Vec<String> = vec![];
        for d in &group {
            for f in d["families"].as_array().into_iter().flatten() {
                let f = py_str(f);
                if !families.contains(&f) {
                    families.push(f);
                }
            }
        }
        let versions: Vec<String> = group.iter().filter(|d| truthy(d.get("version"))).map(|d| py_str(&d["version"])).collect::<BTreeSet<_>>().into_iter().collect();
        let mut props = vec![
            prop("basis", group[0].get("basis").map(py_str).unwrap_or_else(|| "declared_dependency".into())),
            prop("ecosystem", ecosystem.as_str()),
            prop("implements", families.join(", ")),
        ];
        if versions.len() > 1 {
            props.push(prop("versions_pinned", versions.join(", ")));
        }
        let mut c = Map::new();
        c.insert("type".into(), json!("library"));
        c.insert("bom-ref".into(), json!(library));
        c.insert("name".into(), json!(package));
        if versions.len() == 1 {
            c.insert("version".into(), json!(versions[0]));
        }
        if let Some(purl) = library_purl(&group, &versions) {
            c.insert("purl".into(), json!(purl));
        }
        c.insert("properties".into(), json!(props));
        c.insert(
            "evidence".into(),
            json!({"occurrences": group.iter().map(|d| occurrence_with(d, &json!(format!("{}{}", py_str(&d["description"]), if truthy(d.get("imported")) { format!(" [{}]", py_str(&d["imported"])) } else { String::new() })))).collect::<Vec<_>>()}),
        );
        if group.iter().all(|d| truthy(d.get("in_test_code"))) {
            c.insert("scope".into(), json!("excluded"));
        }
        components.push(Value::Object(c));
    }
    // DRBGs from the randomness section.
    let mut drbg: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for row in scan.pointer("/randomness/calls").and_then(Value::as_array).into_iter().flatten() {
        if row.get("class").and_then(Value::as_str) == Some("csprng") && truthy(row.get("drbg_family")) {
            drbg.entry(py_str(&row["drbg_family"])).or_default().push(json!({"location": row["path"], "line": row["line"], "_row": with_basis(row, "randomness")}));
        }
    }
    for (family, occurrences) in drbg {
        components.push(json!({
            "type": "cryptographic-asset", "bom-ref": ref_("crypto", &family), "name": family,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "drbg"}},
            "properties": [prop("basis", "randomness")], "evidence": {"occurrences": occurrences},
        }));
    }
    symmetric_components(scan, &mut components);
    let held_refs: BTreeSet<String> = components.iter().map(|c| py_str(&c["bom-ref"])).collect();
    for (index, link) in &linked_protocols {
        let mut suites: Vec<Value> = vec![];
        for name in link.get("suites").and_then(Value::as_array).into_iter().flatten() {
            let name = py_str(name);
            let suite = &suite_by_name[&name];
            let fams: Vec<String> = suite["families"].as_array().into_iter().flatten().map(py_str).collect();
            let mut wanted: Vec<String> = fams.iter().map(|f| ref_("crypto", f)).collect();
            if fams.iter().any(|f| f == "RSA") && name.starts_with("TLS_RSA_") {
                wanted.push(ref_("tls-kex", "RSA-static"));
            }
            let algorithms = resolve_refs(&wanted, &held_refs);
            let mut sm = Map::new();
            sm.insert("name".into(), json!(name));
            if !algorithms.is_empty() {
                sm.insert("algorithms".into(), json!(algorithms));
            }
            suites.push(Value::Object(sm));
        }
        let wanted: Vec<String> = link.get("groups").and_then(Value::as_array).into_iter().flatten().map(py_str).collect();
        let groups = resolve_refs(&wanted, &held_refs);
        if !groups.is_empty() {
            suites.push(json!({"name": components[*index]["name"], "algorithms": groups}));
            supported(&mut components[*index], "keyExchange", &groups.iter().map(|r| offered_as[r].clone()).collect::<Vec<_>>());
        }
        if !suites.is_empty() {
            components[*index].pointer_mut("/cryptoProperties/protocolProperties").unwrap()["cipherSuites"] = json!(suites);
        }
    }
    link_same_line(&line_protocols, &mut components, &family_by_ref, &in_use_at, &offered_as, &hybrid_dependencies);
    let mut implied = implied_components(&named_protocols, &mut components);
    let mut dependencies = hybrid_dependencies.clone();
    dependencies.extend(library_links(&components, &libraries));
    let digests = scan.get("evidence_file_sha256").and_then(Value::as_object).cloned().unwrap_or_default();
    let folded = scan.get("evidence_file_sha256_crlf_as_lf").and_then(Value::as_object).cloned().unwrap_or_default();
    let cited: BTreeSet<String> = components
        .iter()
        .flat_map(|c| c.pointer("/evidence/occurrences").and_then(Value::as_array).cloned().unwrap_or_default())
        .filter_map(|o| o.get("location").and_then(Value::as_str).map(str::to_string))
        .filter(|p| digests.contains_key(p))
        .collect();
    let evidence_files: Vec<Value> = cited
        .iter()
        .map(|p| {
            let mut props = vec![prop("basis", "evidence_file")];
            if let Some(f) = folded.get(p) {
                props.push(prop("sha256_crlf_as_lf", py_str(f)));
            }
            json!({"type": "file", "bom-ref": format!("file:{p}"), "name": p, "hashes": [{"alg": "SHA-256", "content": digests[p]}], "properties": props})
        })
        .collect();
    named_only(&mut components, &hybrid_dependencies);
    crate::standards::describe(components.iter_mut().chain(implied.iter_mut()));
    named_properties(&mut components);
    set_apart(&mut components);
    confidence_properties(&mut components, &family_by_ref);
    reached_properties(&mut components);
    for c in components.iter_mut() {
        for o in c.pointer_mut("/evidence/occurrences").and_then(Value::as_array_mut).into_iter().flatten() {
            o.as_object_mut().unwrap().shift_remove("_row");
        }
        c.as_object_mut().unwrap().shift_remove("_apart");
    }

    let control_held = truthy(coverage.pointer("/claims/control").and_then(|c| c.get("held")));
    let mut unread = scope["files_not_examined"].as_i64().unwrap_or(0)
        - coverage["not_examined"].as_array().into_iter().flatten().filter(|r| r["reason"].as_str() == Some("report_document")).map(|r| r["count"].as_i64().unwrap_or(0)).sum::<i64>();
    let excluded = scope.get("files_excluded_before_counting").cloned().unwrap_or(json!({}));
    unread += excluded.get("total").and_then(Value::as_i64).unwrap_or(0) - excluded.pointer("/by_directory/.git").and_then(Value::as_i64).unwrap_or(0);
    let mut aggregate = if unread == 0 { if control_held { "complete" } else { "unknown" } } else { "incomplete" };
    if !truthy(coverage.get("accounts_for_every_file")) {
        aggregate = "unknown";
    }
    let (stamp, stamp_basis) = timestamp(coverage);
    let mut metadata = Map::new();
    if let Some(st) = stamp {
        metadata.insert("timestamp".into(), json!(st));
    }
    let mut tool = Map::new();
    tool.insert("type".into(), json!("application"));
    tool.insert("name".into(), instrument["tool"].clone());
    tool.insert("version".into(), instrument["version"].clone());
    if truthy(instrument.get("revision")) {
        tool.insert("properties".into(), json!([prop("revision", py_str(&instrument["revision"]))]));
    }
    // Row 1013: the scan reads files and runs no build.
    metadata.insert("lifecycles".into(), json!([{"phase": "pre-build"}]));
    metadata.insert("tools".into(), json!({"components": [tool]}));
    let tname = target_name(coverage);
    let mut target = Map::new();
    target.insert("type".into(), json!("application"));
    target.insert("bom-ref".into(), json!(ref_("target", &tname)));
    target.insert("name".into(), json!(tname));
    if let Some(commit) = coverage.pointer("/corpus/pinned_at/commit").filter(|v| truthy(Some(v))) {
        target.insert("version".into(), commit.clone());
    }
    target.extend(crate::subject::fields(subject_type, subject_identifier));
    metadata.insert("component".into(), Value::Object(target));
    // Row 976 (qrp-mcp 0.60.0): the scan's headline and its roles, in the CBOM itself.
    if let Some(summary) = scan.get("summary").filter(|v| truthy(Some(v))) {
        let mut sp = vec![prop("summary:pqc_readiness", summary.get("pqc_readiness").map(py_str).unwrap_or_else(|| "None".into()))];
        if let Some(by_role) = summary.get("by_role").filter(|v| !v.is_null()) {
            sp.push(prop("summary:by_role", dumps(by_role, false, false)));
        }
        if truthy(summary.get("readiness_not_established")) {
            sp.push(prop("summary:readiness_not_established", dumps(&summary["readiness_not_established"], false, false)));
        }
        for key in ["readiness_open", "tls_question_open", "test_code_set_aside"] {
            if truthy(summary.get(key)) {
                sp.push(prop(&format!("summary:{key}"), dumps(&summary[key], false, false)));
            }
        }
        metadata.insert("properties".into(), json!(sp));
    }

    // The coverage block, flattened, with the window and the target named in their place.
    let mut flat_cov = coverage.as_object().unwrap().clone();
    flat_cov.insert("window".into(), t()["window_not_carried"].clone());
    let mut corpus = coverage["corpus"].as_object().cloned().unwrap_or_default();
    corpus.insert("target".into(), json!(target_name(coverage)));
    corpus.insert("target_basis".into(), t()["target_basis"].clone());
    // Row 749 (cyclonedx._cbom_corpus): the CBOM carries the digest over CRLF folded to LF.
    if let Some(folded) = corpus.shift_remove("content_digest_crlf_as_lf").filter(|v| truthy(Some(v))) {
        corpus.insert("content_digest".into(), folded);
        corpus.insert("content_digest_basis".into(), json!(CONTENT_DIGEST_BASIS));
    }
    flat_cov.insert("corpus".into(), Value::Object(corpus));
    let mut pairs = vec![];
    flatten(&Value::Object(flat_cov), "", &mut pairs);
    let mut properties: Vec<Value> = pairs.into_iter().map(|(n, v)| json!({"name": format!("{NS}coverage:{n}"), "value": v})).collect();
    properties.push(prop("timestamp_basis", stamp_basis));
    if truthy(scan.get("findings_fingerprint")) {
        properties.push(prop("findings_fingerprint:sha256", py_str(&scan["findings_fingerprint"]["sha256"])));
        properties.push(prop("findings_fingerprint:format", py_str(&scan["findings_fingerprint"]["format"])));
    }
    if truthy(scan.get("coverage_fingerprint")) {
        properties.push(prop("coverage_fingerprint:sha256", py_str(&scan["coverage_fingerprint"]["sha256"])));
        properties.push(prop("coverage_fingerprint:format", py_str(&scan["coverage_fingerprint"]["format"])));
    }
    if let Some(na) = scan.pointer("/ecosystems/not_attributed").filter(|v| truthy(Some(v))) {
        properties.push(prop("ecosystems:not_attributed:count", py_str(&na["count"])));
        properties.push(prop("ecosystems:not_attributed:paths", dumps(&na["paths"], false, false)));
        properties.push(prop("ecosystems:not_attributed:meaning", py_str(&na["meaning"])));
    }
    if let Some(cof) = scan.get("chosen_outside_files").filter(|v| truthy(Some(v))) {
        let places: Vec<&Value> = cof["places"].as_array().into_iter().flatten().collect();
        properties.push(prop("chosen_outside_files:count", py_str(&cof["count"])));
        properties.push(prop("chosen_outside_files:places", places.iter().map(|p| format!("{}:{}", py_str(&p["path"]), py_str(&p["line"]))).collect::<Vec<_>>().join(", ")));
        if places.iter().any(|p| truthy(p.get("overridable"))) {
            let v: Vec<Value> = places
                .iter()
                .filter(|p| truthy(p.get("overridable")))
                .map(|p| json!({"place": format!("{}:{}", py_str(&p["path"]), py_str(&p["line"])), "default": p["default"], "family": p["default_family"]}))
                .collect();
            properties.push(prop("chosen_outside_files:overridable_defaults", dumps(&json!(v), false, false)));
        }
    }
    if let Some(ld) = scan.get("layer_disagreements").filter(|v| truthy(Some(v))) {
        let v: Vec<Value> = ld
            .as_array()
            .unwrap()
            .iter()
            .map(|d| {
                let mut m = Map::new();
                for (k, x) in d.as_object().unwrap() {
                    if k != "layers" {
                        m.insert(k.clone(), x.clone());
                    }
                }
                m.insert(
                    "layers".into(),
                    json!(d["layers"].as_array().into_iter().flatten().map(|x| json!({"location": x["path"], "line": x["line"], "setting": x["setting"], "value": x["value"], "post_quantum": x["post_quantum"]})).collect::<Vec<_>>()),
                );
                Value::Object(m)
            })
            .collect();
        properties.push(prop("layer_disagreements", dumps(&json!(v), false, false)));
    }
    if let Some(tl) = scan.get("tls_listeners").filter(|v| truthy(Some(v))) {
        let v: Vec<Value> = tl["places"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| {
                let sets: BTreeSet<String> = x["certificates"].as_array().into_iter().flatten().map(|c| py_str(&c["set"])).collect();
                json!({
                    "location": x["path"], "line": x["line"],
                    "ports": x["listen"].as_array().into_iter().flatten().map(|p| p["port"].clone()).collect::<Vec<_>>(),
                    "groups": x["groups"]["groups"].as_array().into_iter().flatten().map(|g| {
                        let fams: Vec<String> = g["families"].as_array().into_iter().flatten().map(py_str).collect();
                        let f = fams.join(" + ");
                        format!("{} ({})", py_str(&g["name"]), if f.is_empty() { "not in table".to_string() } else { f })
                    }).collect::<Vec<_>>(),
                    "groups_set": x["groups"]["set"],
                    "certificates": x["certificates"].as_array().into_iter().flatten()
                        .filter(|c| c["setting"].as_str() == Some("ssl_certificate"))
                        .flat_map(|c| c["algorithms"].as_array().cloned().unwrap_or_default())
                        .map(|a| listener_algorithm(&a)).collect::<Vec<_>>(),
                    "certificates_set": sets,
                })
            })
            .collect();
        properties.push(prop("tls_listeners", dumps(&json!(v), false, false)));
    }
    if let Some(tc) = scan.get("tls_client_groups").filter(|v| truthy(Some(v))) {
        let v: Vec<Value> = tc["places"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| json!({"location": x["path"], "line": x["line"], "setting": x["setting"], "groups": x["groups"].as_array().into_iter().flatten().map(|g| g["name"].clone()).collect::<Vec<_>>(), "meet_a_listener": "not established"}))
            .collect();
        properties.push(prop("tls_client_groups", dumps(&json!(v), false, false)));
    }
    if let Some(ts) = scan.get("trust_stores").filter(|v| truthy(Some(v))) {
        let v: Vec<Value> = ts["places"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| json!({
                "location": x["path"], "line": x["line"], "setting": x["setting"], "file": x["file"], "file_read": x["file_read"],
                "outside_the_tree": x["outside_the_tree"],
                "anchors": x["anchors"].as_array().into_iter().flatten().map(|a| format!("{}{}", py_str(&a["family"]), if truthy(a.get("key_size")) { format!("-{}", py_str(&a["key_size"])) } else { String::new() })).collect::<Vec<_>>(),
            }))
            .collect();
        properties.push(prop("trust_stores", dumps(&json!(v), false, false)));
    }
    if let Some(nl) = scan.get("named_but_not_used_lines").filter(|v| truthy(Some(v))) {
        let v: Vec<Value> = nl.as_array().unwrap().iter().map(|r| json!({"family": r["family"], "location": r["path"], "line": r["line"], "rule": r["rule"]})).collect();
        properties.push(prop("named_but_not_used:lines", dumps(&json!(v), false, false)));
    }
    if let Some(on) = scan.get("oids_not_known").filter(|v| truthy(Some(v))) {
        let v: Vec<Value> = on.as_array().unwrap().iter().map(|o| json!({"location": o["path"], "line": o["line"], "oid": o["oid"], "statement": o["statement"]})).collect();
        properties.push(prop("oids_not_known", dumps(&json!(v), false, false)));
    }
    let ci_all = ev("ci_pipeline");
    let ci: Vec<&Value> = ci_all.iter().filter(|c| c.get("operation").and_then(Value::as_str) != Some("public_key_encryption")).collect();
    properties.push(prop("evidence:ci_signing_commands", ci.len().to_string()));
    // Row 981: so the rows of the scan can be counted: occurrences, named places and these.
    if ec_merged > 0 {
        properties.push(prop("evidence:ec_rows_on_a_key_line", ec_merged.to_string()));
    }
    // A family every row of which is a comment or a ban has no finding, and so no component.
    let alone: Vec<Value> = located
        .iter()
        .filter_map(|i| Some((i, family_of_item(&family_of, i)?)))
        .filter(|(i, f)| !by_family.contains_key(*f) && why_named(i).is_some())
        .map(|(i, f)| named(i, None, Some(f.to_string())))
        .collect();
    if !alone.is_empty() {
        let mut held = [json!({"properties": [], "_named": alone})];
        named_properties(&mut held);
        properties.extend(held[0]["properties"].as_array().unwrap().iter().cloned());
    }
    if !ci.is_empty() {
        let v: Vec<Value> = ci
            .iter()
            .map(|c| {
                let mut m = Map::new();
                m.insert("location".into(), c["path"].clone());
                m.insert("line".into(), c["line"].clone());
                m.insert("command".into(), c["command_type"].clone());
                for k in ["signing_key", "key_algorithm", "key_location"] {
                    if truthy(c.get(k)) {
                        m.insert(k.into(), c[k].clone());
                    }
                }
                Value::Object(m)
            })
            .collect();
        properties.push(prop("evidence:signing_commands", dumps(&json!(v), false, false)));
    }
    let encrypting: Vec<&Value> = ci_all.iter().filter(|c| c.get("operation").and_then(Value::as_str) == Some("public_key_encryption")).collect();
    if !encrypting.is_empty() {
        let v: Vec<Value> = encrypting
            .iter()
            .map(|c| {
                let mut m = Map::new();
                for (k, src) in [("location", "path"), ("line", "line"), ("command", "command_type"), ("role", "role"), ("hndl_exposed", "hndl_exposed"), ("description", "description")] {
                    m.insert(k.into(), c[src].clone());
                }
                if truthy(c.get("recipient_key")) {
                    m.insert("recipient_key".into(), c["recipient_key"].clone());
                }
                Value::Object(m)
            })
            .collect();
        properties.push(prop("evidence:public_key_encryption_commands", dumps(&json!(v), false, false)));
    }
    if let Some(section) = scan.get("randomness").filter(|v| v.get("calls").is_some()) {
        let said = ["class", "api", "algorithm", "why", "seed", "drbg_family", "nonblocking"];
        let calls: Vec<Value> = section["calls"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let mut m = Map::new();
                m.insert("location".into(), r["path"].clone());
                m.insert("line".into(), r["line"].clone());
                for k in said {
                    if let Some(v) = r.get(k) {
                        m.insert(k.into(), v.clone());
                    }
                }
                if truthy(r.get("in_test_code")) {
                    m.insert("in_test_code".into(), json!(true));
                }
                Value::Object(m)
            })
            .collect();
        properties.push(prop("randomness:calls", dumps(&json!(calls), false, false)));
        let places: Vec<Value> = section
            .get("places")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|p| json!({"location": p["path"], "line": p["line"], "class": p["class"], "api": p["api"], "link": p["link"], "link_scope": p["link_scope"], "anchors": p["anchors"]}))
            .collect();
        properties.push(prop("randomness:places", dumps(&json!(places), false, false)));
        let reqs: Vec<Value> = section
            .get("pqc_requirements")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|q| {
                json!({
                    "location": q["path"], "line": q["line"], "family": q["family"], "parameter_set": q["parameter_set"],
                    "operations": q.get("operations").cloned().unwrap_or(json!([])), "generators": q["generators"],
                    "requirements": q["requirements"].as_array().into_iter().flatten().map(|x| {
                        let mut m = Map::new();
                        for k in ["document", "section", "page", "applies_to", "level", "min_strength_bits"] {
                            if let Some(v) = x.get(k) {
                                m.insert(k.into(), v.clone());
                            }
                        }
                        Value::Object(m)
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();
        properties.push(prop("randomness:pqc_requirements", dumps(&json!(reqs), false, false)));
        properties.push(prop("randomness:pqc_requirements_meaning", section.get("pqc_requirements_meaning").map(py_str).unwrap_or_default()));
        properties.push(prop("randomness:not_read", dumps(section.pointer("/not_read/what").unwrap_or(&json!([])), false, false)));
        for k in ["calls_seen", "calls_classified", "calls_seen_not_classified", "chosen_at_run_time"] {
            if let Some(v) = section.pointer(&format!("/counts/{k}")) {
                properties.push(prop(&format!("randomness:{k}"), py_str(v)));
            }
        }
    }
    if let Some(section) = scan.get("symmetric") {
        properties.push(prop("symmetric:meaning", py_str(&section["meaning"])));
        properties.push(prop("symmetric:algorithm_not_established", dumps(&section["algorithm_not_established"], true, false)));
        properties.push(prop("symmetric:not_read", dumps(&section["not_read"], true, false)));
    }
    if let Some(check) = scan.get("weak_key_check").filter(|v| truthy(Some(v))) {
        properties.push(prop("weak_key_check:bound", py_str(&check["bound"])));
        properties.push(prop("weak_key_check:ec_public_keys_checked", py_str(&check["ec_public_keys_checked"])));
        properties.push(prop("weak_key_check:statement", py_str(&check["statement"])));
    }

    let assemblies: Vec<Value> = components.iter().map(|c| c["bom-ref"].clone()).collect();
    let mut all = components;
    all.extend(implied);
    all.extend(evidence_files);
    // A document that also says what it describes is another document (row 1014).
    let serial_of = [Some(findings_digest(scan).as_str()), subject_type, subject_identifier, symmetric_digest(scan).as_deref()].into_iter().flatten().filter(|x| !x.is_empty()).collect::<Vec<_>>().join("|");
    let mut doc = Map::new();
    doc.insert("bomFormat".into(), json!("CycloneDX"));
    doc.insert("specVersion".into(), t()["spec_version"].clone());
    doc.insert("serialNumber".into(), json!(serial(coverage, &serial_of)));
    doc.insert("version".into(), json!(1));
    doc.insert("metadata".into(), Value::Object(metadata));
    doc.insert("components".into(), json!(all));
    if !dependencies.is_empty() {
        doc.insert("dependencies".into(), json!(dependencies));
    }
    doc.insert("compositions".into(), json!([{"aggregate": aggregate, "assemblies": assemblies}]));
    doc.insert("properties".into(), json!(properties));
    Value::Object(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn python_helpers() {
        // ensure_ascii: a backslash, then u00e9 (built from its code so no editor turns it into the letter).
        let escaped = format!("{}u00e9", char::from(92u8));
        assert_eq!(dumps(&json!({"b": [1, "é"], "a": null}), true, true), format!(r#"{{"a": null, "b": [1, "{escaped}"]}}"#));
        assert_eq!(dumps(&json!(["é"]), false, false), r#"["é"]"#);
        assert_eq!(py_repr("{\"a\": 1}"), "'{\"a\": 1}'");
        assert_eq!(py_repr("it's"), "\"it's\"");
        assert_eq!(ref_("crypto", "ML-KEM 768"), "crypto:ml-kem-768");
        // uuid.uuid5(uuid.NAMESPACE_URL, "x")
        assert_eq!(uuid5_url("x"), "4cd605e7-afa2-5360-b5b9-c5e9fb5c76f4");
    }
}

/// Row 749 (cyclonedx.CONTENT_DIGEST_BASIS, qrp-mcp batch-0.59.0).
const CONTENT_DIGEST_BASIS: &str = "over the files read with CRLF folded to LF, so one tree checked out with CRLF (Windows) and with LF gives one document; the digest over the raw bytes is in the scan result's coverage.corpus.content_digest";
