//! One name per variant of a hash, cipher, MAC or key derivation, and what the standards say of an
//! algorithm by its name (qrp-mcp's standards.py, function by function; rules/standards.json is the
//! same bytes as its data/standards.json, with the source of each value).
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

pub const TABLE: &str = include_str!("../rules/standards.json");

fn table() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(TABLE).expect("standards.json"))
}

type Patterns = Vec<(regex::Regex, &'static Value)>;

/// The value of the first pattern of a list the whole name matches.
fn of(what: &'static str, name: &str) -> Option<&'static Value> {
    static ALL: OnceLock<Vec<(&'static str, Patterns)>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        let t = table();
        ["oid", "classical", "quantum", "not_stated", "sizes"].into_iter().map(|what| {
            let list = if what == "sizes" { &t["variants"][what] } else { &t[what] };
            (what, list.as_object().unwrap().iter().map(|(k, v)| (whole(k), v)).collect())
        }).collect()
    });
    all.iter().find(|x| x.0 == what)?.1.iter().find(|(r, _)| r.is_match(name)).map(|(_, v)| *v)
}

fn whole(pattern: &str) -> regex::Regex {
    regex::Regex::new(&format!(r"\A(?:{})\z", pattern.replace(r"\d", "[0-9]"))).expect("standards.json")
}

fn has(list: &Value, name: &str) -> bool {
    list.as_array().unwrap().iter().any(|x| x == name)
}

/// `variant`: `AES-256-GCM`, `3DES-CBC`, `HMAC-SHA-256`: what the row says, and no more.
pub fn name(algorithm: &str, digest: Option<&str>, bits: Option<&str>, mode: Option<&str>) -> String {
    let t = &table()["variants"];
    let text = |v: &'static Value| v.as_str().unwrap_or("");
    if let Some(head) = t["digest_of"].get(algorithm) {
        return digest.map_or(algorithm.to_string(), |d| format!("{}{}", text(head), t["digests"].get(d).map_or(d, text)));
    }
    if let Some(head) = t["numbered_by"].get(algorithm) {
        return bits.map_or(algorithm.to_string(), |b| format!("{}{b}", text(head)));
    }
    if has(&t["unmoded"], algorithm) {
        return algorithm.to_string();
    }
    let mut out = algorithm.to_string();
    if let Some(b) = bits.filter(|_| has(&t["sized"], algorithm)) {
        out += &format!("-{b}");
    }
    if let Some(m) = mode {
        out += &t["names"].get(m).map_or_else(|| format!("-{}", m.to_uppercase()), |x| format!("-{}", text(x)));
    }
    out
}

/// `variant` of a row of the section.
pub fn variant(row: &Value) -> String {
    let get = |k: &str| row.get(k).and_then(Value::as_str);
    name(get("algorithm").unwrap_or(""), get("digest"), get("bits"), get("mode"))
}

/// `fields`: algorithmProperties of the component `name`, whose places are `rows`. A size, a mode or a
/// padding is said only where every place says the same one.
pub fn fields(name: &str, primitive: &Value, rows: &[&Value]) -> Map<String, Value> {
    static NUMBERED: OnceLock<regex::Regex> = OnceLock::new();
    let t = &table()["variants"];
    let same = |k: &str| rows[0].get(k).filter(|v| rows.iter().all(|r| r.get(k) == Some(*v)));
    let (mode, mut out) = (same("mode").and_then(Value::as_str), Map::new());
    let primitive = if primitive == "block-cipher" && mode.is_some_and(|m| has(&t["ae"], m)) { json!("ae") } else { primitive.clone() };
    let number = NUMBERED.get_or_init(|| whole(t["numbered"].as_str().unwrap())).captures(name).and_then(|m| m.iter().skip(1).flatten().next().map(|x| x.as_str().to_string()));
    let size = number.or_else(|| of("sizes", name).map(Value::to_string)).or_else(|| {
        same("bits").filter(|_| has(&t["sized"], rows[0]["algorithm"].as_str().unwrap_or(""))).and_then(Value::as_str).map(str::to_string)
    });
    let functions = primitive.as_str().and_then(|x| t["functions"].get(x)).cloned();
    out.insert("primitive".into(), primitive);
    let mode = mode.map(|m| t["modes"].get(m).cloned().unwrap_or(json!("other")));
    for (k, v) in [("parameterSetIdentifier", size.map(Value::String)), ("mode", mode), ("padding", same("padding").cloned()), ("cryptoFunctions", functions)] {
        if let Some(v) = v {
            out.insert(k.into(), v);
        }
    }
    out
}

/// `describe`: the identifier and the levels of each algorithm component that has none, by its name.
pub fn describe<'a>(components: impl Iterator<Item = &'a mut Value>) {
    let source = |v: &Value| table()["sources"][v[1].as_str().unwrap()].clone();
    for component in components {
        if component.pointer("/cryptoProperties/assetType").is_none_or(|x| x != "algorithm") {
            continue;
        }
        let name = component["name"].as_str().unwrap_or("").to_string();
        let mut said = Map::new();
        let crypto = component["cryptoProperties"].as_object_mut().unwrap();
        for (what, field) in [("classical", "classicalSecurityLevel"), ("quantum", "nistQuantumSecurityLevel")] {
            if let Some(found) = of(what, &name).filter(|_| crypto["algorithmProperties"].get(field).is_none()) {
                crypto["algorithmProperties"][field] = found[0].clone();
                said.insert(field.into(), source(found));
            }
        }
        if let Some(found) = of("oid", &name).filter(|_| !crypto.contains_key("oid")) {
            crypto.insert("oid".into(), found[0].clone());
            said.insert("oid".into(), source(found));
        }
        if let Some(reason) = of("not_stated", &name).filter(|_| crypto["algorithmProperties"].get("classicalSecurityLevel").is_none()) {
            said.insert("not_stated".into(), reason.clone());
        }
        if !said.is_empty() {
            let more = json!({"name": "qrp:standard", "value": crate::cbom::dumps(&Value::Object(said), true, false)});
            component.as_object_mut().unwrap().entry("properties").or_insert_with(|| json!([])).as_array_mut().unwrap().push(more);
        }
    }
}
