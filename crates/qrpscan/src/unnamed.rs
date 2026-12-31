//! `qrp_mcp.unnamed` (W25): a public-key operation whose algorithm the file does not name, written into the summary.
//! What is said and why is in unnamed.py.

use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

/// The rows of such an operation: jcachoice's and libcalls' (jcachoice.UNNAMED).
pub const UNNAMED: [&str; 2] = ["public-key algorithm not settled by the file", "public-key signature, key family not settled by the file"];
pub const NAME: &str = "public-key operation, algorithm not named";
const WHY: &str = "a public-key operation is here and the file does not name its algorithm";
const SETTING: &str = "names the private key of a TLS server or client";
const NEAR: i64 = 3;
const DOES: [&str; 5] = ["generates a key pair", "reads a key", "agrees on a key", "signs or verifies", "encrypts or decrypts"];
const NOT_USE: [&str; 4] = ["comment", "ban", "named_but_not_used", "identifier"];

struct Place {
    kind: String,
    role: Option<&'static str>,
    used: bool,
    test: bool,
}
type Places<'a> = Vec<(&'a (String, i64), &'a Place)>;

/// What the calls do, the longest first.
fn kinds() -> &'static Vec<&'static str> {
    static K: OnceLock<Vec<&'static str>> = OnceLock::new();
    K.get_or_init(|| {
        let table: &'static Value = crate::keyuse::table();
        let calls = table["languages"].as_array().into_iter().flatten().flat_map(|l| l["calls"].as_array().into_iter().flatten());
        let all: BTreeSet<&'static str> = calls.filter_map(|c| c["does"].as_str()).chain(DOES).chain([SETTING]).collect();
        let mut all: Vec<&'static str> = all.into_iter().collect();
        all.sort_by_key(|k| std::cmp::Reverse(k.len()));
        all
    })
}

pub fn kind(row: &Value) -> &'static str {
    let said = row["description"].as_str().unwrap_or("");
    let said = said.split("; the algorithm").next().unwrap_or("");
    kinds()
        .iter()
        .find(|k| said.strip_suffix(**k).is_some_and(|before| before.ends_with(' ')))
        .copied()
        .unwrap_or(if said.split(' ').next() != Some("public-key") { "works with a key" } else { "signs or verifies" })
}

pub fn role(does: &str) -> Option<&'static str> {
    let has = |w: &str| does.contains(w);
    if has("encrypts with a private") || has("decrypts with a public") {
        return None;
    }
    if has("sign") || has("checks tokens") {
        return Some("signature");
    }
    ["agree", "Diffie-Hellman", "encrypts", "decrypts"].iter().any(|w| has(w)).then_some("key_establishment")
}

fn is_unnamed(row: &Value) -> bool {
    row["algorithm"].as_str().is_some_and(|a| UNNAMED.contains(&a))
        && row["use"] != "mention"
        && !row["evidence_kind"].as_str().is_some_and(|k| NOT_USE.contains(&k))
        && !crate::post::truthy(row.get("banned"))
        && row["build_state"] != "off"
}

fn at_of(row: &Value) -> (String, i64) {
    (row["path"].as_str().unwrap_or("").to_string(), row["line"].as_i64().unwrap_or(0))
}

/// `places`, with the suppressed rows: the inventory is the code as it is.
fn places(doc: &Value) -> BTreeMap<(String, i64), Place> {
    let mut rows: Vec<&Value> = vec![];
    for evidence in [&doc["evidence"], &doc["suppressed"]["evidence"]] {
        for category in ["source_code", "iac", "ci_pipeline"] {
            rows.extend(evidence[category].as_array().into_iter().flatten());
        }
    }
    let mut out: BTreeMap<(String, i64), Place> = BTreeMap::new();
    let mut add = |row: &Value, kind: String, role: Option<&'static str>| {
        let place = Place { kind, role, used: row["use"] == "use", test: crate::headline::is_test(row) };
        let at = at_of(row);
        if out.get(&at).is_none_or(|held| !held.used && place.used) {
            out.insert(at, place);
        }
    };
    for row in rows.iter().filter(|r| is_unnamed(r)) {
        let does = kind(row);
        add(row, does.to_string(), role(does));
    }
    let hashes: Vec<&Value> =
        doc["symmetric"]["places"].as_array().into_iter().flatten().filter(|r| r["role"] == "signature" && matches!(r["use"].as_str(), Some("use" | "not_established"))).collect();
    if !hashes.is_empty() {
        let names: HashSet<&str> = hashes.iter().filter_map(|h| h["algorithm"].as_str()).collect();
        let mut near: HashSet<(&str, i64)> = HashSet::new();
        for row in &rows {
            let (Some(name), Some(line), Some(path)) = (row["algorithm"].as_str(), row["line"].as_i64(), row["path"].as_str()) else { continue };
            if !name.is_empty() && row["use"] != "mention" && !names.contains(name) {
                near.extend((-NEAR..=NEAR).map(|d| (path, line + d)));
            }
        }
        for row in hashes {
            if !near.contains(&(row["path"].as_str().unwrap_or(""), row["line"].as_i64().unwrap_or(0))) {
                add(row, "signs or verifies (only the hash is named)".into(), Some("signature"));
            }
        }
    }
    out
}

fn because(at: &Places) -> String {
    let ((path, line), first) = at[0];
    let doubt = at.iter().filter(|(_, p)| !p.used).count();
    let more = if at.len() > 1 { format!(" and {} more", at.len() - 1) } else { String::new() };
    let unsure = if doubt > 0 { format!("; of {doubt} no row settles that it is used") } else { String::new() };
    let tests = if at.iter().all(|(_, p)| p.test) { "; all in test code" } else { "" };
    format!("{WHY}: {} place(s), {} at {path}:{line}{more}{unsure}{tests}", at.len(), first.kind)
}

/// `_open`: beside a value that stays, what it could read and the places.
fn open(held: &mut Map<String, Value>, at: &Places) {
    let before = held.get("readiness_open").cloned().unwrap_or(Value::Null);
    let said = held["pqc_readiness"].as_str().unwrap_or("");
    let could = before["could_read"].as_str().unwrap_or(if said == "classical_only" { "hybrid_partial" } else { said }).to_string();
    let mut all = before["because"].as_array().cloned().unwrap_or_default();
    all.push(json!(because(at)));
    held.insert("readiness_open".into(), json!({"could_read": could, "places": before["places"].as_u64().unwrap_or(0) as usize + at.len(), "because": all}));
}

fn reassuring(said: &str) -> bool {
    crate::tlsplaces::REASSURING.contains(&said)
}

/// `_part`: one role.
fn part(held: &mut Map<String, Value>, at: Places) {
    let said = held["pqc_readiness"].as_str().unwrap_or("").to_string();
    let rest: Places = at.iter().copied().filter(|(_, p)| !p.test).collect();
    let asked = if !rest.is_empty() {
        rest
    } else if matches!(said.as_str(), "none_found" | "unknown") {
        at
    } else {
        return;
    };
    if asked.is_empty() {
        return;
    }
    if matches!(said.as_str(), "none_found" | "unknown" | "not_established") || reassuring(&said) {
        held.insert("pqc_readiness".into(), json!("not_established"));
        let mut all = held.get("because").and_then(Value::as_array).cloned().unwrap_or_default();
        all.push(json!(because(&asked)));
        held.insert("because".into(), json!(all));
    } else {
        open(held, &asked);
    }
}

pub fn say(doc: &mut Value) {
    let found = places(doc);
    if found.is_empty() {
        return;
    }
    let at: Places = found.iter().collect();
    let rest: Places = at.iter().copied().filter(|(_, p)| !p.test).collect();
    let summary = &mut doc["summary"];
    let said = summary["pqc_readiness"].as_str().unwrap_or("").to_string();
    let asked = if rest.is_empty() && said == "unknown" { at.clone() } else { rest };
    if !asked.is_empty() {
        if matches!(said.as_str(), "unknown" | "not_established") || reassuring(&said) {
            crate::tlsplaces::not_established(summary, &[because(&asked)]);
            summary["readiness_not_established"]["places"] = json!(asked.len());
        } else {
            open(summary.as_object_mut().unwrap(), &asked);
        }
    }
    let unread: Places = at.iter().copied().filter(|(_, p)| p.role.is_none()).collect();
    let parts = summary["by_role"].as_object_mut().unwrap();
    for name in ["key_establishment", "signature"] {
        let held = parts[name].as_object_mut().unwrap();
        let reassured = reassuring(held["pqc_readiness"].as_str().unwrap_or("")); // a key of no known role may be this role's
        part(held, at.iter().copied().filter(|(_, p)| p.role == Some(name) || reassured && p.role.is_none()).collect());
    }
    if !unread.is_empty() {
        if !parts.contains_key("undetermined") {
            let last = parts.shift_remove("role_not_determined");
            parts.insert("undetermined".into(), json!({"families": [], "pqc_readiness": "none_found"}));
            if let Some(last) = last {
                parts.insert("role_not_determined".into(), last);
            }
        }
        part(parts["undetermined"].as_object_mut().unwrap(), unread);
    }
    crate::tlsplaces::readiness_by_role(doc);
}
