//! `headline.py`: what decides the headline: not the test code where the rest of the tree says something, and not a TLS
//! question about SSH. A port function by function.

use crate::offers::{Kind, kind, tokens};
use crate::preproc::suffix_lower;
use crate::tlsservers::Open;
use crate::unseen::code;
use serde_json::{Map, Value, json};
use std::path::Path;

/// What the readiness may say of the tree without its test code.
pub const SAYS: [&str; 7] = ["classical_only", "hybrid_partial", "hybrid_pre_standard", "broken_pqc_present", "pqc_ready", "pqc_pre_standard", "mechanism_protected"];
const POST_QUANTUM: [&str; 3] = ["mlkem", "kyber", "sntrup"];

fn in_test(path: &str) -> bool {
    crate::claim::claim().in_test_code(path)
}

pub(crate) fn is_test(row: &Value) -> bool {
    match row.get("in_test_code") {
        Some(v) => crate::post::truthy(Some(v)),
        None => in_test(row["path"].as_str().unwrap_or("")),
    }
}

/// The evidence without the rows of test code.
pub fn rest(evidence: &Map<String, Value>) -> Map<String, Value> {
    evidence.iter().map(|(k, items)| (k.clone(), json!(items.as_array().into_iter().flatten().filter(|r| !(r.is_object() && is_test(r))).collect::<Vec<_>>()))).collect()
}

/// `only_tests`: said of a part of `by_role` that only test code would make better than classical.
pub fn only_tests<'a>(families: impl Iterator<Item = &'a String>) -> String {
    let all: std::collections::BTreeSet<&str> = families.map(String::as_str).collect();
    format!("only test code uses {} here: it does not say what the rest of the tree does", all.into_iter().collect::<Vec<_>>().join(", "))
}

fn hybrid(text: &str, wanted: Kind) -> bool {
    tokens(text).iter().any(|(t, _)| kind(t) == Some(wanted) && {
        let flat = t.to_lowercase().replace(['-', '_'], "");
        POST_QUANTUM.iter().any(|p| flat.contains(p))
    })
}

/// `answers`: (a hybrid of SSH is in use, a hybrid TLS group is in use in the code)
fn answers(doc: &Value, root: &Path) -> (bool, bool) {
    let (mut ssh, mut tls) = (false, false);
    let mut held: (String, Vec<String>) = Default::default();
    for row in ["source_code", "iac"].iter().flat_map(|c| doc["evidence"][*c].as_array().into_iter().flatten()) {
        if ssh && tls {
            break;
        }
        if row["use"] != "use" && row.get("used_at").is_none() || !matches!(row["algorithm"].as_str(), Some("ML-KEM" | "Kyber" | "NTRU")) || is_test(row) {
            continue;
        }
        let path = row["path"].as_str().unwrap_or("");
        if held.0 != path {
            held = (path.to_string(), crate::offers::text_of(root, path).map_or(vec![], |t| t.split('\n').map(str::to_string).collect()));
        }
        let text = row["line"].as_u64().filter(|l| *l > 0).and_then(|l| held.1.get(l as usize - 1)).map_or("", |l| l);
        tls = tls || code(&suffix_lower(path)) && hybrid(text, Kind::Tls);
        ssh = ssh || hybrid(text, Kind::Ssh);
    }
    (ssh, tls)
}

/// `holds_back`: whether the TLS servers without a group keep `hybrid_partial` from being said.
pub fn holds_back(open_at: &[Open], doc: &Value, root: &Path) -> bool {
    if open_at.iter().all(|x| in_test(&x.path)) {
        return false;
    }
    let (ssh, tls) = answers(doc, root);
    !(ssh || tls && open_at.iter().all(|x| x.server == "TLS settings of this file" && code(&suffix_lower(&x.path))))
}

/// (1, 24) of `go 1.24.3`.
fn go_version(line: &str) -> Option<(u64, u64)> {
    let mut words = line.split("//").next()?.split_whitespace();
    let (Some("go"), Some(version), None) = (words.next(), words.next(), words.next()) else { return None };
    let mut parts = version.split('.').map(|p| p.bytes().all(|c| c.is_ascii_digit()).then(|| p.parse().ok()).flatten());
    Some((parts.next()??, parts.next()??))
}

/// Where a module of Go 1.24 or later uses crypto/tls outside its tests, and nothing of the module sets the groups, a
/// highest version below TLS 1.3 or `tlsmlkem=0`.
fn go_program(files: &[&str], root: &Path) -> Option<String> {
    use std::collections::BTreeMap;
    let lines_of = |path: &str| crate::offers::text_of(root, path).map_or(vec![], |t| t.split('\n').map(str::to_string).collect::<Vec<_>>());
    let mut files = files.to_vec();
    files.sort();
    let mut modules: BTreeMap<&str, String> = BTreeMap::new();
    for path in files.iter().filter(|f| f.rsplit('/').next() == Some("go.mod")) {
        let lines = lines_of(path);
        let said = lines.iter().enumerate().find_map(|(n, line)| go_version(line).map(|v| (n + 1, v)));
        let says = said.filter(|x| x.1 >= (1, 24) && !in_test(path) && !lines.iter().any(|l| l.contains("tlsmlkem=0")));
        modules.insert(&path[..path.len() - "go.mod".len()], says.map_or(String::new(), |(n, v)| format!("{path}:{n} says Go {}.{}", v.0, v.1)));
    }
    if modules.values().all(String::is_empty) {
        return None;
    }
    let mut found: BTreeMap<&str, String> = BTreeMap::new();
    for path in files.iter().filter(|f| f.ends_with(".go")) {
        let Some(module) = modules.keys().filter(|m| path.starts_with(**m)).max_by_key(|m| m.len()).copied() else { continue };
        if modules[module].is_empty() || format!("/{path}").contains("/vendor/") || in_test(path) {
            continue;
        }
        let lines: Vec<String> = lines_of(path).into_iter().map(|l| if l.contains("tlsmlkem=0") { l } else { l.split("//").next().unwrap_or("").to_string() }).collect();
        if lines.iter().any(|l| l.contains("CurvePreferences") || l.contains("tlsmlkem=0") || l.contains("MaxVersion") && !l.contains("VersionTLS13")) {
            modules.insert(module, String::new());
        } else if lines.iter().any(|l| l.contains("\"crypto/tls\""))
            && let Some(n) = lines.iter().position(|l| ["tls.Config{", "tls.Dial", "tls.Listen"].iter().any(|w| l.contains(w)))
        {
            let place = format!("{} and {path}:{} uses crypto/tls", modules[module], n + 1);
            found.entry(module).or_insert(place);
        }
    }
    found.into_iter().find(|(m, _)| !modules[m].is_empty()).map(|x| x.1)
}

/// `go_default`: key establishment does not read `classical_only` beside a hybrid that the Go library offers by default.
pub fn go_default(doc: &mut Value, root: &Path) {
    if !matches!(doc["summary"]["by_role"]["key_establishment"]["pqc_readiness"].as_str(), Some("classical_only" | "not_established")) {
        return;
    }
    let files: Vec<&str> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let Some(at) = go_program(&files, root) else { return };
    let role = &mut doc["summary"]["by_role"]["key_establishment"];
    let mut because = role.get("because").and_then(Value::as_array).cloned().unwrap_or_default();
    because.push(json!(format!("{at} with no CurvePreferences: it then offers X25519MLKEM768 by default")));
    role["pqc_readiness"] = json!("not_established");
    role["because"] = json!(because);
}
