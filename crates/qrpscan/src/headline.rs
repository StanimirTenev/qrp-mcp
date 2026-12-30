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

fn is_test(row: &Value) -> bool {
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
        if row["use"] != "use" || !matches!(row["algorithm"].as_str(), Some("ML-KEM" | "Kyber" | "NTRU")) || is_test(row) {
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
