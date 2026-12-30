//! `agreed.py`: a call that agrees on a key, or unwraps one, says what a tree does with keys, whatever says which
//! algorithm. A port function by function; the documentation of the calls is named there.

use crate::declared::{File, JS, LONGEST_LINE};
use crate::offers::{file_of, parts, text_of};
use crate::preproc::suffix_lower;
use crate::unseen::{code, language, words};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::Path;

const LISTED: usize = 50;
const MEANING: &str = "calls that agree on a key or unwrap one with a key given to them: that the tree establishes keys is settled by the call, and by which algorithm only by the key, which these lines do not say";
const DOES: [&str; 12] = ["multiply", "mult", "mul", "derive", "compute", "agree", "agreement", "exchange", "shared", "secret", "calc", "calculate"];
const BESIDE: [&str; 5] = ["key", "point", "x", "async", "sync"];
const CURVE: [&str; 5] = ["ec", "ecc", "crypto", "curve", "do"];
const ASKS: &str = "is has have use uses using supports support supported enable enabled disable disabled set get parse to from new init free print test \
check verify validate name dump export import load read write add register select choose no needs want allow allows can";

/// What the file must hold, whether the name must be called on an object, the calls.
type Asked = (&'static str, bool, &'static [&'static str]);

fn calls(lang: &str) -> &'static [Asked] {
    match lang {
        ".php" => &[("", false, &["openssl_pkey_derive", "openssl_private_decrypt", "openssl_public_encrypt", "openssl_open", "openssl_seal", "openssl_dh_compute_key"])],
        "c" => &[("", false, &["EVP_PKEY_derive", "EVP_PKEY_decrypt", "EVP_PKEY_encrypt", "EVP_PKEY_decapsulate", "EVP_PKEY_encapsulate", "EVP_OpenInit", "EVP_SealInit"])],
        ".rb" => &[("OpenSSL", true, &["derive", "dh_compute_key", "private_decrypt", "public_encrypt", "decapsulate", "encapsulate"])],
        "js" => &[("crypto", false, &["privateDecrypt", "publicEncrypt", "diffieHellman", "decapsulate", "encapsulate"])],
        ".py" => &[("cryptography", true, &["exchange", "decapsulate", "encapsulate"])],
        "java" => &[("KeyAgreement", true, &["doPhase"])],
        ".swift" => &[
            ("Security", false, &["SecKeyCopyKeyExchangeResult", "SecKeyCreateDecryptedData", "SecKeyCreateEncryptedData"]),
            ("CryptoKit", true, &["sharedSecretFromKeyAgreement"]),
        ],
        _ => &[],
    }
}

/// `_agrees`: whether the name of a call says that it agrees on a key.
fn agrees(name: &str, family: &str) -> bool {
    let all = parts(name);
    let Some(at) = all.iter().position(|p| *p == family.to_lowercase()) else { return false };
    let does = |p: &String| p == "raw" || DOES.contains(&p.as_str());
    if name.starts_with(|c: char| c.is_uppercase()) && name == name.to_uppercase() || all.iter().any(|p| ASKS.split(' ').any(|a| a == p)) {
        return false;
    }
    let (before, after) = (&all[..at], &all[at + 1..]);
    after.iter().all(|p| does(p) || BESIDE.contains(&p.as_str())) && (before.iter().chain(after).any(does) || after.is_empty() && family == "ECDH" && before.iter().all(|p| CURVE.contains(&p.as_str()) || p.contains(|c: char| c.is_ascii_digit())))
}

/// `label`: a call whose own name says ECDH, X25519, X448 or DH and that it agrees is a use of it.
pub fn label(evidence: &mut Map<String, Value>, root: &Path) {
    let mut files: HashMap<String, Option<File>> = HashMap::new();
    for row in evidence.get_mut("source_code").and_then(Value::as_array_mut).into_iter().flatten() {
        let of = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("");
        let (path, family) = (of("path").to_string(), of("algorithm").to_string());
        if of("use") != "not_established" || of("use_reason") != "unknown_function" || !matches!(family.as_str(), "ECDH" | "X25519" | "X448" | "DH")
            || matches!(of("evidence_kind"), "comment" | "ban") || crate::post::truthy(row.get("banned")) || of("build_state") == "off"
        {
            continue;
        }
        let Some(line) = row.get("line").and_then(Value::as_u64).filter(|l| *l > 0).map(|l| l as usize - 1) else { continue };
        let f = files.entry(path.clone()).or_insert_with(|| text_of(root, &path).map(|t| file_of(&t, &path)));
        let Some(f) = f.as_ref().filter(|f| line < f.starts.len()) else { continue };
        let (start, end) = f.span(line);
        if end - start > LONGEST_LINE {
            continue;
        }
        let agreed = words(&f.bare[start..end]).into_iter().any(|(word, _, b)| {
            f.bare[start + b..].starts_with('(') && agrees(word, &family) && !f.bare[start + b + 1..f.closer(start + b).max(start + b + 1)].trim_matches([' ', '\t', '\r', '\n']).is_empty()
        });
        if agreed {
            row["use"] = json!("use");
            row["use_reason"] = json!("operation");
        }
    }
}

/// `places`: each call of `calls` in the code that is no test: path, line, call.
fn places(files_read: &[String], root: &Path) -> Vec<(String, usize, &'static str)> {
    let found = crate::text::par_map(files_read, |path| {
        let ext = suffix_lower(path);
        let asked = if code(&ext) { calls(language(&ext)) } else { &[] };
        if asked.is_empty() || crate::claim::claim().in_test_code(path) {
            return vec![];
        }
        let Some(text) = text_of(root, path) else { return vec![] };
        let here: Vec<(bool, Vec<&'static str>)> =
            asked.iter().filter(|a| text.contains(a.0)).map(|a| (a.1, a.2.iter().copied().filter(|c| text.contains(c)).collect())).collect();
        if here.iter().all(|h| h.1.is_empty()) {
            return vec![];
        }
        let f = file_of(&text, path);
        let b = f.bare.as_bytes();
        let mut out = vec![];
        for (owned, calls) in here {
            for call in calls {
                for &at in f.places(call) {
                    let before = at.checked_sub(1).map(|i| b[i]);
                    if f.next_char(at + call.len()) == Some(b'(')
                        && (!owned || before == Some(b'.'))
                        && (owned || !matches!(before, Some(b'.' | b'>')) || JS.contains(&ext.as_str()))
                        && !defines(&f, at, &ext)
                    {
                        out.push((path.clone(), f.line_of(at) + 1, call));
                    }
                }
            }
        }
        out
    });
    let mut out: Vec<_> = found.into_iter().flatten().collect();
    out.sort();
    out
}

/// `_defines`: `function x(`, `def x(`, and in C the declaration or the head of the definition.
fn defines(f: &File, at: usize, ext: &str) -> bool {
    let near = &f.bare[at.saturating_sub(40)..at];
    let before = words(near.rsplit('\n').next().unwrap());
    matches!(before.last().map(|w| w.0), Some("function" | "def" | "func" | "fun")) || f.opener(at).is_none() && language(ext) == "c"
}

/// `say`: write the calls into the key establishment of the summary, and the open reason beside the headline.
pub fn say(doc: &mut Value, root: &Path) {
    let read: Vec<String> = doc["files_read"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(str::to_string)).collect();
    let role = &mut doc["summary"]["by_role"]["key_establishment"];
    if !matches!(role["pqc_readiness"].as_str(), Some("none_found" | "not_established")) {
        return;
    }
    let found = places(&read, root);
    let Some((path, line, call)) = found.first() else { return };
    let more = if found.len() > 1 { format!(" and {} more", found.len() - 1) } else { String::new() };
    let because = format!("{call} at {path}:{line}{more} agrees on a key or unwraps one, and the key, not the line, says by which algorithm (by_role.key_establishment.decided_by_the_key)");
    role["decided_by_the_key"] = json!({"meaning": MEANING, "count": found.len(),
        "places": found.iter().take(LISTED).map(|(path, line, call)| json!({"path": path, "line": line, "call": call})).collect::<Vec<_>>()});
    let mut all = role.get("because").and_then(Value::as_array).cloned().unwrap_or_default();
    all.push(json!(because));
    role["because"] = json!(all);
    role["pqc_readiness"] = json!("not_established");
    crate::tlsplaces::not_established(&mut doc["summary"], &[because]);
}
