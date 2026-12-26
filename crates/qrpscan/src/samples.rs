//! Row 816 (qrp-mcp's `_sample_of`, `_read_one`): `pjsip.conf.sample`, `.env.example`,
//! `app.yaml.tmpl` -- a template of a file the scan claims, read as that file and never counted
//! as what runs.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::claim::{FileName, claim, lower};
use crate::scan::{ScanResult, claimed_by_type, join};
use crate::walk::WalkedFile;

const SUFFIXES: [&str; 5] = [".sample", ".example", ".dist", ".template", ".tmpl"];

const MEANING: &str = "files read as the file they are a template of (*.sample, *.example, *.dist, *.template, *.tmpl over a type this scan claims): what they name is what the file made from them would set, not what runs. Their algorithms are in evidence with not_a_use_rule `template` and count in no finding; every other line that would have been a row is listed here by its kind; a private key that parsed is key material wherever it lies and stays in evidence.embedded_keys";

/// `_sample_of`: the name of the file this one is a template of, where the scan claims it.
pub fn sample_of(f: &WalkedFile) -> Option<String> {
    let real = f.rel.rsplit('/').next().unwrap_or(&f.rel);
    let name = claim().rendered_name(real).unwrap_or(real);
    let low = lower(name);
    let suffix = SUFFIXES.iter().find(|s| low.ends_with(**s) && low.len() > s.len())?;
    let of = name.get(..name.len() - suffix.len())?;
    let parent = f.ancestors.last().cloned().unwrap_or_default();
    let claimed = |name: &str| {
        let rel = f.rel.rfind('/').map_or(name.to_string(), |i| format!("{}/{name}", &f.rel[..i]));
        claimed_by_type(&FileName { name, parent_name: &parent, ancestors: &f.ancestors }, &rel)
    };
    // qrp-mcp's tests/test_readiness_not_established.py pins `Caddyfile.tmpl` as a file not read.
    if *suffix == ".tmpl" && !of.contains('.') && !claimed(name) {
        return None;
    }
    claimed(of).then(|| of.to_string())
}

/// What the template gave goes to the result: its algorithms as names, its settings as places.
pub fn take(r: &mut ScanResult, mut part: ScanResult, of: &str) {
    if let Some(path) = part.files_read.first().cloned() {
        let mut named = BTreeSet::new();
        for f in part.source_findings.iter_mut().chain(part.iac_findings.iter_mut()) {
            if f.evidence_kind != "comment" && f.evidence_kind != "ban" {
                named.insert(f.algorithm.clone());
                f.set_kind("comment");
                f.extra.insert("not_a_use_rule".into(), json!("template"));
            }
        }
        let mut settings: BTreeSet<(&str, i64)> = BTreeSet::new();
        for (kind, rows) in [
            ("ci_pipeline", &part.ci_rows),
            ("protocols", &part.protocols),
            ("dependencies", &part.dependencies),
            ("tls_groups", &part.tls_groups),
            ("static_rsa_kex", &part.static_rsa),
            ("ssh_kex", &part.ssh_kex),
            ("ike_proposals", &part.ike_proposals),
            ("weak_keys", &part.weak_keys),
            ("chosen_outside_files", &part.runtime_choices),
        ] {
            settings.extend(rows.iter().map(|row| (kind, row.get("line").and_then(Value::as_i64).unwrap_or(1))));
        }
        r.source_findings.append(&mut part.source_findings);
        r.iac_findings.append(&mut part.iac_findings);
        for mut key in std::mem::take(&mut part.embedded_keys) {
            if key.contains_key("key_algorithm") {
                key.insert("in_a_template".into(), json!(true));
                r.embedded_keys.push(key);
            } else {
                settings.insert(("embedded_keys", key.get("line").and_then(Value::as_i64).unwrap_or(1)));
            }
        }
        let settings: Vec<Value> = settings.into_iter().map(|(kind, line)| json!({"kind": kind, "line": line})).collect();
        r.samples.push(json!({"path": path, "read_as": of, "algorithms": named, "settings": settings}));
    }
    join(
        r,
        ScanResult {
            files_present: part.files_present,
            present_kinds: part.present_kinds,
            skipped_kinds: part.skipped_kinds,
            skipped_files: part.skipped_files,
            files_scanned: part.files_scanned,
            files_read: part.files_read,
            unreadable: part.unreadable,
            reports: part.reports,
            declarations: part.declarations,
            left_out: part.left_out,
            undecoded: part.undecoded,
            material_problems: part.material_problems,
            markers: part.markers,
            content_parts: part.content_parts,
            file_digests: part.file_digests,
            ..Default::default()
        },
    );
}

/// The `templates` section; None where the tree has no template.
pub fn section(samples: &[Value]) -> Option<Value> {
    let mut files = samples.to_vec();
    files.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    (!files.is_empty()).then(|| json!({"meaning": MEANING, "count": files.len(), "files": files}))
}

/// How many templates name any cryptography.
pub fn naming(samples: &[Value]) -> usize {
    samples.iter().filter(|s| s["algorithms"] != json!([]) || s["settings"] != json!([])).count()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    /// The inputs of tests/test_batch062_0816.py with Python's answers (tests/_cases_0816.py).
    #[test]
    fn r816_a_template_is_read_and_is_not_what_runs() {
        let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/fixtures/row816.json")).unwrap();
        assert!(cases.len() > 20);
        let mut wrong = vec![];
        for case in &cases {
            let doc = crate::testtree::document(&case["files"]);
            for (key, want) in case["result"].as_object().unwrap() {
                let got = doc.get(key).cloned().unwrap_or(json!(null));
                if &got != want {
                    wrong.push(format!("{} {key}\n got {got}\nwant {want}", case["name"]));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
