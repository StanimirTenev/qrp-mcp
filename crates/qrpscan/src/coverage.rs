//! `coverage.build` (the scope and not-examined parts) and `verdict_line`, and the result
//! document the CLI writes, with qrp-mcp's key names.

use crate::scan::ScanResult;
use serde_json::{Map, Value, json};

/// Python's `round(x, 2)` for the shares and percentages here (half-even on the exact value).
pub fn round2(x: f64) -> f64 {
    // Formatting rounds the exact binary value correctly, as Python's round does.
    format!("{x:.2}").parse().unwrap()
}

fn concentration(composition: &[(String, usize)], present: usize, partition: &str, top: usize) -> Value {
    if composition.is_empty() || present == 0 {
        return json!({"distinct_kinds": composition.len(), "largest": null, "largest_two": null});
    }
    let mut kinds: Vec<(String, usize)> = composition.to_vec();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let head = &kinds[..top.min(kinds.len())];
    let files: usize = head.iter().map(|k| k.1).sum();
    json!({
        "partition": partition,
        "distinct_kinds": kinds.len(),
        "largest": {"kind": head[0].0, "files": head[0].1,
                    "share_pct": round2(100.0 * head[0].1 as f64 / present as f64)},
        "largest_group": {"kinds": head.iter().map(|k| k.0.clone()).collect::<Vec<_>>(), "files": files,
                          "share_pct": round2(100.0 * files as f64 / present as f64)},
    })
}

fn obj(pairs: &[(String, usize)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.clone(), json!(v));
    }
    Value::Object(m)
}

/// Python's `str(float)` shape for a percentage: 68.0, 56.12.
pub fn pct_text(x: f64) -> String {
    let s = format!("{x}");
    if s.contains('.') || s.contains('e') { s } else { format!("{s}.0") }
}

pub fn build(r: &ScanResult) -> Value {
    let present = r.files_present;
    let mut composition = r.present_kinds.clone();
    composition.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let examined = r.files_scanned.total();
    // files_skipped_by_type: by count, descending; ties keep the order first seen (sorted is stable).
    let mut skipped = r.skipped_kinds.clone();
    skipped.sort_by(|a, b| b.1.cmp(&a.1));
    let skipped_total: usize = skipped.iter().map(|k| k.1).sum();
    let mut skipped_paths = r.skipped_files.clone();
    skipped_paths.sort();
    let ct = &crate::certificates::pki_tables()["coverage_text"];
    let reason = |k: &str| ct["reasons"][k].clone();
    let mut not_examined = vec![
        json!({"reason": "type_not_claimed", "meaning": reason("type_not_claimed"), "count": skipped_total, "by_extension": obj(&skipped),
               "concentration": concentration(&skipped, skipped_total, "unread files by extension", 3),
               "paths": skipped_paths}),
        json!({"reason": "unreadable", "meaning": reason("unreadable"), "count": r.unreadable.len(), "paths": r.unreadable}),
    ];
    let file_links: Vec<&str> = r.symlinks.iter().filter(|e| e.kind != "directory").map(|e| e.path.as_str()).collect();
    if !file_links.is_empty() {
        not_examined.push(json!({"reason": "symlink_not_followed", "meaning": reason("symlink_not_followed"), "count": file_links.len(), "paths": file_links}));
    }
    if !r.reports.is_empty() {
        let mut item = json!({"reason": "report_document", "meaning": reason("report_document"), "count": r.reports.len(), "paths": r.reports});
        if !r.declarations.is_empty() {
            item["declarations"] = json!({"meaning": ct["supplier_declaration"], "count": r.declarations.len(), "paths": r.declarations});
        }
        not_examined.push(item);
    }
    let accounted = examined + not_examined.iter().map(|x| x["count"].as_u64().unwrap() as usize).sum::<usize>();
    // _read_in_part: the files a block of which did not parse, and those that decoded to nothing.
    let partly: Vec<String> = {
        let mut set: std::collections::BTreeSet<String> = r.undecoded.iter().cloned().collect();
        for p in &r.material_problems {
            set.insert(p["path"].as_str().unwrap_or("").to_string());
        }
        set.into_iter().collect()
    };
    let mut reasons = serde_json::Map::new();
    let mut names: Vec<&str> = r.material_problems.iter().filter_map(|p| p["reason"].as_str()).collect();
    names.sort();
    names.dedup();
    for n in names {
        reasons.insert(n.into(), json!(unparsed_reason(n)));
    }
    let linked_dirs: Vec<_> = r.symlinks.iter().filter(|e| e.kind == "directory").collect();
    let hiding = linked_dirs.iter().filter(|e| !e.points_into_tree).count();
    let mut excluded = r.excluded_counts.clone();
    excluded.sort_by(|a, b| b.1.cmp(&a.1));
    let links: Vec<Value> = r
        .symlinks
        .iter()
        .map(|e| {
            let mut m = json!({"path": e.path, "kind": e.kind, "target": e.target, "reason": "symlink_not_followed"});
            if e.points_into_tree {
                m["points_into_tree"] = json!(true);
            }
            if e.checked_out_as_text {
                m["checked_out_as_text"] = json!(true);
                m["form"] = ct["link_stub"].clone();
            }
            m
        })
        .collect();
    // Row 1035: with a folder not entered the number of files is not known, so no share is given.
    let accounts = accounted == present && r.unreadable_dirs.is_empty() && hiding == 0;
    let coverage_pct = if present > 0 && accounts { Some(round2(100.0 * examined as f64 / present as f64)) } else { None };
    let mut block = json!({
        "instrument": {"tool": "qrpscan", "version": env!("CARGO_PKG_VERSION"),
                       "port_of": crate::PORT_OF},
        "scope": {
            "files_excluded_before_counting": {"total": excluded.iter().map(|k| k.1).sum::<usize>(),
                                               "by_directory": obj(&excluded),
                                               "directories": excluded_directories(&r.excluded_paths, ct["excluded_paths_listed"].as_u64().unwrap_or(50) as usize)},
            "files_present": present,
            "files_present_by_extension": obj(&composition),
            "concentration": concentration(&composition, present, "files by extension", 2),
            "files_examined": examined,
            "files_not_examined": present - examined,
            "coverage_pct": coverage_pct,
            "read_in_part": partly.len(),
            "read_in_full_pct": if present > 0 && accounts { Some(round2(100.0 * (examined - partly.len()) as f64 / present as f64)) } else { None },
        },
        "not_examined": not_examined,
        "examined_without_result": {"reason": "claimed_but_not_decoded", "meaning": reason("claimed_but_not_decoded"), "count": r.undecoded.len(), "paths": r.undecoded},
        "examined_partly": {"reason": "material_not_parsed", "meaning": reason("material_not_parsed"), "count": r.material_problems.len(), "items": r.material_problems, "reasons": reasons},
        "symlinks_not_followed": {"reason": reason("symlink_not_followed"), "count": r.symlinks.len(), "files": r.symlinks.len() - linked_dirs.len(),
                                  "directories": linked_dirs.len(),
                                  "directories_into_tree": linked_dirs.len() - hiding, "paths": links},
        "directories_not_entered": {"count": r.unreadable_dirs.len(), "paths": r.unreadable_dirs,
                                    "meaning": "could not be entered or listed; the files inside are unknown and are not in files_present"},
        "accounts_for_every_file": accounts,
    });
    if !accounts {
        block["scope"]["coverage_pct_not_established"] = json!(unaccounted(r.unreadable_dirs.len(), hiding));
    }
    block
}

/// `_unaccounted`: why no share of the files can be given.
fn unaccounted(not_entered: usize, linked: usize) -> String {
    let mut why = vec![];
    if not_entered > 0 {
        why.push(format!("{not_entered} director{} could not be entered (coverage.directories_not_entered)", if not_entered == 1 { "y" } else { "ies" }));
    }
    if linked > 0 {
        why.push(format!("{linked} linked director{} not followed (coverage.symlinks_not_followed)", if linked == 1 { "y was" } else { "ies were" }));
    }
    if why.is_empty() {
        return "the reasons given for files not read do not add up to the files present".into();
    }
    format!("how many files there are is not known: {}", why.join(" and "))
}

/// `verdict_line` / `_verdict`
pub fn verdict_line(block: &Value) -> String {
    let scope = &block["scope"];
    let mut named: Vec<(u64, String)> = scope["files_excluded_before_counting"]["by_directory"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(d, n)| d.as_str() != ".git" && n.as_u64().unwrap_or(0) > 0)
        .map(|(d, n)| (n.as_u64().unwrap(), d.clone()))
        .collect();
    named.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut said = verdict(block);
    for e in block["symlinks_not_followed"]["paths"].as_array().unwrap() {
        if e.get("points_into_tree").and_then(Value::as_bool) == Some(true) {
            said += &format!(
                " {} points into the scanned tree ({}/), which was walked.",
                e["path"].as_str().unwrap(),
                e["target"].as_str().unwrap().trim_end_matches('/')
            );
        }
    }
    if named.is_empty() {
        return said;
    }
    let list: Vec<String> = named
        .iter()
        .map(|(n, d)| format!("{n} file{} in {d}/", if *n == 1 { "" } else { "s" }))
        .collect();
    format!("{said} Left out before counting, by directory name: {}.", list.join(", "))
}

fn verdict(block: &Value) -> String {
    let scope = &block["scope"];
    let present = scope["files_present"].as_u64().unwrap();
    let hidden = block["directories_not_entered"]["count"].as_u64().unwrap_or(0);
    if hidden > 0 {
        return format!(
            "This scan cannot account for every file: {hidden} director{} could not be entered, so the {present} files counted are not all there were.",
            if hidden == 1 { "y" } else { "ies" }
        );
    }
    let links = &block["symlinks_not_followed"];
    let linked_dirs = links["directories"].as_u64().unwrap_or(0) - links["directories_into_tree"].as_u64().unwrap_or(0);
    if linked_dirs > 0 {
        let subject = if linked_dirs == 1 { "1 linked directory was".to_string() } else { format!("{linked_dirs} linked directories were") };
        return format!("This scan cannot account for every file: {subject} not followed, so how many files they hold is unknown; {present} were counted outside them.");
    }
    if !block["accounts_for_every_file"].as_bool().unwrap() {
        return format!("This scan cannot account for every file: {present} were present and the reasons given do not add up to them.");
    }
    let not_examined = scope["files_not_examined"].as_u64().unwrap();
    let mut partly: std::collections::BTreeSet<String> =
        block["examined_without_result"]["paths"].as_array().map(|a| a.iter().filter_map(|p| p.as_str().map(str::to_string)).collect()).unwrap_or_default();
    for p in block["examined_partly"]["items"].as_array().cloned().unwrap_or_default() {
        partly.insert(p["path"].as_str().unwrap_or("").to_string());
    }
    let n_partly = partly.len();
    let some = if n_partly > 0 {
        let full = &scope["read_in_full_pct"];
        format!(
            "{} read only in part or gave nothing it could decode, {} with a reason{}",
            if n_partly == 1 { "was" } else { "were" },
            if n_partly == 1 { "named" } else { "each named" },
            full.as_f64().map(|f| format!(" ({}% of the files given were read in full)", pct_text(f))).unwrap_or_default()
        )
    } else {
        String::new()
    };
    if n_partly > 0 && not_examined == 0 {
        return format!("This scan opened every one of the {present} files it was given; {n_partly} of them {some}.");
    }
    if not_examined == 0 {
        return format!("This scan read every one of the {present} files it was given.");
    }
    let gap = block["not_examined"].as_array().unwrap().iter().find(|r| {
        r["count"].as_u64().unwrap_or(0) > 0 && r.get("concentration").map(|c| !c["largest_group"].is_null()).unwrap_or(false)
    });
    let mut clause = String::new();
    if let Some(gap) = gap {
        let c = &gap["concentration"];
        let g = &c["largest_group"];
        let kinds: Vec<String> = g["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let k = k.as_str().unwrap();
                if k == "(no extension)" { "files with no extension".to_string() } else { k.to_string() }
            })
            .collect();
        let named = if kinds.len() == 1 {
            kinds[0].clone()
        } else {
            format!("{} and {}", kinds[..kinds.len() - 1].join(", "), kinds[kinds.len() - 1])
        };
        let unit = c["partition"].as_str().and_then(|p| p.split_whitespace().last()).unwrap_or("kinds");
        clause = format!(
            " ({} of {}, by {unit} \u{2014} {named} \u{2014} being {}% of them)",
            kinds.len(),
            c["distinct_kinds"],
            pct_text(g["share_pct"].as_f64().unwrap())
        );
    }
    let tail = if not_examined == 1 { "is listed with a reason" } else { "are listed with a reason each" };
    format!(
        "This scan read {} of {present} files ({}%); the remaining {not_examined}{clause} {tail}{}",
        scope["files_examined"],
        pct_text(scope["coverage_pct"].as_f64().unwrap()),
        if n_partly > 0 { format!("; of those read, {n_partly} {some}.") } else { ".".to_string() }
    )
}

/// `_excluded_directories`: each directory that removed files, with its files up to a limit.
fn excluded_directories(by_path: &[(String, Vec<String>)], listed: usize) -> Vec<Value> {
    let mut roots: Vec<&(String, Vec<String>)> = by_path.iter().filter(|(root, _)| root.rsplit('/').next() != Some(".git")).collect();
    roots.sort_by(|a, b| a.0.cmp(&b.0));
    roots
        .into_iter()
        .map(|(root, files)| {
            let mut files = files.clone();
            files.sort();
            let mut e = json!({"directory": root, "files": files.len(), "paths": files.iter().take(listed).collect::<Vec<_>>()});
            if files.len() > listed {
                e["paths_not_listed"] = json!(files.len() - listed);
                e["paths_not_listed_sha256"] = json!(crate::pki::sha256_hex(serde_json::to_string(&files[listed..]).unwrap().as_bytes()));
            }
            e
        })
        .collect()
}

/// The result document, with qrp-mcp's key names for what is ported.
pub fn document(target: &str, r: &mut ScanResult, seconds: f64) -> Value {
    document_with(target, r, seconds, false)
}

/// The document, and with `symmetric` the section of the --symmetric module (symuse.rs) in it.
pub fn document_with(target: &str, r: &mut ScanResult, seconds: f64, symmetric: bool) -> Value {
    let mut stopped: Vec<String> = vec![];
    loop {
        let why = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| document_of(target, r, seconds, symmetric))) {
            Ok(doc) => return doc,
            Err(why) => why,
        };
        let more: Vec<String> = why.downcast_ref::<crate::each::Failed>().map_or(vec![], |f| f.0.iter().filter(|p| !stopped.contains(p)).cloned().collect());
        if more.is_empty() {
            std::panic::resume_unwind(why);
        }
        eprintln!("qrpscan: {} could not be decoded (panic); the scan goes on without", more.join(", "));
        stopped.extend(more);
        *r = crate::scan::scan_without(std::path::Path::new(target), &stopped);
    }
}

fn document_of(target: &str, r: &mut ScanResult, seconds: f64, symmetric: bool) -> Value {
    crate::pyre::take_gave_up();
    crate::pyre::take_literals_gave_up();
    crate::srcpasses::join_properties(r);
    crate::libsupport::link_kms_keys(&mut r.hybrid_names, &r.kms_refs);
    r.library_support = crate::libsupport::library_support(&r.pinned_images, &r.hybrid_places, &r.files_read);
    crate::listeners::upstream_verification_across_includes(r, std::path::Path::new(target));
    let block = build(r);
    crate::coverage::stamp("0");
    let (post, headline) = crate::post::finish(r, &block, std::path::Path::new(target));
    crate::coverage::stamp("1");
    let verdict = verdict_line(&block);
    let mut skipped = r.skipped_kinds.clone();
    skipped.sort_by(|a, b| b.1.cmp(&a.1));
    let mut files_read = r.files_read.clone();
    files_read.sort();
    let rows = |v: &Vec<crate::detect::Finding>| v.iter().map(|f| f.to_json()).collect::<Vec<_>>();
    let mut block = block;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    block["window"] = json!({"started_at": iso_utc((now - seconds) as i64), "finished_at": iso_utc(now as i64), "seconds": round2(seconds)});
    let mut doc = json!({
        "target": target,
        "verdict": verdict,
        "coverage": block,
        "files_scanned": {"source": r.files_scanned.source, "ci_config": r.files_scanned.ci_config,
                          "iac": r.files_scanned.iac, "config": r.files_scanned.config,
                          "certificate": r.files_scanned.certificate},
        "files_present": r.files_present,
        "files_left_out": r.left_out,
        "files_skipped_by_type": obj(&skipped),
        "files_read": files_read,
        "unreadable_files": r.unreadable,
        "test_code": crate::step6::test_code(&r.source_findings.iter().chain(r.iac_findings.iter()).collect::<Vec<_>>()),
        "evidence": {"source_code": rows(&r.source_findings), "iac": rows(&r.iac_findings),
                     "ci_pipeline": r.ci_rows.iter().map(|m| { let mut m = m.clone(); if !m.contains_key("in_test_code") { m.insert("in_test_code".into(), json!(crate::claim::claim().in_test_code(m["path"].as_str().unwrap_or("")))); } Value::Object(m) }).collect::<Vec<_>>(), "embedded_keys": r.embedded_keys.iter().map(|m| { let mut m = m.clone(); if !m.contains_key("in_test_code") { m.insert("in_test_code".into(), json!(crate::claim::claim().in_test_code(m["path"].as_str().unwrap_or("")))); } Value::Object(m) }).collect::<Vec<_>>(), "weak_keys": r.weak_keys, "protocols": r.protocols, "dependencies": r.dependencies.iter().map(|m| { let mut m = m.clone(); m.insert("in_test_code".into(), json!(crate::claim::claim().in_test_code(m["path"].as_str().unwrap_or("")))); Value::Object(m) }).collect::<Vec<_>>(), "static_rsa_kex": r.static_rsa, "tls_groups": r.tls_groups, "ssh_kex": r.ssh_kex,
                     // Not ported (empty on the five trees): IKE proposals, library support, the FIPS provider.
                     "ike_proposals": r.ike_proposals, "library_support": r.library_support, "fips_provider": r.fips_provider},
        "hybrid_names": r.hybrid_names,
        "cipher_suites": r.cipher_suites,
        "oids_not_known": r.oids_not_known,
        "unreadable_directories": r.unreadable_dirs,
        "claimed_but_not_decoded": r.undecoded,
    });
    doc["symlinks_not_followed"] = doc["coverage"]["symlinks_not_followed"]["paths"].clone();
    for (k, v) in post {
        doc[k] = v;
    }
    tail(&mut doc, std::path::Path::new(target), r, &headline, symmetric);
    crate::coverage::stamp("2");
    let sha = crate::post::fingerprint(doc["findings"].as_array().unwrap(), doc["evidence"].as_object().unwrap());
    doc["findings_fingerprint"] = crate::step6::fingerprint_block(&sha);
    // Rows 780 and 772 (qrp-mcp 0.60.0): after the fingerprint, which they do not move.
    crate::rows060::build_output(&mut doc, std::path::Path::new(target));
    crate::rows060::tls13_off(&mut doc);
    // Row 1036: a search that gave up in a pass over the files already read (read_one says the same
    // of the reading itself). Which file is not known here, so the scan says it as a whole.
    let said: Vec<&str> = [(crate::pyre::take_gave_up(), PASS_GAVE_UP), (crate::pyre::take_literals_gave_up(), crate::literals::GAVE_UP)].into_iter().filter(|x| x.0).map(|x| x.1).collect();
    if !said.is_empty() {
        doc["coverage"]["passes_not_finished"] = json!(said.join(" "));
        doc["verdict"] = json!(format!("{} {}", doc["verdict"].as_str().unwrap_or(""), said.join(" ")));
    }
    doc["coverage_fingerprint"] = crate::step6::coverage_fingerprint(&doc["coverage"]);
    in_order(&mut doc, TOP_ORDER);
    if let Some(ev) = doc.get_mut("evidence") {
        in_order(ev, EVIDENCE_ORDER);
    }
    doc
}

const PASS_GAVE_UP: &str = "A pass over the files already read gave up on a line too long for one of its searches; what it would have said of that line may be missing.";

/// scan.py's key order for the result and for `evidence` (keys not named keep their order, last).
const TOP_ORDER: &[&str] = &["target", "verdict", "coverage", "files_scanned", "files_present", "files_left_out", "files_skipped_by_type",
    "files_read", "templates", "test_code", "tls_termination", "codeowners", "weak_key_check", "named_but_not_used", "named_but_not_used_lines",
    "unreadable_files", "symlinks_not_followed", "claimed_but_not_decoded", "unreadable_directories", "detected_algorithms",
    "algorithm_key_sizes", "algorithm_key_sizes_observed", "findings", "replacement_profile", "summary", "evidence", "use_counts", "hybrid_names",
    "cipher_suites", "oids_not_known", "evidence_file_sha256", "evidence_file_sha256_crlf_as_lf", "suppressed", "dependencies_not_in_table",
    "chosen_outside_files", "tls_listeners", "tls_client_groups", "trust_stores", "layer_disagreements", "findings_fingerprint", "coverage_fingerprint",
    "build_output", "operation_closure", "randomness", "symmetric", "ecosystems", "angles", "where_to_look", "excerpt_level"];
const EVIDENCE_ORDER: &[&str] = &["source_code", "ci_pipeline", "iac", "embedded_keys", "protocols", "dependencies", "tls_groups", "ssh_kex",
    "ike_proposals", "static_rsa_kex", "library_support", "weak_keys", "fips_provider"];

fn in_order(v: &mut Value, order: &[&str]) {
    let Some(m) = v.as_object_mut() else { return };
    let mut out = serde_json::Map::new();
    for k in order {
        if let Some(x) = m.remove(*k) {
            out.insert((*k).to_string(), x);
        }
    }
    for (k, x) in std::mem::take(m) {
        out.insert(k, x);
    }
    *m = out;
}

/// scan.py after the findings: CODEOWNERS owners, confidence, suppression, `_unowned`.
fn tail(doc: &mut Value, root: &std::path::Path, r: &ScanResult, headline: &crate::post::Headline, symmetric: bool) {
    use crate::tail as t;
    let (files_read, markers) = (&r.files_read, &r.markers);
    // coverage.corpus and coverage.claims, then the keys in qrp-mcp's order.
    // Row 749 (batch 0.59.0): beside the digest, the same with each file read taken by its
    // digest with CRLF folded to LF.
    doc["coverage"]["corpus"] = json!({"target": doc["target"], "pinned_at": t::finish_git_pin(root), "content_digest": t::content_digest(&r.content_parts),
                                       "content_digest_crlf_as_lf": t::content_digest_crlf_as_lf(&r.content_parts, &r.file_digests)});
    doc["coverage"]["claims"] = t::claims();
    // weak_key_check: where the recoverable-key check ran, found or not (row 154).
    let mut checked: Vec<&String> = r.ec_points_checked.iter().collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    checked.sort();
    let bound = crate::ec::SMALL_SCALAR_BOUND;
    doc["weak_key_check"] = if r.ec_points_checked.is_empty() {
        Value::Null
    } else {
        json!({
            "ec_public_keys_checked": r.ec_points_checked.len(), "files": checked, "bound": bound,
            "statement": format!("each EC public key read was compared with k*G for every k <= {bound} (checked up to {bound}); a private scalar above {bound} is not found by this check"),
        })
    };
    // _cited_digests: every file an evidence row cites, as read (before suppression), and
    // the files of the cipher-suite rows (`cipher_suite_findings`) and hybrid names.
    let mut cited: std::collections::BTreeSet<String> = doc["evidence"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .chain(doc["cipher_suites"].as_array().into_iter().flatten())
        .filter_map(|i| i.get("path").and_then(Value::as_str).map(str::to_string))
        .collect();
    cited.extend(doc["hybrid_names"].as_array().into_iter().flatten().filter_map(|i| i.get("path").and_then(Value::as_str).map(str::to_string)));
    let digests: std::collections::HashMap<&str, (&String, &String)> = r.file_digests.iter().map(|(p, d, l)| (p.as_str(), (d, l))).collect();
    let mut raw = serde_json::Map::new();
    let mut lf = serde_json::Map::new();
    for p in &cited {
        if let Some((d, l)) = digests.get(p.as_str()) {
            raw.insert(p.clone(), json!(d));
            lf.insert(p.clone(), json!(l));
        }
    }
    doc["evidence_file_sha256"] = Value::Object(raw);
    doc["evidence_file_sha256_crlf_as_lf"] = Value::Object(lf);
    let family_of: std::collections::BTreeMap<String, String> = doc
        .as_object_mut()
        .unwrap()
        .remove("_family_of")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let mut evidence = doc["evidence"].as_object().unwrap().clone();
    // detectors.scan_repo: owners on the rows (before the inventory; nothing there reads them).
    let mut codeowners = t::attach_owners(root, files_read, &mut evidence);
    // assets.tls_termination, on the evidence as read (before confidence and suppression).
    doc["tls_termination"] = t::tls_termination(&mut evidence);
    // Row 776(1) (qrp-mcp 0.60.0): each source-code row with a key size says its own status (in
    // qrp-mcp at the result's construction: after the owners and tls_termination, before confidence).
    if let Some(Value::Array(items)) = evidence.get_mut("source_code") {
        crate::rows060::row_key_size_status(items);
    }
    // Row 1031: use or mention, one decision for every row; before confidence, which reads it.
    doc["use_counts"] = crate::notuse::label(&mut evidence, files_read, &r.skipped_files, root);
    // The value of a constant or a macro in an operation's brackets, and a name standing there itself.
    crate::handed::label(&mut evidence, root);
    crate::inherited::label(&mut evidence, files_read, root);
    crate::agreed::label(&mut evidence, root);
    let (mut offered, whose) = crate::offers::label(&mut evidence, files_read, root); // W17: a list of defaults
    // A family only imported, defined or passed on in a file: its consumer was not seen.
    crate::unseen::settle(&mut evidence, &mut doc["use_counts"], files_read, root);
    crate::narrowed::label(&mut evidence, &mut doc["use_counts"], root); // a helper, a table, a stored name: no use
    crate::proven::label(&mut evidence, &mut doc["use_counts"], root, &whose); // W22: a public-key use is one whose operation was seen
    crate::lowered::label(&mut evidence, &mut doc["use_counts"], root); // W26: 3DES beside DES, an empty structure, a command in a text
    crate::unrun::label(&mut evidence, &mut doc["use_counts"], root); // W29: code that cannot run, a name bound again
    let used: std::collections::BTreeSet<&str> =
        evidence.get("source_code").and_then(Value::as_array).into_iter().flatten().filter(|r| r["use"] == "use").filter_map(|r| r["algorithm"].as_str()).collect();
    offered.retain(|name| used.contains(name.as_str()));
    let mut set_aside = headline.set_aside.clone();
    if !offered.is_empty() {
        crate::unseen::count(&evidence, &mut doc["use_counts"]);
        headline.ready_too(&offered, &mut doc["findings"], &mut set_aside);
    }
    // The headline is of what is used; before the suppression, so it is of the code as it is.
    let places = crate::post::places_by_use(&evidence, &family_of);
    crate::post::count_uses(&mut doc["findings"], &evidence, &places);
    doc["summary"] = crate::post::summary(headline, set_aside, r, &evidence, &doc["coverage"], &places, &crate::post::places_by_use(&crate::headline::rest(&evidence), &family_of));
    t::annotate(&mut evidence);
    let held = t::apply_suppression(&mut evidence, markers, &family_of);
    doc["coverage"]["suppressed"] = t::suppression_coverage(&held);
    doc["coverage"]["confidence"] = t::confidence_coverage(&evidence);
    if held["count"].as_i64().unwrap_or(0) > 0 {
        let mut per_family: std::collections::BTreeMap<String, i64> = Default::default();
        for items in held["evidence"].as_object().unwrap().values() {
            for item in items.as_array().unwrap() {
                let a = item.get("algorithm").and_then(Value::as_str).map(str::to_string);
                let name = a.as_ref().map(|a| family_of.get(a).cloned().unwrap_or_else(|| a.clone()));
                *per_family.entry(name.unwrap_or_else(|| "None".into())).or_default() += 1;
            }
        }
        for f in doc["findings"].as_array_mut().unwrap() {
            if let Some(n) = f["algorithm_family"].as_str().and_then(|fam| per_family.get(fam)) {
                f["suppressed_occurrences"] = json!(n);
            }
        }
    }
    doc["suppressed"] = held;
    // assets.join_imports (row 157), then reached.annotate (row 554).
    // scan.py reads scan_result["files_read"], which detectors.scan_repo writes `sorted()`: by
    // the whole path as a string (`pypi-t3/` before `pypi/`), not component by component.
    let mut sorted_read = files_read.clone();
    sorted_read.sort();
    let files_read = &sorted_read;
    let texts = crate::reached::read_texts(root, files_read);
    crate::coverage::stamp("3");
    if let Some(Value::Array(items)) = evidence.get_mut("dependencies") {
        crate::reached::join_imports(&texts, files_read, items);
    }
    // reached.annotate (row 554): where a Python module's crypto is reached from.
    if let Some(Value::Array(items)) = evidence.get_mut("source_code") {
        crate::reached::annotate(&texts, files_read, items);
    }
    doc["dependencies_not_in_table"] = crate::step6::declared_not_known(root, files_read);
    crate::coverage::stamp("4");
    t::unowned(&mut codeowners, &mut evidence);
    doc["codeowners"] = codeowners;
    if let Some(templates) = crate::samples::section(&r.samples) {
        doc["templates"] = templates;
    }
    doc["evidence"] = Value::Object(evidence);
    doc["chosen_outside_files"] = crate::outside::section(&r.runtime_choices);
    // scan.py after chosen_outside_files: the TLS library default, certificates not read, listeners.
    // Row 816: these sections say what runs; a template is not among the files they read.
    let all_read = doc["files_read"].clone();
    if let Some(read) = doc["files_read"].as_array_mut() {
        read.retain(|p| !r.samples.iter().any(|s| s["path"] == *p));
    }
    crate::tlsplaces::library_default_key_exchange(doc, root);
    crate::headline::go_default(doc, root); // a hybrid that crypto/tls offers by itself
    crate::agreed::say(doc, root);
    crate::tlsplaces::authentication_not_read(doc, root);
    crate::tlsplaces::readiness_by_role(doc);
    doc["tls_listeners"] = crate::tlsplaces::tls_listeners(doc, root);
    crate::coverage::stamp("5");
    // The sections below read the finished document and the files; they are independent of one
    // another (adaptive reads trust_stores), so they are built side by side.
    let carry = crate::pyre::Carry::default();
    let of = &carry;
    let (client_groups, trust, randomness) = std::thread::scope(|scope| {
        let d: &Value = doc;
        let a = scope.spawn(move || of.run(|| crate::tlsclients::tls_client_groups(d, root)));
        let b = scope.spawn(move || of.run(|| crate::tlsclients::trust_stores(d, root)));
        let c = scope.spawn(move || of.run(|| crate::randomness::section(d, root)));
        (a.join().unwrap(), b.join().unwrap(), c.join().unwrap())
    });
    carry.join();
    doc["tls_client_groups"] = client_groups;
    crate::coverage::stamp("6");
    doc["trust_stores"] = trust;
    doc["layer_disagreements"] = crate::step6::layer_disagreements(doc);
    // After the fingerprint in qrp-mcp, and outside findings and evidence: they move nothing.
    doc["operation_closure"] = crate::adaptive::operation_closure();
    // Rows 531, 539: the random number generators the code calls, as context (randomness.section).
    doc["randomness"] = randomness;
    doc["files_read"] = all_read;
    let read: Vec<String> = doc["files_read"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(str::to_string)).collect();
    let mut rust = crate::rusttests::RustTests::new(root, &read); // row 787
    for rows in doc["randomness"].as_object_mut().into_iter().flat_map(|m| m.values_mut()).filter_map(Value::as_array_mut) {
        rows.iter_mut().filter_map(Value::as_object_mut).for_each(|row| rust.mark(row));
    }
    if symmetric {
        // After the fingerprint, outside findings and gates; the module opens no file itself.
        let text = |rel: &str| std::fs::read(root.join(rel)).ok().map(|raw| crate::text::decode_text(&raw));
        let generators = doc["randomness"]["calls"].as_array().cloned().unwrap_or_default();
        let mut section = crate::symuse::section(&read, text, &generators);
        section["places"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut).for_each(|row| rust.mark(row));
        crate::notuse::label_symmetric(&mut section, files_read, &r.skipped_files, root);
        crate::narrowed::declarations(&mut section, root);
        crate::lowered::label_symmetric(&mut section, root);
        crate::unrun::label_symmetric(&mut section, root);
        doc["symmetric"] = section;
        crate::notuse::settle_by_symmetric(doc);
        if let Some(what) = doc["coverage"]["claims"]["out_of_scope_by_design"]["what"].as_array_mut() {
            what.retain(|w| !["symmetric ciphers", "hashes and MACs", "key derivation"].iter().any(|s| w.as_str().is_some_and(|w| w.starts_with(s))));
        }
    }
    // W25: the public-key operations whose algorithm no file names; the symmetric section says which hashes are a signature's.
    crate::unnamed::say(doc);
    // Stage 3: ecosystems, angles, chosen_outside_files.leads, where_to_look (adaptive.annotate).
    crate::adaptive::annotate(doc, root);
    crate::coverage::stamp("7");
    // coverage's keys in qrp-mcp's order (the CBOM flattens them in order).
    let cov = doc["coverage"].as_object_mut().unwrap();
    let order = ["instrument", "corpus", "window", "scope", "claims", "not_examined", "examined_without_result", "examined_partly",
        "symlinks_not_followed", "directories_not_entered", "accounts_for_every_file", "suppressed", "confidence"];
    let mut sorted = serde_json::Map::new();
    for k in order {
        if let Some(v) = cov.remove(k) {
            sorted.insert(k.into(), v);
        }
    }
    for (k, v) in std::mem::take(cov) {
        sorted.insert(k, v);
    }
    *cov = sorted;
}

/// certificates.UNPARSED_REASONS
fn unparsed_reason(r: &str) -> &'static str {
    match r {
        "not_parsed_as_certificate" => "a certificate block or file that `cryptography` did not parse: truncated, malformed, or not a certificate",
        "not_parsed_as_pkcs7" => "a PKCS#7 block that did not parse as a certificate bundle",
        "not_parsed_as_key" => "a private-key block whose body did not parse as a key",
        "password_protected" => "encrypted under a password, damaged, or asking for more than 1,000,000 key derivation rounds: it was not opened",
        "format_not_parsed" => "a format `cryptography` does not read (a Java keystore)",
        "setting_not_decoded" => "a recognised security setting (`label`) whose value this tool does not decode into an algorithm, and no other row on its line",
        "grammar_not_parsed" => "a device configuration recognised by its form (FortiOS, Cisco IOS, Junos), read by the words it names and by some of its settings; each entry says in `read` which, and in `not_read` what is not parsed, such as which proposal a tunnel uses",
        "line_not_searched_whole" => "a line so long that a rule's search gave up on it: what that rule would have found in the file may be missing",
        "literals_not_read" => "its strings and comments could not be told from its code; it was read as it stands, so a comment in it may be taken for code",
        _ => "",
    }
}

/// `datetime.now(timezone.utc).isoformat(timespec="seconds")` for a Unix time.
fn iso_utc(t: i64) -> String {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // civil_from_days (H. Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// QRPSCAN_TIMING=1: the time since the last stamp, by label.
pub fn stamp(label: &str) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    if std::env::var_os("QRPSCAN_TIMING").is_none() {
        return;
    }
    let mut last = LAST.lock().unwrap();
    if let Some(t) = *last {
        eprintln!("  document stamp {label}: {:.3}s", t.elapsed().as_secs_f64());
    }
    *last = Some(std::time::Instant::now());
}
