//! `detectors.scan_repo` / `_read_one`: the walk, each file claimed or skipped with its
//! reason, the files read filed by kind, and the detectors run where qrp-mcp runs them.

use crate::claim::{FileName, claim, lower, suffix};
use crate::detect::{self, Finding};
use crate::text::{decode_text, splitlines};
use crate::walk::{self, Problem};
use serde_json::{Map, Value, json};
use crate::certificates;
use std::path::Path;

#[derive(Default, Debug, Clone)]
pub struct FilesScanned {
    pub source: usize,
    pub ci_config: usize,
    pub iac: usize,
    pub config: usize,
    pub certificate: usize,
}

impl FilesScanned {
    pub fn total(&self) -> usize {
        self.source + self.ci_config + self.iac + self.config + self.certificate
    }
}

#[derive(Debug, Clone)]
pub struct SymlinkEntry {
    pub path: String,
    pub kind: &'static str,
    pub target: String,
    pub points_into_tree: bool,
    pub checked_out_as_text: bool,
}

#[derive(Default)]
pub struct ScanResult {
    /// `.properties` assignments by key (value, file, line), and `getProperty` reads (_join_properties).
    pub property_values: Vec<(String, Vec<(String, String, usize)>)>,
    pub property_reads: Vec<Map<String, Value>>,
    /// Hybrid TLS groups set in a group setting (path, line, group), the pinned TLS server
    /// images, and what library_support makes of them.
    pub hybrid_places: Vec<(String, usize, String)>,
    pub pinned_images: Vec<crate::libsupport::Pin>,
    pub library_support: Vec<Map<String, Value>>,
    /// KMS aliases written and Terraform aws_kms_alias / aws_kms_key blocks (row 489).
    pub kms_refs: Vec<Map<String, Value>>,
    pub files_present: usize,
    pub present_kinds: Vec<(String, usize)>,
    pub skipped_kinds: Vec<(String, usize)>,
    pub skipped_files: Vec<String>,
    pub files_scanned: FilesScanned,
    pub files_read: Vec<String>,
    pub unreadable: Vec<String>,
    pub unreadable_dirs: Vec<String>,
    pub reports: Vec<String>,
    pub declarations: Vec<String>,
    pub left_out: Vec<String>,
    pub symlinks: Vec<SymlinkEntry>,
    pub excluded_counts: Vec<(String, usize)>,
    pub excluded_paths: Vec<(String, Vec<String>)>,
    pub source_findings: Vec<Finding>,
    pub iac_findings: Vec<Finding>,
    pub ci_findings: Vec<Finding>,
    /// evidence.embedded_keys rows from key files (scan_certificate_file, openpgp).
    pub embedded_keys: Vec<Map<String, Value>>,
    /// evidence.protocols (the per-line asset loop).
    pub protocols: Vec<Map<String, Value>>,
    pub static_rsa: Vec<Map<String, Value>>,
    pub tls_groups: Vec<Map<String, Value>>,
    pub ssh_kex: Vec<Map<String, Value>>,
    /// `ike_proposal_findings` (assets.scan_ike_proposals: strongSwan classical proposals).
    pub ike_proposals: Vec<Map<String, Value>>,
    /// `fips_provider_findings` (scan_openssl_fips).
    pub fips_provider: Vec<Map<String, Value>>,
    /// `pins`: (ecosystem, package, version, path, line) of each package pinned to one version.
    pub pins: Vec<(String, String, String, String, usize)>,
    /// evidence.ci_pipeline (scan_ci_file).
    pub ci_rows: Vec<Map<String, Value>>,
    /// evidence.dependencies (scan_manifest, os_packages).
    pub dependencies: Vec<Map<String, Value>>,
    /// evidence.weak_keys (small_scalar_keys).
    pub weak_keys: Vec<Map<String, Value>>,
    /// One path per EC point compared (`ec_points_checked`).
    pub ec_points_checked: Vec<String>,
    /// claimed_but_not_decoded
    pub undecoded: Vec<String>,
    /// material_not_parsed
    pub material_problems: Vec<Value>,
    /// `qrp:ignore` markers (suppression.read_markers), applied when the document is built.
    pub markers: Vec<Map<String, Value>>,
    /// `content_parts`: one line per file seen, for coverage.corpus.content_digest.
    pub content_parts: Vec<String>,
    /// (path, SHA-256 of the bytes read, the same with CRLF folded to LF) per file read.
    pub file_digests: Vec<(String, String, String)>,
    /// `cipher_suite_findings` (scan_suite_names), for the CBOM's cipherSuites.
    pub cipher_suites: Vec<Value>,
    /// `hybrid_names` (scan_hybrid_names), with their halves.
    pub hybrid_names: Vec<Value>,
    /// `key_files`: a key or certificate file read -> the families of its rows (sorted).
    pub key_files: Vec<(String, Vec<String>)>,
    /// `runtime_choices`: the places of chosen_outside_files (outside::places).
    pub runtime_choices: Vec<Map<String, Value>>,
    /// `oids_not_known` (row 477).
    pub oids_not_known: Vec<Value>,
    /// Row 816: the files read as templates (samples.rs).
    pub samples: Vec<Value>,
}

fn bump(v: &mut Vec<(String, usize)>, key: &str) {
    if let Some(e) = v.iter_mut().find(|(k, _)| k == key) {
        e.1 += 1;
    } else {
        v.push((key.to_string(), 1));
    }
}

const SUPPLIER_DOCUMENT: &str = "CycloneDX document";
const BASELINE_FORMAT: &str = "qrp-mcp baseline 1";

/// Whether a line begins with this field and a value that starts so, quoted or not.
fn yaml_field(body: &[u8], key: &[u8], value: &[u8]) -> bool {
    memchr::memmem::find_iter(body, key).any(|at| {
        let rest = &body[at + key.len()..];
        let rest = &rest[rest.iter().take_while(|b| matches!(b, b' ' | b'\t')).count()..];
        (at == 0 || body[at - 1] == b'\n') && rest.strip_prefix(b"\"").or(rest.strip_prefix(b"'")).unwrap_or(rest).starts_with(value)
    })
}

/// `report_document`: a CycloneDX or SPDX document, SARIF log, qrp-mcp result or baseline.
pub fn report_document(raw: &[u8]) -> Option<&'static str> {
    let start = raw
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0xef | 0xbb | 0xbf))
        .unwrap_or(raw.len());
    let body = &raw[start..];
    let has = |needle: &[u8]| memchr::memmem::find(body, needle).is_some();
    if yaml_field(body, b"spdxVersion:", b"SPDX-2") && yaml_field(body, b"SPDXID:", b"SPDXRef-DOCUMENT") {
        return Some("SPDX document");
    }
    if !body.starts_with(b"{") || !(has(b"\"bomFormat\"") || has(b"\"qrp-mcp\"") || has(b"\"runs\"") || has(b"\"spdxVersion\"") || has(b"spdx.org/rdf/3")) {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let doc = crate::nesting::loads(text)?;
    let doc = doc.as_object()?;
    if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let tools = doc.get("metadata").and_then(Value::as_object).and_then(|m| m.get("tools"));
        let tools = match tools {
            Some(Value::Object(o)) => o.get("components"),
            other => other,
        };
        if let Some(Value::Array(list)) = tools {
            if list.iter().any(|t| t.get("name").and_then(Value::as_str) == Some("qrp-mcp")) {
                return Some("qrp-mcp CBOM");
            }
        }
        return Some(SUPPLIER_DOCUMENT);
    }
    let spdx2 = doc.get("spdxVersion").and_then(Value::as_str).is_some_and(|v| v.starts_with("SPDX-")) && doc.get("SPDXID").and_then(Value::as_str).is_some_and(|v| !v.is_empty());
    if spdx2 || doc.contains_key("@graph") && doc.get("@context").is_some_and(|v| v.to_string().contains("spdx.org/rdf/3")) {
        return Some("SPDX document");
    }
    if doc.get("runs").map(Value::is_array).unwrap_or(false) {
        let schema = match doc.get("$schema") {
            Some(Value::String(s)) => s.to_lowercase(),
            Some(Value::Null) | None => String::new(),
            Some(v) => v.to_string().to_lowercase(),
        };
        if schema.contains("sarif") || doc.get("version").and_then(Value::as_str) == Some("2.1.0") {
            return Some("SARIF log");
        }
    }
    if doc.get("format").and_then(Value::as_str) == Some(BASELINE_FORMAT) {
        return Some("qrp-mcp baseline");
    }
    let tool = doc
        .get("coverage")
        .and_then(Value::as_object)
        .and_then(|c| c.get("instrument"))
        .and_then(Value::as_object)
        .and_then(|i| i.get("tool"))
        .and_then(Value::as_str);
    if tool == Some("qrp-mcp") {
        return Some("qrp-mcp scan result");
    }
    None
}

/// `is_iac_file` for a YAML file: a Kubernetes manifest shape.
fn yaml_is_iac(lines: &[String]) -> bool {
    fn starts(line: &str, key: &str) -> bool {
        line.strip_prefix(key)
            .map(|rest| crate::text::py_lstrip(rest).chars().next().map(|c| !crate::text::is_py_space(c)).unwrap_or(false))
            .unwrap_or(false)
    }
    lines.iter().any(|l| starts(l, "apiVersion:")) && lines.iter().any(|l| starts(l, "kind:"))
}

/// From this many files the reading is split across threads. The batches are joined in the
/// walk's order (`join`), so the result is the one a single pass gives whatever the count.
const PARALLEL_FROM: usize = 32;

pub fn scan_repo(root: &Path) -> ScanResult {
    scan_without(root, &[])
}

/// The scan where these files are named and not read: a pass behind the reading stopped at them (each.rs).
pub(crate) fn scan_without(root: &Path, stopped: &[String]) -> ScanResult {
    let mut r = ScanResult::default();
    let timing = std::env::var("QRPSCAN_TIMING").is_ok();
    let t0 = std::time::Instant::now();
    crate::tail::start_git_pin(root);
    // The tables every reader needs are built here, side by side and while the tree is walked,
    // not on first use inside the reading threads (where the other threads would wait on them).
    let w = std::thread::scope(|scope| {
        let warmers: [fn(); 15] = [
            detect::warm,
            crate::assets::warm,
            crate::ci::warm,
            crate::components::warm,
            crate::configpass::warm,
            crate::deps::warm,
            crate::indirection::warm,
            crate::keygen::warm,
            crate::libcalls::warm,
            crate::post::warm,
            crate::registry::warm,
            crate::sizes::warm,
            crate::suites::warm,
            || {
                let _ = claim();
            },
            || {
                let _ = certificates::pki_tables();
            },
        ];
        for f in warmers {
            scope.spawn(f);
        }
        walk::walk(root)
    });
    if timing {
        eprintln!("walk {:.3}s", t0.elapsed().as_secs_f64());
    }
    r.excluded_counts = w.excluded_counts;
    r.excluded_paths = w.excluded_paths;
    let mut problems = w.problems;
    let t1 = std::time::Instant::now();
    let stubs = walk::git_link_stubs(root);
    if timing {
        eprintln!("git ls-files {:.3}s", t1.elapsed().as_secs_f64());
    }
    let t2 = std::time::Instant::now();
    let mut files = w.files;
    if !stubs.is_empty() {
        files.retain(|f| {
            if stubs.contains(&f.rel) {
                problems.push(Problem::SymlinkText(f.rel.clone()));
                false
            } else {
                true
            }
        });
    }
    // Read in batches of neighbouring files across threads, joined in the walk's order, so the
    // result is the one a single pass gives (as _read_files does across processes).
    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    if jobs > 1 && files.len() >= PARALLEL_FROM {
        let size = files.len().div_ceil(jobs * 8).max(1);
        let batches: Vec<&[walk::WalkedFile]> = files.chunks(size).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let parts: Vec<std::sync::Mutex<Option<ScanResult>>> = batches.iter().map(|_| std::sync::Mutex::new(None)).collect();
        std::thread::scope(|scope| {
            for _ in 0..jobs {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= batches.len() {
                        break;
                    }
                    let mut part = ScanResult::default();
                    for f in batches[i] {
                        read_one(&mut part, f, root, stopped);
                    }
                    *parts[i].lock().unwrap() = Some(part);
                });
            }
        });
        for part in parts {
            join(&mut r, part.into_inner().unwrap().unwrap());
        }
    } else {
        for f in &files {
            read_one(&mut r, f, root, stopped);
        }
    }
    if timing {
        eprintln!("read and detect {:.3}s", t2.elapsed().as_secs_f64());
    }
    for p in problems {
        match p {
            Problem::File(rel) => {
                r.content_parts.push(format!("{rel}\0file"));
                r.files_present += 1;
                bump(&mut r.present_kinds, "(unreadable entry)");
                r.unreadable.push(rel);
            }
            Problem::Symlink(ref rel) | Problem::SymlinkText(ref rel) | Problem::SymlinkDir(ref rel) => {
                let is_dir = matches!(p, Problem::SymlinkDir(_));
                let text = matches!(p, Problem::SymlinkText(_));
                r.content_parts.push(format!("{rel}\0{}", if is_dir { "symlink_dir" } else { "symlink" }));
                if !is_dir {
                    r.files_present += 1;
                    bump(&mut r.present_kinds, "(symlink)");
                }
                let target = if text { walk::stub_target(root, rel) } else { link_target(root, rel) };
                r.symlinks.push(SymlinkEntry {
                    path: if is_dir { format!("{rel}/") } else { rel.clone() },
                    kind: if is_dir { "directory" } else { "file" },
                    points_into_tree: is_dir && target != walk::OUTSIDE_ROOT,
                    target,
                    checked_out_as_text: text,
                });
            }
            Problem::Dir(rel) => {
                r.content_parts.push(format!("{rel}\0dir"));
                r.unreadable_dirs.push(format!("{rel}/"));
            }
        }
    }
    r.symlinks.sort_by(|a, b| a.path.cmp(&b.path));
    r.unreadable_dirs.sort();
    r.unreadable_dirs.dedup();
    r
}

/// `_join_reading`: a later batch added as if read after the earlier ones.
pub(crate) fn join(into: &mut ScanResult, part: ScanResult) {
    into.files_present += part.files_present;
    for (k, n) in part.present_kinds {
        for _ in 0..n {
            bump(&mut into.present_kinds, &k);
        }
    }
    for (k, n) in part.skipped_kinds {
        for _ in 0..n {
            bump(&mut into.skipped_kinds, &k);
        }
    }
    into.skipped_files.extend(part.skipped_files);
    let fs = &mut into.files_scanned;
    fs.source += part.files_scanned.source;
    fs.ci_config += part.files_scanned.ci_config;
    fs.iac += part.files_scanned.iac;
    fs.config += part.files_scanned.config;
    fs.certificate += part.files_scanned.certificate;
    into.files_read.extend(part.files_read);
    into.unreadable.extend(part.unreadable);
    into.reports.extend(part.reports);
    into.declarations.extend(part.declarations);
    into.left_out.extend(part.left_out);
    into.source_findings.extend(part.source_findings);
    into.iac_findings.extend(part.iac_findings);
    into.ci_findings.extend(part.ci_findings);
    into.embedded_keys.extend(part.embedded_keys);
    into.weak_keys.extend(part.weak_keys);
    into.dependencies.extend(part.dependencies);
    into.ci_rows.extend(part.ci_rows);
    into.protocols.extend(part.protocols);
    into.static_rsa.extend(part.static_rsa);
    into.tls_groups.extend(part.tls_groups);
    into.ssh_kex.extend(part.ssh_kex);
    into.ike_proposals.extend(part.ike_proposals);
    into.fips_provider.extend(part.fips_provider);
    into.pins.extend(part.pins);
    into.ec_points_checked.extend(part.ec_points_checked);
    into.undecoded.extend(part.undecoded);
    into.material_problems.extend(part.material_problems);
    into.markers.extend(part.markers);
    into.content_parts.extend(part.content_parts);
    into.file_digests.extend(part.file_digests);
    into.cipher_suites.extend(part.cipher_suites);
    into.hybrid_names.extend(part.hybrid_names);
    into.key_files.extend(part.key_files);
    into.runtime_choices.extend(part.runtime_choices);
    into.oids_not_known.extend(part.oids_not_known);
    for (key, entries) in part.property_values {
        match into.property_values.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.extend(entries),
            None => into.property_values.push((key, entries)),
        }
    }
    into.property_reads.extend(part.property_reads);
    into.hybrid_places.extend(part.hybrid_places);
    into.pinned_images.extend(part.pinned_images);
    into.kms_refs.extend(part.kms_refs);
    into.samples.extend(part.samples);
}

/// `_link_target`: where a link points, inside the root, or "outside".
fn link_target(root: &Path, rel: &str) -> String {
    let (Some(resolved), Some(base)) = (resolve_lax(&root.join(rel)), resolve_lax(root)) else {
        return walk::OUTSIDE_ROOT.into();
    };
    match resolved.strip_prefix(&base) {
        Ok(inside) => {
            let parts = walk::components(inside);
            if parts.is_empty() { ".".into() } else { parts.join("/") }
        }
        Err(_) => walk::OUTSIDE_ROOT.into(),
    }
}

/// `Path.resolve(strict=False)` (posixpath.realpath): links followed as far as the path exists,
/// the rest of it kept as written (`..` taken lexically) -- a link whose target is missing still
/// says where it points (pqm4's links into a mupq submodule that is not checked out). None for a
/// loop, where Python raises (and `_link_target` says "outside"). Portable: the anchor (a
/// Windows drive or UNC prefix and its root, or `/`) is kept from the path, or taken from an
/// absolute link target; a rooted target without a drive keeps the path's drive.
fn resolve_lax(path: &Path) -> Option<std::path::PathBuf> {
    use std::collections::VecDeque;
    use std::path::{Component, PathBuf};
    let abs = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().ok()?.join(path) };
    let mut todo: VecDeque<std::ffi::OsString> = VecDeque::new();
    for c in abs.components() {
        match c {
            Component::Normal(s) => todo.push_back(s.to_os_string()),
            Component::ParentDir => todo.push_back("..".into()),
            _ => {}
        }
    }
    let anchor = |p: &Path| {
        let mut a = PathBuf::new();
        for c in p.components() {
            match c {
                Component::Prefix(_) | Component::RootDir => a.push(c.as_os_str()),
                _ => break,
            }
        }
        if a.as_os_str().is_empty() { PathBuf::from("/") } else { a }
    };
    let mut out = anchor(&abs);
    let mut hops = 0;
    while let Some(c) = todo.pop_front() {
        if c == ".." {
            out.pop();
            continue;
        }
        let next = out.join(&c);
        match std::fs::symlink_metadata(&next) {
            Ok(m) if m.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return None;
                }
                let target = std::fs::read_link(&next).ok()?;
                if target.is_absolute() {
                    out = anchor(&target);
                } else if target.has_root() {
                    out = anchor(&abs);
                }
                for t in target.components().rev() {
                    match t {
                        Component::Normal(s) => todo.push_front(s.to_os_string()),
                        Component::ParentDir => todo.push_front("..".into()),
                        _ => {}
                    }
                }
            }
            _ => out = next,
        }
    }
    Some(out)
}

/// One file of the walk. A panic while it is read costs that file, never the others (S5): it is
/// named as not decoded, with nothing of what it gave before.
fn read_one(r: &mut ScanResult, f: &walk::WalkedFile, root: &Path, stopped: &[String]) {
    if stopped.contains(&f.rel) {
        let mut part = failed_reading(f);
        part.files_read.clear(); // no pass is asked about it again
        return join(r, part);
    }
    guarded(r, f, |part| read_whole(part, f, root));
}

fn guarded(r: &mut ScanResult, f: &walk::WalkedFile, read: impl FnOnce(&mut ScanResult)) {
    let mut part = ScanResult::default();
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&mut part))).is_err() {
        crate::pyre::take_gave_up();
        crate::pyre::take_literals_gave_up();
        eprintln!("qrpscan: {} could not be decoded (panic); the scan goes on", f.rel);
        part = failed_reading(f);
    }
    join(r, part);
}

fn failed_reading(f: &walk::WalkedFile) -> ScanResult {
    let mut part = ScanResult { files_present: 1, ..Default::default() };
    let kind = lower(suffix(f.rel.rsplit('/').next().unwrap_or(&f.rel)));
    bump(&mut part.present_kinds, if kind.is_empty() { "(no extension)" } else { &kind });
    let Ok(raw) = std::fs::read(&f.abs) else {
        part.content_parts.push(format!("{}\0unread", f.rel));
        part.unreadable.push(f.rel.clone());
        return part;
    };
    let digest = crate::pki::sha256_hex(&raw);
    part.content_parts.push(format!("{}\0{digest}", f.rel));
    part.file_digests.push((f.rel.clone(), digest, crate::pki::sha256_hex(&crate::text::fold_crlf(&raw))));
    part.files_scanned.config = 1;
    part.files_read.push(f.rel.clone());
    part.undecoded.push(f.rel.clone());
    part
}

fn read_whole(r: &mut ScanResult, f: &walk::WalkedFile, root: &Path) {
    // Row 816: a template of a file the scan claims is read as that file, and nothing in it is
    // taken for what runs.
    match crate::samples::sample_of(f) {
        None => read_as(r, f, root, None),
        Some(of) => {
            let mut part = ScanResult::default();
            read_as(&mut part, f, root, Some(&of));
            crate::samples::take(r, part, &of);
        }
    }
    // Row 1036: a search that gave up is read as no match; the file is then read in part, and said.
    if crate::pyre::take_gave_up() {
        let lines = std::fs::read(&f.abs).map(|raw| splitlines(&decode_text(&raw))).unwrap_or_default();
        let (at, len) = lines.iter().map(|l| l.chars().count()).enumerate().max_by_key(|(i, n)| (*n, std::cmp::Reverse(*i))).unwrap_or((0, 0));
        r.material_problems.push(json!({"path": f.rel, "line": at + 1, "label": format!("a line of {len} characters"), "reason": "line_not_searched_whole"}));
    }
    if crate::pyre::take_literals_gave_up() {
        r.material_problems.push(json!({"path": f.rel, "line": 1, "label": "strings and comments", "reason": "literals_not_read"}));
    }
}

/// `_claimed_by_type`: whether the file's name or extension is one the scan reads.
pub(crate) fn claimed_by_type(file: &FileName, rel: &str) -> bool {
    let c = claim();
    let sfx = file.suffix_lower();
    c.is_ci_config_path(rel)
        || c.iac_ext.contains(&sfx)
        || c.source_ext.contains(&sfx)
        || sfx == ".yaml"
        || sfx == ".yml"
        || c.is_config_file(file)
        || c.is_certificate_file(file)
        || c.is_manifest(file)
        || sfx == ".snk"
        || c.openpgp_ext.contains(&sfx)
        || file.name == "KEYS"
        || sfx == ".plist"
        || c.vboot_ext.contains(&sfx)
        || c.byte_array_key_name.is_match(file.name)
}

fn read_as(r: &mut ScanResult, f: &walk::WalkedFile, root: &Path, of: Option<&str>) {
    let c = claim();
    let real_name = f.rel.rsplit('/').next().unwrap_or(&f.rel).to_string();
    if real_name == c.config_filename {
        r.left_out.push(f.rel.clone());
        return;
    }
    r.files_present += 1;
    let kind = {
        let s = lower(suffix(&real_name));
        if s.is_empty() { "(no extension)".to_string() } else { s }
    };
    bump(&mut r.present_kinds, &kind);
    let rel_path = f.rel.clone();
    let parent_name = f.ancestors.last().cloned().unwrap_or_default();
    let rendered = of.or_else(|| c.rendered_name(&real_name));
    let template = rendered.is_some();
    let name = rendered.unwrap_or(&real_name).to_string();
    let file = FileName { name: &name, parent_name: &parent_name, ancestors: &f.ancestors };
    let rendered_rel = match f.rel.rfind('/') {
        Some(i) => format!("{}/{}", &f.rel[..i], name),
        None => name.clone(),
    };
    let is_ci = c.is_ci_config_path(&rendered_rel);
    let sfx = file.suffix_lower();
    let mut claimed = c.codeowners_locations.iter().any(|p| *p == rel_path) || claimed_by_type(&file, &rendered_rel);
    if template && !claimed && !c.template_documents.contains(&sfx) {
        claimed = true;
    }
    let mut sniffed: Option<Vec<u8>> = None;
    if !claimed && c.sniff_ext.contains(&sfx) {
        sniffed = std::fs::read(&f.abs).ok();
        claimed = sniffed.as_ref().is_some_and(|raw| {
            memchr::memmem::find(raw, &c.opcua_marker).is_some()
                || (sfx == ".xml" && memchr::memmem::find(raw, &c.android_nsc_marker).is_some())
                // Row 792: a DNP3 device profile (IEEE 1815 Device Profile XML).
                || (sfx == ".xml" && memchr::memmem::find(&raw[..raw.len().min(4096)], crate::energy::DNP3_PROFILE_MARKER).is_some())
        });
    }
    // Row 1022: the XML settings of Java servers and firewalls, by their root element.
    let server_xml = match &sniffed {
        Some(raw) if !claimed && sfx == ".xml" => crate::serverxml::kind(&splitlines(&decode_text(raw))),
        _ => None,
    };
    claimed = claimed || server_xml.is_some();
    // Row 792: IEC 61850-6 SCL files, by their root element; a file of the same extension that
    // is not SCL stays the declared boundary.
    if !claimed && crate::energy::SCL_EXTENSIONS.contains(&sfx.as_str()) {
        sniffed = std::fs::read(&f.abs).ok();
        claimed = sniffed.as_ref().is_some_and(|raw| crate::energy::is_scl(&sfx, &raw[..raw.len().min(4096)]));
        if !claimed {
            sniffed = None;
        }
    }
    if !claimed && (c.zone_file_name.is_match(&name) || c.dnssec_key_file_name.is_match(&name)) {
        claimed = true;
    }
    if !claimed && sfx == ".db" {
        sniffed = std::fs::read(&f.abs).ok();
        claimed = sniffed.as_ref().is_some_and(|raw| c.zone_file_start.is_match(&raw[..raw.len().min(4096)]));
        if !claimed {
            sniffed = None;
        }
    }
    if !claimed && sfx == ".sarif" {
        sniffed = std::fs::read(&f.abs).ok();
        claimed = sniffed.as_ref().is_some_and(|raw| report_document(raw).is_some());
    }
    let peeked_key = !claimed && c.looks_like_key_file(&f.abs);
    if !(claimed || peeked_key) {
        let real_sfx = lower(suffix(&real_name));
        let k = if real_sfx.is_empty() { "(no extension)".to_string() } else { real_sfx };
        bump(&mut r.skipped_kinds, &k);
        // Not read, so not hashed: its size is what is known of it.
        let size = std::fs::metadata(&f.abs).map(|m| m.len() as i64).unwrap_or(-1);
        r.content_parts.push(format!("{rel_path}\0skipped:{size}"));
        r.skipped_files.push(rel_path);
        return;
    }
    let raw = match sniffed {
        Some(raw) => raw,
        None => match std::fs::read(&f.abs) {
            Ok(raw) => raw,
            Err(_) => {
                r.content_parts.push(format!("{rel_path}\0unread"));
                r.unreadable.push(rel_path);
                return;
            }
        },
    };
    // The digest of the bytes read, and of the same with every CRLF folded to LF (row 429).
    let digest = crate::pki::sha256_hex(&raw);
    let digest_lf = if memchr::memmem::find(&raw, b"\r\n").is_some() {
        crate::pki::sha256_hex(&crate::text::fold_crlf(&raw))
    } else {
        digest.clone()
    };
    r.content_parts.push(format!("{rel_path}\0{digest}"));
    r.file_digests.push((rel_path.clone(), digest, digest_lf));
    // B1 M8: bytes that are no text gave nothing, and were counted as read. A key, a certificate
    // and a property list are read from their bytes.
    let as_bytes = peeked_key || c.is_certificate_file(&file) || name == "KEYS" || sfx == ".plist" || sfx == ".snk"
        || c.openpgp_ext.contains(&sfx) || c.vboot_ext.contains(&sfx);
    if !as_bytes && crate::text::not_text(&raw) {
        r.unreadable.push(rel_path);
        return;
    }
    if let Some(report) = report_document(&raw) {
        r.reports.push(rel_path.clone());
        if report == SUPPLIER_DOCUMENT {
            r.declarations.push(rel_path);
        }
        return;
    }
    r.files_read.push(rel_path.clone());
    let mut lines = splitlines(&decode_text(&raw));
    if !c.source_ext.contains(&sfx) && crate::nesting::json_too_deep(&lines.join("\n")) {
        r.undecoded.push(rel_path.clone()); // S5: its lines are read, its structure is not
    }
    let mut xml_settings = server_xml.map(|product| crate::serverxml::read(&lines, product));
    if let Some(xml) = &mut xml_settings {
        lines = std::mem::take(&mut xml.lines); // its settings alone: no password reaches a reader
    }
    let terraform = sfx == ".tf" || sfx == ".tfvars";
    if memchr::memmem::find(&raw, b"alias/").is_some() || (terraform && memchr::memmem::find(&raw, b"aws_kms_key").is_some()) {
        r.kms_refs.extend(crate::libsupport::kms_references(&rel_path, &lines, terraform));
    }
    let _t0 = std::time::Instant::now();
    {
        let opened = crate::detect::opened(&lines, &sfx); // rows 1136, 1137
        let mut places = crate::outside::places(&rel_path, &raw, &opened, c.in_test_code(&rel_path));
        crate::detect::own_excerpts(&mut places, &opened, &lines);
        r.runtime_choices.extend(places);
    }
    crate::detect::tick_extra(0, _t0);
    // suppression.read_markers: the markers are kept and blanked out of the lines read below.
    if memchr::memmem::find(&raw, b"qrp:ignore").is_some() {
        let (found, blanked) = crate::tail::read_markers(&rel_path, &lines);
        r.markers.extend(found);
        lines = blanked;
    }
    let lines = lines;
    let in_test = c.in_test_code(&rel_path);
    let ctx = detect::FileCtx { rel_path: &rel_path, ext: &sfx, in_test_code: in_test, lines: &lines, raw: &raw };
    // qrp-mcp 0.61.0 (`_lines_in_prose`): lines in a docstring or a block comment set nothing.
    let mut prose = crate::detect::lines_in_prose(&lines, &sfx);
    let opened = crate::detect::opened(&lines, &sfx);
    prose.retain(|n| opened[n - 1] == lines[n - 1]);
    let mut set = crate::assets::line_assets(&rel_path, &sfx, &opened, &prose);
    crate::detect::own_excerpts(&mut set, &opened, &lines);
    for mut a in set {
        a.insert("in_test_code".into(), Value::Bool(in_test));
        r.protocols.push(a);
    }
    static DOCKER: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let docker = DOCKER.get_or_init(|| regex::Regex::new(r"^(?:(?:Dockerfile|Containerfile)(?:[-.].*)?|.*\.(?:Dockerfile|Containerfile))$").unwrap());
    if sfx == ".yaml" || sfx == ".yml" {
        r.pinned_images.extend(crate::libsupport::image_pins(&rel_path, &lines));
    } else if docker.is_match(&name) {
        r.pinned_images.extend(crate::libsupport::dockerfile_pins(&rel_path, &lines));
        r.dependencies.extend(crate::deps::os_packages(&rel_path, &lines));
    }
    if sfx == ".properties" {
        for (key, value, number) in crate::srcpasses::property_assignments(&lines) {
            match r.property_values.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => v.push((value, rel_path.clone(), number)),
                None => r.property_values.push((key, vec![(value, rel_path.clone(), number)])),
            }
        }
    } else if c.source_ext.contains(&sfx) && memchr::memmem::find(&raw, b"getProperty").is_some() {
        r.property_reads.extend(crate::srcpasses::getproperty_reads(&rel_path, &lines));
    }
    if crate::deps::is_manifest(&name, &parent_name) {
        r.dependencies.extend(crate::deps::scan_manifest(&name, &parent_name, &rel_path, &lines));
        r.pins.extend(crate::deps::pinned_versions(&name, &lines).into_iter().map(|(e, p, v, n)| (e, p, v, rel_path.clone(), n)));
    }
    let _t0 = std::time::Instant::now();
    for (i, line) in lines.iter().enumerate() {
        let in_prose = prose.contains(&(i + 1));
        if !in_prose {
            for g in crate::assets::scan_hybrid_groups(&opened[i]) {
                r.hybrid_places.push((rel_path.clone(), i + 1, g));
            }
        }
        for name in crate::tlsnames::scan_hybrid_names(line) {
            r.hybrid_names.push(crate::tlsnames::hybrid_row(&rel_path, i + 1, &name));
        }
        if !in_prose && !["#", ";", "//", "--", "/*", "*", "<!--"].iter().any(|p| opened[i].trim_start().starts_with(p)) {
            for mut asset in crate::configrows::dnssec_unnamed_records(&opened[i]) {
                asset.insert("path".into(), json!(rel_path));
                asset.insert("line".into(), json!(i + 1));
                asset.insert("excerpt".into(), json!(crate::text::take_chars(crate::text::py_strip(line), 200)));
                r.protocols.push(asset);
            }
        }
        for (oid, arc) in crate::step6::oids_not_known(line) {
            r.oids_not_known.push(serde_json::json!({"path": rel_path, "line": i + 1, "oid": oid, "arc": arc, "statement": crate::tlsnames::t2c()["step6"]["OIDS_NOT_KNOWN"], "in_test_code": in_test}));
        }
        let suites = if in_prose { vec![] } else { crate::tlsnames::scan_suite_names(&opened[i]) };
        if !suites.is_empty() {
            let mut row = serde_json::json!({"path": rel_path, "line": i + 1, "suites": suites, "in_test_code": in_test});
            for (k, v) in crate::listeners::upstream_hop(line).iter().flatten() {
                row[k] = v.clone();
            }
            r.cipher_suites.push(row);
        }
    }
    crate::detect::tick_extra(1, _t0);
    // A load-balancer listener that serves HTTPS or TLS and names no policy gets the
    // provider's (aws_tls.listeners_without_policy): said as a default, on the resource.
    for number in crate::aws_tls::listeners_without_policy(&sfx, &lines) {
        let excerpt = crate::text::take_chars(crate::text::py_strip(&lines[number - 1]), 200);
        let policy = crate::aws_tls::DEFAULT_POLICY;
        for family in crate::aws_tls::families(policy) {
            let mut m = Map::new();
            m.insert("path".into(), json!(rel_path));
            m.insert("line".into(), json!(number));
            m.insert("algorithm".into(), json!(family));
            m.insert("description".into(), json!(crate::aws_tls::describe(policy, true)));
            m.insert("excerpt".into(), json!(excerpt));
            m.insert("evidence_kind".into(), json!("default"));
            m.insert("basis".into(), json!("provider_default"));
            m.insert("in_test_code".into(), json!(in_test));
            r.iac_findings.push(finding(m, in_test));
        }
        let mut a = crate::aws_tls::asset(policy, true);
        a.insert("path".into(), json!(rel_path));
        a.insert("line".into(), json!(number));
        a.insert("excerpt".into(), json!(excerpt));
        r.protocols.push(a);
    }
    // Secrets encrypted at rest (assets.scan_encrypted_at_rest, row 146).
    if memchr::memmem::find(&raw, b"age1").is_some() || memchr::memmem::find(&raw, b"-----BEGIN").is_some() {
        let (found, assets) = crate::cfgreaders::scan_encrypted_at_rest(&rel_path, &lines);
        for mut item in found {
            item.insert("in_test_code".into(), json!(in_test));
            r.source_findings.push(finding(item, in_test));
        }
        r.protocols.extend(assets);
    }
    let [st, tg, sk, ik] = crate::assets::line_kex(&rel_path, &opened, in_test, &prose);
    r.static_rsa.extend(st);
    r.tls_groups.extend(tg);
    r.ssh_kex.extend(sk);
    r.ike_proposals.extend(ik);
    // One suite or curve per line under its key, in a YAML list (rows 339, 343).
    if sfx == ".yaml" || sfx == ".yml" {
        for (number, virtual_line) in crate::assets::yaml_list_settings(&lines) {
            for mut item in crate::assets::scan_static_rsa_kex(&virtual_line) {
                item.insert("path".into(), json!(rel_path));
                item.insert("line".into(), json!(number));
                item.insert("in_test_code".into(), json!(in_test));
                r.static_rsa.push(item);
            }
            let suites = crate::tlsnames::scan_suite_names(&virtual_line);
            if !suites.is_empty() {
                r.cipher_suites.push(json!({"path": rel_path, "line": number, "suites": suites, "in_test_code": in_test}));
            }
            for mut group in crate::assets::scan_tls_groups(&virtual_line) {
                group.insert("path".into(), json!(rel_path));
                group.insert("line".into(), json!(number));
                group.insert("in_test_code".into(), json!(in_test));
                r.tls_groups.push(group);
            }
            for g in crate::assets::scan_hybrid_groups(&virtual_line) {
                r.hybrid_places.push((rel_path.clone(), number, g));
            }
        }
    }

    if c.codeowners_locations.iter().any(|p| *p == rel_path) {
        r.files_scanned.config += 1;
    } else if c.is_lockfile(&file) {
        r.files_scanned.config += 1;
    } else if c.openpgp_ext.contains(&sfx) || name == "KEYS" || (c.is_certificate_file(&file) && crate::openpgp::armored(&raw)) {
        // Row 865: an armored key says so in its first line, whatever the file is called.
        r.files_scanned.certificate += 1;
        let (algos, keys) = crate::openpgp::scan(&rel_path, &raw);
        r.key_files.push((rel_path.clone(), key_families(&algos)));
        if algos.is_empty() {
            r.undecoded.push(rel_path.clone());
        }
        r.source_findings.extend(algos.into_iter().map(|a| finding(a, in_test)));
        r.embedded_keys.extend(keys);
    } else if sfx == ".plist" {
        // Apple property lists, XML or binary (plist.py; row 306).
        r.files_scanned.config += 1;
        let binary = raw.starts_with(b"bplist00");
        match crate::plist::scan(&rel_path, &raw, if binary { &[] } else { &lines }) {
            None => r.undecoded.push(rel_path.clone()),
            Some(found) => {
                r.source_findings.extend(found.source.into_iter().map(|mut a| {
                    a.insert("in_test_code".into(), Value::Bool(in_test));
                    finding(a, in_test)
                }));
                r.embedded_keys.extend(found.keys);
                r.protocols.extend(found.protocols);
            }
        }
    } else if sfx == ".snk" {
        // A .NET strong-name key, read from its bytes (snk.py; row 311).
        r.files_scanned.certificate += 1;
        let (algos, keys) = crate::snk::scan(&rel_path, &raw);
        let algos: Vec<Map<String, Value>> = algos.into_iter().map(|mut a| {
            a.insert("in_test_code".into(), Value::Bool(in_test));
            a
        }).collect();
        r.key_files.push((rel_path.clone(), key_families(&algos)));
        if algos.is_empty() {
            r.undecoded.push(rel_path.clone());
        }
        r.source_findings.extend(algos.into_iter().map(|a| finding(a, in_test)));
        r.embedded_keys.extend(keys);
    } else if c.vboot_ext.contains(&sfx) || c.byte_array_key_name.is_match(&name) {
        r.files_scanned.certificate += 1;
        let public = sfx != ".vbprivk";
        let private = if public { None } else { certificates::vboot_private_key(&raw) };
        let found: Vec<(Map<String, Value>, usize)> = if c.byte_array_key_name.is_match(&name) {
            certificates::byte_array_public_keys(&raw)
        } else {
            private.clone().map(|p| vec![(p, 1)]).unwrap_or_default()
        };
        if found.is_empty() {
            r.undecoded.push(rel_path.clone());
        }
        let said = if public { "a public key written as a byte array, parsed as a key" } else { "a Chromium vboot private key (.vbprivk), its DER parsed as a key" };
        let mut families = std::collections::BTreeSet::new();
        for (fields, line_no) in &found {
            let family = fields.get("key_algorithm").and_then(Value::as_str).unwrap_or_default().to_string();
            families.insert(family.clone());
            let excerpt = if public { lines.get(line_no - 1).map(|l| crate::text::py_strip(l)).unwrap_or_default() } else { said };
            let mut a = Map::new();
            a.insert("path".into(), json!(rel_path));
            a.insert("line".into(), json!(line_no));
            a.insert("algorithm".into(), json!(family));
            a.insert("description".into(), json!(format!("{family} in {said}")));
            a.insert("excerpt".into(), json!(crate::text::take_chars(excerpt, 200)));
            a.insert("evidence_kind".into(), json!("declaration"));
            a.insert("in_test_code".into(), Value::Bool(in_test));
            for k in ["key_size", "curve", "parameter_set"] {
                if let Some(v) = fields.get(k) {
                    a.insert(k.into(), v.clone());
                }
            }
            if public {
                a.insert("key_material".into(), json!("public key"));
            }
            r.source_findings.push(finding(a, in_test));
        }
        if let Some(p) = private {
            let mut k = Map::new();
            k.insert("path".into(), json!(rel_path));
            k.insert("line".into(), json!(1));
            k.insert("type".into(), json!("Chromium vboot private key"));
            k.insert("description".into(), json!("private key material in a Chromium vboot private key (.vbprivk)"));
            for (a, b) in p {
                k.insert(a, b);
            }
            r.embedded_keys.push(k);
        }
        if !found.is_empty() {
            r.key_files.push((rel_path.clone(), families.into_iter().collect()));
        }
    } else if (c.is_certificate_file(&file) || peeked_key) && !c.dnssec_key_file_name.is_match(&name) {
        r.files_scanned.certificate += 1;
        let (algos, keys) = certificates::scan_certificate_file(&rel_path, &raw);
        r.key_files.push((rel_path.clone(), key_families(&algos)));
        let (weak, checked) = certificates::small_scalar_keys(&rel_path, &raw);
        r.ec_points_checked.extend(std::iter::repeat_n(rel_path.clone(), checked));
        for mut w in weak {
            w.insert("in_test_code".into(), Value::Bool(in_test));
            r.weak_keys.push(w);
        }
        if certificates::is_undecoded(&algos, &keys) {
            r.undecoded.push(rel_path.clone());
        }
        r.material_problems.extend(certificates::material(&rel_path, &raw).problems);
        r.source_findings.extend(algos.into_iter().map(|a| finding(a, in_test)));
        r.embedded_keys.extend(keys);
    } else if c.device_tree_ext.contains(&sfx) || c.defconfig_name.is_match(&name) {
        r.files_scanned.config += 1;
        let found = detect::scan_source_file(&ctx, true);
        r.source_findings.extend(
            found.into_iter().filter(|f| !(f.evidence_kind == "identifier" && (f.algorithm == "EC" || f.algorithm == "DSA"))),
        );
    } else if is_ci {
        r.files_scanned.ci_config += 1;
        r.ci_rows.extend(crate::ci::scan_ci_file(&rel_path, &lines));
        r.source_findings.extend(detect::scan_source_file(&ctx, true));
        embedded_pem(r, &rel_path, &raw, in_test);
    } else if c.iac_ext.contains(&sfx) || ((sfx == ".yaml" || sfx == ".yml") && yaml_is_iac(&lines)) {
        r.files_scanned.iac += 1;
        // scan_iac_file's two rules first, then the source rules' rows not already on that line
        // for that family (`_merge`), then the size and use beside them (`_beside_in_block`).
        let mut algo = crate::passes060::iac_algorithm_rows(&rel_path, &lines, in_test);
        crate::passes060::merge(&mut algo, detect::scan_source_file(&ctx, true));
        crate::passes060::beside_in_block(&mut algo, &lines);
        r.iac_findings.extend(algo);
        let mut key_rows = certificates::iac_key_rows(&rel_path, &lines);
        embedded_pem_keys(r, &rel_path, &raw, in_test, &mut key_rows);
        r.embedded_keys.extend(key_rows);
    } else if c.source_ext.contains(&sfx) {
        r.files_scanned.source += 1;
        let mut found = detect::scan_source_file(&ctx, false);
        crate::srcpasses::kms_key_location(&lines, &mut found);
        crate::srcpasses::key_attributes(&lines, &mut found);
        let mut through = crate::indirection::resolve(&f.abs, &ctx, &mut found, root);
        let choices = crate::jcachoice::calls(&found, &through, &ctx, &sfx); // row 1025
        let with_a_key = crate::keyuse::calls(&mut found.iter_mut().chain(through.iter_mut()).collect::<Vec<_>>(), &ctx, &sfx); // W18
        let noise = crate::noise::calls(found.iter().chain(through.iter()), &ctx, &sfx); // W25
        r.source_findings.extend(found);
        r.source_findings.extend(through);
        r.source_findings.extend(choices);
        r.source_findings.extend(with_a_key);
        r.source_findings.extend(noise);
        let mut source_keys = certificates::scan_embedded_keys(&rel_path, &lines);
        embedded_pem_keys(r, &rel_path, &raw, in_test, &mut source_keys);
        r.embedded_keys.extend(source_keys);
        if crate::ci::signing_script_ext(&sfx) {
            r.ci_rows.extend(crate::ci::scan_ci_file(&rel_path, &lines));
        }
        if memchr::memmem::find(&raw, b"0x30").is_some() && [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inc", ".ino"].contains(&sfx.as_str()) {
            for (fields, line_no) in certificates::c_array_private_keys(&raw) {
                let mut k = Map::new();
                k.insert("path".into(), Value::from(rel_path.clone()));
                k.insert("line".into(), Value::from(line_no));
                k.insert("type".into(), Value::from("private key as a C byte array"));
                k.insert("description".into(), Value::from("private key material written as a C byte array, its DER parsed as a key"));
                for (a, b) in fields {
                    k.insert(a, b);
                }
                r.embedded_keys.push(k);
            }
        }
    } else {
        r.files_scanned.config += 1;
        let mut src = detect::scan_source_file(&ctx, true);
        // The size and use beside the algorithm in its block, as in IaC (Fabric CA keyrequest).
        crate::passes060::beside_in_block(&mut src, &lines);
        if sfx == ".yaml" || sfx == ".yml" {
            src.extend(crate::configrows::fabric_bccsp(&rel_path, &lines, in_test).into_iter().map(|row| finding(row, in_test)));
        }
        crate::configpass::schannel_disabled(&mut src, &lines); // row 364
        let mut src = crate::configpass::jwk_sizes(src, &lines);
        crate::configpass::ssh_public_keys(&mut src, &lines);
        if sfx == ".yaml" || sfx == ".yml" {
            for mut asset in crate::cfgreaders::helm_tls_disable(&lines) {
                asset.insert("path".into(), Value::from(rel_path.clone()));
                r.protocols.push(asset);
            }
        }
        if crate::cfgreaders::is_crypto_policy_config(&rel_path) {
            for mut row in crate::cfgreaders::crypto_policy_name(&lines) {
                row.insert("path".into(), Value::from(rel_path.clone())); // row 634
                r.protocols.push(row);
            }
        }
        // `_java_security_bans` (row 222): the ban marks, and the TLS versions the list disables.
        for mut asset in crate::assets::java_security_bans(&mut src, &lines) {
            let n = asset["line"].as_u64().unwrap() as usize;
            asset.insert("path".into(), Value::from(rel_path.clone()));
            asset.insert("excerpt".into(), Value::from(crate::text::take_chars(crate::text::py_strip(&lines[n - 1]), 200)));
            r.protocols.push(asset);
        }
        if sfx == ".xml" && memchr::memmem::find(&raw, b"<network-security-config").is_some() {
            for mut asset in crate::cfgreaders::android_pins(&lines) {
                asset.insert("path".into(), Value::from(rel_path.clone())); // row 556
                r.protocols.push(asset);
            }
        }
        if sfx == ".mqsc" {
            for mut asset in crate::configrows::mqsc_scan(&lines) {
                asset.insert("path".into(), Value::from(rel_path.clone()));
                r.protocols.push(asset);
            }
        }
        // The IKE and setting rows say more than a generic row on the same line (its size, the
        // setting), so they replace it rather than sit beside it.
        let mut ike_rows = crate::configrows::scan_groups(&lines);
        ike_rows.extend(crate::configrows::scan_auth(&lines));
        ike_rows.extend(crate::configrows::scan_libreswan(&lines));
        ike_rows.extend(crate::configrows::config_values(&name, &lines));
        let key_file = c.dnssec_key_file_name.is_match(&name) && name.ends_with(".private");
        if key_file {
            let private_rows = crate::configrows::dnssec_private_key_file(&lines);
            for row in &private_rows {
                let mut k = Map::new();
                k.insert("path".into(), json!(rel_path));
                k.insert("line".into(), json!(1));
                k.insert("type".into(), json!("BIND DNSSEC private key"));
                k.insert("description".into(), json!("private key material in a BIND DNSSEC key file"));
                k.insert("key_algorithm".into(), row["algorithm"].clone());
                if let Some(s) = row.get("key_size") {
                    k.insert("key_size".into(), s.clone());
                }
                r.embedded_keys.push(k);
            }
            ike_rows.extend(private_rows);
        }
        for f in src.iter_mut() {
            if f.algorithm == "RSA" && f.extra.get("key_size").is_none_or(|v| v.is_null() || v == "undetermined") {
                if let Some(bits) = crate::configrows::rsa_dnskey_bits(&lines[f.line - 1]) {
                    f.extra.insert("key_size".into(), json!(bits));
                }
            }
        }
        let (wg_rows, wg_keys) = crate::cfgreaders::wireguard_scan(&lines);
        ike_rows.extend(wg_rows);
        for mut k in wg_keys {
            k.insert("path".into(), Value::from(rel_path.clone()));
            r.embedded_keys.push(k);
        }
        // Row 1021: settings read by their own grammar, and the recognised ones not decoded.
        let settings = crate::secsettings::scan(&lines, &sfx);
        ike_rows.extend(settings.rows);
        for mut asset in settings.protocols {
            asset.insert("path".into(), Value::from(rel_path.clone()));
            r.protocols.push(asset);
        }
        let replaced: std::collections::HashSet<(u64, String)> =
            ike_rows.iter().map(|i| (i["line"].as_u64().unwrap(), i["algorithm"].as_str().unwrap().to_string())).collect();
        src.retain(|f| !replaced.contains(&(f.line as u64, f.algorithm.clone())));
        for mut item in ike_rows {
            item.insert("path".into(), Value::from(rel_path.clone()));
            item.insert("in_test_code".into(), Value::Bool(in_test));
            src.push(finding(item, in_test));
        }
        src.extend(crate::keyuse::settings(&src, &ctx)); // W18
        for (n, setting) in &settings.unread {
            if !src.iter().any(|f| f.line == *n) {
                r.material_problems.push(json!({"path": rel_path, "line": n, "label": setting, "reason": "setting_not_decoded"}));
            }
        }
        // FortiOS firmware defaults a backup leaves out (fortios.defaults).
        if let Some(fd) = crate::cfgreaders::fortios_defaults(&lines) {
            for mut item in fd.source {
                item.insert("path".into(), Value::from(rel_path.clone()));
                item.insert("in_test_code".into(), Value::Bool(in_test));
                src.push(finding(item, in_test));
            }
            for mut item in fd.static_rsa {
                item.insert("path".into(), Value::from(rel_path.clone()));
                item.insert("in_test_code".into(), Value::Bool(in_test));
                r.static_rsa.push(item);
            }
            for mut asset in fd.protocols {
                asset.insert("path".into(), Value::from(rel_path.clone()));
                r.protocols.push(asset);
            }
        }
        // `_merge(iac_findings, scan_iac_file(...), already=src)` below: this file's source rows.
        let src_keys: std::collections::HashSet<(usize, String)> = src.iter().map(|f| (f.line, f.algorithm.clone())).collect();
        // An IKE configuration carrying a post-quantum family: its fragmentation setting.
        let mut post_quantum: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for f in &src {
            if crate::classifier::is_pqc_scheme(&f.algorithm) && f.evidence_kind != "comment" && f.evidence_kind != "ban" {
                post_quantum.entry(f.algorithm.clone()).or_insert(f.line);
            }
        }
        r.source_findings.extend(src);
        for mut asset in crate::configrows::fragmentation(&name, &lines, &post_quantum) {
            asset.insert("path".into(), Value::from(rel_path.clone()));
            r.protocols.push(asset);
        }
        if sfx == ".cnf" {
            r.fips_provider.extend(crate::configrows::scan_openssl_fips(&rel_path, &lines));
            // Row 464: every line, not behind the line gate (`default_bits` names no family).
            let (cnf_rows, cnf_protocols) = crate::passes060::scan_openssl_cnf_keys(&rel_path, &lines);
            let held: std::collections::HashSet<(usize, String)> =
                r.source_findings.iter().filter(|f| f.path == rel_path).map(|f| (f.line, f.algorithm.clone())).collect();
            for mut item in cnf_rows {
                let key = (item["line"].as_u64().unwrap() as usize, item["algorithm"].as_str().unwrap().to_string());
                if !held.contains(&key) {
                    item.insert("in_test_code".into(), Value::Bool(in_test));
                    r.source_findings.push(finding(item, in_test));
                }
            }
            let held_versions: std::collections::HashSet<(Option<u64>, Option<String>)> = r
                .protocols
                .iter()
                .filter(|a| a.get("path").and_then(Value::as_str) == Some(rel_path.as_str()))
                .map(|a| (a.get("line").and_then(Value::as_u64), a.get("version").and_then(Value::as_str).map(str::to_string)))
                .collect();
            for a in cnf_protocols {
                let key = (a["line"].as_u64(), a["version"].as_str().map(str::to_string));
                if !held_versions.contains(&key) {
                    r.protocols.push(a);
                }
            }
        }
        // Row 752: only a file with both `secrets` and `ppk` can hold a PPK secret.
        if lines.iter().any(|l| l.contains("secrets")) && lines.iter().any(|l| l.contains("ppk")) {
            for mut k in crate::configpass::ppk_secrets(&lines) {
                k.insert("path".into(), Value::from(rel_path.clone()));
                r.embedded_keys.push(k);
            }
        }
        // Row 550: a private key under a private-key name in JSON or YAML (named_private_keys).
        if [".json", ".yaml", ".yml"].contains(&sfx.as_str()) && raw.windows(4).any(|w| w.eq_ignore_ascii_case(b"priv")) {
            for mut k in crate::namedkeys::named_private_keys(&lines, sfx == ".json") {
                k.insert("path".into(), Value::from(rel_path.clone()));
                r.embedded_keys.push(k);
            }
        }
        // scan_iac_file's key rows, given their family by `_embedded_pem`.
        let mut key_rows = certificates::iac_key_rows(&rel_path, &lines);
        embedded_pem_keys(r, &rel_path, &raw, in_test, &mut key_rows);
        r.embedded_keys.extend(key_rows);
        // Row 912: a Makefile signs as a .mk does (OpenWrt package/Makefile: usign, apk --sign).
        if crate::ci::signing_script_ext(&sfx) || ["Makefile", "makefile", "GNUmakefile"].contains(&name.as_str()) {
            r.ci_rows.extend(crate::ci::scan_ci_file(&rel_path, &lines));
        }
        // A configuration file's IaC rules (scan_iac_file), the rows the source rules did not
        // already give for that line and family, into the IaC findings.
        for f in crate::passes060::iac_algorithm_rows(&rel_path, &lines, in_test) {
            if !src_keys.contains(&(f.line, f.algorithm.clone())) && !r.iac_findings.iter().any(|g| g.path == f.path && g.line == f.line && g.algorithm == f.algorithm) {
                r.iac_findings.push(f);
            }
        }
        // HAProxy listeners and unverified backends (assets.scan_tls_listeners).
        r.protocols.extend(crate::listeners::scan_tls_listeners(&rel_path, &lines));
        // The DNS UDP size budget a BIND configuration sets (dnssec.udp_sizes).
        for mut asset in crate::configrows::dnssec_udp_sizes(&lines) {
            asset.insert("path".into(), json!(rel_path));
            r.protocols.push(asset);
        }
        if let Some(p) = crate::configrows::device_grammar(&rel_path, &lines) {
            r.material_problems.push(p);
        }
    }
    policies_and_profiles(r, &sfx, &rel_path, &raw, &lines, in_test);
    if !c.source_ext.contains(&sfx) {
        crate::oldtls::report(&rel_path, &sfx, &lines, &mut r.protocols, &mut r.material_problems); // row 1020
    } else if crate::protover::EXTENSIONS.contains(&sfx.as_str()) {
        crate::protover::report(&rel_path, &lines, &mut r.protocols); // row 1015
    }
    if !c.source_ext.contains(&sfx) {
        crate::keydetails::report(&rel_path, in_test, &raw, &mut r.source_findings, &mut r.embedded_keys); // row 1023
    }
    if let Some(xml) = xml_settings {
        crate::serverxml::report(r, &rel_path, in_test, xml); // row 1022
    }
    // Row 795: framework secrets written in the file are embedded keys.
    if crate::framework_keys::BYTES.iter().any(|b| memchr::memmem::find(&raw, b).is_some()) {
        for mut k in crate::framework_keys::scan(&lines) {
            k.insert("path".into(), Value::from(rel_path.clone()));
            r.embedded_keys.push(k);
        }
    }
    let _ = root;
}

/// `_policies_and_profiles` (rows 789-793): key-size floors and insecure renegotiation
/// (tlspolicy), the energy protocol profiles and SCL security (energy). Over the whole file, not behind the line gate. A source row is added only where
/// the line has no row of that family already; an existing row without a size takes the floor's.
fn policies_and_profiles(r: &mut ScanResult, sfx: &str, rel_path: &str, raw: &[u8], lines: &[String], in_test: bool) {
    let has = |n: &[u8]| memchr::memmem::find(raw, n).is_some();
    let mut protocols: Vec<Map<String, Value>> = vec![];
    let mut sources: Vec<Map<String, Value>> = vec![];
    let opened = crate::detect::opened(lines, sfx); // rows 1136, 1137
    if crate::tlspolicy::BYTES.iter().any(|b| has(b)) {
        let (found, rsa) = crate::tlspolicy::scan(&opened);
        protocols.extend(found);
        sources.extend(rsa);
    }
    if crate::energy::BYTES.iter().any(|b| has(b)) {
        let (found, keys) = crate::energy::scan(rel_path, raw, &opened);
        protocols.extend(found);
        sources.extend(keys);
    }
    if crate::energy::is_scl(sfx, &raw[..raw.len().min(4096)]) {
        protocols.extend(crate::energy::scan_scl(lines));
    }
    crate::detect::own_excerpts(&mut protocols, &opened, lines);
    crate::detect::own_excerpts(&mut sources, &opened, lines);
    if protocols.is_empty() && sources.is_empty() {
        return;
    }
    // {(line, algorithm): the last such row of this file}
    let mut held: std::collections::HashMap<(usize, String), usize> = std::collections::HashMap::new();
    for (i, f) in r.source_findings.iter().enumerate() {
        if f.path == rel_path {
            held.insert((f.line, f.algorithm.clone()), i);
        }
    }
    for mut item in sources {
        let key = (item["line"].as_u64().unwrap_or(0) as usize, item["algorithm"].as_str().unwrap_or("").to_string());
        if let Some(&i) = held.get(&key) {
            let existing = &mut r.source_findings[i];
            let unset = match existing.extra.get("key_size") {
                None | Some(Value::Null) => true,
                Some(Value::String(s)) => s == "undetermined",
                _ => false,
            };
            if unset && item.get("key_size").and_then(Value::as_i64).is_some_and(|v| v != 0) {
                existing.extra.insert("key_size".into(), item["key_size"].clone());
            }
            continue;
        }
        item.insert("path".into(), Value::from(rel_path));
        item.insert("in_test_code".into(), Value::Bool(in_test));
        r.source_findings.push(finding(item, in_test));
        held.insert(key, r.source_findings.len() - 1);
    }
    for mut asset in protocols {
        asset.insert("path".into(), Value::from(rel_path));
        r.protocols.push(asset);
    }
}

/// `sorted({f["algorithm"] for f in algo_findings})`
fn key_families(algos: &[Map<String, Value>]) -> Vec<String> {
    let set: std::collections::BTreeSet<String> = algos.iter().filter_map(|a| a.get("algorithm").and_then(Value::as_str)).map(str::to_string).collect();
    set.into_iter().collect()
}

/// A reader's row as a Finding (the fixed fields, the rest kept in order).
pub(crate) fn finding(mut row: Map<String, Value>, in_test: bool) -> Finding {
    // Read, not removed: the row keeps its own key order (to_json writes it so), and
    // serde_json's remove under preserve_order is a swap-remove that would scramble it.
    let take = |k: &str| row.get(k).cloned();
    let path = take("path").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let line = take("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let algorithm = take("algorithm").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let description = take("description").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let excerpt = take("excerpt").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let evidence_kind = take("evidence_kind").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let in_test_code = match row.get("in_test_code") {
        Some(v) => v.as_bool().unwrap_or(in_test),
        None => {
            row.insert(crate::detect::LATE_TEST.into(), Value::Bool(true));
            in_test
        }
    };
    Finding { path, line, algorithm, description, excerpt, evidence_kind, in_test_code, extra: row }
}

/// `_embedded_pem`: PEM blocks (or their base64, or a C byte array) inside a file read as text.
/// The key fields go to the file's embedded-key rows when those are ported (scan_embedded_keys).
fn embedded_pem(r: &mut ScanResult, rel_path: &str, raw: &[u8], in_test: bool) {
    embedded_pem_keys(r, rel_path, raw, in_test, &mut vec![]);
}

/// `_embedded_pem` with the file's key rows: each takes the fields its block parsed to.
fn embedded_pem_keys(r: &mut ScanResult, rel_path: &str, raw: &[u8], in_test: bool, key_rows: &mut Vec<Map<String, Value>>) {
    let has = |n: &[u8]| memchr::memmem::find(raw, n).is_some();
    if has(b" KEY BLOCK-----") {
        // Row 865: OpenPGP armor.
        let (rows, keys) = crate::openpgp::embedded(rel_path, raw);
        r.source_findings.extend(rows.into_iter().map(|mut a| {
            a.insert("in_test_code".into(), Value::Bool(in_test));
            finding(a, in_test)
        }));
        key_rows.extend(keys);
    }
    let (in_secrets, unopened) = crate::k8ssecret::scan(rel_path, raw); // M7 (0.63.0)
    r.material_problems.extend(unopened);
    if !has(b"-----BEGIN") && !has(certificates::BASE64_PEM_MARK) && !has(b"0x30") {
        key_rows.extend(in_secrets);
        return;
    }
    let (rows, keys, problems) = certificates::embedded_material(rel_path, raw);
    // `row["in_test_code"] = in_test_code(rel_path)` on each, at the row's end (detectors.py 9486).
    r.source_findings.extend(rows.into_iter().map(|mut a| {
        a.insert("in_test_code".into(), Value::Bool(in_test));
        finding(a, in_test)
    }));
    for item in key_rows.iter_mut() {
        let Some(line) = item.get("line").and_then(Value::as_u64) else { continue };
        if let Some(fields) = keys.get(&(line as usize)) {
            if fields.contains_key("key_algorithm") || fields.contains_key("key_unread") {
                for (k, v) in fields {
                    item.insert(k.clone(), v.clone());
                }
            }
        }
        if !item.contains_key("key_algorithm") && !item.contains_key("key_unread") {
            item.insert("key_unread".into(), json!(crate::keybody::KEY_BLOCK_NOT_WHOLE));
        }
    }
    key_rows.extend(in_secrets);
    r.material_problems.extend(problems);
}
