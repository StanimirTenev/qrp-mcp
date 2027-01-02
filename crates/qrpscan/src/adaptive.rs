//! `adaptive.annotate` (qrp-mcp 0.57.0, stage 3): `ecosystems`, `angles`,
//! `chosen_outside_files.leads` and `where_to_look`, built on the finished document; and
//! `operations.closure_section` (`operation_closure`).

use crate::tlsnames::t2c;
use crate::pyre::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

type Caps<'a> = fancy_regex::Captures<'a, str>;

fn t() -> &'static Value {
    &t2c()["adaptive"]
}

fn compile(v: &Value) -> Regex {
    crate::pyre::compile(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).unwrap()
}

fn rx(name: &str) -> &'static Regex {
    static C: OnceLock<HashMap<String, Regex>> = OnceLock::new();
    &C.get_or_init(|| {
        let mut m: HashMap<String, Regex> = t()["rx"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), compile(v))).collect();
        m.insert("py_import".into(), compile(&t()["py_import"]));
        m.insert("js_import".into(), compile(&t()["js_import"]));
        m
    })[name]
}

/// `re.fullmatch`, each pattern compiled once.
fn fullmatch(v: &Value, s: &str) -> bool {
    static C: OnceLock<std::sync::Mutex<HashMap<String, Regex>>> = OnceLock::new();
    let flags = v["flags"].as_str().unwrap();
    let key = format!("{flags}|{}", v["pattern"].as_str().unwrap());
    let mut cache = C.get_or_init(Default::default).lock().unwrap();
    let re = cache.entry(key).or_insert_with(|| {
        let body = crate::pyre::translate_body(v["pattern"].as_str().unwrap(), flags);
        let prefix = if flags.is_empty() { String::new() } else { format!("(?{flags})") };
        Regex::new(&format!(r"{prefix}\A(?:{body})\z")).unwrap()
    });
    re.is_match(s).unwrap_or(false)
}

fn at_start<'a>(re: &Regex, s: &'a str) -> Option<Caps<'a>> {
    re.captures(s).ok().flatten().filter(|c| c.get(0).unwrap().start() == 0)
}

fn g<'a>(c: &Caps<'a>, i: usize) -> Option<&'a str> {
    c.get(i).map(|m| m.as_str())
}

fn strs(v: &Value) -> Vec<&str> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect()
}

fn in_test(rel: &str) -> bool {
    crate::claim::claim().in_test_code(rel)
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `Path(name).suffix.lower()`
fn suffix(rel: &str) -> String {
    let name = basename(rel);
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => name[i..].to_lowercase(),
        _ => String::new(),
    }
}

/// `Path(rel).stem`
fn stem(rel: &str) -> &str {
    let name = basename(rel);
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => &name[..i],
        _ => name,
    }
}

fn parent_name(rel: &str) -> &str {
    let mut parts: Vec<&str> = rel.split('/').collect();
    parts.pop();
    parts.last().copied().unwrap_or("")
}

fn is_manifest(rel: &str) -> bool {
    crate::deps::is_manifest(basename(rel), parent_name(rel))
}

fn is_lockfile(rel: &str) -> bool {
    let ancestors: Vec<String> = vec![];
    crate::claim::claim().is_lockfile(&crate::claim::FileName { name: basename(rel), parent_name: parent_name(rel), ancestors: &ancestors })
}

fn code_eco(sfx: &str) -> Option<String> {
    static C: OnceLock<HashMap<String, String>> = OnceLock::new();
    let m = C.get_or_init(|| {
        let mut m = HashMap::new();
        for (eco, v) in t()["code_suffixes"].as_object().unwrap() {
            for s in v.as_array().unwrap() {
                m.entry(s.as_str().unwrap().to_string()).or_insert_with(|| eco.clone());
            }
        }
        m
    });
    m.get(sfx).cloned()
}

fn package_eco(e: &str) -> Option<String> {
    t()["package_ecosystem"].get(e).and_then(Value::as_str).map(str::to_string)
}

/// `open(..., encoding="utf-8", errors="replace").read(limit)`: universal newlines.
fn read(root: &Path, rel: &str, limit: Option<usize>) -> String {
    match std::fs::read(root.join(rel)) {
        Ok(raw) => {
            let text = crate::text::decode_text_replace(&raw).replace("\r\n", "\n").replace('\r', "\n");
            match limit {
                Some(n) => text.chars().take(n).collect(),
                None => text,
            }
        }
        Err(_) => String::new(),
    }
}

// -- 1. ecosystems ---------------------------------------------------------------------------------

fn config_ecosystem(rel: &str) -> Option<String> {
    let name = basename(rel);
    if let Some(e) = t()["config_names"].get(name).and_then(Value::as_str) {
        return Some(e.into());
    }
    if let Some(e) = t()["config_suffixes"].get(suffix(name)).and_then(Value::as_str) {
        return Some(e.into());
    }
    static PATTERNS: OnceLock<Vec<(Regex, String)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| t()["config_patterns"].as_array().unwrap().iter().map(|pe| (compile(&pe[0]), pe[1].as_str().unwrap().to_string())).collect());
    for (re, eco) in patterns {
        if at_start(re, name).is_some() {
            return Some(eco.clone());
        }
    }
    let directory = match rel.rfind('/') {
        Some(i) => &rel[..i],
        None => "",
    };
    let padded = format!("/{directory}/");
    for (segment, eco) in t()["config_dirs"].as_object().unwrap() {
        if padded.contains(&format!("/{segment}/")) && crate::tail::is_config(rel) {
            return Some(eco.as_str().unwrap().into());
        }
    }
    None
}

pub fn ecosystems(doc: &Value, root: &Path) -> Value {
    let mut files: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut add = |eco: &str, rule: &str, rel: &str| {
        files.entry(eco.into()).or_default().entry(rule.into()).or_default().insert(rel.into());
    };
    let files_read: Vec<&str> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let key_files: HashSet<&str> = doc["evidence"]["embedded_keys"].as_array().into_iter().flatten().filter_map(|i| i["path"].as_str()).collect();
    let key_suffixes = strs(&t()["key_suffixes"]);
    let content_rules: Vec<(Regex, String)> = t()["content_rules"].as_array().unwrap().iter().map(|e| (compile(&e[0]), e[1].as_str().unwrap().into())).collect();
    for rel in &files_read {
        let sfx = suffix(rel);
        if let Some(e) = code_eco(&sfx) {
            add(&e, "code_suffix", rel);
        }
        if is_manifest(rel) {
            if let Some(e) = crate::deps::ecosystem_of(basename(rel), parent_name(rel)).and_then(|p| package_eco(&p)) {
                add(&e, "manifest", rel);
            }
        }
        if let Some(e) = config_ecosystem(rel) {
            add(&e, "config_name", rel);
        } else if sfx == ".zone" {
            if rx("_DNSSEC_RECORD").is_match(&read(root, rel, None)).unwrap_or(false) {
                add("DNSSEC", "config_content", rel);
            }
        } else if (sfx == ".conf" || sfx.is_empty()) && crate::tail::is_config(rel) {
            let text = read(root, rel, Some(65536));
            for (re, e) in &content_rules {
                if re.is_match(&text).unwrap_or(false) {
                    add(e, "config_content", rel);
                }
            }
        }
        if key_suffixes.contains(&sfx.as_str()) || key_files.contains(rel) {
            add("PKI", "key_file", rel);
        }
    }
    for dep in doc["evidence"]["dependencies"].as_array().into_iter().flatten() {
        if let Some(e) = dep["ecosystem"].as_str().and_then(package_eco) {
            add(&e, "crypto_dependency", dep["path"].as_str().unwrap_or(""));
        }
    }
    let mut catalogue: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut scopes: HashMap<(String, String), Vec<Value>> = HashMap::new();
    for d in t()["catalogue"].as_array().unwrap() {
        let op = d["operation"].as_str().unwrap().to_string();
        for e in d["ecosystems"].as_array().unwrap() {
            let eco = e["ecosystem"].as_str().unwrap().to_string();
            catalogue.entry(eco.clone()).or_default().insert(op.clone());
            if e["scope"].as_str().is_some_and(|s| !s.is_empty()) {
                scopes.entry((eco, op.clone())).or_default().push(e["scope"].clone());
            }
        }
    }
    let found_only: Vec<(String, String)> = t()["found_only"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().into())).collect();
    let mut found: HashMap<String, HashSet<String>> = HashMap::new();
    for rows in doc["evidence"].as_object().unwrap().values() {
        for row in rows.as_array().into_iter().flatten() {
            let kind = row.get("evidence_kind").and_then(Value::as_str);
            if kind == Some("comment") || kind == Some("ban") || row.get("in_test_code") == Some(&json!(true)) {
                continue;
            }
            let Some(alg) = row.get("algorithm").and_then(Value::as_str) else { continue };
            if found_only.iter().any(|(_, f)| f == alg) {
                if let Some(e) = code_eco(&suffix(row["path"].as_str().unwrap_or(""))) {
                    found.entry(e).or_default().insert(alg.into());
                }
            }
        }
    }
    let not_in_status: Vec<&str> = strs(&t()["not_in_status"]);
    let mut present = vec![];
    for (eco, rules) in &files {
        let every: BTreeSet<&String> = rules.values().flatten().collect();
        let mut absent: BTreeSet<String> = found_only.iter().filter(|(_, f)| !found.get(eco).is_some_and(|s| s.contains(f))).map(|(op, _)| op.clone()).collect();
        absent.extend(not_in_status.iter().map(|s| s.to_string()));
        let known: BTreeSet<String> = t()["known_operations"].get(eco).map(strs).unwrap_or_default().into_iter().map(str::to_string).filter(|o| !absent.contains(o)).collect();
        let closed: Vec<String> = catalogue.get(eco).map(|c| c.iter().filter(|o| !absent.contains(*o)).cloned().collect()).unwrap_or_default();
        let still_open: Vec<String> = known.iter().filter(|o| !closed.contains(o)).cloned().collect();
        let mut entry = Map::new();
        entry.insert("ecosystem".into(), json!(eco));
        entry.insert("files".into(), json!(every.len()));
        entry.insert("basis".into(), Value::Object(rules.iter().map(|(r, p)| (r.clone(), json!(p.len()))).collect()));
        entry.insert("example".into(), json!(every.iter().next().unwrap()));
        entry.insert("only_in_test_code".into(), json!(every.iter().all(|p| in_test(p))));
        entry.insert("known_operations".into(), json!(known));
        entry.insert("closed_operations".into(), json!(closed));
        entry.insert(
            "closed_scope".into(),
            Value::Object(closed.iter().map(|op| (op.clone(), json!(scopes.get(&(eco.clone(), op.clone())).cloned().unwrap_or_default()))).collect()),
        );
        entry.insert("open_operations".into(), json!(still_open));
        if catalogue.is_empty() {
            entry.insert("status".into(), json!("catalogue_not_loaded"));
        } else if closed.is_empty() {
            entry.insert("status".into(), json!("not_closed"));
            entry.insert("may_miss".into(), json!(format!("here we may miss: no operation of {eco} is in this version's closure catalogue; what the scan reports here comes from its rules, never tested spelling by spelling")));
        } else if !still_open.is_empty() {
            entry.insert("status".into(), json!("partially_closed"));
            entry.insert("may_miss".into(), json!(format!("here we may miss: {} of {eco} -- operations with a recorded gap that the closure catalogue does not hold", still_open.join(", "))));
        } else {
            entry.insert("status".into(), json!("closed"));
        }
        present.push(Value::Object(entry));
    }
    let attributed: HashSet<&String> = files.values().flat_map(|r| r.values().flatten()).collect();
    let mut unattributed: Vec<&str> = files_read.iter().copied().filter(|r| !attributed.contains(&r.to_string())).collect::<BTreeSet<_>>().into_iter().collect();
    unattributed.sort();
    json!({"meaning": t()["ECOSYSTEMS_MEANING"], "count": present.len(), "present": present,
        "not_attributed": {"meaning": t()["NOT_ATTRIBUTED_MEANING"], "count": unattributed.len(),
            "only_in_test_code": !unattributed.is_empty() && unattributed.iter().all(|p| in_test(p)),
            "paths": unattributed}})
}

// -- 3. leads --------------------------------------------------------------------------------------

/// `fnmatch.translate`
fn fnmatch_regex(pat: &str) -> Option<regex::Regex> {
    let mut re = String::from(r"(?s)\A");
    let p: Vec<char> = pat.chars().collect();
    let mut i = 0;
    while i < p.len() {
        let c = p[i];
        i += 1;
        match c {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            '[' => {
                let mut j = i;
                if j < p.len() && p[j] == '!' {
                    j += 1;
                }
                if j < p.len() && p[j] == ']' {
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    j += 1;
                }
                if j >= p.len() {
                    re.push_str(r"\[");
                } else {
                    let mut stuff: String = p[i..j].iter().collect();
                    i = j + 1;
                    stuff = stuff.replace('\\', r"\\");
                    if let Some(rest) = stuff.strip_prefix('!') {
                        stuff = format!("^{rest}");
                    } else if stuff.starts_with('^') {
                        stuff = format!("\\{stuff}");
                    }
                    let stuff = stuff.replace('[', r"\[");
                    re.push_str(&format!("[{stuff}]"));
                }
            }
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push_str(r"\z");
    regex::Regex::new(&re).ok()
}

/// `fnmatch.fnmatchcase`, each pattern translated once.
pub fn fnmatchcase(name: &str, pat: &str) -> bool {
    thread_local! {
        static C: std::cell::RefCell<HashMap<String, Option<regex::Regex>>> = Default::default();
    }
    C.with(|c| {
        let mut c = c.borrow_mut();
        let re = c.entry(pat.to_string()).or_insert_with(|| fnmatch_regex(pat));
        re.as_ref().is_some_and(|r| r.is_match(name))
    })
}

/// `_glob_case` (row 755): whether `root.glob(pattern)` finds anything, read the way it reads on
/// Linux on every platform: component by component, `fnmatchcase` on each name; a `*` stays in
/// its component; `**` alone is this directory and every directory under it, not entering a
/// link to one.
fn glob_case(root: &Path, pattern: &str) -> bool {
    fn all_dirs(d: &Path, into: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(d) else { return };
        for e in entries.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                into.push(e.path());
                all_dirs(&e.path(), into);
            }
        }
    }
    let parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    let mut dirs = vec![root.to_path_buf()];
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let mut found = vec![];
        for d in &dirs {
            if *part == "**" {
                found.push(d.clone());
                all_dirs(d, &mut found);
                continue;
            }
            let Ok(entries) = std::fs::read_dir(d) else { continue };
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if fnmatchcase(&name, part) && (last || e.path().is_dir()) {
                    found.push(e.path());
                }
            }
        }
        if found.is_empty() {
            return false;
        }
        dirs = found;
    }
    !parts.is_empty()
}

/// `_INJECTED_ECC`, `_FUNCTION_DEFINITION` (row 784, batch 0.59.0).
fn injected() -> &'static (crate::pyre::Regex, crate::pyre::Regex) {
    static R: std::sync::OnceLock<(crate::pyre::Regex, crate::pyre::Regex)> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        (
            crate::pyre::compile(r"(?<![\w$.])(?:[\w$]+\.)?initEccLib\s*\(\s*([A-Za-z_$][\w$.]*)\s*[,)]", "").unwrap(),
            crate::pyre::compile(r"\bfunction\s+initEccLib\b", "").unwrap(),
        )
    })
}

/// `_resolve`
pub fn resolve(target: &str, rel: &str, read: &BTreeSet<String>, root: &Path, limit: Option<usize>) -> Map<String, Value> {
    let mut out = Map::new();
    if rx("_TEMPLATED").is_match(target).unwrap_or(false) {
        out.insert("status".into(), json!("templated"));
        return out;
    }
    let drive = {
        let b = target.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    };
    if target.starts_with('/') || drive {
        let name = basename(target);
        let same: Vec<&String> = if !name.is_empty() && name != "*" { read.iter().filter(|f| fnmatchcase(basename(f), name)).take(10).collect() } else { vec![] };
        out.insert("status".into(), json!("outside_the_tree"));
        if !same.is_empty() {
            out.insert("same_name_read".into(), json!(same));
        }
        return out;
    }
    let here = crate::signkeys::dirname(rel);
    let here = if here.is_empty() { ".".to_string() } else { here };
    let mut bases: Vec<String> = vec![here.clone(), ".".into()];
    let mut up = here.clone();
    while up != "." {
        up = match up.rfind('/') {
            Some(i) => up[..i].to_string(),
            None => ".".into(),
        };
        bases.push(up.clone());
    }
    let mut seen = HashSet::new();
    bases.retain(|b| seen.insert(b.clone()));
    let glob = target.contains(['*', '?', '[']);
    let candidates: Vec<(String, String)> = bases
        .iter()
        .map(|b| (b.clone(), crate::signkeys::normpath(&if b == "." { target.to_string() } else { format!("{b}/{target}") })))
        .filter(|(_, p)| !p.starts_with(".."))
        .collect();
    for (base, pattern) in &candidates {
        let matched: Vec<&String> = if glob { read.iter().filter(|f| fnmatchcase(f, pattern)).collect() } else { read.get(pattern).into_iter().collect() };
        if !matched.is_empty() {
            let files: Vec<&String> = match limit {
                Some(n) => matched.into_iter().take(n).collect(),
                None => matched,
            };
            if *base == here || base == "." {
                out.insert("status".into(), json!("followed"));
            } else {
                out.insert("status".into(), json!("followed_from_parent"));
                out.insert("base".into(), json!(base));
            }
            out.insert("files".into(), json!(files));
            return out;
        }
    }
    for (_, pattern) in &candidates {
        if glob && pattern.split('/').any(|part| part.contains("**") && part != "**") {
            out.insert("status".into(), json!("pattern_not_followed"));
            return out;
        }
        // Row 755 (batch 0.59.0): a pattern and a literal path alike, by name and case, as
        // root.glob reads it on Linux, on every platform.
        let exists = glob_case(root, pattern);
        if exists {
            out.insert("status".into(), json!("in_the_tree_not_read"));
            return out;
        }
    }
    out.insert("status".into(), json!("not_found"));
    out
}

fn swanctl_dir(rel: &str) -> Option<String> {
    let name = basename(rel);
    let parent = crate::signkeys::dirname(rel);
    let parent_s = if parent.is_empty() { ".".to_string() } else { parent.clone() };
    if name == "swanctl.conf" {
        return Some(parent_s);
    }
    let grand = crate::signkeys::dirname(&parent);
    if suffix(rel) == ".conf" && basename(&parent) == "conf.d" && (basename(&grand) == "swanctl" || basename(&grand) == "strongswan") && !parent.is_empty() {
        return Some(if grand.is_empty() { ".".into() } else { grand });
    }
    None
}

pub fn leads(doc: &Value, root: &Path) -> Value {
    let files_read: Vec<String> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    let read: BTreeSet<String> = files_read.iter().cloned().collect();
    let empty = vec![];
    let trust = doc.pointer("/trust_stores/places").and_then(Value::as_array).unwrap_or(&empty);
    let auth = doc.pointer("/tls_termination/authentication_not_read/places").and_then(Value::as_array).unwrap_or(&empty);
    let places = doc.pointer("/chosen_outside_files/places").and_then(Value::as_array).unwrap_or(&empty);
    let taken_lines: HashSet<(String, i64)> =
        trust.iter().chain(auth).chain(places).map(|p| (p["path"].as_str().unwrap_or("").to_string(), p["line"].as_i64().unwrap_or(0))).collect();
    let taken_files: HashSet<(String, String)> =
        trust.iter().filter(|p| p.get("file").is_some_and(|f| f.as_str().is_some_and(|s| !s.is_empty()))).map(|p| (p["path"].as_str().unwrap_or("").to_string(), p["file"].as_str().unwrap().to_string())).collect();
    let elsewhere = json!({"trust_stores": trust.len(), "tls_termination.authentication_not_read": auth.len(), "chosen_outside_files.places": places.len()});
    let include_suffixes = strs(&t()["include_suffixes"]);
    let not_including = strs(&t()["not_including"]);
    let comment = strs(&t()["comment"]);
    static CERT: OnceLock<regex::Regex> = OnceLock::new();
    let cert = CERT.get_or_init(|| regex::Regex::new(r#"^\s*(?:(ssl_certificate(?:_key)?|SSLCertificate(?:Key)?File)\s+["']?([^\s;"']+)|bind\s.*?\bcrt\s+["']?([^\s;"']+))"#).unwrap());
    let per_file = |rel: &String| -> Vec<Map<String, Value>> {
        let mut items: Vec<Map<String, Value>> = vec![];
        let mut add = |rule: &str, rel: &str, n: usize, setting: &str, target: &str, resolved: Map<String, Value>| {
            if taken_lines.contains(&(rel.to_string(), n as i64)) || taken_files.contains(&(rel.to_string(), target.to_string())) {
                return;
            }
            let mut m = Map::new();
            m.insert("rule".into(), json!(rule));
            m.insert("path".into(), json!(rel));
            m.insert("line".into(), json!(n));
            m.insert("setting".into(), json!(setting));
            m.insert("target".into(), json!(target));
            for (k, v) in resolved {
                m.insert(k, v);
            }
            m.insert("in_test_code".into(), json!(in_test(rel)));
            items.push(m);
        };
        let name = basename(rel);
        let sfx = suffix(name);
        let code = code_eco(&sfx).is_some();
        let config = crate::tail::is_config(rel) && !is_manifest(rel);
        if !code && !config {
            return items;
        }
        let text = self::read(root, rel, None);
        if text.is_empty() {
            return items;
        }
        let including = config && include_suffixes.contains(&sfx.as_str()) && !not_including.contains(&name) && !name.starts_with("Dockerfile");
        let swan_dir = if config { swanctl_dir(rel) } else { None };
        for (i, raw) in crate::text::splitlines(&text).iter().enumerate() {
            let n = i + 1;
            let line = crate::text::py_strip(raw);
            if line.is_empty() || comment.iter().any(|c| line.starts_with(c)) {
                continue;
            }
            if including {
                if let Some(m) = at_start(rx("_INCLUDE"), raw) {
                    let kw = g(&m, 1).unwrap();
                    if !(kw == "import" && name != "Caddyfile") {
                        let value = g(&m, 2).unwrap();
                        let targets: Vec<String> = if kw == "Include" {
                            crate::text::py_strip(value.split('#').next().unwrap()).trim_end_matches(';').split_whitespace().map(str::to_string).collect()
                        } else {
                            let v = crate::text::py_strip(value.split(" #").next().unwrap()).trim_end_matches(';');
                            vec![crate::text::py_strip(v).trim_matches(|c| c == '"' || c == '\'').to_string()]
                        };
                        for target in targets {
                            if kw == "import" && !target.contains('/') && !target.contains('.') {
                                continue;
                            }
                            if !target.is_empty() {
                                let r = resolve(&target, rel, &read, root, Some(20));
                                add("include", rel, n, kw, &target, r);
                            }
                        }
                        continue;
                    }
                }
            }
            if raw.contains("java.security.properties") {
                for m in rx("_JAVA_SECURITY_PROPERTIES").captures_iter(raw.as_str()).filter_map(Result::ok) {
                    let mut target = g(&m, 2).unwrap().trim_matches(|c| c == '"' || c == '\'').to_string();
                    if target.starts_with("file:") {
                        // re.sub(r"^file:(?://(?=/))?", "", target)
                        target = if target.starts_with("file:///") { target[7..].to_string() } else { target[5..].to_string() };
                    }
                    let mut resolved = resolve(&target, rel, &read, root, Some(20));
                    if g(&m, 1) == Some("==") {
                        resolved.insert("overrides_master".into(), json!(true));
                    }
                    add("java_security_properties", rel, n, "-Djava.security.properties", &target, resolved);
                }
            }
            if let Some(sd) = &swan_dir {
                if let Some(m) = at_start(rx("_SWANCTL_CREDENTIAL"), raw.split('#').next().unwrap()) {
                    let kw = g(&m, 1).unwrap();
                    let sub = t()["swanctl_dirs"][kw.to_lowercase()].as_str().unwrap();
                    for target in g(&m, 2).unwrap().split(',').map(|x| crate::text::py_strip(x).trim_matches(|c| c == '"' || c == '\'').to_string()) {
                        if target.is_empty() {
                            continue;
                        }
                        let where_ = if target.starts_with('/') || rx("_TEMPLATED").is_match(&target).unwrap_or(false) {
                            target.clone()
                        } else {
                            crate::signkeys::normpath(&crate::signkeys::join(&crate::signkeys::join(sd, sub), &target))
                        };
                        let r = resolve(&where_, rel, &read, root, Some(20));
                        add("strongswan_credential", rel, n, kw, &target, r);
                    }
                    continue;
                }
            }
            if config {
                if cert.is_match(raw) {
                    continue;
                }
                let mut st: Option<(String, String)> = at_start(rx("_SSH_KEY_SETTING"), raw).map(|m| (g(&m, 1).unwrap().to_string(), g(&m, 2).unwrap().to_string()));
                if st.is_none() {
                    if let Some(m) = at_start(rx("_CONFIG_KEY_SETTING"), raw) {
                        st = Some((g(&m, 1).or(g(&m, 2)).unwrap_or("").to_string(), g(&m, 3).unwrap_or("").to_string()));
                    }
                }
                if let Some((setting, target)) = st.filter(|(_, t)| !t.is_empty()) {
                    let r = resolve(&target, rel, &read, root, Some(20));
                    add("key_file_path", rel, n, &setting, &target, r);
                }
            }
            if code {
                if let Some(load) = rx("_CODE_LOAD").captures(raw.as_str()).ok().flatten() {
                    let joined = rx("_PATH_JOIN").is_match(raw).unwrap_or(false);
                    let setting = g(&load, 1).unwrap().to_string();
                    for lit in rx("_LITERAL_KEY_PATH").captures_iter(raw.as_str()).filter_map(Result::ok) {
                        let target = g(&lit, 1).unwrap();
                        let r = if joined { [("status".to_string(), json!("templated"))].into_iter().collect() } else { resolve(target, rel, &read, root, Some(20)) };
                        add("key_file_path", rel, n, &setting, target, r);
                    }
                }
            }
            // Row 784 (batch 0.59.0): an EC implementation handed to bitcoinjs-lib at run time.
            if code && raw.contains("initEccLib") && !injected().1.is_match(raw).unwrap_or(false) {
                for m in injected().0.captures_iter(raw.as_str()).filter_map(Result::ok) {
                    let target = g(&m, 1).unwrap_or("");
                    if target == "undefined" || target == "null" {
                        continue;
                    }
                    add("injected_implementation", rel, n, "initEccLib", target, [("status".to_string(), json!("injected_at_run_time"))].into_iter().collect());
                }
            }
            if raw.contains("env") || raw.contains("ENV") || raw.to_lowercase().contains("getenv") {
                for m in rx("_ENV_KEY_READ").captures_iter(raw.as_str()).filter_map(Result::ok) {
                    let variable = g(&m, 1).or(g(&m, 2)).unwrap_or("");
                    add("key_file_from_environment", rel, n, "environment variable", variable, [("status".to_string(), json!("read_at_run_time"))].into_iter().collect());
                }
            }
        }
        items
    };
    let mut items: Vec<Map<String, Value>> = crate::each::par_map(&files_read, per_file).into_iter().flatten().collect();
    items.sort_by(|a, b| {
        let k = |m: &Map<String, Value>| (m["path"].as_str().unwrap_or("").to_string(), m["line"].as_i64().unwrap_or(0), m["rule"].as_str().unwrap_or("").to_string(), m["target"].as_str().unwrap_or("").to_string());
        k(a).cmp(&k(b))
    });
    let followed = items.iter().filter(|i| matches!(i["status"].as_str(), Some("followed" | "followed_from_parent"))).count();
    json!({"meaning": t()["LEADS_MEANING"], "rules": t()["lead_rules"], "count": items.len(), "followed": followed,
        "not_followed": items.len() - followed, "items": items, "reported_elsewhere": elsewhere})
}

// -- 2. angles -------------------------------------------------------------------------------------

pub fn angles(doc: &Value, root: &Path, leads: &[Value]) -> Value {
    let files_read: Vec<&str> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let all_deps: Vec<&Value> = doc["evidence"]["dependencies"].as_array().into_iter().flatten().collect();
    let deps: Vec<&Value> = all_deps
        .iter()
        .copied()
        .filter(|d| d["ecosystem"].as_str().and_then(package_eco).is_some() && !is_lockfile(d["path"].as_str().unwrap_or("")))
        .collect();
    let not_call = strs(&t()["not_a_call_site"]);
    let mut in_code: HashMap<String, HashSet<String>> = HashMap::new();
    for item in doc["evidence"]["source_code"].as_array().into_iter().flatten() {
        if item.get("evidence_kind").and_then(Value::as_str).is_some_and(|k| not_call.contains(&k)) {
            continue;
        }
        let Some(alg) = item.get("algorithm").and_then(Value::as_str).filter(|a| !a.is_empty()) else { continue };
        if let Some(e) = code_eco(&suffix(item["path"].as_str().unwrap_or(""))) {
            in_code.entry(e).or_default().insert(alg.into());
        }
    }
    let imports_read = strs(&t()["imports_read"]);
    let mut out: Vec<Map<String, Value>> = vec![];
    for d in &deps {
        let (package, eco, path, line) = (d["package"].as_str().unwrap_or(""), d["ecosystem"].as_str().unwrap_or(""), d["path"].as_str().unwrap_or(""), &d["line"]);
        let base = |m: &mut Map<String, Value>| {
            m.insert("package".into(), json!(package));
            m.insert("ecosystem".into(), json!(eco));
            m.insert("path".into(), json!(path));
            m.insert("line".into(), line.clone());
            m.insert("in_test_code".into(), json!(in_test(path)));
        };
        let imported = d.get("imported_in").is_some_and(|v| !v.is_null() && v != &json!([]) && v != &json!(""));
        if imports_read.contains(&eco) && !imported {
            let mut m = Map::new();
            m.insert("rule".into(), json!("declared_not_imported"));
            m.insert("kind".into(), json!("declared, not seen"));
            base(&mut m);
            m.insert("statement".into(), json!(format!("{package} is declared in {path}:{} and no file read imports it", crate::tail::as_text(line))));
            out.push(m);
            continue;
        }
        let lang = package_eco(eco).unwrap();
        let families: Vec<&str> = d.get("families").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        let seen_as: HashSet<String> = families
            .iter()
            .flat_map(|f| t()["seen_as"].get(*f).map(|v| strs(v).into_iter().map(str::to_string).collect::<Vec<_>>()).unwrap_or_else(|| vec![f.to_string()]))
            .collect();
        let code_set = in_code.get(&lang);
        if !seen_as.is_empty() && !seen_as.iter().any(|s| code_set.is_some_and(|c| c.contains(s))) {
            let mut m = Map::new();
            m.insert("rule".into(), json!("declared_no_family_in_code"));
            m.insert("kind".into(), json!("declared, not seen"));
            base(&mut m);
            m.insert("families".into(), json!(families));
            m.insert("statement".into(), json!(format!("{package} is declared in {path}:{}; no {lang} code read names {}", crate::tail::as_text(line), families.join(", "))));
            out.push(m);
        }
    }
    let manifests: HashSet<Option<String>> = files_read
        .iter()
        .filter(|r| is_manifest(r) && !is_lockfile(r))
        .map(|r| package_eco(&crate::deps::ecosystem_of(basename(r), parent_name(r)).unwrap_or_default()))
        .collect();
    let declared: HashSet<(String, String)> = all_deps.iter().map(|d| (crate::tail::as_text(&d["ecosystem"]), d["package"].as_str().unwrap_or("").to_lowercase())).collect();
    let modules: HashSet<String> = files_read
        .iter()
        .filter(|r| r.ends_with(".py"))
        .map(|r| stem(r).to_string())
        .chain(files_read.iter().filter(|r| r.ends_with("/__init__.py")).map(|r| { let p: Vec<&str> = r.split('/').collect(); p[p.len() - 2].to_string() }))
        .collect();
    let mut wanted_py: BTreeMap<String, String> = BTreeMap::new();
    let mut wanted_js: BTreeMap<String, String> = BTreeMap::new();
    if manifests.contains(&Some("Py".into())) {
        for p in strs(&t()["dependency_families"]["pypi"]) {
            let module = t()["py_module"][p].as_str().unwrap().to_string();
            if !declared.contains(&("pypi".into(), p.to_string())) && !modules.contains(&module) {
                wanted_py.insert(module, p.to_string());
            }
        }
    }
    if manifests.contains(&Some("JS".into())) {
        for p in strs(&t()["dependency_families"]["npm"]) {
            if !declared.contains(&("npm".into(), p.to_lowercase())) {
                wanted_js.insert(p.to_string(), p.to_string());
            }
        }
    }
    let mut first: BTreeMap<(String, String), (String, usize)> = BTreeMap::new();
    let mut count: HashMap<(String, String), usize> = HashMap::new();
    if !wanted_py.is_empty() || !wanted_js.is_empty() {
        let js_suffixes = strs(&t()["js_suffixes"]);
        let owned: Vec<String> = files_read.iter().map(|s| s.to_string()).collect();
        let per_file = |rel: &String| -> Vec<(String, String, String, usize)> {
            let mut found = vec![];
            let eco = if rel.ends_with(".py") {
                "pypi"
            } else if js_suffixes.iter().any(|s| rel.ends_with(s)) {
                "npm"
            } else {
                return found;
            };
            let wanted = if eco == "pypi" { &wanted_py } else { &wanted_js };
            for (i, line) in crate::text::splitlines(&read(root, rel, None)).iter().enumerate() {
                let names: Vec<String> = if eco == "pypi" {
                    match at_start(rx("py_import"), line) {
                        Some(m) => match g(&m, 1).filter(|s| !s.is_empty()) {
                            Some(n) => vec![n.to_string()],
                            None => g(&m, 2).unwrap_or("").split(',').map(|n| crate::text::py_strip(n).split('.').next().unwrap().to_string()).collect(),
                        },
                        None => vec![],
                    }
                } else {
                    rx("js_import").captures_iter(line.as_str()).filter_map(Result::ok).map(|m| g(&m, 1).unwrap().to_string()).collect()
                };
                for name in names {
                    if let Some(package) = wanted.get(&name) {
                        found.push((eco.to_string(), package.clone(), rel.to_string(), i + 1));
                    }
                }
            }
            found
        };
        for (eco, package, rel, n) in crate::each::par_map(&owned, per_file).into_iter().flatten() {
            let key = (eco, package);
            first.entry(key.clone()).or_insert((rel, n));
            *count.entry(key).or_default() += 1;
        }
    }
    for ((eco, package), (rel, n)) in &first {
        let mut m = Map::new();
        m.insert("rule".into(), json!("imported_not_declared"));
        m.insert("kind".into(), json!("seen, not declared"));
        m.insert("package".into(), json!(package));
        m.insert("ecosystem".into(), json!(eco));
        m.insert("path".into(), json!(rel));
        m.insert("line".into(), json!(n));
        m.insert("imported_count".into(), json!(count[&(eco.clone(), package.clone())]));
        m.insert("in_test_code".into(), json!(in_test(rel)));
        m.insert("statement".into(), json!(format!("{package} is imported in {rel}:{n} and no {eco} manifest read declares it")));
        out.push(m);
    }
    for lead in leads {
        if lead["status"] == "not_found" && lead["rule"] == "key_file_path" {
            let mut m = Map::new();
            m.insert("rule".into(), json!("named_key_file_absent"));
            m.insert("kind".into(), json!("declared, not seen"));
            m.insert("path".into(), lead["path"].clone());
            m.insert("line".into(), lead["line"].clone());
            m.insert("file".into(), lead["target"].clone());
            m.insert("in_test_code".into(), lead["in_test_code"].clone());
            m.insert("statement".into(), json!(format!("{}:{} names {}, which is not in the tree", lead["path"].as_str().unwrap_or(""), lead["line"], lead["target"].as_str().unwrap_or(""))));
            out.push(m);
        }
    }
    out.sort_by(|a, b| {
        let k = |m: &Map<String, Value>| (m["path"].as_str().unwrap_or("").to_string(), m["line"].as_i64().unwrap_or(0), m["rule"].as_str().unwrap_or("").to_string(), m.get("package").and_then(Value::as_str).unwrap_or("").to_string());
        k(a).cmp(&k(b))
    });
    let not_compared: BTreeSet<&str> = deps.iter().filter_map(|d| d["ecosystem"].as_str()).filter(|e| !imports_read.contains(e)).collect();
    json!({"meaning": t()["ANGLES_MEANING"], "rules": t()["angle_rules"], "count": out.len(), "contradictions": out,
        "not_compared": not_compared.iter().map(|e| json!({"ecosystem": e, "rules": ["declared_not_imported", "imported_not_declared"], "because": format!("this version does not read the imports of {e}")})).collect::<Vec<_>>()})
}

// -- 4. where to look ----------------------------------------------------------------------------

pub fn where_to_look(ecosystems: &Value, angles: &Value, leads: &Value, doc: &Value) -> Value {
    let kinds = strs(&t()["kind_order"]);
    let mut rows: Vec<((bool, usize, i64, String, i64, String), Map<String, Value>)> = vec![];
    let mut add = |kind: &str, test: bool, weight: i64, path: &str, line: i64, entry: Map<String, Value>| {
        let rule = entry.get("rule").and_then(Value::as_str).unwrap_or("").to_string();
        let mut m = Map::new();
        m.insert("kind".into(), json!(kind));
        for (k, v) in entry {
            m.insert(k, v);
        }
        m.insert("in_test_code".into(), json!(test));
        rows.push(((test, kinds.iter().position(|k| *k == kind).unwrap(), -weight, path.to_string(), line, rule), m));
    };
    let obj = |pairs: Vec<(&str, Value)>| -> Map<String, Value> { pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect() };
    for e in ecosystems["present"].as_array().into_iter().flatten() {
        let status = e["status"].as_str().unwrap_or("");
        if status == "not_closed" || status == "partially_closed" {
            let kind = if status == "not_closed" { "ecosystem_not_closed" } else { "ecosystem_partially_closed" };
            add(kind, e["only_in_test_code"] == json!(true), e["files"].as_i64().unwrap_or(0), e["ecosystem"].as_str().unwrap_or(""), 0,
                obj(vec![("ecosystem", e["ecosystem"].clone()), ("files", e["files"].clone()), ("example", e["example"].clone()), ("open_operations", e["open_operations"].clone()), ("statement", e["may_miss"].clone())]));
        }
    }
    let na = &ecosystems["not_attributed"];
    if na["count"].as_i64().unwrap_or(0) > 0 {
        add("files_not_attributed", na["only_in_test_code"] == json!(true), na["count"].as_i64().unwrap(), "", 0,
            obj(vec![("files", na["count"].clone()), ("example", na["paths"][0].clone()), ("statement", na["meaning"].clone())]));
    }
    let absent: HashSet<(String, i64)> = angles["contradictions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["rule"] == "named_key_file_absent")
        .map(|c| (c["path"].as_str().unwrap_or("").to_string(), c["line"].as_i64().unwrap_or(0)))
        .collect();
    for lead in leads["items"].as_array().into_iter().flatten() {
        let status = lead["status"].as_str().unwrap_or("");
        let place = (lead["path"].as_str().unwrap_or("").to_string(), lead["line"].as_i64().unwrap_or(0));
        if status == "followed" || status == "followed_from_parent" || absent.contains(&place) {
            continue;
        }
        add("lead_not_followed", lead["in_test_code"] == json!(true), 0, &place.0, place.1,
            obj(vec![("rule", lead["rule"].clone()), ("path", lead["path"].clone()), ("line", lead["line"].clone()), ("target", lead["target"].clone()), ("status", lead["status"].clone()),
                ("statement", json!(format!("{} {}: {}", crate::tail::as_text(&lead["setting"]), crate::tail::as_text(&lead["target"]), status)))]));
    }
    for p in doc.pointer("/trust_stores/places").and_then(Value::as_array).into_iter().flatten() {
        let file = p.get("file").filter(|f| f.as_str().is_some_and(|s| !s.is_empty()));
        if file.is_some() && !p.get("file_read").is_some_and(|v| v != &json!(false) && !v.is_null() && v != &json!([])) {
            let status = if p.get("outside_the_tree").is_some_and(|v| v == &json!(true)) { "outside_the_tree" } else { "not_read" };
            add("lead_not_followed", p.get("in_test_code") == Some(&json!(true)), 0, p["path"].as_str().unwrap_or(""), p["line"].as_i64().unwrap_or(0),
                obj(vec![("rule", json!("trust_stores")), ("path", p["path"].clone()), ("line", p["line"].clone()), ("target", p["file"].clone()), ("status", json!(status)),
                    ("statement", json!(format!("{} {}: trust store not among the files read (trust_stores)", crate::tail::as_text(&p["setting"]), crate::tail::as_text(&p["file"]))))]));
        }
    }
    for p in doc.pointer("/tls_termination/authentication_not_read/places").and_then(Value::as_array).into_iter().flatten() {
        let path = p["path"].as_str().unwrap_or("");
        add("lead_not_followed", in_test(path), 0, path, p["line"].as_i64().unwrap_or(0),
            obj(vec![("rule", json!("authentication_not_read")), ("path", p["path"].clone()), ("line", p["line"].clone()), ("target", p["file"].clone()), ("status", json!("not_read")),
                ("statement", json!(format!("{} {}: certificate or key not among the files read (tls_termination.authentication_not_read)", crate::tail::as_text(&p["setting"]), crate::tail::as_text(&p["file"]))))]));
    }
    for c in angles["contradictions"].as_array().into_iter().flatten() {
        let mut v = vec![("rule", c["rule"].clone()), ("path", c["path"].clone()), ("line", c["line"].clone())];
        if c.get("package").is_some_and(|p| p.as_str().is_some_and(|s| !s.is_empty())) {
            v.push(("package", c["package"].clone()));
        }
        v.push(("statement", json!(format!("{}: {}", c["kind"].as_str().unwrap_or(""), c["statement"].as_str().unwrap_or("")))));
        add("contradiction", c["in_test_code"] == json!(true), 0, c["path"].as_str().unwrap_or(""), c["line"].as_i64().unwrap_or(0), obj(v));
    }
    for n in angles["not_compared"].as_array().into_iter().flatten() {
        add("angle_not_compared", false, 0, n["ecosystem"].as_str().unwrap_or(""), 0, obj(vec![("ecosystem", n["ecosystem"].clone()), ("statement", n["because"].clone())]));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let items: Vec<Value> = rows
        .into_iter()
        .enumerate()
        .map(|(i, (_, e))| {
            let mut m = Map::new();
            m.insert("rank".into(), json!(i + 1));
            for (k, v) in e {
                m.insert(k, v);
            }
            Value::Object(m)
        })
        .collect();
    json!({"meaning": t()["WHERE_MEANING"], "order": t()["WHERE_ORDER"], "kinds": t()["kind_order"], "count": items.len(), "items": items})
}

/// `adaptive.annotate`: the four sections on the finished document.
pub fn annotate(doc: &mut Value, root: &Path) {
    let carry = crate::pyre::Carry::default();
    let c = &carry;
    let (leads, ecosystems) = std::thread::scope(|scope| {
        let d: &Value = doc;
        let a = scope.spawn(move || { let t = std::time::Instant::now(); let x = c.run(|| leads(d, root)); if std::env::var_os("QRPSCAN_TIMING").is_some() { eprintln!("  leads {:.3}s", t.elapsed().as_secs_f64()); } x });
        let b = scope.spawn(move || { let t = std::time::Instant::now(); let x = c.run(|| ecosystems(d, root)); if std::env::var_os("QRPSCAN_TIMING").is_some() { eprintln!("  ecosystems {:.3}s", t.elapsed().as_secs_f64()); } x });
        (a.join().unwrap(), b.join().unwrap())
    });
    carry.join();
    let t = std::time::Instant::now();
    let angles = angles(doc, root, leads["items"].as_array().unwrap());
    if std::env::var_os("QRPSCAN_TIMING").is_some() { eprintln!("  angles {:.3}s", t.elapsed().as_secs_f64()); }
    let where_ = where_to_look(&ecosystems, &angles, &leads, doc);
    doc["ecosystems"] = ecosystems;
    doc["angles"] = angles;
    if doc["chosen_outside_files"].is_object() {
        doc["chosen_outside_files"]["leads"] = leads;
    }
    doc["where_to_look"] = where_;
}

/// `operations.closure_section`
pub fn operation_closure() -> Value {
    t()["operation_closure"].clone()
}

/// `adaptive.fixed_setting`: a lead's `setting` is this module's own vocabulary.
pub fn fixed_setting(lead: &Value) -> bool {
    let setting = lead.get("setting").map(crate::tail::as_text).unwrap_or_default();
    let setting = if lead.get("setting").is_none_or(Value::is_null) { String::new() } else { setting };
    if matches!(lead["rule"].as_str(), Some("include" | "key_file_from_environment" | "strongswan_credential" | "java_security_properties")) {
        return true;
    }
    fullmatch(&t()["rx"]["_FIXED_SPACE_SETTING"], &setting) || fullmatch(&t()["rx"]["_FIXED_SSH_SETTING"], &setting) || fullmatch(&t()["rx"]["_FIXED_CODE_LOAD"], &format!("{setting}("))
}

#[cfg(test)]
mod tests_755 {
    use super::*;

    #[test]
    fn a_lead_is_read_by_name_and_case() {
        let root = std::env::temp_dir().join(format!("qrpscan-755-{}", std::process::id()));
        std::fs::create_dir_all(root.join("CONF.D/sub")).unwrap();
        std::fs::write(root.join("CONF.D/a.conf"), b"x").unwrap();
        assert!(glob_case(&root, "CONF.D/*.conf"));
        assert!(!glob_case(&root, "conf.d/*.conf"));
        assert!(!glob_case(&root, "CONF.D/A.CONF"));
        assert!(glob_case(&root, "**/a.conf"));
        assert!(glob_case(&root, "CONF.D/sub"));
        std::fs::remove_dir_all(&root).ok();
    }
}
