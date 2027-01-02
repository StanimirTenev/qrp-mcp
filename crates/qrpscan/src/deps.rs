//! Declared dependencies: qrp-mcp 0.57.0's `assets.scan_manifest` (with `pinned_versions`) and
//! `assets.os_packages`, ported function by function.
//!
//! The tables (the library-to-family table, the manifest names, every pattern) are data
//! exported from the installed qrp-mcp by `tools/export_deps.py`; only the logic is here.
//! Each row is a JSON object with the keys in the order the Python dict has them.
//!
//! Known divergences from the Python, all on inputs not seen in the reference trees:
//! * a setup.py string literal with `\N{...}` or a lone surrogate escape (`"\ud800"`) is
//!   dropped here (Python decodes it; a Rust `String` cannot hold a surrogate, and the
//!   Unicode name table is not available);
//! * `serde_json` refuses `NaN`/`Infinity`, lone surrogate escapes and nesting deeper than 128
//!   in a JSON manifest, which Python's `json` accepts: such a file gives no rows here;
//! * where the Python raises (a truthy non-dict `object` in Package.resolved, a non-empty
//!   list as `libraries` in a .deps.json, a non-string `name` in composer.lock), the scan
//!   there dies; here that file gives no rows (or skips that entry);
//! * `\w` is the regex crate's Unicode class, which differs from Python's on a few
//!   characters (`²` is `\w` in Python, not here).

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::pyre::Regex;
use fancy_regex::Captures;
use serde_json::{Map, Value};

use crate::text::{is_py_space, py_lstrip, py_rstrip, py_strip, splitlines};

pub type Row = Map<String, Value>;

const RULES: &str = include_str!("../rules/deps.json");

// ---------------------------------------------------------------------------------------------
// Patterns

/// A Python pattern with the three ways the Python uses one: `search`/`finditer`, `match`
/// (anchored at the start) and `fullmatch`.
struct Rx {
    search: Regex,
    start: Regex,
    full: Regex,
}

/// Python's `\s` (str.isspace) also takes U+001C..U+001F, which Unicode `White_Space` does not.
fn py_whitespace(p: &str) -> String {
    let chars: Vec<char> = p.chars().collect();
    let mut out = String::with_capacity(p.len() + 16);
    let mut i = 0;
    let mut in_class = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            match (chars[i + 1], in_class) {
                ('s', false) => out.push_str(r"[\s\x1c-\x1f]"),
                ('S', false) => out.push_str(r"[^\s\x1c-\x1f]"),
                ('s', true) => out.push_str(r"\s\x1c-\x1f"),
                (n, _) => {
                    out.push(c);
                    out.push(n);
                }
            }
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
        if in_class {
            if c == ']' {
                in_class = false;
            }
        } else if c == '[' {
            in_class = true;
            if i < chars.len() && chars[i] == '^' {
                out.push('^');
                i += 1;
            }
            if i < chars.len() && chars[i] == ']' {
                out.push(']');
                i += 1;
            }
        }
    }
    out
}

fn build(pattern: &str) -> Regex {
    Regex::new(pattern)
        .unwrap_or_else(|e| panic!("deps pattern {pattern:?}: {e}"))
}

impl Rx {
    fn new(pattern: &str, flags: &str) -> Rx {
        assert!(flags.chars().all(|c| "ims".contains(c)), "flags {flags:?}");
        let body = crate::pyre::translate_body(&py_whitespace(pattern), flags);
        let prefix = if flags.is_empty() { String::new() } else { format!("(?{flags})") };
        Rx {
            search: build(&format!("{prefix}{body}")),
            start: build(&format!("{prefix}\\A(?:{body})")),
            full: build(&format!("{prefix}\\A(?:{body})\\z")),
        }
    }
    /// `re.match`
    fn at<'t>(&self, s: &'t str) -> Option<Captures<'t, str>> {
        self.start.captures(s).expect("deps pattern (match)")
    }
    fn matches(&self, s: &str) -> bool {
        self.start.is_match(s).expect("deps pattern (match)")
    }
    /// `re.fullmatch`
    fn full(&self, s: &str) -> bool {
        self.full.is_match(s).expect("deps pattern (fullmatch)")
    }
    fn fullmatch<'t>(&self, s: &'t str) -> Option<Captures<'t, str>> {
        self.full.captures(s).expect("deps pattern (fullmatch)")
    }
    /// `re.search`
    fn first<'t>(&self, s: &'t str) -> Option<Captures<'t, str>> {
        self.search.captures(s).expect("deps pattern (search)")
    }
    /// `re.finditer`
    fn all<'t>(&self, s: &'t str) -> Vec<Captures<'t, str>> {
        self.search.captures_iter(s).map(|c| c.expect("deps pattern (finditer)")).collect()
    }
    /// `re.sub(pattern, "", s)`
    fn remove(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for c in self.all(s) {
            let m = c.get(0).unwrap();
            out.push_str(&s[last..m.start()]);
            last = m.end();
        }
        out.push_str(&s[last..]);
        out
    }
}

fn group<'t>(c: &Captures<'t, str>, i: usize) -> Option<&'t str> {
    c.get(i).map(|m| m.as_str())
}

// ---------------------------------------------------------------------------------------------
// The exported tables

struct Data {
    /// ecosystem -> [(package, families)], in the Python dict's order.
    families: Vec<(String, Vec<(String, Vec<String>)>)>,
    manifest_filenames: HashMap<String, String>,
    nuget_suffixes: Vec<String>,
    suffix_ecosystems: HashMap<String, String>,
    resolved_names: HashMap<String, String>,
    nuget_filenames: HashSet<String>,
    lockfiles: HashSet<String>,
    setup_names: HashSet<String>,
    py_keywords: HashSet<String>,
    setup_keeps: HashSet<String>,
    os_ecosystem: HashMap<String, String>,
    os_crypto_packages: Vec<(Rx, Vec<String>)>,
    re: HashMap<String, Rx>,
    /// `_EXACT`: one exact version, by each tool's own rule.
    exact: HashMap<String, Rx>,
    purl_types: HashMap<String, String>,
    requirement_split: Rx,
    shell_split: Rx,
}

impl Data {
    fn rx(&self, name: &str) -> &Rx {
        self.re.get(name).unwrap_or_else(|| panic!("no exported pattern {name}"))
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().expect("array").iter().map(|s| s.as_str().expect("string").to_string()).collect()
}

fn string_map(v: &Value) -> HashMap<String, String> {
    v.as_object()
        .expect("object")
        .iter()
        .map(|(k, s)| (k.clone(), s.as_str().expect("string").to_string()))
        .collect()
}

fn rx_of(v: &Value) -> Rx {
    Rx::new(v["pattern"].as_str().expect("pattern"), v["flags"].as_str().expect("flags"))
}

fn data() -> &'static Data {
    static DATA: OnceLock<Data> = OnceLock::new();
    DATA.get_or_init(|| {
        let j: Value = serde_json::from_str(RULES).expect("deps.json");
        // setup.py is lexed by hand (py_token_at); it implements this pattern and no other.
        assert_eq!(j["regexes"]["py_token"]["pattern"], PY_TOKEN_PORTED, "_PY_TOKEN changed");
        let families = j["dependency_families"]
            .as_object()
            .expect("dependency_families")
            .iter()
            .map(|(eco, table)| {
                let rows = table
                    .as_object()
                    .expect("table")
                    .iter()
                    .map(|(pkg, f)| (pkg.clone(), strings(f)))
                    .collect();
                (eco.clone(), rows)
            })
            .collect();
        Data {
            families,
            manifest_filenames: string_map(&j["manifest_filenames"]),
            nuget_suffixes: strings(&j["nuget_suffixes"]),
            suffix_ecosystems: string_map(&j["suffix_ecosystems"]),
            resolved_names: string_map(&j["resolved_names"]),
            nuget_filenames: strings(&j["nuget_filenames"]).into_iter().collect(),
            lockfiles: strings(&j["lockfiles"]).into_iter().collect(),
            setup_names: strings(&j["setup_names"]).into_iter().collect(),
            py_keywords: strings(&j["py_keywords"]).into_iter().collect(),
            setup_keeps: strings(&j["setup_keeps"]).into_iter().collect(),
            os_ecosystem: string_map(&j["os_ecosystem"]),
            os_crypto_packages: j["os_crypto_packages"]
                .as_array()
                .expect("os_crypto_packages")
                .iter()
                .map(|e| (rx_of(e), strings(&e["families"])))
                .collect(),
            re: j["regexes"]
                .as_object()
                .expect("regexes")
                .iter()
                .map(|(k, v)| (k.clone(), rx_of(v)))
                .collect(),
            exact: j["exact"].as_object().expect("exact").iter().map(|(k, v)| (k.clone(), rx_of(v))).collect(),
            purl_types: string_map(&j["purl_types"]),
            requirement_split: rx_of(&j["inline"]["requirement_split"]),
            shell_split: rx_of(&j["inline"]["shell_split"]),
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Small Python equivalents

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `pathname.suffix(name)` (qrp-mcp 0.61.0): Python 3.12's rule on every interpreter, as
/// `claim::suffix`. This copy followed 3.14 (`foo.` -> `.`, `..gradle` -> '').
fn suffix(name: &str) -> &str {
    crate::claim::suffix(name)
}

/// `next((n for n, text in enumerate(lines, 1) if needle in text), 1)`
fn first_line(lines: &[String], needle: &str) -> usize {
    lines.iter().position(|t| t.contains(needle)).map_or(1, |i| i + 1)
}

fn parse_json(lines: &[String]) -> Option<Value> {
    crate::nesting::loads(&lines.join("\n"))
}

// ---------------------------------------------------------------------------------------------
// Which manifest a file is

fn lock_kind(name: &str, parent_name: &str) -> Option<&'static str> {
    if name == "go.sum" {
        return Some("go.sum");
    }
    if name == "modules.txt" && parent_name == "vendor" {
        return Some("modules.txt");
    }
    if name.ends_with(".deps.json") && name.len() > ".deps.json".len() {
        return Some("deps.json");
    }
    if data().rx("project_lock").matches(name) {
        return Some("packages.lock.json");
    }
    None
}

fn suffix_ecosystem(name: &str) -> Option<String> {
    if name.ends_with(".gradle.kts") || name.ends_with(".versions.toml") {
        return Some("maven".into());
    }
    data().suffix_ecosystems.get(suffix(name)).cloned()
}

pub fn ecosystem_of(name: &str, parent_name: &str) -> Option<String> {
    let d = data();
    if let Some(kind) = lock_kind(name, parent_name) {
        return Some(if kind == "go.sum" || kind == "modules.txt" { "go" } else { "nuget" }.into());
    }
    if d.nuget_filenames.contains(name) || d.nuget_suffixes.iter().any(|s| s == suffix(name)) {
        return Some("nuget".into());
    }
    d.manifest_filenames
        .get(name)
        .or_else(|| d.resolved_names.get(name))
        .cloned()
        .or_else(|| suffix_ecosystem(name))
}

/// `assets.is_manifest` (with the containing directory's name, for vendor/modules.txt).
pub fn is_manifest(name: &str, parent_name: &str) -> bool {
    let d = data();
    d.manifest_filenames.contains_key(name)
        || lock_kind(name, parent_name).is_some()
        || d.nuget_filenames.contains(name)
        || d.nuget_suffixes.iter().any(|s| s == suffix(name))
        || d.resolved_names.contains_key(name)
        || suffix_ecosystem(name).is_some()
}

// ---------------------------------------------------------------------------------------------
// Lockfiles

/// `_release`: a version is a release's number, not a URL, an alias or a branch.
fn release(value: Option<&str>) -> Option<String> {
    value.filter(|v| data().rx("release").full(v)).map(str::to_string)
}

/// `_version_below`: the version in the block opened on line `number`, up to the line that ends it.
fn version_below(lines: &[String], number: usize, version: &str, ends: impl Fn(&str) -> bool) -> Option<String> {
    for text in &lines[number..] {
        if ends(text) {
            return None;
        }
        if let Some(m) = data().rx(version).at(text) {
            return release(group(&m, 1));
        }
    }
    None
}

/// `_entries_of_json_lock`: (key, entry, listed) in the order of the file.
fn entries_of_json_lock(data: &Map<String, Value>) -> Vec<(&str, &Value, bool)> {
    let mut out = vec![];
    let nested = !data.get("packages").is_some_and(Value::is_object);
    for key in ["packages", "dependencies", "default", "develop"] {
        let Some(Value::Object(block)) = data.get(key) else { continue };
        let mut todo: Vec<(&str, &Value, bool)> = block.iter().rev().map(|(k, e)| (k.as_str(), e, true)).collect();
        while let Some((raw, entry, listed)) = todo.pop() {
            out.push((raw, entry, listed));
            if key == "dependencies" {
                if let Some(Value::Object(below)) = entry.get("dependencies") {
                    todo.extend(below.iter().rev().map(|(k, e)| (k.as_str(), e, nested)));
                }
            }
        }
    }
    out
}

/// `_packages_from_lockfile`: (package, line, version), each lockfile by its own shape.
fn packages_from_lockfile(name: &str, lines: &[String]) -> Vec<(String, usize, Option<String>)> {
    let d = data();
    let mut out = Vec::new();
    match name {
        "package-lock.json" | "Pipfile.lock" => {
            if let Some(Value::Object(data)) = parse_json(lines) {
                // The lines on which each key opens a block; its nth entry is on the nth.
                let mut opens: HashMap<String, std::collections::VecDeque<usize>> = HashMap::new();
                for (i, text) in lines.iter().enumerate() {
                    for m in d.rx("lock_json_key").all(text) {
                        opens.entry(group(&m, 1).unwrap().to_string()).or_default().push_back(i + 1);
                    }
                }
                for (raw, entry, listed) in entries_of_json_lock(&data) {
                    let line = opens.get_mut(raw).and_then(|at| at.pop_front());
                    let mut package = raw.rsplit("node_modules/").next().unwrap();
                    if package.is_empty() || !listed {
                        continue;
                    }
                    // An alias: `node_modules/jose-4` holding `"name": "jose"`.
                    if raw.contains("node_modules/") {
                        if let Some(own) = entry.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()) {
                            package = own;
                        }
                    }
                    let mut version = entry.get("version").and_then(Value::as_str);
                    if name == "Pipfile.lock" {
                        version = version.map(|v| v.strip_prefix("==").unwrap_or(v));
                    }
                    out.push((package.to_string(), line.unwrap_or_else(|| first_line(lines, raw)), release(version)));
                }
            }
            if !out.is_empty() {
                return out;
            }
            for (i, text) in lines.iter().enumerate() {
                if let Some(m) = d.rx("lock_npm_path").at(text) {
                    let version = version_below(lines, i + 1, "lock_json_version", |t| t.contains(['{', '}']));
                    out.push((group(&m, 1).unwrap().to_string(), i + 1, version));
                }
            }
        }
        "pnpm-lock.yaml" | "Gemfile.lock" => {
            let rx = d.rx(if name == "pnpm-lock.yaml" { "lock_pnpm" } else { "lock_gem" });
            for (i, text) in lines.iter().enumerate() {
                if let Some(m) = rx.at(text) {
                    out.push((group(&m, 1).unwrap().to_string(), i + 1, release(group(&m, 2))));
                }
            }
        }
        "yarn.lock" => {
            for (i, text) in lines.iter().enumerate() {
                let m = d.rx("lock_yarn").at(text).or_else(|| d.rx("lock_npm_path").at(text));
                if let Some(m) = m {
                    let version = version_below(lines, i + 1, "lock_yarn_version", |t| !t.chars().next().is_some_and(is_py_space));
                    // Berry's word for a package of the project itself.
                    out.push((group(&m, 1).unwrap().to_string(), i + 1, version.filter(|v| v != "0.0.0-use.local")));
                }
            }
        }
        "Cargo.lock" | "poetry.lock" => {
            for (i, text) in lines.iter().enumerate() {
                if let Some(m) = d.rx("lock_toml_name").at(text) {
                    let version = version_below(lines, i + 1, "lock_toml_version", |t| py_lstrip(t).starts_with('['));
                    out.push((group(&m, 1).unwrap().to_string(), i + 1, version));
                }
            }
        }
        "composer.lock" => {
            let Some(Value::Object(data)) = parse_json(lines) else { return out };
            for key in ["packages", "packages-dev"] {
                // `data.get(key) or []`: only a list gives entries that can be dicts.
                let Some(Value::Array(entries)) = data.get(key) else { continue };
                for entry in entries {
                    match entry.get("name") {
                        Some(Value::String(p)) if !p.is_empty() => {
                            out.push((p.clone(), first_line(lines, p), release(entry.get("version").and_then(Value::as_str))));
                        }
                        // A truthy non-string name raises TypeError in the Python (assets.py:289).
                        _ => continue,
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// (package, line, version) out of a .NET or Go lockfile.
fn packages_from_lock(kind: &str, lines: &[String]) -> Vec<(String, usize, Option<String>)> {
    let d = data();
    let mut out = Vec::new();
    if kind == "go.sum" {
        for (i, text) in lines.iter().enumerate() {
            if let Some(m) = d.rx("go_sum_line").at(text) {
                if m.get(3).is_none() {
                    out.push((group(&m, 1).unwrap().into(), i + 1, group(&m, 2).map(Into::into)));
                }
            }
        }
        return out;
    }
    if kind == "modules.txt" {
        for (i, text) in lines.iter().enumerate() {
            if let Some(m) = d.rx("go_vendor_module").at(text) {
                out.push((group(&m, 1).unwrap().into(), i + 1, group(&m, 2).map(Into::into)));
            }
        }
        return out;
    }
    let Some(Value::Object(data)) = parse_json(lines) else { return out };
    if kind == "deps.json" {
        // `(data.get("libraries") or {}).items()`: a truthy non-dict raises in the Python.
        let Some(Value::Object(libraries)) = data.get("libraries") else { return out };
        for (key, entry) in libraries {
            let Value::Object(entry) = entry else { continue };
            if entry.get("type").and_then(Value::as_str) != Some("package") || !key.contains('/') {
                continue;
            }
            let (package, version) = key.rsplit_once('/').unwrap();
            let version = (!version.is_empty()).then(|| version.to_string());
            out.push((package.to_string(), first_line(lines, &format!("\"{key}\"")), version));
        }
        return out;
    }
    let mut seen: HashSet<(String, Option<String>)> = HashSet::new();
    let Some(Value::Object(frameworks)) = data.get("dependencies") else { return out };
    for framework in frameworks.values() {
        let Value::Object(framework) = framework else { continue };
        for (package, entry) in framework {
            let Value::Object(entry) = entry else { continue };
            if entry.get("type").and_then(Value::as_str) == Some("Project") {
                continue;
            }
            let version = entry.get("resolved").and_then(Value::as_str).map(str::to_string);
            if !seen.insert((package.clone(), version.clone())) {
                continue;
            }
            out.push((package.clone(), first_line(lines, &format!("\"{package}\"")), version));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// go.mod

fn go_mod_directives(lines: &[String]) -> Vec<Option<String>> {
    let rx = data().rx("go_mod_directive");
    let mut out = Vec::with_capacity(lines.len());
    let mut block: Option<String> = None;
    for text in lines {
        let stripped = py_strip(text.split("//").next().unwrap());
        if let Some(b) = &block {
            if stripped == ")" {
                out.push(None);
                block = None;
            } else {
                out.push((!stripped.is_empty()).then(|| b.clone()));
            }
            continue;
        }
        let m = rx.at(text);
        match m {
            Some(m) if m.get(2).is_some() => {
                block = group(&m, 1).map(Into::into);
                out.push(None);
            }
            Some(m) => out.push(group(&m, 1).map(Into::into)),
            None => out.push(None),
        }
    }
    out
}

fn go_mod_replacements(lines: &[String]) -> HashMap<String, (Option<String>, String)> {
    let rx = data().rx("go_replace");
    let mut out = HashMap::new();
    for (text, directive) in lines.iter().zip(go_mod_directives(lines)) {
        if directive.as_deref() == Some("replace") {
            if let Some(m) = rx.at(text.split("//").next().unwrap()) {
                out.insert(
                    group(&m, 1).unwrap().to_string(),
                    (group(&m, 2).map(Into::into), group(&m, 3).unwrap().to_string()),
                );
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Manifests other than the Python ones

const JSON_SECTIONS: [&str; 6] = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "require", "require-dev"];

/// `_resolved_pins`: (package, line, version, `host/owner/repository`) out of SwiftPM's Package.resolved.
fn resolved_pins(lines: &[String]) -> Vec<(String, usize, Option<String>, Option<String>)> {
    let mut out = vec![];
    let Some(file) = parse_json(lines) else { return out };
    let empty = Value::Array(vec![]);
    let pins: &Value = match &file {
        Value::Object(o) => {
            let direct = o.get("pins").filter(|v| truthy(v));
            match direct {
                Some(p) => p,
                None => match o.get("object").filter(|v| truthy(v)) {
                    None => &empty,
                    Some(Value::Object(obj)) => obj.get("pins").filter(|v| truthy(v)).unwrap_or(&empty),
                    // `.get` on a truthy non-dict raises AttributeError (assets.py:445).
                    Some(_) => return out,
                },
            }
        }
        _ => &empty,
    };
    let Value::Array(pins) = pins else { return out };
    for pin in pins {
        let Value::Object(pin) = pin else { continue };
        let either = |a: &str, b: &str| pin.get(a).filter(|v| truthy(v)).or_else(|| pin.get(b)).and_then(Value::as_str);
        if let Some(package) = either("identity", "package") {
            let location = either("location", "repositoryURL");
            out.push((
                package.to_lowercase(),
                first_line(lines, &format!("\"{package}\"")),
                release(pin.get("state").and_then(|s| s.get("version")).and_then(Value::as_str)),
                location.and_then(|l| data().rx("repository").fullmatch(l)).map(|m| format!("{}/{}", group(&m, 1).unwrap(), group(&m, 2).unwrap())),
            ));
        }
    }
    out
}

fn names_from_manifest(ecosystem: &str, name: &str, lines: &[String]) -> Vec<(String, usize)> {
    let d = data();
    let mut out = Vec::new();
    if d.lockfiles.contains(name) {
        return packages_from_lockfile(name, lines).into_iter().map(|(p, n, _)| (p, n)).collect();
    }
    if ecosystem == "npm" || (ecosystem == "composer" && name == "composer.json") {
        let Some(Value::Object(data)) = parse_json(lines) else { return vec![] };
        for section in JSON_SECTIONS {
            if let Some(Value::Object(block)) = data.get(section) {
                for package in block.keys() {
                    out.push((package.clone(), first_line(lines, &format!("\"{package}\""))));
                }
            }
        }
        return out;
    }
    if ecosystem == "nuget" {
        for (i, text) in lines.iter().enumerate() {
            for m in d.rx("nuget_package").all(text) {
                out.push((group(&m, 1).unwrap().to_string(), i + 1));
            }
        }
        return out;
    }
    if ecosystem == "swiftpm" {
        return resolved_pins(lines).into_iter().map(|(p, n, _, _)| (p, n)).collect();
    }
    let (mut inside_cargo_deps, mut excluded) = (false, false);
    let go_directives = (ecosystem == "go" && name == "go.mod").then(|| go_mod_directives(lines));
    for (i, text) in lines.iter().enumerate() {
        let number = i + 1;
        let stripped = py_strip(text);
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let mut push = |rx: &Rx| {
            if let Some(m) = rx.at(text) {
                out.push((group(&m, 1).unwrap().to_string(), number));
            }
        };
        match ecosystem {
            "go" => {
                if let Some(g) = &go_directives {
                    if g[i].as_deref() != Some("require") {
                        continue;
                    }
                }
                push(d.rx("go_require"));
            }
            "pypi" if name == "requirements.txt" => {
                if stripped.starts_with('-') {
                    continue;
                }
                push(d.rx("py_requirement"));
            }
            "cargo" => {
                if stripped.starts_with('[') {
                    inside_cargo_deps = stripped.contains("dependencies");
                    continue;
                }
                if inside_cargo_deps {
                    push(d.rx("cargo_dep"));
                }
            }
            "maven" => {
                let rx = d.rx(if name == "pom.xml" { "maven_artifact" } else { "gradle_dep" });
                excluded |= text.contains("<exclusion>"); // an artifact left out of the build
                if !excluded {
                    for m in rx.all(text) {
                        out.push((group(&m, 1).unwrap().to_string(), number));
                    }
                }
                excluded &= !text.contains("</exclusion>");
                if name != "pom.xml" {
                    out.extend(gradle_without_colon_version(text).into_iter().map(|(package, _, _)| (package, number)));
                }
            }
            "cocoapods" => push(d.rx("podspec_dep")),
            "rubygems" => push(d.rx(if name.ends_with(".gemspec") { "gemspec_dep" } else { "gem" })),
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// pyproject.toml, Pipfile

pub type Request = (String, usize, Option<String>);

fn requested(spec: &str) -> Option<String> {
    let spec = py_strip(spec);
    (spec != "" && spec != "*").then(|| spec.to_string())
}

/// `_PEP508.match(s)` as (name, the rest up to a marker).
fn pep508(s: &str) -> Option<(String, String, usize)> {
    data().rx("pep508").at(s).map(|m| {
        let name = m.get(1).unwrap();
        (name.as_str().to_string(), group(&m, 2).unwrap_or("").to_string(), name.end())
    })
}

fn without_comment(text: &str) -> &str {
    let spans: Vec<(usize, usize)> = data()
        .rx("toml_string")
        .all(text)
        .iter()
        .map(|c| {
            let m = c.get(0).unwrap();
            (m.start(), m.end())
        })
        .collect();
    for (i, c) in text.char_indices() {
        if c == '#' && !spans.iter().any(|&(s, e)| s <= i && i < e) {
            return &text[..i];
        }
    }
    text
}

fn toml_string_value<'t>(c: &Captures<'t, str>) -> &'t str {
    // `match.group(1) or match.group(2) or ""`
    group(c, 1).filter(|s| !s.is_empty()).or_else(|| group(c, 2).filter(|s| !s.is_empty())).unwrap_or("")
}

fn pep_requests(name: &str, lines: &[String]) -> Vec<Request> {
    let d = data();
    let mut out = Vec::new();
    let mut table = String::new();
    let mut in_array = false;
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        let stripped = py_strip(line);
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let mut text: &str = line;
        if !in_array {
            if let Some(h) = d.rx("toml_table").at(text) {
                table = py_strip(group(&h, 1).unwrap()).to_string();
                continue;
            }
        }
        if !in_array && name == "pyproject.toml" {
            if let Some(key) = d.rx("toml_array_key").at(text) {
                let k = group(&key, 1).unwrap();
                if (table == "project" && k == "dependencies")
                    || table == "project.optional-dependencies"
                    || table == "dependency-groups"
                {
                    in_array = true;
                    text = &text[key.get(0).unwrap().end()..];
                }
            }
        }
        if in_array {
            let code = without_comment(text);
            for m in d.rx("toml_string").all(code) {
                if let Some((pkg, rest, _)) = pep508(toml_string_value(&m)) {
                    out.push((pkg, number, requested(&rest)));
                }
            }
            if d.rx("toml_string").remove(code).contains(']') {
                in_array = false;
            }
            continue;
        }
        if d.rx("key_value_tables").matches(&table) {
            let Some(pair) = d.rx("toml_key_value").at(text) else { continue };
            let key = group(&pair, 1).unwrap();
            if matches!(key, "python" | "python_version" | "python_full_version") {
                continue;
            }
            let value = group(&pair, 2).unwrap();
            if value.starts_with('{') {
                let version = d.rx("inline_version").first(value);
                out.push((key.to_string(), number, version.and_then(|v| requested(group(&v, 1).unwrap()))));
            } else {
                let string = d.rx("toml_string").at(value);
                out.push((key.to_string(), number, string.and_then(|s| requested(toml_string_value(&s)))));
            }
        }
    }
    out
}

fn requirement_request(text: &str) -> Option<String> {
    let head = match data().requirement_split.first(text) {
        Some(m) => &text[..m.get(0).unwrap().start()],
        None => text,
    };
    // `cryptography==44.0.0 \` and its hashes on the next lines.
    let head = py_rstrip(head);
    pep508(head.strip_suffix('\\').unwrap_or(head)).and_then(|(_, rest, _)| requested(&rest))
}

// ---------------------------------------------------------------------------------------------
// setup.cfg, setup.py

fn setuptools_requests(name: &str, lines: &[String]) -> Vec<Request> {
    if name != "setup.cfg" {
        return setup_py_requests(lines);
    }
    let d = data();
    let mut out = Vec::new();
    let mut section = String::new();
    let mut key: Option<String> = None;
    for (i, text) in lines.iter().enumerate() {
        let number = i + 1;
        let lstripped = py_lstrip(text);
        if lstripped.is_empty() || lstripped.starts_with('#') || lstripped.starts_with(';') {
            continue;
        }
        if let Some(h) = d.rx("cfg_section").at(text) {
            section = py_strip(group(&h, 1).unwrap()).to_string();
            key = None;
            continue;
        }
        let mut value: &str = text;
        if !text.chars().next().is_some_and(is_py_space) {
            match d.rx("cfg_key").at(text) {
                Some(pair) => {
                    key = Some(group(&pair, 1).unwrap().to_string());
                    value = group(&pair, 2).unwrap_or("");
                }
                None => {
                    key = None;
                    value = "";
                }
            }
        }
        let v = py_strip(value);
        if !v.is_empty()
            && (section == "options.extras_require"
                || (section == "options" && key.as_deref() == Some("install_requires")))
        {
            if let Some((pkg, rest, _)) = pep508(v) {
                out.push((pkg, number, requested(&rest)));
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
struct Part {
    prefix: String,
    token: String,
    line: usize,
}

struct Frame {
    opener: String,
    kept: Vec<Vec<Part>>,
    element: Vec<Vec<Part>>,
    spoilt: bool,
    keyed: bool,
    tuple: bool,
    call: bool,
    cond: bool,
}

impl Frame {
    fn new(opener: &str, call: bool) -> Frame {
        Frame {
            opener: opener.to_string(),
            kept: vec![],
            element: vec![],
            spoilt: false,
            keyed: false,
            tuple: false,
            call,
            cond: false,
        }
    }
    fn end_element(&mut self, run: &mut Vec<Part>) {
        if !run.is_empty() {
            self.element.push(std::mem::take(run));
        }
        if !self.spoilt && (self.opener != "{" || self.keyed) {
            let element = std::mem::take(&mut self.element);
            self.kept.extend(element);
        }
        self.element.clear();
        self.spoilt = false;
        self.keyed = false;
        self.cond = false;
    }
}

/// The pattern `py_tokens` implements. `_PY_TOKEN` is not run through fancy-regex: its
/// backtracking stack is capped at 1 000 000 entries, and a long string literal overflows it
/// (a 3 MB triple-quoted string Python reads in a second). The test
/// `lexer_agrees_with_exported_pattern` holds the two to the same tokens.
const PY_TOKEN_PORTED: &str = concat!(
    r#"[ \t\f]*(?:(?P<c>#[^\r\n]*)"#,
    r#"|(?P<s>(?P<p>[rRbBuUfF]{1,2})?(?:'''(?:[^'\\]|\\[\s\S]|\\\Z|'(?!''))*(?:'''|\Z)"#,
    r#"|"""(?:[^"\\]|\\[\s\S]|\\\Z|"(?!""))*(?:"""|\Z)"#,
    r#"|'(?:[^'\\\r\n]|\\[\s\S]|\\\Z)*(?:'|(?=[\r\n])|\Z)"#,
    r#"|"(?:[^"\\\r\n]|\\[\s\S]|\\\Z)*(?:"|(?=[\r\n])|\Z)))"#,
    r#"|(?P<n>\w+)|(?P<l>\r?\n|\r)|\\\r?\n"#,
    r#"|(?P<o>\*\*=?|//=?|>>=?|<<=?|:=|->|[-+*/%@&|^<>!=]=|[^\s\w])|\s|\Z)"#,
);

/// One `_PY_TOKEN` match: byte spans of the whole match, of the named group `kind` ("" for a
/// match with no named group) and of the string prefix `p`.
struct Tok {
    start: usize,
    end: usize,
    kind: &'static str,
    word: (usize, usize),
    prefix: (usize, usize),
}

/// Python's `\w` on str: `isalnum()` or `_`.
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn char_len(t: &str, at: usize) -> usize {
    t[at..].chars().next().map_or(1, char::len_utf8)
}

/// `_PY_TOKEN.match(text, pos)`; every position matches (a char is `\s`, `\w` or `[^\s\w]`).
fn py_token_at(t: &str, pos: usize) -> Tok {
    let b = t.as_bytes();
    let n = b.len();
    let mut i = pos;
    while i < n && matches!(b[i], b' ' | b'\t' | b'\x0c') {
        i += 1;
    }
    let tok = |end: usize, kind: &'static str, word: (usize, usize), prefix: (usize, usize)| Tok {
        start: pos,
        end,
        kind,
        word,
        prefix,
    };
    if i == n {
        return tok(i, "", (i, i), (i, i));
    }
    let c = t[i..].chars().next().unwrap();
    if c == '#' {
        let mut j = i;
        while j < n && b[j] != b'\r' && b[j] != b'\n' {
            j += 1;
        }
        return tok(j, "c", (i, j), (i, i));
    }
    let letter = |k: usize| k < n && b"rRbBuUfF".contains(&b[k]);
    let quote = |k: usize| k < n && (b[k] == b'\'' || b[k] == b'"');
    let k = if letter(i) && letter(i + 1) && quote(i + 2) {
        Some(2)
    } else if letter(i) && quote(i + 1) {
        Some(1)
    } else if quote(i) {
        Some(0)
    } else {
        None
    };
    if let Some(k) = k {
        let qs = i + k;
        let q = b[qs];
        let mut j;
        if qs + 2 < n && b[qs + 1] == q && b[qs + 2] == q {
            // `'''(?:[^'\\]|\\[\s\S]|\\\Z|'(?!''))*(?:'''|\Z)`
            j = qs + 3;
            while j < n {
                if b[j] == b'\\' {
                    j += 1;
                    if j < n {
                        j += char_len(t, j);
                    }
                } else if b[j] == q {
                    if j + 2 < n && b[j + 1] == q && b[j + 2] == q {
                        j += 3;
                        break;
                    }
                    j += 1;
                } else {
                    j += char_len(t, j);
                }
            }
        } else {
            // `'(?:[^'\\\r\n]|\\[\s\S]|\\\Z)*(?:'|(?=[\r\n])|\Z)`
            j = qs + 1;
            while j < n {
                if b[j] == b'\\' {
                    j += 1;
                    if j < n {
                        j += char_len(t, j);
                    }
                } else if b[j] == q {
                    j += 1;
                    break;
                } else if b[j] == b'\r' || b[j] == b'\n' {
                    break;
                } else {
                    j += char_len(t, j);
                }
            }
        }
        return tok(j, "s", (i, j), (i, qs));
    }
    if is_word(c) {
        let mut j = i;
        while let Some(d) = t[j..].chars().next().filter(|d| is_word(*d)) {
            j += d.len_utf8();
        }
        return tok(j, "n", (i, j), (i, i));
    }
    if c == '\r' || c == '\n' {
        let j = if c == '\r' && i + 1 < n && b[i + 1] == b'\n' { i + 2 } else { i + 1 };
        return tok(j, "l", (i, j), (i, i));
    }
    let rest = &t[i..];
    if rest.starts_with("\\\n") {
        return tok(i + 2, "", (i, i), (i, i));
    }
    if rest.starts_with("\\\r\n") {
        return tok(i + 3, "", (i, i), (i, i));
    }
    for two in ["**", "//", ">>", "<<"] {
        if rest.starts_with(two) {
            let j = i + 2 + usize::from(rest[2..].starts_with('='));
            return tok(j, "o", (i, j), (i, i));
        }
    }
    if rest.starts_with(":=") || rest.starts_with("->") {
        return tok(i + 2, "o", (i, i + 2), (i, i));
    }
    if "-+*/%@&|^<>!=".contains(c) && rest[1..].starts_with('=') {
        return tok(i + 2, "o", (i, i + 2), (i, i));
    }
    let j = i + c.len_utf8();
    if !is_py_space(c) && !is_word(c) {
        return tok(j, "o", (i, j), (i, i));
    }
    tok(j, "", (i, i), (i, i))
}

/// `_PY_TOKEN.finditer(text)` (the empty match at the end has no named group and is left out).
fn py_tokens(t: &str) -> impl Iterator<Item = Tok> + '_ {
    let mut pos = 0;
    std::iter::from_fn(move || {
        if pos >= t.len() {
            return None;
        }
        let tok = py_token_at(t, pos);
        pos = tok.end;
        Some(tok)
    })
}

/// assets._setup_py_requests: setup.py read by the token lexer and an explicit stack.
fn setup_py_requests(lines: &[String]) -> Vec<Request> {
    let d = data();
    let joined = lines.join("\n");
    let text = joined.trim_start_matches('\u{feff}');
    if !text.contains("install_requires") && !text.contains("extras_require") {
        return vec![];
    }
    let kw = |w: &str| d.py_keywords.contains(w);
    let operand_ended = |previous: &str| {
        matches!(previous, ")" | "]" | "}" | "'")
            || (previous.chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') && !kw(previous))
    };
    let is_open = |w: &str| matches!(w, "(" | "[" | "{");
    let is_close = |w: &str| matches!(w, ")" | "]" | "}");

    let mut found: Vec<Request> = Vec::new();
    let mut value: Option<Vec<Frame>> = None;
    let mut run: Vec<Part> = Vec::new();
    let (mut line, mut depth, mut excess) = (1usize, 0usize, 0usize);
    let mut previous = String::new();
    let mut before = String::new();
    let mut tail = 0usize;

    for tok in py_tokens(text) {
        let kind = tok.kind;
        let at = line;
        line += text[tok.start..tok.end].matches('\n').count();
        if kind.is_empty() || kind == "c" {
            continue;
        }
        let word = &text[tok.word.0..tok.word.1];
        let ends_value = value.as_ref().is_some_and(|v| v.len() == 1)
            && ((kind == "l" && depth == 0)
                || (((kind == "n" && !kw(word)) || (kind == "s" && previous != "'"))
                    && operand_ended(&previous)));
        if ends_value {
            // The statement ended, or two operands meet with no operator between them.
            let mut v = value.take().unwrap();
            v[0].end_element(&mut run);
            found.extend(setup_rows(&v[0].kept));
        }
        if kind == "l" {
            if depth == 0 {
                previous.clear();
                before.clear();
                tail = 0;
            }
            continue;
        }
        let Some(v) = value.as_mut() else {
            if kind == "o" && is_open(word) {
                depth += 1;
            } else if kind == "o" && is_close(word) {
                depth = depth.saturating_sub(1);
            } else if kind == "o" && word == "=" && d.setup_names.contains(&previous) && before != "." {
                value = Some(vec![Frame::new("=", false)]);
                tail = 0;
            }
            before = std::mem::replace(&mut previous, if kind != "s" { word.to_string() } else { "'".into() });
            continue;
        };
        let mut next_tail = 0usize;
        let top = v.len() - 1;
        if kind == "s" {
            if !v[top].cond {
                let prefix = &text[tok.prefix.0..tok.prefix.1];
                run.push(Part { prefix: prefix.to_string(), token: word[prefix.len()..].to_string(), line: at });
            }
            before = std::mem::replace(&mut previous, "'".into());
            continue;
        }
        if !run.is_empty() {
            v[top].element.push(std::mem::take(&mut run));
            tail = 1;
        }
        let o = kind == "o";
        if o && is_open(word) {
            depth += 1;
            if tail > 0 && matches!(previous.as_str(), ")" | "]" | "}" | "'") {
                // A subscript of a literal computes it: its strings are dropped.
                let n = v[top].element.len();
                v[top].element.truncate(n.saturating_sub(tail));
            }
            if v.len() < 200 {
                let call = operand_ended(&previous) || v[top].cond;
                v.push(Frame::new(word, call));
            } else {
                excess += 1;
            }
        } else if o && is_close(word) && excess > 0 {
            depth = depth.saturating_sub(1);
            excess -= 1;
        } else if (o && is_close(word)) || (o && matches!(word, "," | ";") && v.len() == 1) {
            if is_close(word) {
                depth = depth.saturating_sub(1);
            }
            v[top].end_element(&mut run);
            if v.len() == 1 {
                found.extend(setup_rows(&v[0].kept));
                value = None;
            } else {
                let frame = v.pop().unwrap();
                if !frame.call && !frame.tuple {
                    next_tail = frame.kept.len();
                    v.last_mut().unwrap().element.extend(frame.kept);
                }
            }
        } else if o && word == "," {
            v[top].end_element(&mut run);
            v[top].tuple = v[top].opener == "(";
        } else if o && word == ":" && v[top].opener == "{" && !v[top].keyed {
            // Only the key's `:`; a later one (`lambda:`) keeps the element spoilt.
            v[top].element.clear();
            v[top].spoilt = false;
            v[top].keyed = true;
        } else if kind == "n" && word == "if" && !v[top].cond {
            v[top].cond = true;
        } else if kind == "n" && word == "else" && v[top].cond {
            v[top].cond = false;
        } else if v[top].cond {
        } else if (kind == "n" && kw(word)) || (o && !d.setup_keeps.contains(word)) {
            v[top].spoilt = true;
        }
        before = std::mem::replace(&mut previous, word.to_string());
        tail = next_tail;
    }
    if let Some(mut v) = value {
        v[0].end_element(&mut run);
        found.extend(setup_rows(&v[0].kept));
    }
    found
}

/// `ast.literal_eval(prefix + token)` for a str literal with a backslash and no b/f/r prefix.
/// None where Python raises, and where the result cannot be a Rust `String` (see the top).
fn py_unescape(prefix: &str, token: &str, quote: &str) -> Option<String> {
    if !matches!(prefix, "" | "u" | "U") || token.contains('\0') {
        return None;
    }
    let body: Vec<char> = token[quote.len()..token.len() - quote.len()].chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    let hex = |s: &[char]| -> Option<u32> {
        s.iter().try_fold(0u32, |acc, c| c.to_digit(16).map(|d| acc * 16 + d))
    };
    while i < body.len() {
        let c = body[i];
        if c != '\\' {
            out.push(c);
            i += 1;
            continue;
        }
        // A backslash at the end escapes the closing quote: the literal is unterminated.
        let n = *body.get(i + 1)?;
        i += 2;
        match n {
            '\n' => {}
            '\\' | '\'' | '"' => out.push(n),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            '0'..='7' => {
                let mut v = n.to_digit(8).unwrap();
                let mut k = 0;
                while k < 2 && i < body.len() && body[i].is_digit(8) {
                    v = v * 8 + body[i].to_digit(8).unwrap();
                    i += 1;
                    k += 1;
                }
                out.push(char::from_u32(v)?);
            }
            'x' | 'u' | 'U' => {
                let len = match n {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let digits = body.get(i..i + len)?;
                let v = hex(digits)?;
                i += len;
                // char::from_u32 refuses a surrogate (Python keeps it) and > 0x10FFFF (Python raises).
                out.push(char::from_u32(v)?);
            }
            // `\N{name}` needs the Unicode name table.
            'N' => return None,
            _ => {
                out.push('\\');
                out.push(n);
            }
        }
    }
    Some(out)
}

/// assets._setup_rows: a value's string literals, adjacent literals joined as Python joins them.
fn setup_rows(strings: &[Vec<Part>]) -> Vec<Request> {
    let mut out = Vec::new();
    'parts: for parts in strings {
        let mut written = String::new();
        let mut formatted = false;
        for p in parts {
            let token = p.token.as_str();
            let quote = if token.starts_with("\"\"\"") || token.starts_with("'''") {
                &token[..3]
            } else {
                &token[..1]
            };
            let lower = p.prefix.to_lowercase();
            if lower.contains('b') || token.chars().count() < 2 * quote.len() || !token.ends_with(quote) {
                continue 'parts;
            }
            if lower.contains('f') || lower.contains('r') || !token.contains('\\') {
                written.push_str(&token[quote.len()..token.len() - quote.len()]);
                formatted = formatted || lower.contains('f');
                continue;
            }
            match py_unescape(&p.prefix, token, quote) {
                Some(s) => written.push_str(&s),
                None => continue 'parts,
            }
        }
        let own = parts.len() == 1 && parts[0].token.matches('\n').count() == written.matches('\n').count();
        for (offset, line) in splitlines(&written).iter().enumerate() {
            let text = py_strip(line.split(" #").next().unwrap());
            if text.is_empty() || text.starts_with('#') {
                continue;
            }
            let number = parts[0].line + if own { offset } else { 0 };
            let braced = formatted && text.contains('{');
            let head = if braced { text.split('{').next().unwrap() } else { text };
            let requirement = pep508(head);
            if braced {
                // `f"acme>={version}"`: the name is literal when the literal goes on past it.
                if let Some((pkg, _, end)) = requirement {
                    if end < head.len() {
                        let rest = pep508(text).map(|r| r.1).unwrap_or_default();
                        out.push((pkg, number, requested(&rest)));
                    }
                }
            } else if let Some((pkg, rest, _)) = requirement {
                out.push((pkg, number, requested(&rest)));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Pins

/// assets.pinned_versions: (ecosystem, package, version, line) for each package pinned to one
/// version, in requirements.txt and go.mod.
pub fn pinned_versions(name: &str, lines: &[String]) -> Vec<(String, String, String, usize)> {
    let d = data();
    let (ecosystem, rx) = match name {
        "requirements.txt" => ("pypi", d.rx("py_pin")),
        "go.mod" => ("go", d.rx("go_pin")),
        _ => return vec![],
    };
    let go_directives = (name == "go.mod").then(|| go_mod_directives(lines));
    let mut out = Vec::new();
    for (i, text) in lines.iter().enumerate() {
        let s = py_strip(text);
        if s.starts_with('#') || s.starts_with("//") || s.starts_with('-') {
            continue;
        }
        if let Some(g) = &go_directives {
            if g[i].as_deref() != Some("require") {
                continue;
            }
        }
        if let Some(m) = rx.at(text) {
            out.push((ecosystem.into(), group(&m, 1).unwrap().into(), group(&m, 2).unwrap().into(), i + 1));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// scan_manifest

/// The (package, line, request, the version a lockfile states) list scan_manifest filters, and the
/// coordinates of what the name alone does not place (maven, swiftpm).
type Named = (String, usize, Option<String>, Option<String>);
type Coordinates = HashMap<(String, usize), String>;

fn named(name: &str, parent_name: &str, lines: &[String]) -> (Vec<Named>, Coordinates) {
    let Some(ecosystem) = ecosystem_of(name, parent_name) else { return (vec![], HashMap::new()) };
    let coordinates = if ecosystem == "maven" { maven_coordinates(name, lines) } else { HashMap::new() };
    let locked = |found: Vec<(String, usize, Option<String>)>| found.into_iter().map(|(p, n, v)| (p, n, None, v)).collect();
    if let Some(kind) = lock_kind(name, parent_name) {
        return (locked(packages_from_lock(kind, lines)), coordinates);
    }
    if data().lockfiles.contains(name) {
        return (locked(packages_from_lockfile(name, lines)), coordinates);
    }
    if ecosystem == "swiftpm" {
        let pins = resolved_pins(lines);
        let coordinates = pins.iter().filter_map(|(p, n, _, w)| Some(((p.clone(), *n), w.clone()?))).collect();
        return (pins.into_iter().map(|(p, n, v, _)| (p, n, None, v)).collect(), coordinates);
    }
    let requests: Vec<Request> = if name == "pyproject.toml" || name == "Pipfile" {
        pep_requests(name, lines)
    } else if name == "setup.cfg" || name == "setup.py" {
        setuptools_requests(name, lines)
    } else if name == "requirements.txt" {
        names_from_manifest(&ecosystem, name, lines)
            .into_iter()
            .map(|(p, n)| {
                let r = requirement_request(&lines[n - 1]);
                (p, n, r)
            })
            .collect()
    } else if name == "package.json" || name == "composer.json" {
        json_requests(&ecosystem, lines)
    } else {
        let asked = manifest_requests(name, lines);
        names_from_manifest(&ecosystem, name, lines).into_iter().map(|(p, n)| {
            let r = asked.get(&(p.clone(), n)).cloned();
            (p, n, r)
        }).collect()
    };
    (requests.into_iter().map(|(p, n, r)| (p, n, r, None)).collect(), coordinates)
}

/// The (package, line, request) part of `named`, exposed for the conformance check.
#[doc(hidden)]
pub fn named_requests(name: &str, parent_name: &str, lines: &[String]) -> Vec<Request> {
    named(name, parent_name, lines).0.into_iter().map(|(p, n, r, _)| (p, n, r)).collect()
}

/// assets.scan_manifest: dependencies that carry classical cryptography, as declared assets.
/// `name` is the file's name, `parent_name` the name of the directory it is in.
pub fn scan_manifest(name: &str, parent_name: &str, rel_path: &str, lines: &[String]) -> Vec<Row> {
    let d = data();
    let Some(ecosystem) = ecosystem_of(name, parent_name) else { return vec![] };
    let empty = Vec::new();
    let table = d.families.iter().find(|(e, _)| *e == ecosystem).map_or(&empty, |(_, t)| t);
    let (named, coordinates) = named(name, parent_name, lines);
    let mut pinned: HashMap<(String, usize), String> = HashMap::new();
    for (_, package, version, number) in pinned_versions(name, lines) {
        pinned.insert((package.to_lowercase(), number), version);
    }
    let replacements = if name == "go.mod" { go_mod_replacements(lines) } else { HashMap::new() };
    let mut findings = Vec::new();
    for (package, number, requested, locked) in named {
        let mut families = table.iter().find(|(k, _)| *k == package).map(|(_, f)| f);
        if families.is_none() && (ecosystem == "pypi" || ecosystem == "nuget") {
            let lower = package.to_lowercase();
            families = table
                .iter()
                .find(|(k, _)| *k == lower)
                .or_else(|| table.iter().find(|(k, _)| k.to_lowercase() == lower))
                .map(|(_, f)| f);
        }
        let Some(families) = families.filter(|f| !f.is_empty()) else { continue };
        let mut item = Row::new();
        item.insert("path".into(), rel_path.into());
        item.insert("line".into(), number.into());
        item.insert("package".into(), package.clone().into());
        item.insert("ecosystem".into(), ecosystem.clone().into());
        item.insert("families".into(), families.clone().into());
        item.insert("basis".into(), "declared_dependency".into());
        item.insert(
            "description".into(),
            format!(
                "{package} is declared in {name}; it implements {}. Declared, not observed: \
                 nothing here says a line of code calls it.",
                families.join(", ")
            )
            .into(),
        );
        if let Some(r) = &requested {
            item.insert("requested".into(), r.clone().into());
        }
        // Poetry: "`1.2.3` is an example of an exact version specification". In a PEP 508 string a
        // version never stands without an operator.
        let exact = requested
            .as_deref()
            .and_then(|r| d.rx("exact_request").at(r).or_else(|| if name == "pyproject.toml" { d.rx("bare_version").at(r) } else { None }))
            .and_then(|m| group(&m, 1).map(str::to_string));
        let version = pinned.get(&(package.to_lowercase(), number)).cloned().or(locked).or(exact);
        if let Some(v) = &version {
            item.insert("version".into(), v.clone().into());
        }
        if let Some((replaced, target)) = replacements.get(&package) {
            let current = item.get("version").and_then(Value::as_str);
            if replaced.is_none() || replaced.as_deref() == current {
                item.insert("replaced_by".into(), target.clone().into());
            }
        }
        // The part of the package's name its own field does not hold, for the package URL.
        if let Some(c) = coordinates.get(&(package.clone(), number)) {
            item.insert("coordinate".into(), c.clone().into());
        }
        findings.push(item);
    }
    findings
}

/// `_percent_encoded`: letters, digits, `_.-~` and `safe` stay.
fn quote(text: &str, safe: char) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) || b as char == safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `assets.purl`: the package URL of a dependency row that has a version, and no replacement.
pub fn purl(row: &Value) -> Option<String> {
    let (ecosystem, package) = (row["ecosystem"].as_str()?, row["package"].as_str()?);
    let version = row.get("version").and_then(Value::as_str).filter(|v| !v.is_empty())?;
    if row.get("replaced_by").is_some_and(truthy) {
        return None;
    }
    let kind = data().purl_types.get(ecosystem)?;
    let path = match ecosystem {
        "maven" | "swiftpm" => row.get("coordinate")?.as_str()?.to_string(),
        "pypi" => {
            let mut out = String::new();
            for c in package.chars() {
                match c {
                    '-' | '_' | '.' if out.ends_with('-') => {}
                    '-' | '_' | '.' => out.push('-'),
                    c => out.push(c),
                }
            }
            out.to_lowercase()
        }
        "go" | "composer" => package.to_lowercase(),
        _ => package.to_string(),
    };
    if path.is_empty() {
        return None;
    }
    Some(format!("pkg:{kind}/{}@{}", quote(&path, '/'), quote(version, ':')))
}

/// `_maven_coordinates`: (artifact, line) -> `group/artifact`, where the same block states the group.
fn maven_coordinates(name: &str, lines: &[String]) -> Coordinates {
    let d = data();
    let mut out = HashMap::new();
    if name != "pom.xml" {
        for (i, text) in lines.iter().enumerate() {
            for m in d.rx("gradle_group").all(text) {
                let at = if m.get(1).is_some() { 1 } else { 3 };
                let artifact = group(&m, at + 1).unwrap();
                out.insert((artifact.to_string(), i + 1), format!("{}/{artifact}", group(&m, at).unwrap()));
            }
        }
        return out;
    }
    for (i, text) in lines.iter().enumerate() {
        for m in d.rx("maven_artifact").all(text) {
            let whole = m.get(0).unwrap();
            let mut above = lines[i.saturating_sub(6)..i].join("\n");
            if i > 0 {
                above.push('\n');
            }
            above.push_str(&text[..whole.start()]);
            let mut below = text[whole.end()..].to_string();
            for next in &lines[i + 1..(i + 7).min(lines.len())] {
                below.push('\n');
                below.push_str(next);
            }
            let from = d.rx("pom_block").all(&above).last().map_or(0, |c| c.get(0).unwrap().end());
            let to = d.rx("pom_block").first(&below).map_or(below.len(), |c| c.get(0).unwrap().start());
            let found = d.rx("pom_group").first(&above[from..]).or_else(|| d.rx("pom_group").first(&below[..to]));
            if let Some(g) = found {
                let artifact = group(&m, 1).unwrap();
                out.insert((artifact.to_string(), i + 1), format!("{}/{artifact}", group(&g, 1).unwrap()));
            }
        }
    }
    out
}

/// `states_installed`: a file that lists the versions installed.
pub fn states_installed(rel_path: &str) -> bool {
    let mut parts = rel_path.rsplit('/');
    let (name, parent) = (parts.next().unwrap(), parts.next().unwrap_or(""));
    name != "go.sum"
        && (data().lockfiles.contains(name)
            || lock_kind(name, parent).is_some()
            || name.ends_with("gradle.lockfile")
            || data().resolved_names.contains_key(name))
}

// ---------------------------------------------------------------------------------------------
// os_packages

/// assets.os_packages: crypto libraries a Dockerfile's `RUN` installs, as declared dependencies.
pub fn os_packages(rel_path: &str, lines: &[String]) -> Vec<Row> {
    let d = data();
    let install = d.rx("os_install");
    let mut out = Vec::new();
    // A list continued with `\` on the next lines: the tool whose list is still open.
    let mut carry: Option<String> = None;
    for (i, text) in lines.iter().enumerate() {
        let number = i + 1;
        if py_lstrip(text).starts_with('#') {
            continue;
        }
        let mut spans: Vec<(String, String, bool)> = Vec::new();
        if let Some(tool) = &carry {
            match d.shell_split.first(text) {
                Some(m) => spans.push((tool.clone(), text[..m.get(0).unwrap().start()].to_string(), false)),
                None => spans.push((tool.clone(), text.clone(), true)),
            }
        }
        for m in install.all(text) {
            let tool = group(&m, 1).or_else(|| group(&m, 2)).or_else(|| group(&m, 3)).unwrap();
            let after = py_lstrip(&text[m.get(0).unwrap().end()..]);
            let ended = after.starts_with(['&', ';', '|']);
            spans.push((tool.to_string(), m.name("rest").map_or("", |r| r.as_str()).to_string(), !ended));
        }
        carry = None;
        for (tool, rest, open_end) in spans {
            if open_end && py_rstrip(text).ends_with('\\') {
                carry = Some(tool.clone());
            }
            let ecosystem = d.os_ecosystem.get(&tool).expect("os tool").clone();
            let replaced = rest.replace('\\', " ");
            for token in replaced.split(is_py_space).filter(|t| !t.is_empty()) {
                if token.starts_with('-') {
                    continue;
                }
                let (name, version) = token.split_once('=').unwrap_or((token, ""));
                let Some(families) = d.os_crypto_packages.iter().find(|(rx, _)| rx.full(name)).map(|(_, f)| f) else {
                    continue;
                };
                if families.is_empty() {
                    continue;
                }
                let mut item = Row::new();
                item.insert("path".into(), rel_path.into());
                item.insert("line".into(), number.into());
                item.insert("package".into(), name.into());
                item.insert("ecosystem".into(), ecosystem.clone().into());
                item.insert("families".into(), families.clone().into());
                item.insert("basis".into(), "os_package".into());
                item.insert(
                    "description".into(),
                    format!(
                        "{name} is installed by {tool} here; it implements {}. Declared, not observed: \
                         nothing here says a line of code calls it.",
                        families.join(", ")
                    )
                    .into(),
                );
                if !version.is_empty() && (ecosystem == "deb" || ecosystem == "apk") {
                    item.insert("version".into(), version.into());
                }
                out.push(item);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn l(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn every_exported_pattern_compiles() {
        let j: Value = serde_json::from_str(RULES).unwrap();
        assert_eq!(j["qrp_mcp_version"], "0.61.0");
        let d = data();
        assert_eq!(d.re.len(), j["regexes"].as_object().unwrap().len());
        assert_eq!(d.os_crypto_packages.len(), 4);
        assert!(d.families.iter().any(|(e, t)| e == "npm" && t[0].0 == "node-forge"));
    }

    #[test]
    fn python_whitespace_class() {
        assert_eq!(py_whitespace(r"a\sb"), r"a[\s\x1c-\x1f]b");
        assert_eq!(py_whitespace(r"[^\s\w]"), r"[^\s\x1c-\x1f\w]");
        assert_eq!(py_whitespace(r"\\s"), r"\\s");
    }

    #[test]
    fn suffix_like_qrp_mcp_pathname() {
        // qrp-mcp 0.61.0 pathname.suffix: Python 3.12's rule (tests/test_batch061_suffix_rule.py).
        assert_eq!(suffix("a.gradle"), ".gradle");
        assert_eq!(suffix(".gradle"), "");
        assert_eq!(suffix("..gradle"), ".gradle");
        assert_eq!(suffix("foo."), "");
        assert_eq!(suffix("x.csproj"), ".csproj");
    }

    #[test]
    fn package_json_rows_keep_python_key_order() {
        let lines = l(&["{", "  \"name\": \"x\",", "  \"dependencies\": {", "    \"elliptic\": \"^6.5.4\"", "  }", "}"]);
        let rows = scan_manifest("package.json", "x", "package.json", &lines);
        assert_eq!(rows.len(), 1);
        let keys: Vec<&str> = rows[0].keys().map(String::as_str).collect();
        // Row 779 (qrp-mcp 0.60.0): a package.json range is the row's `requested`, after the description.
        assert_eq!(keys, ["path", "line", "package", "ecosystem", "families", "basis", "description", "requested"]);
        assert_eq!(rows[0]["requested"], "^6.5.4");
        assert_eq!(rows[0]["line"], 4);
        assert_eq!(rows[0]["families"], json!(["ECDSA", "ECDH", "EdDSA"]));
    }

    #[test]
    fn requirements_pin_and_request() {
        let lines = l(&["# c", "cryptography==44.0.0 ; python_version>'3'", "PyNaCl>=1.5  # x", "-r other.txt"]);
        let rows = scan_manifest("requirements.txt", "r", "requirements.txt", &lines);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["version"], "44.0.0");
        assert_eq!(rows[0]["requested"], "==44.0.0");
        assert_eq!(rows[1]["package"], "PyNaCl");
        assert_eq!(rows[1]["requested"], ">=1.5");
        assert!(rows[1].get("version").is_none());
    }

    #[test]
    fn pyproject_arrays_and_poetry_tables() {
        let lines = l(&[
            "[project]",
            "dependencies = [",
            "  \"cryptography>=3.3\",  # \"rsa\"",
            "  'pynacl==1.5.0',",
            "]",
            "[tool.poetry.dependencies]",
            "python = \"^3.9\"",
            "paramiko = {version = \"*\", optional = true}",
        ]);
        let named = named_requests("pyproject.toml", "p", &lines);
        assert_eq!(
            named,
            vec![
                ("cryptography".into(), 3, Some(">=3.3".into())),
                ("pynacl".into(), 4, Some("==1.5.0".into())),
                ("paramiko".into(), 8, None),
            ]
        );
        let rows = scan_manifest("pyproject.toml", "p", "pyproject.toml", &lines);
        assert_eq!(rows[1]["version"], "1.5.0");
    }

    #[test]
    fn setup_py_lexer() {
        let lines = l(&[
            "from setuptools import setup",
            "version = '1.0'",
            "install_requires = [",
            "    'cryptography>=1.5',  # a comment, 'rsa'",
            "    f'acme>={version}',",
            "    'josepy' if x else 'pyopenssl',",
            "    'six'.upper(),",
            "] + [\"paramiko\", \"ecdsa\"][:1]",
            "setup(name='x', extras_require={'dev': ['pynacl\\t'], 'x': 'rsa'})",
        ]);
        let got = setup_py_requests(&lines);
        let names: Vec<(&str, usize)> = got.iter().map(|(p, n, _)| (p.as_str(), *n)).collect();
        assert_eq!(names, [("cryptography", 4), ("acme", 5), ("josepy", 6), ("pyopenssl", 6), ("pynacl", 9), ("rsa", 9)]);
    }

    #[test]
    fn lexer_agrees_with_exported_pattern() {
        let j: Value = serde_json::from_str(RULES).unwrap();
        assert_eq!(j["regexes"]["py_token"]["pattern"], PY_TOKEN_PORTED);
        let rx = &data().rx("py_token").search;
        let samples = [
            "install_requires = ['a>=1', \"b\" 'c']  # x\nx = rb'q' + Fr\"\"\"m\n'''\"\" \"\"\"",
            "a**=b //c >>= d<<e := f -> g != h <= i ** j \\\nk \\\r\nl \\ m\r\nn\ro",
            "s = '''x\\''' y'' ' z''''\n'unterminated\n\"also\\\n bad\nu'é' ü_1 \x0b\x0c\t$?`",
            "'''never closed \\",
            "x = 'end\\",
            "bu'' uB\"\" xr'' rrr'' f'''a''''",
            "",
            "   ",
        ];
        for s in samples {
            let expect: Vec<(usize, usize, &str)> = rx
                .captures_iter(s)
                .map(|c| c.unwrap())
                .filter(|c| c.get(0).unwrap().start() < s.len())
                .map(|c| {
                    let m = c.get(0).unwrap();
                    let kind = ["c", "s", "n", "l", "o"].into_iter().find(|k| c.name(k).is_some()).unwrap_or("");
                    (m.start(), m.end(), kind)
                })
                .collect();
            let got: Vec<(usize, usize, &str)> = py_tokens(s).map(|t| (t.start, t.end, t.kind)).collect();
            assert_eq!(got, expect, "{s:?}");
        }
    }

    #[test]
    fn long_literal_does_not_overflow() {
        let body = "'\\".repeat(1_500_000);
        let lines = vec![format!("install_requires = ['rsa', \"\"\"{body}x\"\"\"]")];
        assert_eq!(setup_py_requests(&lines), vec![("rsa".to_string(), 1, None)]);
    }

    #[test]
    fn literal_eval_subset() {
        assert_eq!(py_unescape("", r"'a\tb\x41\101é'", "'").as_deref(), Some("a\tbAAé"));
        assert_eq!(py_unescape("", r"'a\d'", "'").as_deref(), Some("a\\d"));
        assert_eq!(py_unescape("", r"'a\'", "'"), None);
        assert_eq!(py_unescape("uu", r"'a\n'", "'"), None);
        assert_eq!(py_unescape("", r"'\x4'", "'"), None);
        assert_eq!(py_unescape("", r"'\N{BULLET}'", "'"), None);
    }

    #[test]
    fn dockerfile_install_with_continuation() {
        let lines = l(&[
            "FROM debian",
            "RUN apt-get update && apt-get install -y \\",
            "    # a comment",
            "    openssl=3.0.15-1~deb12u1 libssl3 curl \\",
            "    libsodium23 && rm -rf /var/lib/apt/lists/*",
            "RUN dnf install -y openssl-libs-3.0 nss",
        ]);
        let rows = os_packages("Dockerfile", &lines);
        let got: Vec<(i64, &str, Option<&str>)> = rows
            .iter()
            .map(|r| (r["line"].as_i64().unwrap(), r["package"].as_str().unwrap(), r.get("version").and_then(Value::as_str)))
            .collect();
        assert_eq!(
            got,
            [(4, "openssl", Some("3.0.15-1~deb12u1")), (4, "libssl3", None), (5, "libsodium23", None), (6, "nss", None)]
        );
        assert_eq!(rows[0]["ecosystem"], "deb");
        assert_eq!(rows[3]["ecosystem"], "rpm");
    }

    #[test]
    fn go_mod_replace_and_exclude() {
        let lines = l(&[
            "module x",
            "require (",
            "\tgolang.org/x/crypto v0.17.0",
            ")",
            "exclude golang.org/x/crypto v0.1.0",
            "replace golang.org/x/crypto => ../crypto",
        ]);
        let rows = scan_manifest("go.mod", "x", "go.mod", &lines);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["version"], "v0.17.0");
        assert_eq!(rows[0]["replaced_by"], "../crypto");
    }

    #[test]
    fn vendor_modules_txt_needs_vendor_parent() {
        let lines = l(&["# golang.org/x/crypto v0.17.0", "## explicit"]);
        assert_eq!(scan_manifest("modules.txt", "vendor", "vendor/modules.txt", &lines).len(), 1);
        assert!(scan_manifest("modules.txt", "other", "other/modules.txt", &lines).is_empty());
    }
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = data();
}

/// `assets.declared_not_known`: packages a requesting manifest declares that the table does not
/// hold (row 157).
pub fn declared_not_known(name: &str, parent_name: &str, lines: &[String]) -> Vec<(String, usize)> {
    // Maven and Gradle: row 779 (qrp-mcp 0.60.0).
    if !["requirements.txt", "pyproject.toml", "Pipfile", "package.json", "pom.xml", "build.gradle", "build.gradle.kts"].contains(&name) {
        return vec![];
    }
    let ecosystem = ecosystem_of(name, parent_name).unwrap_or_default();
    let d = data();
    let table: Vec<&String> = d.families.iter().find(|(e, _)| *e == ecosystem).map(|(_, t)| t.iter().map(|(p, _)| p).collect()).unwrap_or_default();
    let named: Vec<(String, usize)> = if name == "pyproject.toml" || name == "Pipfile" {
        pep_requests(name, lines).into_iter().map(|(p, n, _)| (p, n)).collect()
    } else {
        names_from_manifest(&ecosystem, name, lines)
    };
    let named = if name == "pom.xml" {
        // The project's own artifactId and its plugins are not dependencies (row 779).
        let mut inside = false;
        let mut lines_in: HashSet<usize> = HashSet::new();
        for (i, text) in lines.iter().enumerate() {
            if text.contains("<dependency>") {
                inside = true;
            }
            if inside {
                lines_in.insert(i + 1);
            }
            if text.contains("</dependency>") {
                inside = false;
            }
        }
        named.into_iter().filter(|(_, n)| lines_in.contains(n)).collect()
    } else {
        named
    };
    named
        .into_iter()
        .filter(|(p, _)| !table.iter().any(|t| *t == p || **t == p.to_lowercase()) && p.to_lowercase() != "python")
        .collect()
}

/// `_gradle_without_colon_version`
fn gradle_without_colon_version(text: &str) -> Vec<(String, Option<String>, Option<String>)> {
    let d = data();
    if let Some(m) = d.rx("gradle_lock").at(text) {
        return vec![(group(&m, 1).unwrap().to_string(), Some("version".into()), group(&m, 2).map(str::to_string))];
    }
    let known = d.families.iter().find(|(e, _)| *e == "maven").map(|(_, t)| t);
    let mut out = vec![];
    for (rx, any) in [("gradle_map", true), ("gradle_bare", false)] {
        for m in d.rx(rx).all(text) {
            let package = group(&m, 1).unwrap().to_string();
            if any || known.is_some_and(|t| t.iter().any(|(p, _)| *p == package)) {
                out.push((package, group(&m, 2).map(str::to_string), group(&m, 3).map(str::to_string)));
            }
        }
    }
    out
}

/// `_as_request`: a literal version is `==` (so the row's `version`); a property or a range stays a
/// request, as written. `rule`: the tool's own rule for one exact version (`_EXACT`).
fn as_request(value: &str, rule: Option<&str>) -> String {
    let d = data();
    match rule {
        Some(rule) => match d.exact[rule].fullmatch(py_strip(value)) {
            Some(m) => format!("=={}", group(&m, 1).unwrap()),
            None => value.to_string(),
        },
        None if d.rx("literal_version").full(value) => format!("=={value}"),
        None => value.to_string(),
    }
}

/// `_json_requests`: what a package.json or a composer.json asks for.
fn json_requests(ecosystem: &str, lines: &[String]) -> Vec<Request> {
    let mut out = vec![];
    let Some(Value::Object(data)) = parse_json(lines) else { return out };
    for section in JSON_SECTIONS {
        let Some(Value::Object(block)) = data.get(section) else { continue };
        for (package, value) in block {
            let value = value.as_str().unwrap_or("");
            let (key, said) = (format!("\"{package}\""), format!("\"{value}\""));
            let line = lines.iter().position(|t| t.contains(&key) && t.contains(&said)).map_or_else(|| first_line(lines, &key), |i| i + 1);
            out.push((package.clone(), line, (!value.is_empty()).then(|| as_request(value, Some(ecosystem)))));
        }
    }
    out
}

/// `_manifest_requests` (row 779, qrp-mcp 0.60.0): what the other manifests ask for, by (package, line).
fn manifest_requests(name: &str, lines: &[String]) -> HashMap<(String, usize), String> {
    static R: std::sync::OnceLock<[regex::Regex; 3]> = std::sync::OnceLock::new();
    let [artifact, pom_version, gradle] = R.get_or_init(|| {
        [
            regex::Regex::new(r"<artifactId>\s*([^<\s]+)\s*</artifactId>").unwrap(),
            regex::Regex::new(r"<version>\s*([^<\s]+)\s*</version>").unwrap(),
            regex::Regex::new(r#"['"][\w.-]+:([\w.-]+):([^'"@:\s]+)"#).unwrap(),
        ]
    });
    let d = data();
    let mut out = HashMap::new();
    match name {
        "pom.xml" => {
            for (i, text) in lines.iter().enumerate() {
                let Some(a) = artifact.captures(text) else { continue };
                for later in &lines[i..(i + 7).min(lines.len())] {
                    if let Some(v) = pom_version.captures(later) {
                        out.insert((a[1].to_string(), i + 1), as_request(&v[1], v[1].contains('[').then_some("bracket")));
                        break;
                    }
                    if later.contains("</dependency>") || later.contains("</plugin>") || later.contains("</parent>") {
                        break;
                    }
                }
            }
        }
        _ if [".gradle", ".gradle.kts", ".versions.toml", "gradle.lockfile"].iter().any(|e| name.ends_with(e)) => {
            let mut versions: HashMap<String, String> = HashMap::new();
            if name.ends_with(".versions.toml") {
                for m in lines.iter().filter_map(|l| d.rx("catalog_version").at(l)) {
                    versions.insert(group(&m, 1).unwrap().to_string(), group(&m, 2).unwrap().to_string());
                }
            }
            for (i, text) in lines.iter().enumerate() {
                for m in gradle.captures_iter(text) {
                    // `1.2.3!!` is Gradle's short form of `strictly`.
                    out.insert((m[1].to_string(), i + 1), as_request(m[2].strip_suffix("!!").unwrap_or(&m[2]), None));
                }
                for (package, key, value) in gradle_without_colon_version(text) {
                    let value = if key.as_deref() == Some("version.ref") { versions.get(&value.unwrap_or_default()).cloned() } else { value };
                    if let Some(value) = value {
                        // A line of a lockfile names the version resolved, a number or not (`r09`).
                        let asked = if name.ends_with("gradle.lockfile") { format!("=={value}") } else { as_request(&value, None) };
                        out.insert((package, i + 1), asked);
                    }
                }
            }
        }
        "Cargo.toml" => {
            for (i, text) in lines.iter().enumerate() {
                let Some(m) = d.rx("cargo_request").at(text) else { continue };
                let value = group(&m, 2).unwrap();
                if requested(value).is_some() {
                    out.insert((group(&m, 1).unwrap().to_string(), i + 1), as_request(value, Some("cargo")));
                }
            }
        }
        _ if name == "Gemfile" || name.ends_with(".gemspec") || name.ends_with(".podspec") => {
            let rx = d.rx(if name == "Gemfile" { "gem" } else if name.ends_with(".gemspec") { "gemspec_dep" } else { "podspec_dep" });
            for (i, text) in lines.iter().enumerate() {
                let Some(m) = rx.at(text) else { continue };
                let mut rest = &text[m.get(0).unwrap().end()..];
                rest = &rest[d.rx("ruby_name_end").at(rest).map_or(0, |c| c.get(0).unwrap().end())..];
                let mut asked: Vec<&str> = vec![];
                while let Some(one) = d.rx("ruby_request").at(rest) {
                    asked.push(group(&one, 1).unwrap());
                    rest = &rest[one.get(0).unwrap().end()..];
                }
                if !asked.is_empty() {
                    let said = if asked.len() == 1 { as_request(asked[0], Some("ruby")) } else { asked.join(", ") };
                    out.insert((group(&m, 1).unwrap().to_string(), i + 1), said);
                }
            }
        }
        _ if d.nuget_filenames.contains(name) || d.nuget_suffixes.iter().any(|s| s == suffix(name)) => {
            for (i, text) in lines.iter().enumerate() {
                for m in d.rx("nuget_package").all(text) {
                    let whole = m.get(0).unwrap();
                    let tag = text[whole.start()..].split('>').next().unwrap();
                    let version = |t: &str| d.rx("nuget_version").first(t).map(|v| group(&v, 1).or(group(&v, 2)).unwrap().to_string());
                    let mut asked = version(tag);
                    if asked.is_none() && !tag.ends_with('/') {
                        let mut below = text[whole.end()..].to_string();
                        for next in &lines[i + 1..(i + 6).min(lines.len())] {
                            below.push('\n');
                            below.push_str(next);
                        }
                        let to = d.rx("nuget_next").first(&below).map_or(below.len(), |c| c.get(0).unwrap().start());
                        asked = version(&below[..to]);
                    }
                    if let Some(asked) = asked {
                        let rule = (name != "packages.config").then_some("bracket");
                        out.insert((group(&m, 1).unwrap().to_string(), i + 1), as_request(&asked, rule));
                    }
                }
            }
        }
        _ => {}
    }
    out
}
