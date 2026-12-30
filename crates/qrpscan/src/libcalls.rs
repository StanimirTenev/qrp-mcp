//! `libcalls.py`: calls into a cryptographic library, read only in a file that imports it.
//! The library table is exported data (`libraries` in the rules file); the reading is ported.

use crate::detect::Finding;
use crate::pyre;
use crate::rules::tables;
use crate::text::{py_lstrip, py_strip, take_chars};
use crate::pyre::Regex as FRegex;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

pub struct Lib {
    pub lang: String,
    pub modules: Vec<String>,
    pub family: String,
    pub curve: Option<String>,
    pub what: String,
    pub classes: Vec<String>,
    pub functions: Vec<String>,
    pub methods: Vec<String>,
    pub binds: Vec<String>,
    pub import_row: bool,
    pub go_names: HashMap<String, String>,
    pub skip_sub: Vec<String>,
    /// C (rows 641, 636): the family named elsewhere in the same file, (regex, family).
    pub family_in_file: Vec<(String, String)>,
    /// C (row 641): a key size the file sets, the regex's group being the bits.
    pub size_in_file: Option<String>,
    /// JS (row 894): names the library exports that hold the others (ethers v5 `utils`).
    pub namespaces: Vec<String>,
    /// Go: read only where the file imports the package with a dot.
    pub dot_only: bool,
    /// Read by libpaths.rs: paths from the module, followed by scope.
    pub exact: bool,
    pub curves: HashMap<String, String>,
    pub sized: bool,
    pub needs: Vec<String>,
    pub never: Vec<String>,
    pub given: Vec<String>,
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

fn libraries() -> &'static [Lib] {
    static L: OnceLock<Vec<Lib>> = OnceLock::new();
    L.get_or_init(|| {
        tables()["libraries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| Lib {
                lang: l["lang"].as_str().unwrap().into(),
                modules: strs(&l["modules"]),
                family: l["family"].as_str().unwrap().into(),
                curve: l["curve"].as_str().map(String::from),
                what: l["what"].as_str().unwrap().into(),
                classes: strs(&l["classes"]),
                functions: strs(&l["functions"]),
                methods: strs(&l["methods"]),
                binds: strs(&l["binds"]),
                import_row: l["import_row"].as_bool().unwrap(),
                go_names: l["go_names"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                    .collect(),
                skip_sub: strs(&l["skip_sub"]),
                family_in_file: l
                    .get("family_in_file")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().map(|e| (e[0].as_str().unwrap().to_string(), e[1].as_str().unwrap().to_string())).collect())
                    .unwrap_or_default(),
                size_in_file: l.get("size_in_file").and_then(Value::as_str).map(String::from),
                namespaces: l.get("namespaces").map(strs).unwrap_or_default(),
                dot_only: l.get("dot_only").and_then(Value::as_bool).unwrap_or(false),
                exact: l.get("exact").and_then(Value::as_bool).unwrap_or(false),
                curves: l
                    .get("curves")
                    .and_then(Value::as_object)
                    .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect())
                    .unwrap_or_default(),
                sized: l.get("sized").and_then(Value::as_bool).unwrap_or(false),
                needs: l.get("needs").map(strs).unwrap_or_default(),
                never: l.get("never").map(strs).unwrap_or_default(),
                given: l.get("given").map(strs).unwrap_or_default(),
            })
            .collect()
    })
}

fn lang_of(ext: &str) -> Option<&'static str> {
    Some(match ext {
        ".py" | ".pyi" => "py",
        ".js" | ".mjs" | ".cjs" | ".ts" | ".tsx" | ".jsx" | ".mts" | ".cts" => "js",
        ".go" => "go",
        ".rs" => "rs",
        // Rows 641, 636: C and C++.
        ".c" | ".h" | ".cc" | ".cpp" | ".cxx" | ".hpp" | ".hh" => "c",
        _ => return None,
    })
}

/// A pattern built from the library table and the file's names, compiled once per thread.
fn fre(p: &str) -> FRegex {
    thread_local! {
        static CACHE: std::cell::RefCell<HashMap<String, FRegex>> = std::cell::RefCell::new(HashMap::new());
    }
    if let Some(hit) = CACHE.with(|c| c.borrow().get(p).cloned()) {
        return hit;
    }
    let re = pyre::compile(p, "").unwrap_or_else(|e| panic!("libcalls pattern {p}: {e}"));
    CACHE.with(|c| c.borrow_mut().insert(p.to_string(), re.clone()));
    re
}

fn esc(s: &str) -> String {
    regex::escape(s)
}

/// `_alt`: longest first.
fn alt<'a, I: IntoIterator<Item = &'a String>>(names: I) -> String {
    let mut v: Vec<&String> = names.into_iter().collect();
    v.sort();
    v.dedup();
    // Python sorts a set by length, descending; ties keep the set's order. Any order of equal
    // lengths gives the same matches for an alternation of distinct literals followed by the
    // same context, except where one is a prefix of another -- which length ordering settles.
    v.sort_by(|a, b| b.len().cmp(&a.len()));
    v.iter().map(|n| esc(n)).collect::<Vec<_>>().join("|")
}

fn module_re(modules: &[String], sep: &str) -> String {
    format!(
        "(?:{})(?:{}[\\w.@/-]*)?",
        modules.iter().map(|m| esc(m)).collect::<Vec<_>>().join("|"),
        esc(sep)
    )
}

fn is_ident(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[A-Za-z_$][\w$]*$").unwrap()).is_match(s)
}

/// `_split_names`: `a, b as c` / `a, b: c` -> {bound: exported}.
fn split_names(text: &str, as_word: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    let as_re = fre(&format!(r"\s{}\s", esc(as_word)));
    for part in text.replace('\n', " ").split(',') {
        let mut part = py_strip(py_strip(part).trim_matches(|c| c == '{' || c == '}' || c == '(' || c == ')')).to_string();
        if let Some(rest) = part.strip_prefix("type ") {
            part = py_strip(rest).to_string();
        }
        if part.is_empty() || part == "*" {
            continue;
        }
        let (orig, bound) = if as_word == ":" && part.contains(':') {
            let (a, b) = part.split_once(':').unwrap();
            (py_strip(a).to_string(), py_strip(b).to_string())
        } else if as_re.is_match(&part).unwrap_or(false) {
            let (a, b) = part.split_once(&format!(" {as_word} ")).unwrap();
            (py_strip(a).to_string(), py_strip(b).to_string())
        } else {
            let last = part.split_whitespace().last().unwrap_or(&part).to_string();
            (last.clone(), last)
        };
        if is_ident(&bound) && is_ident(&orig) {
            out.push((bound, orig));
        }
    }
    out
}

fn line_at(text: &str, offset: usize) -> usize {
    text[..offset].matches('\n').count() + 1
}

/// `_taken_apart` (row 894): `const { recoverAddress } = utils`, `const u = ethers.utils`.
fn taken_apart(lib: &Lib, text: &str, aliases: &mut BTreeSet<String>, named: &mut Vec<(String, String)>) {
    for _ in 0..2 {
        aliases.extend(named.iter().filter(|(_, o)| lib.namespaces.contains(o)).map(|(b, _)| b.clone()));
        if aliases.is_empty() {
            return;
        }
        let spaces = format!(r"(?:\s*\.\s*(?:{}))", alt(&lib.namespaces));
        let all = alt(aliases.iter());
        for m in fre(&format!(r"\b(?:const|let|var)\s*\{{([^}}]*)\}}\s*=\s*(?:{all}){spaces}?[ \t]*(?=;|\n|$)")).captures_iter(text).filter_map(Result::ok) {
            for (bound, exported) in split_names(&m[1], ":") {
                named.retain(|(b, _)| *b != bound);
                named.push((bound, exported));
            }
        }
        for m in fre(&format!(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:{all}){spaces}[ \t]*(?=;|\n|$)")).captures_iter(text).filter_map(Result::ok) {
            aliases.insert(m[1].to_string());
        }
    }
}

fn skipped(lib: &Lib, path: &str) -> bool {
    path.split("::").skip(1).any(|p| lib.skip_sub.iter().any(|s| s == p))
}

/// `_imports`: (aliases, named, import line numbers).
fn imports(lib: &Lib, text: &str) -> (BTreeSet<String>, Vec<(String, String)>, BTreeSet<usize>) {
    let mut aliases = BTreeSet::new();
    let mut named: Vec<(String, String)> = vec![];
    let mut lines = BTreeSet::new();
    let put = |named: &mut Vec<(String, String)>, items: Vec<(String, String)>| {
        for (b, o) in items {
            if let Some(e) = named.iter_mut().find(|(k, _)| *k == b) {
                e.1 = o;
            } else {
                named.push((b, o));
            }
        }
    };
    let caps = |re: &FRegex, f: &mut dyn FnMut(&fancy_regex::Captures<'_, str>)| {
        for c in re.captures_iter(text).filter_map(Result::ok) {
            f(&c);
        }
    };
    match lib.lang.as_str() {
        "py" => {
            let m = module_re(&lib.modules, ".");
            let r1 = fre(&format!(r"(?m)^[ \t]*import[ \t]+({m})(?:[ \t]+as[ \t]+(\w+))?[ \t]*$"));
            caps(&r1, &mut |c| {
                let g1 = c.get(1).unwrap().as_str();
                match c.get(2) {
                    Some(a) => {
                        aliases.insert(a.as_str().to_string());
                    }
                    None => {
                        aliases.insert(g1.split('.').next().unwrap().to_string());
                        aliases.insert(g1.to_string());
                    }
                }
                lines.insert(line_at(text, c.get(0).unwrap().start()));
            });
            let r2 = fre(&format!(r"(?m)^[ \t]*from[ \t]+({m})[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)"));
            caps(&r2, &mut |c| {
                put(&mut named, split_names(c.get(2).unwrap().as_str(), "as"));
                lines.insert(line_at(text, c.get(0).unwrap().start()));
            });
        }
        "js" => {
            let m = module_re(&lib.modules, "/");
            let q = r#"["']"#;
            for (re, is_alias) in [
                (format!(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?require\(\s*{q}{m}{q}\s*\)"), true),
                (format!(r"\b(?:const|let|var)\s*\{{([^}}]*)\}}\s*=\s*(?:await\s+)?require\(\s*{q}{m}{q}\s*\)"), false),
                (format!(r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?import\(\s*{q}{m}{q}\s*\)"), true),
                (format!(r"\b(?:const|let|var)\s*\{{([^}}]*)\}}\s*=\s*(?:await\s+)?import\(\s*{q}{m}{q}\s*\)"), false),
            ] {
                let r = fre(&re);
                caps(&r, &mut |c| {
                    let g = c.get(1).unwrap().as_str();
                    if is_alias {
                        aliases.insert(g.to_string());
                    } else {
                        put(&mut named, split_names(g, ":"));
                    }
                    lines.insert(line_at(text, c.get(0).unwrap().start()));
                });
            }
            let r = fre(&format!(r#"(?m)^[ \t]*import\s+([^;'"]*?)\s+from\s+{q}{m}{q}"#));
            let star = Regex::new(r"\*\s+as\s+(\w+)").unwrap();
            let braces = Regex::new(r"\{([^}]*)\}").unwrap();
            let default = Regex::new(r"^\s*(?:type\s+)?([A-Za-z_$][\w$]*)\s*(?:,|$)").unwrap();
            caps(&r, &mut |c| {
                let clause = c.get(1).unwrap().as_str();
                if let Some(s) = star.captures(clause) {
                    aliases.insert(s[1].to_string());
                }
                if let Some(b) = braces.captures(clause) {
                    put(&mut named, split_names(&b[1], "as"));
                }
                if let Some(d) = default.captures(clause) {
                    let d = d[1].to_string();
                    if d != "type" {
                        aliases.insert(d.clone());
                        if !named.iter().any(|(k, _)| *k == d) {
                            named.push((d.clone(), d));
                        }
                    }
                }
                lines.insert(line_at(text, c.get(0).unwrap().start()));
            });
        }
        "go" => {
            for path in &lib.modules {
                // Every exported name of a package imported with a dot is the file's own.
                let r = fre(&format!(r#"(?m)^[ \t]*(?:import[ \t]+)?\.[ \t]+"{}""#, esc(path)));
                caps(&r, &mut |c| {
                    put(&mut named, lib.classes.iter().chain(&lib.functions).chain(&lib.binds).map(|n| (n.clone(), n.clone())).collect());
                    lines.insert(line_at(text, c.get(0).unwrap().start()));
                });
                if lib.dot_only {
                    continue;
                }
                let r = fre(&format!(r#"(?m)^[ \t]*(?:import[ \t]+)?(?:(\w+)[ \t]+)?"{}""#, esc(path)));
                caps(&r, &mut |c| {
                    let alias = c.get(1).map(|a| a.as_str());
                    if alias == Some("_") {
                        return;
                    }
                    let name = alias
                        .map(String::from)
                        .or_else(|| lib.go_names.get(path).cloned())
                        .unwrap_or_else(|| path.trim_end_matches('/').rsplit('/').next().unwrap().to_string());
                    aliases.insert(name);
                    lines.insert(line_at(text, c.get(0).unwrap().start()));
                });
            }
        }
        "rs" => {
            for m in &lib.modules {
                aliases.insert(m.split("::").next().unwrap().to_string());
            }
            let m = format!("(?:{})(?:::\\w+)*", lib.modules.iter().map(|m| esc(m)).collect::<Vec<_>>().join("|"));
            let r = fre(&format!(r"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({m})::\{{([^}}]*)\}}"));
            caps(&r, &mut |c| {
                if skipped(lib, c.get(1).unwrap().as_str()) {
                    return;
                }
                put(&mut named, split_names(c.get(2).unwrap().as_str(), "as"));
                lines.insert(line_at(text, c.get(0).unwrap().start()));
            });
            let r = fre(&format!(r"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({m})::(\w+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*;"));
            caps(&r, &mut |c| {
                if skipped(lib, c.get(1).unwrap().as_str()) {
                    return;
                }
                let g2 = c.get(2).unwrap().as_str().to_string();
                let bound = c.get(3).map(|x| x.as_str().to_string()).unwrap_or_else(|| g2.clone());
                put(&mut named, vec![(bound, g2)]);
                lines.insert(line_at(text, c.get(0).unwrap().start()));
            });
            let r = fre(&format!(r"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({m})(?:[ \t]+as[ \t]+(\w+))?[ \t]*;"));
            caps(&r, &mut |c| {
                if let Some(a) = c.get(2) {
                    aliases.insert(a.as_str().to_string());
                }
                lines.insert(line_at(text, c.get(0).unwrap().start()));
            });
            let r = fre(&format!(r"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+({m})::\*[ \t]*;"));
            caps(&r, &mut |c| {
                let all: Vec<(String, String)> = lib
                    .classes
                    .iter()
                    .chain(&lib.functions)
                    .chain(&lib.binds)
                    .map(|n| (n.clone(), n.clone()))
                    .collect();
                put(&mut named, all);
                lines.insert(line_at(text, c.get(0).unwrap().start()));
            });
            // `use p256::{ecdsa::{SigningKey as Key}, ecdh}`: a name inside brackets inside brackets.
            for (path, bound) in use_trees(text) {
                let (head, last) = path.rsplit_once("::").unwrap_or(("", &path));
                if last != "*" && lib.modules.iter().any(|m| head.strip_prefix(m.as_str()).is_some_and(|r| r.is_empty() || r.starts_with("::"))) && !skipped(lib, head) && !named.iter().any(|(k, _)| *k == bound) {
                    named.push((bound, last.to_string()));
                }
            }
        }
        _ => {}
    }
    (aliases, named, lines)
}

/// `_use_trees`: (the whole path, the name bound) of each leaf of the `use` statements that nest paths.
fn use_trees(text: &str) -> Vec<(String, String)> {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (tree, comment) = R.get_or_init(|| (Regex::new(r"(?m)^[ \t]*(?:pub[ \t]+)?use[ \t]+([\w:]+)::\{([^;]*)\}[ \t]*;").unwrap(), Regex::new(r"//[^\n]*").unwrap()));
    let mut out = vec![];
    for m in tree.captures_iter(text).filter(|m| m[2].contains("::")) {
        let (mut prefix, mut stack, mut word) = (m[1].to_string(), vec![], String::new());
        for c in format!("{{{}}}", comment.replace_all(&m[2], "")).chars() {
            match c {
                '{' => {
                    stack.push(prefix.clone());
                    if stack.len() > 1 {
                        prefix = format!("{prefix}::{}", word.trim().trim_end_matches(':'));
                    }
                    word.clear();
                }
                ',' | '}' => {
                    let parts: Vec<&str> = word.split_whitespace().collect();
                    if let Some(first) = parts.first() {
                        let path = if *first == "self" { prefix.clone() } else { format!("{prefix}::{first}") };
                        let bound = if parts.len() == 3 && parts[1] == "as" { parts[2] } else { path.rsplit("::").next().unwrap() };
                        out.push((path.clone(), bound.to_string()));
                    }
                    word.clear();
                    if c == '}' {
                        prefix = stack.pop().unwrap_or(prefix);
                    }
                }
                _ => word.push(c),
            }
        }
    }
    out
}

/// `_code`: strings emptied, the line comment cut.
fn code(line: &str, lang: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`"#).unwrap());
    let text = r.replace_all(line, "\"\"");
    let marker = if lang == "py" { "#" } else { "//" };
    text.split(marker).next().unwrap_or("").to_string()
}

fn call_patterns(lib: &Lib, aliases: &BTreeSet<String>, named: &[(String, String)], receivers: &BTreeSet<String>) -> Vec<FRegex> {
    let sep = r"(?:\.|::)";
    let mut pats = vec![];
    if !aliases.is_empty() && !(lib.classes.is_empty() && lib.functions.is_empty()) {
        let mut body = vec![];
        if !lib.classes.is_empty() {
            body.push(format!(r"(?:{})\b", alt(&lib.classes)));
        }
        if !lib.functions.is_empty() {
            body.push(format!(r"(?:{})\s*(?:<[^>()]*>\s*)?\(", alt(&lib.functions)));
        }
        let sub = if lib.skip_sub.is_empty() { String::new() } else { format!(r"(?!(?:{})\b)", alt(&lib.skip_sub)) };
        pats.push(format!(r"(?<![\w.$])(?:{})(?:{sep}{sub}\w+)*?{sep}(?:{})", alt(aliases), body.join("|")));
    }
    let named_classes: BTreeSet<String> =
        named.iter().filter(|(_, o)| lib.classes.contains(o)).map(|(b, _)| b.clone()).collect();
    let named_functions: BTreeSet<String> =
        named.iter().filter(|(_, o)| lib.functions.contains(o)).map(|(b, _)| b.clone()).collect();
    if !named_classes.is_empty() {
        let a = alt(&named_classes);
        pats.push(format!(r"(?<![\w.$])(?:new\s+)?(?:{a})(?:\s*{sep}\s*\w+|\s*(?:<[^>()]*>\s*)?\()"));
        pats.push(format!(r"(?<![\w.$])(?:{a})::<[^>]*>::\w+"));
    }
    if !named_functions.is_empty() {
        pats.push(format!(r"(?<![\w.$])(?:{})\s*(?:<[^>()]*>\s*)?\(", alt(&named_functions)));
    }
    let type_news: Vec<String> = named.iter().filter(|(b, _)| b.starts_with("new(")).map(|(b, _)| b.clone()).collect();
    if !type_news.is_empty() && !lib.methods.is_empty() {
        pats.push(format!(r"(?:{})\s*\.\s*(?:{})\s*\(", alt(&type_news), alt(&lib.methods)));
    }
    if !receivers.is_empty() && !lib.methods.is_empty() {
        pats.push(format!(
            r"(?<![\w.$])(?:{})(?:\s*\.\s*\w+(?:\(\s*\))?)*?\s*\.\s*(?:{})\s*(?:<[^>()]*>\s*)?\(",
            alt(receivers),
            alt(&lib.methods)
        ));
    }
    pats.iter().map(|p| fre(p)).collect()
}

fn assign_re(lang: &str) -> &'static FRegex {
    static R: OnceLock<HashMap<&'static str, FRegex>> = OnceLock::new();
    &R.get_or_init(|| {
        [
            ("py", r"^\s*((?:\w+\s*,\s*)*\w+)\s*(?::[^=]+)?=(?!=)\s*(?:await\s+)?(.+)$"),
            ("js", r"^\s*(?:(?:const|let|var)\s+)?(\w+)\s*(?::[^=]+)?=(?![=>])\s*(?:await\s+)?(?:new\s+)?(.+)$"),
            ("go", r"^\s*(?:var\s+)?((?:\w+\s*,\s*)*\w+)\s*:?=(?!=)\s*(.+)$"),
            ("rs", r"^\s*let\s+\(?\s*((?:(?:mut\s+)?\w+\s*,\s*)*(?:mut\s+)?\w+)\s*\)?\s*(?::[^=]+)?=(?!=)\s*(.+)$"),
        ]
        .into_iter()
        .map(|(k, p)| (k, fre(p)))
        .collect()
    })[lang]
}

fn receivers_of(lib: &Lib, lines: &[String], aliases: &BTreeSet<String>, named: &[(String, String)]) -> BTreeSet<String> {
    if lib.methods.is_empty() {
        return BTreeSet::new();
    }
    let mut heads: HashSet<String> = aliases.iter().cloned().collect();
    for (b, o) in named {
        if lib.classes.contains(o) || lib.functions.contains(o) || lib.binds.contains(o) {
            heads.insert(b.clone());
        }
    }
    let head_re = Regex::new(r"^\(?\s*(?:new\s+)?(\w+)").unwrap();
    let mut assigns: Vec<(String, String)> = vec![];
    for line in lines {
        let c = code(line, &lib.lang);
        if let Ok(Some(m)) = assign_re(&lib.lang).captures(&c) {
            if let Some(h) = head_re.captures(m.get(2).unwrap().as_str()) {
                for var in m.get(1).unwrap().as_str().split(',') {
                    assigns.push((py_strip(&var.replace("mut ", "")).to_string(), h[1].to_string()));
                }
            }
        }
    }
    let mut found: BTreeSet<String> = BTreeSet::new();
    loop {
        let more: Vec<String> = assigns
            .iter()
            .filter(|(var, head)| (heads.contains(head) || found.contains(head)) && !found.contains(var))
            .map(|(v, _)| v.clone())
            .collect();
        if more.is_empty() {
            found.remove("_");
            return found;
        }
        found.extend(more);
    }
}

/// `libcalls.calls`: the rows a library's calls and import add, and the curve on rows held.
pub fn calls(mut findings: Vec<Finding>, lines: &[String], rel_path: &str, ext: &str, in_test_code: bool) -> Vec<Finding> {
    let Some(lang) = lang_of(ext) else { return findings };
    if lines.is_empty() {
        return findings;
    }
    let text = lines.join("\n");
    let comment_start: &[&str] = if lang == "py" { &["#"] } else { &["//", "/*", "*"] };
    let mut added = 0usize;
    for lib in libraries() {
        if lib.exact || lib.lang != lang || !lib.modules.iter().any(|m| text.contains(m.split("::").next().unwrap())) {
            continue;
        }
        // Rows 641, 636: a C function is one global name, reached through any header: the call
        // is read without an include.
        let (mut aliases, mut named, import_lines) = if lang == "c" {
            (BTreeSet::new(), lib.functions.iter().map(|f| (f.clone(), f.clone())).collect::<Vec<_>>(), BTreeSet::new())
        } else {
            imports(lib, &text)
        };
        let bases: HashSet<String> = lib
            .modules
            .iter()
            .map(|m| m.replace("::", "/").rsplit('/').next().unwrap().rsplit('.').next().unwrap().to_string())
            .collect();
        for (b, o) in &named {
            if bases.contains(o) {
                aliases.insert(b.clone());
            }
        }
        if !lib.namespaces.is_empty() {
            taken_apart(lib, &text, &mut aliases, &mut named);
        }
        if lang == "rs" {
            aliases.retain(|a| fre(&format!(r"(?<![\w:]){}::", esc(a))).is_match(&text).unwrap_or(false));
        }
        if aliases.is_empty() && named.is_empty() && import_lines.is_empty() {
            continue;
        }
        let mut receivers = receivers_of(lib, lines, &aliases, &named);
        if lang == "go" && !aliases.is_empty() && !lib.methods.is_empty() {
            let a = alt(&aliases);
            let all = |p: String| -> Vec<String> {
                fre(&p).captures_iter(&text).filter_map(Result::ok).map(|c| c.get(1).unwrap().as_str().to_string()).collect()
            };
            let types: BTreeSet<String> = all(format!(r"(?m)^\s*type\s+(\w+)\s*=?\s*\*?(?:{a})\.\w+")).into_iter().collect();
            receivers.extend(all(format!(r"(?m)^\s*var\s+(\w+)\s+\*?(?:{a})\.\w+")));
            if !types.is_empty() {
                let t = alt(&types);
                receivers.extend(all(format!(r"(?m)^\s*var\s+(\w+)\s+\*?(?:{t})\b")));
                receivers.extend(all(format!(r"(?m)^\s*(\w+)(?:\s*,\s*\w+)*\s*:?=\s*new\(\s*(?:{t})\s*\)")));
                for ty in &types {
                    named.push((format!("new({ty})"), ty.clone()));
                }
            }
            receivers.extend(all(format!(r"(?m)^\s*(\w+)(?:\s*,\s*\w+)*\s*:?=\s*new\(\s*(?:{a})\.\w+\s*\)")));
            let got = Regex::new(r"^\s*(\w+)(?:\s*,\s*\w+)*\s*:?=\s*(\w+)\s*\.").unwrap();
            for _ in 0..3 {
                let more: BTreeSet<String> = lines
                    .iter()
                    .filter_map(|l| got.captures(l))
                    .filter(|c| receivers.contains(&c[2]))
                    .map(|c| c[1].to_string())
                    .collect();
                if more.is_subset(&receivers) {
                    break;
                }
                receivers.extend(more);
            }
        }
        let patterns = call_patterns(lib, &aliases, &named, &receivers);
        if patterns.is_empty() && import_lines.is_empty() {
            continue;
        }
        let (family, key_size) = in_file(lib, &text);
        // The first row of the family on each line (findings and the rows added so far).
        let mut here: HashMap<usize, usize> = HashMap::new();
        for (i, f) in findings.iter().enumerate() {
            if f.algorithm == family {
                here.entry(f.line).or_insert(i);
            }
        }
        let bound = if aliases.is_empty() {
            None
        } else {
            Some(fre(&format!(r"(?<![\w.$])(?:{})\s*(?:\.|::)", alt(&aliases))))
        };
        for (n0, line) in lines.iter().enumerate() {
            let n = n0 + 1;
            let stripped = py_lstrip(line);
            if stripped.is_empty() || comment_start.iter().any(|c| stripped.starts_with(c)) {
                continue;
            }
            let kind;
            if import_lines.contains(&n) {
                if !lib.import_row {
                    continue;
                }
                kind = "import";
            } else if patterns.iter().any(|p| p.is_match(&code(line, lang)).unwrap_or(false)) {
                kind = "call";
            } else {
                if let (Some(curve), Some(&i), Some(b)) = (&lib.curve, here.get(&n), &bound) {
                    if !findings[i].extra.contains_key("curve") && b.is_match(&code(line, lang)).unwrap_or(false) {
                        findings[i].extra.insert("curve".into(), json!(curve));
                    }
                }
                continue;
            }
            let description = if kind == "import" {
                format!("{} usage ({}, which this file imports)", family, lib.what)
            } else if lang == "c" {
                format!("{} usage (a call into {})", family, lib.what)
            } else {
                format!("{} usage (a call into {}, which this file imports)", family, lib.what)
            };
            if let Some(&i) = here.get(&n) {
                let held = &mut findings[i];
                if kind == "call" && held.evidence_kind == "comment" {
                    // S2 (0.63.0): the comment beside the call says the family; the call uses it.
                    held.evidence_kind = "call".into();
                    held.extra.shift_remove("not_a_use_rule");
                    held.description = description.clone();
                }
                if kind == "call" && ["import", "identifier", "declaration", "reference"].contains(&held.evidence_kind.as_str()) {
                    held.evidence_kind = "call".into();
                }
                if let Some(curve) = &lib.curve {
                    held.extra.entry("curve").or_insert(json!(curve));
                }
                continue;
            }
            let mut extra = Map::new();
            if let Some(curve) = &lib.curve {
                extra.insert("curve".into(), json!(curve));
            }
            if let Some(k) = key_size.filter(|k| *k != 0) {
                extra.insert("key_size".into(), json!(k));
            }
            findings.push(Finding {
                path: rel_path.to_string(),
                line: n,
                algorithm: family.clone(),
                description,
                excerpt: take_chars(py_strip(line), 200),
                evidence_kind: kind.into(),
                in_test_code,
                extra,
            });
            added += 1;
            here.insert(n, findings.len() - 1);
        }
    }
    added += exact(&mut findings, lines, &text, rel_path, ext, in_test_code);
    if added > 0 {
        findings.sort_by_key(|f| f.line);
    }
    findings
}

/// `EXACT_EXT`: the files whose `exact` entries are read.
pub(crate) fn reads_exact(ext: &str) -> bool {
    ext != ".pyi" && lang_of(ext).is_some_and(|l| l != "c")
}

/// `operations`: (line, entry, curve, bits) of each call of the text that is a documented operation of an
/// `exact` entry.
pub(crate) fn operations(text: &str, ext: &str) -> Vec<(usize, &'static Lib, Option<String>, Option<i64>)> {
    let Some(lang) = lang_of(ext).filter(|_| reads_exact(ext)) else { return vec![] };
    let libs: Vec<&'static Lib> = libraries().iter().filter(|l| l.exact && l.lang == lang && l.modules.iter().any(|m| text.contains(m.as_str()))).collect();
    if libs.is_empty() || !["import", "require", "::"].iter().any(|m| text.contains(m)) || text.split('\n').any(|l| l.chars().count() > crate::declared::LONGEST_LINE) {
        return vec![];
    }
    let reader = crate::libpaths::Reader::new(text, ext, lang, libs.iter().flat_map(|l| l.modules.clone()).collect());
    let (mut out, mut seen) = (vec![], HashSet::new());
    for operation in reader.operations() {
        let line = reader.f.line_of(operation.position as usize) + 1;
        for (n, lib) in libs.iter().enumerate() {
            if let Some((curve, bits)) = crate::libpaths::found(lib, &reader, &operation) {
                if seen.insert((line, n)) {
                    out.push((line, *lib, curve, bits));
                }
            }
        }
    }
    out
}

/// `_exact`: the rows of the `exact` entries; how many were added.
fn exact(findings: &mut Vec<Finding>, lines: &[String], text: &str, rel_path: &str, ext: &str, in_test_code: bool) -> usize {
    let found = operations(text, ext);
    if found.is_empty() {
        return 0;
    }
    let mut here: HashMap<(usize, String), usize> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        here.entry((f.line, f.algorithm.clone())).or_insert(i);
    }
    let before = findings.len();
    for (line, lib, curve, bits) in found {
        let i = *here.entry((line, lib.family.clone())).or_insert_with(|| {
            findings.push(Finding {
                path: rel_path.to_string(),
                line,
                algorithm: lib.family.clone(),
                description: format!("{} usage (a call into {}, which this file imports)", lib.family, lib.what),
                excerpt: take_chars(py_strip(&lines[line - 1]), 200),
                evidence_kind: "call".into(),
                in_test_code,
                extra: Map::new(),
            });
            findings.len() - 1
        });
        let held = &mut findings[i];
        if ["import", "identifier", "declaration", "reference", "comment"].contains(&held.evidence_kind.as_str()) {
            held.extra.shift_remove("not_a_use_rule");
            held.evidence_kind = "call".into();
            held.description = format!("{} usage (a call into {}, which this file imports)", lib.family, lib.what); // the import says what the object is
        }
        // The sizes of the curves the detectors' own table leaves out.
        let bits = bits.or(match curve.as_deref() {
            Some("P-192") => Some(192),
            Some("P-224") => Some(224),
            _ => None,
        });
        if let Some(curve) = curve {
            held.extra.entry("curve").or_insert(json!(curve));
        }
        if let Some(bits) = bits {
            held.extra.entry("key_size").or_insert(json!(bits));
        }
    }
    findings.len() - before
}

/// `_in_file`: the family and key size of a C entry from the rest of its file; the entry's own
/// family and no size where the file does not settle them (one family named, one size set).
fn in_file(lib: &Lib, text: &str) -> (String, Option<i64>) {
    let named: BTreeSet<&String> = lib.family_in_file.iter().filter(|(p, _)| fre(p).is_match(text).unwrap_or(false)).map(|(_, f)| f).collect();
    let family = if named.len() == 1 { named.into_iter().next().unwrap().clone() } else { lib.family.clone() };
    let sizes: BTreeSet<String> = match &lib.size_in_file {
        Some(p) => fre(p).captures_iter(text).filter_map(Result::ok).filter_map(|c| c.get(1).map(|g| g.as_str().to_string())).collect(),
        None => BTreeSet::new(),
    };
    let size = if sizes.len() == 1 { sizes.into_iter().next().unwrap().parse::<i64>().ok() } else { None };
    (family, size)
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = libraries();
}

#[cfg(test)]
mod tests_c {
    use super::*;

    #[test]
    fn a_c_call_is_read_without_an_include() {
        let lines: Vec<String> = ["int f(void) {", "  return atcab_sign(0, digest, sig);", "}"].iter().map(|s| s.to_string()).collect();
        let out = calls(vec![], &lines, "src/se.c", ".c", false);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].algorithm.as_str(), out[0].evidence_kind.as_str()), ("ECDSA", "call"));
        assert_eq!(out[0].extra["curve"], "P-256");
        assert_eq!(out[0].description, "ECDSA usage (a call into Microchip cryptoauthlib)");
    }

    #[test]
    fn mbedtls_pk_takes_the_family_the_file_names() {
        let one: Vec<String> = ["mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));", "mbedtls_pk_verify(&pk, md, h, 0, s, n);"].iter().map(|s| s.to_string()).collect();
        assert_eq!(calls(vec![], &one, "a.c", ".c", false)[0].algorithm, "RSA");
        let none: Vec<String> = vec!["mbedtls_pk_verify(&pk, md, h, 0, s, n);".to_string()];
        assert_eq!(calls(vec![], &none, "a.c", ".c", false)[0].algorithm, "public-key signature, key family not settled by the file");
    }
}
