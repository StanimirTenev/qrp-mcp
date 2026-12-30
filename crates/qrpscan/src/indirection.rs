//! `indirection.py` of qrp-mcp 0.63.0: uses reached through one step of indirection -- an
//! alias, literals concatenated on a line, or a constant (another file's, or a String constant
//! of this file given to `getInstance`). Lexical, on the line; the rewritten lines are read by
//! the same rule loop, and only rows the scan did not already have are added.

use crate::certificates::pki_tables;
use crate::detect::{FileCtx, Finding, scan_source_file};
use crate::pyre;
use crate::text::{decode_text_replace, py_strip, splitlines, take_chars};
use crate::pyre::Regex;

/// A match's groups, owned.
type Caps = Vec<Option<String>>;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

fn re(p: &str) -> Regex {
    pyre::compile(p, "").expect("indirection pattern")
}

/// `re` for a pattern built from a name: compiled once per thread and kept (a tree repeats
/// the same few constant names in many files).
fn re_cached(p: &str) -> Regex {
    thread_local! {
        static CACHE: std::cell::RefCell<HashMap<String, Regex>> = std::cell::RefCell::new(HashMap::new());
    }
    CACHE.with(|c| c.borrow_mut().entry(p.to_string()).or_insert_with(|| re(p)).clone())
}

fn esc(s: &str) -> String {
    regex::escape(s)
}

struct Patterns {
    py_alias: Regex,
    py_from: Regex,
    py_as: Regex,
    go_alias: Regex,
    js_destructure: Regex,
    js_pair: Regex,
    concat: Regex,
    java_const_use: Regex,
    java_getinstance_name: Regex,
    js_rel_require: Regex,
    py_rel_import: Regex,
    word: Regex,
}

fn pats() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        py_alias: re(r"^\s*(?:from\s+[\w.]+\s+)?import\s+(.+)$"),
        py_from: re(r"^\s*from\s+([\w.]+)\s+import\b"),
        py_as: re(r"([\w.]+)\s+as\s+(\w+)"),
        go_alias: re(r#"^\s*(?:import\s+)?(\w+)\s+"([\w./\-]+)""#),
        js_destructure: re(r#"\{([^}]*)\}\s*=\s*require\(\s*['"](?:node:)?crypto['"]\s*\)|import\s*\{([^}]*)\}\s*from\s*['"](?:node:)?crypto['"]"#),
        js_pair: re(r"(\w+)\s*(?::|\bas\b)\s*(\w+)"),
        concat: re(r#"(["'])([^"'\\]*)\1\s*\+\s*(["'])([^"'\\]*)\3"#),
        java_const_use: re(r"(?<![\w.])([A-Z]\w*)\.([A-Z][A-Z0-9_]*)\b"),
        java_getinstance_name: re(r"\bgetInstance\s*\(\s*([A-Za-z_]\w*)\s*[,)]"),
        js_rel_require: re(
            r#"(?:const|let|var)\s+(?:\{([^}]*)\}|(\w+))\s*=\s*require\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)|import\s*\{([^}]*)\}\s*from\s*['"](\.{1,2}/[^'"]+)['"]"#,
        ),
        py_rel_import: re(r"^\s*from\s+(\.?)(\w+)\s+import\s+([\w\s,]+)$"),
        word: re(r"\w+"),
    })
}

const LIMIT: u64 = 1 << 20;
const JS_EXT: [&str; 6] = [".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"];

fn g(c: &Caps, i: usize) -> Option<&str> {
    c.get(i).and_then(|m| m.as_deref())
}

fn own(c: &fancy_regex::Captures<'_, str>) -> Caps {
    (0..c.len()).map(|i| c.get(i).map(|m| m.as_str().to_string())).collect()
}

fn caps(r: &Regex, s: &str) -> Vec<Caps> {
    r.captures_iter(s).filter_map(Result::ok).map(|c| own(&c)).collect()
}

/// re.match for patterns that begin with `^`.
fn is_match_at_start(r: &Regex, s: &str) -> Option<Caps> {
    r.captures(s).ok().flatten().map(|c| own(&c))
}

/// `_is_algorithm_name`
pub fn is_algorithm_name(value: &str) -> bool {
    static V: OnceLock<HashSet<String>> = OnceLock::new();
    let vocab = V.get_or_init(|| {
        pki_tables()["indirection"]["vocabulary"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
    });
    let head = py_strip(value).to_uppercase();
    if head.is_empty() {
        return false;
    }
    vocab.contains(&head) || vocab.contains(head.split('/').next().unwrap()) || algorithm_value(value).is_some()
}

/// `detectors._algorithm_value`
fn algorithm_value(value: &str) -> Option<String> {
    let v = py_strip(value).trim_matches(|c| c == '"' || c == '\'');
    let (head, rest) = v.split_once('/').unwrap_or((v, ""));
    if head.to_uppercase() == "AES" && rest.to_uppercase().starts_with("ECB") {
        return Some("AES-ECB".into());
    }
    pki_tables()["indirection"]["value_family"].get(head.to_uppercase()).and_then(|v| v.as_str()).map(str::to_string)
}

/// `_read`
fn read_other(path: &Path, root: &Path) -> Option<Vec<String>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > LIMIT {
        return None;
    }
    let (rp, rr) = (std::fs::canonicalize(path).ok()?, std::fs::canonicalize(root).ok()?);
    if !rp.starts_with(&rr) {
        return None;
    }
    let raw = std::fs::read(path).ok()?;
    Some(splitlines(&decode_text_replace(&raw)))
}

/// `_assigned_once`: the one value the pattern assigns `name` in these lines, if a name.
fn assigned_once(lines: &[String], name: &str, pattern: &str) -> Option<String> {
    let holding: Vec<&String> = lines.iter().filter(|t| t.contains(name)).collect();
    if holding.is_empty() {
        return None;
    }
    let assignment = re_cached(&pattern.replace("{name}", &esc(name)));
    let mut values = BTreeSet::new();
    for text in holding {
        for c in caps(&assignment, text) {
            values.insert(g(&c, 2).unwrap_or("").to_string());
        }
    }
    if values.len() == 1 {
        let v = values.into_iter().next().unwrap();
        return is_algorithm_name(&v).then_some(v);
    }
    None
}

const ASSIGN: &str = r#"(?:^|[\s{,]|\bexports\.|\bconst\s+|\blet\s+|\bvar\s+){name}\s*[:=]\s*(["'])([^"'\\]*)\1"#;

struct Alias {
    pattern: Regex,
    canonical: String,
    how: String,
    families: Option<BTreeSet<String>>,
}

/// `_rust_aliases`: (alias, path) of each `use path::Name as Alias;`, nested braces and several lines included.
fn rust_aliases(lines: &[String]) -> Vec<(String, String)> {
    static P: OnceLock<Regex> = OnceLock::new();
    let start = P.get_or_init(|| re(r"^(?:pub(?:\([^)]*\))?\s+)?use\s+"));
    let (mut out, mut held) = (vec![], String::new());
    for text in lines {
        let code = py_strip(text.split("//").next().unwrap_or(""));
        if held.is_empty() && !start.is_match(code).unwrap_or(false) {
            continue;
        }
        held = format!("{held} {code}");
        if code.contains(';') || held.chars().count() > 2000 {
            let tree = start.replace_all(py_strip(&held), "").into_owned();
            let tree = tree.split(';').next().unwrap_or("");
            if tree.contains(" as ") {
                let mut names = vec![];
                crate::symuse::rust_use(tree, "", &mut names);
                out.extend(names.into_iter().filter(|(local, path)| local != "_" && path.rsplit('.').next() != Some(local)).map(|(local, path)| (local, path.replace('.', "::"))));
            }
            held.clear();
        }
    }
    out
}

fn aliases(lines: &[String], ext: &str, families_of: &mut dyn FnMut(&str) -> BTreeSet<String>) -> Vec<Alias> {
    let p = pats();
    let mut out = vec![];
    if ext == ".rs" {
        let named = if lines.iter().any(|t| t.contains(" as ")) { rust_aliases(lines) } else { vec![] };
        for (alias, path) in named {
            let families = families_of(&format!("use {path};"));
            if !families.is_empty() {
                out.push(Alias {
                    pattern: re(&format!(r"(?<![\w.:]){}(?=\s*(?:::|\())", esc(&alias))),
                    how: format!("the alias {alias} for {path}"),
                    canonical: path,
                    families: Some(families),
                });
            }
        }
        return out;
    }
    if !(ext == ".py" || ext == ".go" || JS_EXT.contains(&ext)) {
        return out;
    }
    let mut in_import = false;
    for text in lines {
        if ext == ".go" {
            let stripped = py_strip(text);
            if stripped.starts_with("import (") {
                in_import = true;
                continue;
            }
            if in_import && stripped.starts_with(')') {
                in_import = false;
            }
            if !(in_import || stripped.starts_with("import ")) {
                continue;
            }
        }
        if ext == ".py" && text.contains(" as ") {
            if let Some(m) = is_match_at_start(&p.py_alias, text) {
                let module = is_match_at_start(&p.py_from, text);
                for c in caps(&p.py_as, g(&m, 1).unwrap_or("")) {
                    let (target, alias) = (g(&c, 1).unwrap(), g(&c, 2).unwrap());
                    let canonical = target.rsplit('.').next().unwrap();
                    if alias == canonical {
                        continue;
                    }
                    // The import's line, and the name with its module: `hashlib.md5`.
                    let mut f = families_of(py_strip(text));
                    if let Some(m) = &module {
                        f.extend(families_of(&format!("{}.{target}", g(m, 1).unwrap())));
                    }
                    if !f.is_empty() {
                        out.push(Alias {
                            pattern: re(&format!(r"(?<![\w.]){}(?=\s*[.(])", esc(alias))),
                            canonical: canonical.into(),
                            how: format!("the alias {alias} for {canonical}"),
                            families: Some(f),
                        });
                    }
                }
            }
        } else if ext == ".go" && text.contains('"') {
            if let Some(m) = is_match_at_start(&p.go_alias, text) {
                let alias = g(&m, 1).unwrap();
                if alias != "import" && alias != "_" {
                    let canonical = g(&m, 2).unwrap().rsplit('/').next().unwrap();
                    let f = if alias != canonical { families_of(py_strip(text)) } else { BTreeSet::new() };
                    if !f.is_empty() {
                        out.push(Alias {
                            pattern: re(&format!(r"(?<![\w.]){}(?=\.)", esc(alias))),
                            canonical: canonical.into(),
                            how: format!("the alias {alias} for {canonical}"),
                            families: Some(f),
                        });
                    }
                }
            }
        } else if JS_EXT.contains(&ext) && text.contains("crypto") {
            for m in caps(&p.js_destructure, text) {
                let inner = g(&m, 1).or(g(&m, 2)).unwrap_or("");
                for c in caps(&p.js_pair, inner) {
                    let (target, alias) = (g(&c, 1).unwrap(), g(&c, 2).unwrap());
                    if alias != target {
                        out.push(Alias {
                            pattern: re(&format!(r"(?<![\w.]){}(?=\s*\()", esc(alias))),
                            canonical: target.into(),
                            how: format!("the alias {alias} for {target}"),
                            families: None,
                        });
                    }
                }
            }
        }
    }
    out
}

struct Constant {
    pattern: Regex,
    /// The replacement, `$`-expanded (`${1}` for Python's `\g<1>`).
    value: String,
    how: String,
}

fn dollar(s: &str) -> String {
    s.replace('$', "$$")
}

fn constants(path: &Path, lines: &[String], ext: &str, root: &Path) -> Vec<Constant> {
    let p = pats();
    let mut out = vec![];
    let here = path.parent().unwrap_or(Path::new("."));
    let stem = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    if ext == ".java" {
        let mut classes: HashMap<String, Option<Vec<String>>> = HashMap::new();
        for text in lines.iter().filter(|t| t.contains('(')) {
            // A use is `Class.NAME`: a dot and then an ASCII capital, or no match at all.
            if !text.as_bytes().windows(2).any(|w| w[0] == b'.' && w[1].is_ascii_uppercase()) {
                continue;
            }
            for c in caps(&p.java_const_use, text) {
                let (cls, name) = (g(&c, 1).unwrap().to_string(), g(&c, 2).unwrap().to_string());
                let other = classes
                    .entry(cls.clone())
                    .or_insert_with(|| if cls != stem { read_other(&here.join(format!("{cls}.java")), root) } else { None });
                let Some(other) = other else { continue };
                if let Some(value) = assigned_once(other, &name, r#"\bstatic\s+final\s+String\s+{name}\s*=\s*(")([^"]*)"\s*;"#) {
                    out.push(Constant {
                        pattern: re(&format!(r"(?<![\w.]){cls}\.{name}\b")),
                        value: dollar(&format!("\"{value}\"")),
                        how: format!("the constant {cls}.{name} in {cls}.java"),
                    });
                }
            }
        }
        let mut names = BTreeSet::new();
        for text in lines.iter().filter(|t| t.contains("getInstance")) {
            for c in caps(&p.java_getinstance_name, text) {
                names.insert(g(&c, 1).unwrap().to_string());
            }
        }
        for name in names {
            let assignment = re(&format!(r#"\b(?:final\s+)?String\s+{}\s*=\s*"([^"\\]+)"\s*;"#, esc(&name)));
            let mut values = BTreeSet::new();
            for text in lines.iter().filter(|t| t.contains(name.as_str())) {
                for c in caps(&assignment, text) {
                    values.insert(g(&c, 1).unwrap().to_string());
                }
            }
            // Row 1025: assigned another name later (`if (b) a = "RSA";`), it is a choice of two.
            let again = re(&format!(r#"(?:^|[;{{}})])\s*{}\s*=\s*"([^"\\]+)"\s*;"#, esc(&name)));
            for text in lines.iter().filter(|t| t.contains(name.as_str())) {
                for c in caps(&again, text) {
                    values.insert(g(&c, 1).unwrap().to_string());
                }
            }
            if values.len() == 1 {
                let value = values.into_iter().next().unwrap();
                out.push(Constant {
                    pattern: re(&format!(r"(\bgetInstance\s*\(\s*){name}\b")),
                    value: format!("${{1}}\"{}\"", dollar(&value)),
                    how: format!("the constant {name} of this file"),
                });
                continue;
            }
            let parameter = re(&format!(r"\b(\w+)\s*\(([^()]*\bString\s+{}\b[^()]*)\)\s*(?:throws\s+[\w.,\s]+)?\{{", esc(&name)));
            let mut methods = BTreeSet::new();
            for text in lines {
                for m in caps(&parameter, text) {
                    let method = g(&m, 1).unwrap();
                    if !["if", "for", "while", "switch", "catch"].contains(&method) {
                        methods.insert((method.to_string(), g(&m, 2).unwrap().to_string()));
                    }
                }
            }
            if methods.len() != 1 {
                continue;
            }
            let (method, params) = methods.into_iter().next().unwrap();
            let names: Vec<String> = params
                .split(',')
                .map(|p| {
                    let s = py_strip(p);
                    if s.is_empty() { String::new() } else { s.split(crate::text::is_py_space).filter(|x| !x.is_empty()).last().unwrap_or("").to_string() }
                })
                .collect();
            let Some(position) = names.iter().position(|n| *n == name) else { continue };
            let calls = re(&format!(r"(?<![\w.]){}\s*\(([^()]*)\)", esc(&method)));
            let mut passed = BTreeSet::new();
            for text in lines {
                if parameter.is_match(text).unwrap_or(false) {
                    continue;
                }
                for m in caps(&calls, text) {
                    let args: Vec<&str> = g(&m, 1).unwrap().split(',').map(py_strip).collect();
                    if position < args.len() {
                        passed.insert(args[position].to_string());
                    }
                }
            }
            if passed.len() == 1 {
                let literal = passed.into_iter().next().unwrap();
                let whole = literal.len() >= 2
                    && literal.starts_with('"')
                    && literal.ends_with('"')
                    && !literal[1..literal.len() - 1].contains(['"', '\\'])
                    && literal.len() > 2;
                if whole && is_algorithm_name(&literal[1..literal.len() - 1]) {
                    out.push(Constant {
                        pattern: re(&format!(r"(\bgetInstance\s*\(\s*){name}\b")),
                        value: format!("${{1}}{}", dollar(&literal)),
                        how: format!("the parameter {name} of {method}, given {literal} in this file"),
                    });
                }
            }
        }
    } else if JS_EXT.contains(&ext) {
        for text in lines {
            for m in caps(&p.js_rel_require, text) {
                let names = g(&m, 1).or(g(&m, 4));
                let module = g(&m, 2);
                let spec = g(&m, 3).or(g(&m, 5)).unwrap_or("");
                let mut other = None;
                for suffix in ["", ".js", ".mjs", ".cjs", ".ts", "/index.js"] {
                    other = read_other(&here.join(format!("{spec}{suffix}")), root);
                    if other.is_some() {
                        break;
                    }
                }
                let Some(other) = other else { continue };
                if let Some(names) = names.filter(|n| !n.is_empty()) {
                    for part in names.split(',') {
                        let bits: Vec<&str> = p.word.find_iter(part).filter_map(Result::ok).map(|m| m.as_str()).collect();
                        if bits.is_empty() {
                            continue;
                        }
                        let (source, local) = (bits[0], bits[bits.len() - 1]);
                        if let Some(value) = assigned_once(&other, source, ASSIGN) {
                            out.push(Constant {
                                pattern: re(&format!(r#"(?<![\w.'"]){local}\b(?!\s*[:=(])"#)),
                                value: dollar(&format!("'{value}'")),
                                how: format!("the constant {source} in {spec}"),
                            });
                        }
                    }
                } else if let Some(module) = module.filter(|m| !m.is_empty()) {
                    let joined = lines.join("\n");
                    let mre = re(&format!(r"\b{module}\.(\w+)"));
                    let found: BTreeSet<String> = caps(&mre, &joined).iter().map(|c| g(c, 1).unwrap().to_string()).collect::<BTreeSet<String>>();
                    for name in found {
                        if let Some(value) = assigned_once(&other, &name, ASSIGN) {
                            out.push(Constant {
                                pattern: re(&format!(r"(?<![\w.]){module}\.{name}\b")),
                                value: dollar(&format!("'{value}'")),
                                how: format!("the constant {name} in {spec}"),
                            });
                        }
                    }
                }
            }
        }
    } else if ext == ".py" {
        for text in lines {
            let Some(m) = is_match_at_start(&p.py_rel_import, text) else { continue };
            let module = g(&m, 2).unwrap();
            let Some(other) = read_other(&here.join(format!("{module}.py")), root) else { continue };
            for w in p.word.find_iter(g(&m, 3).unwrap()).filter_map(Result::ok) {
                let name = w.as_str();
                if let Some(value) = assigned_once(&other, name, r#"^{name}\s*(?::\s*\w+\s*)?=\s*(["'])([^"'\\]*)\1"#) {
                    out.push(Constant {
                        pattern: re(&format!(r#"(?<![\w.'"]){name}\b(?!\s*=)"#)),
                        value: dollar(&format!("\"{value}\"")),
                        how: format!("the constant {name} in {module}.py"),
                    });
                }
            }
        }
    }
    out
}

fn sub(r: &Regex, rep: &str, text: &str) -> String {
    r.replace_all(text, rep).into_owned()
}

/// `_fold`
fn fold(text: &str) -> String {
    let p = pats();
    let mut text = text.to_string();
    loop {
        let previous = text.clone();
        text = p
            .concat
            .replace_all(&previous, |c: &fancy_regex::Captures<'_, str>| {
                let c = own(c);
                let c = &c;
                let joined = format!("{}{}", g(c, 2).unwrap(), g(c, 4).unwrap());
                if is_algorithm_name(&joined) { format!("{}{}{}", g(c, 1).unwrap(), joined, g(c, 1).unwrap()) } else { g(c, 0).unwrap().to_string() }
            })
            .into_owned();
        if text == previous {
            return text;
        }
    }
}

/// `resolve`: the rows reached only through an alias, a folded literal or another file's constant.
/// One takes the place of a row of `found` that is only a comment's word or a variable's name.
pub fn resolve(path: &Path, ctx: &FileCtx, found: &mut [Finding], root: &Path) -> Vec<Finding> {
    let p = pats();
    let ext = ctx.ext;
    // Row 1016: a call over several lines is read on its first one (statements.rs).
    let (whole, spans) = crate::statements::whole_lines(ctx.lines, ext);
    let lines: &[String] = &whole;
    let first_of: HashMap<usize, usize> = spans.iter().flat_map(|&(a, b)| (a..=b).map(move |n| (n + 1, a + 1))).collect();
    // S2 (0.63.0): the families an import names, read from the import alone; a row of it in `found` is
    // gone once the family is spelled plainly anywhere in the file.
    let mut known: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut families_of = |text: &str| -> BTreeSet<String> {
        if let Some(f) = known.get(text) {
            return f.clone();
        }
        let alone = [text.to_string()];
        let mut families = BTreeSet::new();
        for f in scan_source_file(&FileCtx { rel_path: ctx.rel_path, ext: ctx.ext, in_test_code: ctx.in_test_code, lines: &alone, raw: ctx.raw }, false) {
            if f.evidence_kind == "comment" || f.evidence_kind == "ban" {
                continue;
            }
            // One import path of two families: Go's crypto/des and RustCrypto's des (_MEMBERS).
            if f.algorithm == "DES" || f.algorithm == "3DES" {
                families.extend(["DES".to_string(), "3DES".to_string()]);
            } else {
                families.insert(f.algorithm);
            }
        }
        known.insert(text.to_string(), families.clone());
        families
    };
    let al = aliases(lines, ext, &mut families_of);
    let co = constants(path, lines, ext, root);
    let mut changed: BTreeMap<usize, (String, Vec<String>, Option<BTreeSet<String>>)> = BTreeMap::new();
    for (i, text) in lines.iter().enumerate() {
        if al.is_empty() && co.is_empty() && !(text.contains('+') && (text.contains('"') || text.contains('\''))) {
            continue;
        }
        let number = i + 1;
        let mut new = text.clone();
        let mut how: Vec<String> = vec![];
        let mut allowed: Option<BTreeSet<String>> = None;
        for a in &al {
            let replaced = sub(&a.pattern, &a.canonical.replace('$', "$$"), &new);
            if replaced != new {
                new = replaced;
                how.push(a.how.clone());
                if let Some(f) = &a.families {
                    allowed.get_or_insert_with(BTreeSet::new).extend(f.iter().cloned());
                }
            }
        }
        if !co.is_empty()
            && new.contains('(')
            && !(p.js_rel_require.is_match(text).unwrap_or(false) || is_match_at_start(&p.py_rel_import, text).is_some())
        {
            for c in &co {
                if !new.contains('(') {
                    break;
                }
                let replaced = sub(&c.pattern, &c.value, &new);
                if replaced != new {
                    new = replaced;
                    how.push(c.how.clone());
                }
            }
        }
        if new.contains('+') && (new.contains('"') || new.contains('\'')) {
            let folded = fold(&new);
            if folded != new {
                new = folded;
                how.push("literals concatenated on the line".into());
            }
        }
        if &new != text {
            changed.insert(number, (new, how, allowed));
        }
    }
    if changed.is_empty() {
        return vec![];
    }
    let rewritten: Vec<String> =
        lines.iter().enumerate().map(|(i, t)| changed.get(&(i + 1)).map(|c| c.0.clone()).unwrap_or_else(|| t.clone())).collect();
    let mut have: HashSet<(usize, String)> = HashSet::new();
    let mut weak: HashMap<(usize, String), usize> = HashMap::new();
    for (i, f) in found.iter().enumerate() {
        let place = (first_of.get(&f.line).copied().unwrap_or(f.line), f.algorithm.clone());
        if f.evidence_kind == "comment" || f.evidence_kind == "identifier" {
            weak.entry(place).or_insert(i);
        } else {
            have.insert(place);
        }
    }
    let rctx = FileCtx { rel_path: ctx.rel_path, ext: ctx.ext, in_test_code: ctx.in_test_code, lines: &rewritten, raw: ctx.raw };
    let mut out = vec![];
    for mut f in scan_source_file(&rctx, false) {
        let Some((_, how, allowed)) = changed.get(&f.line) else { continue };
        if have.contains(&(f.line, f.algorithm.clone())) || f.evidence_kind == "comment" || f.evidence_kind == "ban" {
            continue;
        }
        if allowed.as_ref().is_some_and(|a| !a.contains(&f.algorithm)) {
            continue;
        }
        have.insert((f.line, f.algorithm.clone()));
        f.excerpt = take_chars(py_strip(&lines[f.line - 1]), 200);
        f.description = format!("{}; read through {}", f.description, how.join(", "));
        match weak.get(&(f.line, f.algorithm.clone())) {
            None => out.push(f),
            Some(&i) if f.evidence_kind != "identifier" => found[i] = f,
            Some(_) => {}
        }
    }
    out
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = pats();
}
