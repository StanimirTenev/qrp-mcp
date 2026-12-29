//! What a function of the scanned tree does, read from its body (qrp-mcp's `bodies`, row 1031, third part).
//!
//! `notuse` takes a name for an operation from its words: `rsa_sign(...)`. Such a word is no proof, so
//! `Tree::says` asks where the call goes: to a library the scanner's own tables name
//! (rules/operation_roots.json): `use`; to a function or a macro of the tree: its body is read, and the
//! bodies of the functions of the tree it calls, three deep. One that reaches a call of such a library is a
//! `use`; one that computes itself is `own`; one that was read whole and does neither is `idle`; where
//! definitions differ, or something in it cannot be followed, and anywhere else: `open`.
//!
//! C and C++, Go, Rust, Java and C#. The text is first made ASCII, one byte for one character, so that
//! every length here is the one Python counts.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use regex::Regex;
use serde_json::Value;

/// The same bytes as qrp-mcp's data/operation_roots.json (tests in both languages).
pub const ROOTS: &str = include_str!("../rules/operation_roots.json");

const DEEP: usize = 3;
const MOST: usize = 40;
const LONGEST: usize = 60_000;
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
const NO_CALL: &[&str] = &[
    "if", "for", "while", "switch", "catch", "foreach", "using", "lock", "synchronized", "fixed", "return", "sizeof", "defined", "match", "loop", "else", "do",
    "func", "fn", "new", "delete", "throw", "typeof", "alignof", "decltype", "and", "or", "not", "in", "case", "go", "defer", "select", "static_cast",
    "reinterpret_cast", "const_cast", "dynamic_cast",
];
const GO_BUILT_IN: &[&str] = &[
    "append", "cap", "clear", "close", "complex", "copy", "delete", "imag", "len", "make", "max", "min", "new", "panic", "print", "println", "real", "recover",
    "string", "byte", "rune", "error", "bool", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "float32",
    "float64",
];
/// Modular exponentiation by the language's own big numbers.
const POWERS: [&str; 5] = ["modpow", "powm", "modexp", "expmod", "exptmod"];

struct Roots {
    prefixes: Vec<String>,
    c_names: HashSet<String>,
    go_paths: HashSet<String>,
    go_last: HashSet<String>,
    go_parents: Vec<String>,
    crates: HashSet<String>,
    packages: Vec<String>,
    classes: HashSet<String>,
    cs_classes: HashSet<String>,
    families: HashSet<String>,
}

fn roots() -> &'static Roots {
    static R: OnceLock<Roots> = OnceLock::new();
    R.get_or_init(|| {
        let v: Value = serde_json::from_str(ROOTS).expect("operation_roots.json");
        let list = |k: &str| -> Vec<String> { v[k].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect() };
        let set = |k: &str| -> HashSet<String> { list(k).into_iter().collect() };
        let go_paths: HashSet<String> = list("go").iter().map(|p| unversioned(p)).collect();
        Roots {
            prefixes: list("c_prefixes"),
            c_names: set("c_names"),
            go_last: go_paths.iter().map(|p| last_of(p, '/').to_string()).filter(|p| !matches!(p.as_str(), "" | "crypto" | "go" | "rand" | "auth")).collect(),
            go_paths,
            go_parents: list("go").into_iter().filter(|p| p.ends_with('/')).collect(),
            crates: set("rust"),
            packages: list("java"),
            classes: set("java_classes"),
            cs_classes: set("cs_classes"),
            families: set("families"),
        }
    })
}

struct Re {
    head: Regex,
    define: Regex,
    go: Regex,
    rs: Regex,
    go_import: Regex,
    rs_use: Regex,
    java_import: Regex,
    rs_type: Regex,
    builds: Regex,
}

fn re() -> &'static Re {
    static R: OnceLock<Re> = OnceLock::new();
    R.get_or_init(|| {
        let r = |s: &str| Regex::new(s).expect("a pattern of bodies");
        Re {
            head: r(r"\)[ \t\r\n]*(?:(?:const|noexcept|override|final|throws[^{};()]*)[ \t\r\n]*)*\{"),
            define: r(r"(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_][A-Za-z0-9_]*)"),
            go: r(r"(?m)^func[ \t]*(?:\([^()\n]*\)[ \t]*)?([A-Za-z_][A-Za-z0-9_]*)"),
            rs: r(r"\bfn[ \t]+([A-Za-z_][A-Za-z0-9_]*)"),
            go_import: r(r#"(?m)^[ \t]*(?:import[ \t]+)?(?:([A-Za-z0-9_.]+)[ \t]+)?"([^"\n]+)""#),
            rs_use: r(r"(?m)^[ \t]*(?:pub(?:\([a-z]+\))?[ \t]+)?use[ \t]+(?:::)?([A-Za-z0-9_]+)([^;]*);"),
            java_import: r(r"(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?([A-Za-z0-9_.]+)\.([A-Za-z0-9_]+|\*)[ \t]*;"),
            rs_type: r(r"\b(?:struct|enum|union|trait|type|for|impl(?:<[^<>{};]*>)?)[ \t]+([A-Za-z_][A-Za-z0-9_]*)"),
            builds: r(r"[A-Za-z0-9_\]]\{|\bnew\b|\breturn[ \t]+[|{(]*func\b"),
        }
    })
}

fn lang_of(ext: &str) -> Option<&'static str> {
    Some(match ext {
        ".c" | ".h" | ".cc" | ".cpp" | ".cxx" | ".hpp" | ".hh" | ".inc" => "c",
        ".go" => "go",
        ".rs" => "rs",
        ".java" => "java",
        ".cs" => "cs",
        _ => return None,
    })
}

fn wordy(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// A slice as Python cuts it.
fn cut(text: &str, a: usize, b: usize) -> &str {
    let b = b.min(text.len());
    if a < b { &text[a..b] } else { "" }
}

fn last_of(text: &str, by: char) -> &str {
    text.rsplit(by).next().unwrap_or("")
}

fn dir_of(path: &str) -> &str {
    path.rfind('/').map_or("", |i| &path[..i])
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

fn versioned(part: &str) -> bool {
    part.strip_prefix('v').is_some_and(digits)
}

/// A Go module's path without its major version: github.com/golang-jwt/jwt/v5.
fn unversioned(path: &str) -> String {
    path.split('/').enumerate().filter(|(i, p)| *i == 0 || !versioned(p)).map(|(_, p)| p).collect::<Vec<_>>().join("/")
}

/// Whether a package is named after an algorithm: ed25519_dalek, p256, go-rsa.
fn named_after(name: &str) -> bool {
    name.to_ascii_lowercase().split(['-', '_']).any(|w| roots().families.contains(w))
}

/// The names in a text; `0x1F` gives `x1F`.
fn named(text: &str) -> Vec<&str> {
    let (b, mut i, mut out) = (text.as_bytes(), 0, vec![]);
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let from = i;
            while i < b.len() && wordy(b[i]) {
                i += 1;
            }
            out.push(&text[from..i]);
        } else {
            i += 1;
        }
    }
    out
}

fn line_start(text: &str, at: usize) -> usize {
    memchr::memrchr(b'\n', &text.as_bytes()[..at]).map_or(0, |i| i + 1)
}

/// (name, where its parameters or a macro's text begin) of every definition, in one pass.
fn definitions<'a>(text: &'a str, lang: &str) -> Vec<(&'a str, usize)> {
    let all = |r: &Regex| r.captures_iter(text).map(|m| (m.get(1).unwrap().as_str(), m.get(0).unwrap().end())).collect::<Vec<_>>();
    match lang {
        "go" => return all(&re().go),
        "rs" => return all(&re().rs),
        _ => {}
    }
    let (b, mut out) = (text.as_bytes(), vec![]);
    for m in re().head.find_iter(text) {
        let stop = m.start().saturating_sub(3000);
        let (mut depth, mut open) = (0i64, None);
        for i in (stop..=m.start()).rev() {
            match b[i] {
                b')' => depth += 1,
                b'(' => {
                    depth -= 1;
                    if depth == 0 {
                        open = Some(i);
                        break;
                    }
                }
                b';' | b'{' | b'}' => break,
                _ => {}
            }
        }
        let Some(i) = open else { continue };
        let mut end = i;
        while end > 0 && blank(b[end - 1]) {
            end -= 1;
        }
        let mut start = end;
        while start > 0 && wordy(b[start - 1]) {
            start -= 1;
        }
        let name = &text[start..end];
        if !name.is_empty() && !b[start].is_ascii_digit() && !NO_CALL.contains(&name)
            && !(lang == "c" && text[line_start(text, start)..start].trim_start_matches([' ', '\t']).starts_with('#'))
        {
            out.push((name, i));
        }
    }
    if lang == "c" {
        out.extend(all(&re().define));
    }
    out
}

/// The body that begins after `at`, its strings and comments blanked, or None where there is none.
fn code_of(text: &str, at: usize, lang: &str, is_macro: bool) -> Option<String> {
    let b = text.as_bytes();
    let find = |c: u8, from: usize| b.get(from..).and_then(|part| memchr::memchr(c, part)).map(|i| from + i);
    let (mut out, mut i, mut depth, mut round, mut began) = (String::new(), at, 0i64, 0i64, is_macro);
    if is_macro && b.get(i) == Some(&b'(') {
        i = find(b')', i)? + 1;
    }
    while i < b.len() && out.len() < LONGEST {
        let (c, next) = (b[i], b.get(i + 1).copied().unwrap_or(0));
        if (c, next) == (b'/', b'/') {
            i = find(b'\n', i)?;
            continue;
        }
        if (c, next) == (b'/', b'*') {
            i = memchr::memmem::find(b.get(i + 2..)?, b"*/")? + i + 4;
            out.push(' ');
            continue;
        }
        if c == b'#' && lang == "c" && !is_macro && text[line_start(text, i)..i].trim_matches([' ', '\t']).is_empty() {
            i = find(b'\n', i)?; // #if AT_LEAST(1, 1): no call of the body
            continue;
        }
        if c == b'\n' && is_macro {
            let mut back = i as i64 - 1;
            while back > at as i64 && b[back as usize] == b'\r' {
                back -= 1;
            }
            if back < 0 || b[back as usize] != b'\\' {
                return Some(out);
            }
        }
        if matches!(c, b'"' | b'`') || c == b'\'' && (next == b'\\' || b.get(i + 2) == Some(&b'\'')) {
            i += 1;
            while i < b.len() && b[i] != c {
                i += if b[i] == b'\\' && c != b'`' { 2 } else { 1 };
            }
            i += 1;
            out.push('"');
            continue;
        }
        if !is_macro {
            if !began {
                round += (c == b'(') as i64 - (c == b')') as i64;
                if round <= 0 && (matches!(c, b';' | b'}') || c == b'\n' && lang == "go") {
                    return None; // a declaration
                }
                if c == b'{' && round <= 0 {
                    (began, depth) = (true, 1);
                }
                i += 1;
                continue;
            }
            depth += (c == b'{') as i64 - (c == b'}') as i64;
            if depth == 0 {
                return Some(out);
            }
        }
        out.push(c as char);
        i += 1;
    }
    (is_macro && i >= b.len()).then_some(out)
}

/// Back from `end` to the bracket that opens what closes there, no further than 200.
fn back_over(b: &[u8], end: usize, open: u8, close: u8, stop: &[u8]) -> usize {
    let (mut back, mut depth) = (end, 0i64);
    while back > 0 && end - back < 200 && !stop.contains(&b[back - 1]) {
        back -= 1;
        depth += (b[back] == close) as i64 - (b[back] == open) as i64;
        if depth == 0 {
            break;
        }
    }
    back
}

/// The calls of a body as the parts of their names, and whether one goes through a pointer.
fn calls(code: &str) -> (Vec<Vec<&str>>, bool) {
    let (b, mut out, mut pointer) = (code.as_bytes(), vec![], false);
    for at in memchr::memchr_iter(b'(', b) {
        let mut end = at;
        while end > 0 && blank(b[end - 1]) {
            end -= 1;
        }
        if end > 0 && b[end - 1] == b'!' {
            end -= 1;
        }
        if end > 0 && b[end - 1] == b'>' && !(end > 1 && matches!(b[end - 2], b'-' | b'=')) {
            let back = back_over(b, end, b'<', b'>', b";{}"); // name<T>(
            if b[back] == b'<' {
                end = if back >= 2 && &b[back - 2..back] == b"::" { back - 2 } else { back };
            }
        }
        if end > 0 && b[end - 1] == b')' {
            let back = back_over(b, end, b'(', b')', b"");
            pointer |= cut(code, back, back + 2) == "(*" && cut(code, back + 2, end - 1).trim_matches(SPACE).chars().last().is_some_and(|c| c != '*');
            continue;
        }
        let mut parts: Vec<&str> = vec![];
        while end > 0 {
            let mut start = end;
            while start > 0 && wordy(b[start - 1]) {
                start -= 1;
            }
            if start == end || b[start].is_ascii_digit() {
                break;
            }
            parts.push(&code[start..end]);
            if start > 0 && b[start - 1] == b'.' {
                end = start - 1;
                if end > 0 && b[end - 1] == b')' {
                    end = back_over(b, end, b'(', b')', b""); // ecdh.P256().GenerateKey(
                }
            } else if start > 1 && matches!(&b[start - 2..start], b"::" | b"->") {
                end = start - 2;
            } else {
                break;
            }
        }
        parts.reverse();
        if parts.last().is_some_and(|p| !NO_CALL.contains(p)) {
            out.push(parts);
        }
    }
    (out, pointer)
}

/// Whether a body works on bits or modulo a number: two such operators or more.
fn computes(code: &str) -> bool {
    let (b, mut n) = (code.as_bytes(), 0);
    for (i, c) in b.iter().enumerate() {
        if matches!(c, b'^' | b'%') {
            n += 1;
        } else if matches!(c, b'<' | b'>') && b.get(i + 1) == Some(c) && !(i > 0 && b[i - 1] == *c) {
            let mut at = i + 2;
            while matches!(b.get(at), Some(b' ' | b'=')) {
                at += 1;
            }
            n += b.get(at).is_some_and(u8::is_ascii_digit) as i32;
        }
    }
    n > 1
}

fn compares(code: &str) -> bool {
    ["==", "!=", "<=", ">=", "&&", "||"].iter().any(|two| code.contains(two))
}

/// Whether a body fills what it was given: `p->a = x`, `out[i] = x`, `*p = x`, or copies into it.
fn writes(code: &str) -> bool {
    let b = code.as_bytes();
    for i in memchr::memchr_iter(b'=', b) {
        if b.get(i + 1) == Some(&b'=') || i > 0 && matches!(b[i - 1], b'=' | b'!' | b'<' | b'>') {
            continue;
        }
        let mut start = i;
        while start > 0 && !b";{}(,\n".contains(&b[start - 1]) {
            start -= 1;
        }
        let whole = code[start..i].trim_matches(SPACE);
        let left = code[start..i].trim_matches([' ', '\t', '\r', '\n', '+', '-', '*', '/', '|', '&', '^', '%']);
        if left.ends_with(']') && !left.split('[').next().unwrap_or("").contains(' ') || left.contains("->") || left.contains('.') || whole.starts_with('*') {
            return true;
        }
    }
    ["memcpy", "memset", "memmove"].iter().any(|w| code.contains(w))
}

/// A definition: its file, where its parameters begin, whether it is a macro.
type Def = (usize, usize, bool);
/// Language, name, file (where that file defines it itself), what chose the definitions, how deep.
type Key = (&'static str, String, usize, String, usize);

const NO_FILE: usize = usize::MAX;

#[derive(Default)]
struct Index {
    names: HashMap<&'static str, HashMap<String, Vec<Def>>>,
    types: HashMap<String, HashSet<usize>>,
}

#[derive(Default)]
struct Imported {
    /// The name a file uses -> the package or the crate.
    of: HashMap<String, String>,
    /// Java: a class -> its packages.
    packages: HashMap<String, Vec<String>>,
}

/// The functions of the files that were read. `verb` says what a name's words mean (`notuse::verb`).
pub struct Tree {
    root: PathBuf,
    files: Vec<String>,
    number: HashMap<String, usize>,
    verb: fn(&[&str], &str) -> &'static str,
    index: OnceLock<Index>,
    said: Mutex<HashMap<Key, (&'static str, bool)>>,
    imports: Mutex<HashMap<String, Arc<Imported>>>,
    holders: Mutex<HashMap<String, bool>>,
    kept: Mutex<HashMap<String, Arc<String>>>,
}

impl Tree {
    pub fn new(files: &[String], root: &Path, verb: fn(&[&str], &str) -> &'static str) -> Tree {
        Tree {
            root: root.to_path_buf(),
            files: files.to_vec(),
            number: files.iter().enumerate().map(|(i, f)| (f.clone(), i)).collect(),
            verb,
            index: OnceLock::new(),
            said: Mutex::default(),
            imports: Mutex::default(),
            holders: Mutex::default(),
            kept: Mutex::default(),
        }
    }

    fn read(&self, path: &str) -> String {
        let Ok(raw) = std::fs::read(self.root.join(path)) else { return String::new() };
        let text = crate::text::splitlines(&crate::text::decode_text(&raw)).join("\n");
        if text.is_ascii() { text } else { text.chars().map(|c| if c.is_ascii() { c } else { '\x01' }).collect() }
    }

    fn text(&self, path: &str) -> Arc<String> {
        if let Some(t) = self.kept.lock().unwrap().get(path) {
            return t.clone();
        }
        let t = Arc::new(self.read(path));
        let mut kept = self.kept.lock().unwrap();
        if kept.len() > 64 {
            kept.clear();
        }
        kept.insert(path.to_string(), t.clone());
        t
    }

    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            let files: Vec<String> = self.files.iter().filter(|p| lang_of(&crate::preproc::suffix_lower(p)).is_some()).cloned().collect();
            let found = crate::text::par_map(&files, |path| {
                let lang = lang_of(&crate::preproc::suffix_lower(path)).unwrap();
                let text = self.read(path);
                let types: Vec<String> = if lang == "rs" { re().rs_type.captures_iter(&text).map(|m| m[1].to_string()).collect() } else { vec![] };
                let names: Vec<(String, usize, bool)> = definitions(&text, lang).into_iter()
                    .map(|(w, at)| (w.to_string(), at, lang == "c" && (text.as_bytes().get(at) != Some(&b'(') || defines_macro(&text, at, w.len()))))
                    .collect();
                (lang, types, names)
            });
            let mut index = Index::default();
            for (path, (lang, types, names)) in files.iter().zip(found) {
                let n = self.number[path];
                for t in types {
                    index.types.entry(t).or_default().insert(n);
                }
                let into = index.names.entry(lang).or_default();
                for (word, at, is_macro) in names {
                    into.entry(word).or_default().push((n, at, is_macro));
                }
            }
            index
        })
    }

    fn defined(&self, lang: &str, name: &str) -> &[Def] {
        self.index().names.get(lang).and_then(|n| n.get(name)).map_or(&[], Vec::as_slice)
    }

    /// The definitions a call can reach, and what chose them: Go's by the package, the others' by the type it is made on.
    fn find(&self, parts: &[&str], path: &str, lang: &str) -> (String, Vec<Def>) {
        let name = parts[parts.len() - 1];
        let found = self.defined(lang, name);
        if found.is_empty() || lang == "c" {
            return (String::new(), found.to_vec());
        }
        let head = if parts.len() > 1 { parts[parts.len() - 2] } else { "" };
        let keep = |f: &dyn Fn(usize) -> bool| found.iter().filter(|d| f(d.0)).copied().collect::<Vec<Def>>();
        if lang == "go" {
            if head.is_empty() {
                let package = dir_of(path);
                return (package.to_string(), if GO_BUILT_IN.contains(&name) { vec![] } else { keep(&|f| dir_of(&self.files[f]) == package) });
            }
            let package = if parts.len() == 2 { self.imported(path, lang).of.get(parts[0]).cloned() } else { None };
            let Some(package) = package else { return (String::new(), found.to_vec()) }; // a method: any type's
            let whole = unversioned(&package);
            let last = last_of(&whole, '/');
            let outside = package.split('/').next().unwrap_or("").contains('.');
            let chosen = if outside { keep(&|f| last_of(dir_of(&self.files[f]), '/') == last) } else { vec![] };
            return (package, chosen);
        }
        let capital = head.as_bytes().first().is_some_and(u8::is_ascii_uppercase);
        if capital && lang != "rs" {
            let stem = |f: usize| {
                let file = last_of(&self.files[f], '/');
                file.rfind('.').map_or(file, |i| &file[..i])
            };
            return (head.to_string(), keep(&|f| stem(f) == head));
        }
        if head == "Self" {
            return (format!("{head}{path}"), keep(&|f| self.files[f] == path));
        }
        if capital {
            let types = self.index().types.get(head);
            return (head.to_string(), keep(&|f| types.is_some_and(|t| t.contains(&f))));
        }
        (String::new(), found.to_vec())
    }

    /// Go's own functions and the packages it comes with that are no cryptography: `len(x)`, `fmt.Errorf`.
    fn harmless(&self, parts: &[&str], path: &str, lang: &str) -> bool {
        if lang != "go" {
            return false;
        }
        if parts.len() == 1 {
            return GO_BUILT_IN.contains(&parts[0]);
        }
        self.imported(path, lang).of.get(parts[0]).is_some_and(|package| {
            let first = package.split('/').next().unwrap_or("");
            !first.contains('.') && first != "crypto"
        })
    }

    // -- a known library

    fn imported(&self, path: &str, lang: &str) -> Arc<Imported> {
        if let Some(i) = self.imports.lock().unwrap().get(path) {
            return i.clone();
        }
        let text = self.text(path);
        let mut found = Imported::default();
        match lang {
            "go" => {
                for m in re().go_import.captures_iter(&text) {
                    let parts: Vec<&str> = m[2].split('/').collect();
                    let n = parts.len();
                    let last = if n > 1 && versioned(parts[n - 1]) { parts[n - 2] } else { parts[n - 1] };
                    found.of.insert(m.get(1).map_or(last, |g| g.as_str()).to_string(), m[2].to_string());
                }
            }
            "rs" => {
                for m in re().rs_use.captures_iter(&text) {
                    for word in named(m.get(2).unwrap().as_str()) {
                        found.of.insert(word.to_string(), m[1].to_string());
                    }
                }
            }
            "java" => {
                for m in re().java_import.captures_iter(&text) {
                    found.packages.entry(m[2].to_string()).or_default().push(m[1].to_string());
                }
            }
            _ => {}
        }
        let found = Arc::new(found);
        self.imports.lock().unwrap().insert(path.to_string(), found.clone());
        found
    }

    /// Whether a package, a crate or a class is one of a known library, as this file imports it.
    fn head_known(&self, head: &str, path: &str, lang: &str) -> bool {
        let (r, found) = (roots(), self.imported(path, lang));
        let small = head == head.to_ascii_lowercase();
        match lang {
            "go" => {
                let Some(whole) = found.of.get(head) else { return r.go_last.contains(head) || small && named_after(head) };
                let whole = unversioned(whole);
                r.go_paths.contains(&whole) || r.go_parents.iter().any(|p| whole.starts_with(p.as_str()))
                    || whole.split('/').next().unwrap_or("").contains('.') && named_after(last_of(&whole, '/'))
            }
            "rs" => {
                let krate = found.of.get(head).map_or(head, String::as_str);
                r.crates.contains(krate)
                    || !matches!(krate, "crate" | "self" | "super") && named_after(krate) && self.defined("rs", krate).is_empty()
                        && (found.of.contains_key(head) || head != head.to_ascii_uppercase() && small)
            }
            "java" => {
                found.packages.get(head).is_some_and(|ps| ps.iter().any(|p| r.packages.iter().any(|k| p == k || p.strip_prefix(k.as_str()).is_some_and(|rest| rest.starts_with('.')))))
                    || r.classes.contains(head) && !found.packages.contains_key(head)
            }
            _ => r.cs_classes.contains(head),
        }
    }

    fn known(&self, parts: &[&str], path: &str, lang: &str) -> bool {
        let last = parts[parts.len() - 1];
        if lang == "c" {
            return roots().c_names.contains(last) || roots().prefixes.iter().any(|p| last.starts_with(p.as_str()));
        }
        if parts.len() == 1 && matches!(lang, "go" | "rs") && !self.imported(path, lang).of.contains_key(parts[0]) {
            return false; // rsa(...): a function of that name, no package
        }
        // Builder::from_sha1_bytes: the call itself is no crate
        let heads = if lang == "go" || parts.len() == 1 { &parts[..1] } else { &parts[..parts.len() - 1] };
        if heads.iter().any(|p| self.head_known(p, path, lang)) {
            return true;
        }
        if parts.len() < 2 {
            return false;
        }
        // A variable: what the file declares it as, or what it is given.
        let holder = parts[parts.len() - 2];
        let key = format!("{path}\0{holder}");
        if let Some(k) = self.holders.lock().unwrap().get(&key) {
            return *k;
        }
        let text = self.text(path);
        let b = text.as_bytes();
        let mut tried: HashSet<&str> = HashSet::new();
        let answer = memchr::memmem::find_iter(b, holder.as_bytes()).any(|at| {
            let end = at + holder.len();
            !(at > 0 && wordy(b[at - 1])) && !b.get(end).is_some_and(|c| wordy(*c))
                && types_beside(&text, at, end, lang).into_iter().any(|t| tried.insert(t) && self.head_known(t, path, lang))
        });
        self.holders.lock().unwrap().insert(key, answer);
        answer
    }

    // -- a function of the tree

    /// `use`, `own`, `idle` or `open` for a call whose name says that it operates; empty for another language.
    pub fn says(&self, parts: &[&str], path: &str, ext: &str) -> &'static str {
        let Some(lang) = lang_of(ext) else { return "" };
        let last = parts[parts.len() - 1];
        let known = self.known(parts, path, lang);
        if known && (lang != "c" || roots().c_names.contains(last) || self.defined(lang, last).is_empty()) {
            return "use";
        }
        match (known, self.body(parts, path, lang, DEEP).0) {
            (true, "open") => "use",
            (true, "idle") | (_, "") => "open",
            (_, said) => said,
        }
    }

    /// Whether a call whose name says nothing is a function of the tree that reaches a known operation.
    pub fn reaches(&self, parts: &[&str], path: &str, ext: &str) -> bool {
        lang_of(ext).is_some_and(|lang| !self.known(parts, path, lang) && self.body(parts, path, lang, DEEP) == ("use", false))
    }

    /// What the definitions of this name do (nothing where the tree has none), and whether they differ.
    fn body(&self, parts: &[&str], path: &str, lang: &'static str, deep: usize) -> (&'static str, bool) {
        let (chose, found) = self.find(parts, path, lang);
        if found.is_empty() {
            return ("", false);
        }
        let me = self.number.get(path).copied().unwrap_or(NO_FILE);
        let here: Vec<Def> = found.iter().filter(|d| d.0 == me).copied().collect();
        // The file counts only where it holds a definition of its own: the same answer whichever file asks first.
        let key: Key = (lang, parts[parts.len() - 1].to_string(), if here.is_empty() { NO_FILE } else { me }, chose, deep);
        if let Some(said) = self.said.lock().unwrap().get(&key) {
            return *said;
        }
        let from = if here.is_empty() { &found } else { &here };
        let mut said: HashSet<&'static str> = HashSet::new();
        for (file, at, is_macro) in from.iter().take(MOST) {
            let file = &self.files[*file];
            let text = self.text(file);
            if let Some(code) = code_of(&text, *at, lang, *is_macro) {
                let given = if *is_macro { "" } else { cut(&text, *at, at + 600).split('{').next().unwrap_or("") };
                said.insert(self.reads(&code, file, lang, deep, given));
            }
        }
        // One library's build of it operates and another's cannot be followed: no two disagree. One that does nothing does.
        let answer = if said.is_empty() || said.contains("idle") && said.len() > 1 || from.len() > MOST {
            "open"
        } else {
            ["use", "own", "open", "idle"].into_iter().find(|s| said.contains(s)).unwrap()
        };
        let whole = (answer, answer == "use" && said.len() > 1); // enough for a name that says it operates, not for another
        self.said.lock().unwrap().insert(key, whole);
        whole
    }

    /// Whether a call is an operation of a known library.
    fn operates(&self, parts: &[&str], verb: &str, path: &str, lang: &str) -> bool {
        let last = parts[parts.len() - 1];
        if lang == "c" && roots().c_names.contains(last) {
            let low = last.to_ascii_lowercase();
            return verb == "use" || verb.is_empty() && !low.split("get").next().unwrap_or("").ends_with('_') && !low.contains("_get");
        }
        verb == "use" && self.known(parts, path, lang) && (lang != "c" || self.defined(lang, last).is_empty())
    }

    fn reads(&self, code: &str, path: &str, lang: &'static str, deep: usize, given: &str) -> &'static str {
        let (mut made, mut unsettled) = calls(code);
        if made.is_empty() {
            let word = code.trim_matches([' ', '\t', '\r', '\n', '(', ')', ';', '\\']);
            if !word.is_empty() && word.bytes().all(wordy) && !word.as_bytes()[0].is_ascii_digit() && (!self.defined(lang, word).is_empty() || self.known(&[word], path, lang)) {
                made = vec![vec![word]]; // #define a_sign b_sign
            }
        }
        let mut own = computes(code);
        let verbs: Vec<&'static str> = made.iter().map(|parts| (self.verb)(parts, lang)).collect();
        for (parts, verb) in made.iter().zip(&verbs) {
            if self.operates(parts, verb, path, lang) {
                return "use";
            }
            let plain = parts[parts.len() - 1].replace('_', "").to_ascii_lowercase();
            own |= POWERS.iter().any(|p| plain.contains(p));
        }
        for (parts, verb) in made.iter().zip(&verbs) {
            if matches!(*verb, "log" | "free" | "compare") || self.harmless(parts, path, lang) {
                continue;
            }
            if self.find(parts, path, lang).1.is_empty() {
                // ctx->compress(...), gen(...): a pointer, a method of another class, a function that was given
                unsettled |= *verb == "use" || parts.len() > 1 || lang != "c" || named(given).contains(&parts[0]);
                continue;
            }
            if deep == 0 {
                unsettled = true;
                continue;
            }
            let (said, _) = self.body(parts, path, lang, deep - 1);
            let counts = *verb == "use" || parts.len() == 1 || lang == "rs"; // not a method that any class may have
            if said == "use" && counts {
                return "use";
            }
            if said == "own" && counts {
                own = true;
            } else if said != "idle" {
                unsettled = true;
            }
        }
        if lang != "c" && re().builds.is_match(code) {
            unsettled = true; // return &rsaKeyGen{bits}: what it makes operates later
        }
        if own {
            "own"
        } else if unsettled || writes(code) || made.is_empty() && !compares(code) {
            "open"
        } else {
            "idle"
        }
    }
}

/// Whether the definition whose parameters begin at `at` is a macro's: `#define name(`.
fn defines_macro(text: &str, at: usize, length: usize) -> bool {
    cut(text, line_start(text, at), at - length).trim_matches([' ', '\t']).strip_prefix('#').is_some_and(|rest| rest.trim_matches([' ', '\t']) == "define")
}

/// The names that may be a variable's type: `Signature s`, `s rsa.PublicKey`, `s: &RsaKey`, `s = rsa.New(`.
fn types_beside<'a>(text: &'a str, at: usize, end: usize, lang: &str) -> Vec<&'a str> {
    let mut out = vec![];
    let before = text[at.saturating_sub(80)..at].trim_end_matches([' ', '\t']);
    if matches!(lang, "java" | "cs") && before.bytes().last().is_some_and(|c| wordy(c) || matches!(c, b'>' | b'?' | b']')) {
        let head = before.trim_end_matches(['>', '?', '[', ']']);
        out.push(&head[head.len() - head.bytes().rev().take_while(|c| wordy(*c)).count()..]);
    }
    let line_end = memchr::memchr(b'\n', &text.as_bytes()[end..]).map_or(text.len(), |i| end + i);
    let after = &text[end..line_end.min(end + 200)];
    let rest = after.trim_start_matches([' ', '\t']);
    let first = rest.bytes().next().unwrap_or(0);
    if lang == "go" && after.starts_with([' ', '\t']) && (wordy(first) || first == b'*') {
        out.extend(named(rest).first());
    }
    if lang == "rs" && first == b':' && rest.as_bytes().get(1) != Some(&b':') {
        out.extend(named(rest).into_iter().filter(|w| !matches!(*w, "mut" | "dyn" | "impl")).take(2));
    }
    if let Some(eq) = after.find('=')
        && after.as_bytes().get(eq + 1) != Some(&b'=') && !after[..eq].contains('(') && !after[..eq].ends_with(['!', '<', '>'])
    {
        out.extend(named(&after[eq + 1..]).into_iter().filter(|w| !matches!(*w, "new" | "await" | "mut")).take(2));
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_libraries_are_python_s_file() {
        let ours = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/qrp_mcp/data/operation_roots.json");
        if ours.is_file() {
            assert_eq!(super::ROOTS.as_bytes(), std::fs::read(ours).unwrap());
        }
    }
}
