//! What a function of the scanned tree does, read from its body (qrp-mcp's `bodies`, row 1031, third part).
//!
//! `notuse` takes a name for an operation from its words: `rsa_sign(...)`. Such a word is no proof, so
//! `Tree::says` asks where the call goes: to a library the scanner's own tables name
//! (rules/operation_roots.json): `use`; to a function or a macro of the tree: its body is read, and the
//! bodies of the functions of the tree it calls, three deep. One that reaches a call of such a library is a
//! `use`; one that computes itself is `own`; one that was read whole and does neither is `idle`; where
//! definitions differ, or something in it cannot be followed, and anywhere else: `open`.
//!
//! C and C++, Go, Rust, Java, C#, JavaScript and TypeScript, Python and Kotlin. A function on a line of more than
//! 2,000 characters (a minified file) has no body here: `open`. The text is first made ASCII, one byte for one character, so that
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
const MINIFIED: usize = 2_000;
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
/// What the language itself brings and that is no cryptography, in the languages where every function may be a method.
const PY_BUILT_IN: &[&str] = &[
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "callable", "chr", "dict", "divmod", "enumerate", "filter", "float", "format",
    "frozenset", "getattr", "hasattr", "hex", "id", "int", "isinstance", "issubclass", "iter", "len", "list", "map", "max", "memoryview", "min", "next",
    "object", "oct", "ord", "print", "range", "repr", "reversed", "round", "set", "setattr", "slice", "sorted", "str", "sum", "super", "tuple", "type",
    "vars", "zip", "if", "while", "for", "return", "assert", "not", "and", "or", "in", "is", "lambda", "with", "except", "elif", "yield", "await", "del",
    "raise", "else", "pow",
];
const JS_BUILT_IN: &[&str] = &[
    "parseInt", "parseFloat", "isNaN", "isFinite", "String", "Number", "Boolean", "BigInt", "Symbol", "Array", "Object", "Uint8Array", "Error", "TypeError",
    "RangeError", "require", "super", "await", "yield", "async", "of", "typeof", "void", "encodeURIComponent", "decodeURIComponent", "atob", "btoa",
];
const KT_BUILT_IN: &[&str] = &[
    "println", "print", "require", "requireNotNull", "check", "checkNotNull", "error", "listOf", "mutableListOf", "arrayOf", "setOf", "mapOf", "byteArrayOf",
    "intArrayOf", "ByteArray", "IntArray", "String", "when", "lazy", "super", "this", "init",
];
const JS_HEADS: &[&str] = &["Math", "JSON", "Object", "Array", "Number", "String", "console"];
const DEFINES: [&str; 4] = ["class", "def", "fun", "function"];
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
    cs_names: HashSet<String>,
    python: Vec<String>,
    js: Vec<String>,
    js_globals: HashSet<String>,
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
            cs_names: set("cs_names"),
            python: list("python"),
            js: list("js"),
            js_globals: set("js_globals"),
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
    py: Regex,
    kt: Regex,
    js_head: Regex,
    js_given: Regex,
    js_arrow: Regex,
    js_import: Regex,
    js_require: Regex,
    py_from: Regex,
    py_import: Regex,
    kt_import: Regex,
    class: Regex,
    py_power: Regex,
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
            py: r(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)"),
            kt: r(r"\bfun[ \t]+(?:<[^<>\n]*>[ \t]+)?(?:[A-Za-z_][A-Za-z0-9_.<>?, ]*\.)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\("),
            js_head: r(r"\)[ \t\r\n]*(?::[^{}();=\n]*)?\{"),
            js_given: r(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*[:=][ \t]*(?:async[ \t]+)?function\b[ \t]*\*?[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*)?[ \t]*\z"),
            js_arrow: r(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*[:=][ \t\r\n]*(?:async[ \t]+)?(?:\([^()]*\)|[A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=;(){}\n]*)?=>"),
            js_import: r(r#"(?m)^[ \t]*(?:import|export)[ \t]+(?:type[ \t]+)?([^'"`;()=]*?)[ \t\r\n]*\bfrom[ \t]*['"]([^'"\n]+)['"]"#),
            js_require: r(r#"\b(?:const|let|var|import)[ \t]+([A-Za-z_][A-Za-z0-9_]*|\{[^{}]*\})[ \t]*=[ \t]*(?:await[ \t]+import|(?:[A-Za-z_][A-Za-z0-9_]*[ \t]*\([ \t]*)?require)[ \t]*\([ \t]*['"]([^'"\n]+)['"]"#),
            py_from: r(r"(?m)^[ \t]*from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+(\([^()]*\)|[^\n#;(]+)"),
            py_import: r(r"(?m)^[ \t]*import[ \t]+([A-Za-z0-9_., \t]+)"),
            kt_import: r(r"(?m)^[ \t]*import[ \t]+([A-Za-z0-9_.]+)\.([A-Za-z0-9_]+|\*)(?:[ \t]+as[ \t]+([A-Za-z0-9_]+))?[ \t]*;?[ \t]*$"),
            class: r(r"\b(?:class|object|interface)[ \t]+([A-Za-z_][A-Za-z0-9_]*)"),
            py_power: r(r"pow\((?:[^(),]|\([^()]*\))*,(?:[^(),]|\([^()]*\))*,"),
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
        ".py" => "py",
        ".kt" | ".kts" => "kt",
        ".js" | ".mjs" | ".cjs" | ".jsx" | ".ts" | ".tsx" | ".mts" | ".cts" => "js",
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
        "py" => return all(&re().py),
        "kt" => return all(&re().kt).into_iter().map(|(n, at)| (n, at - 1)).collect(),
        _ => {}
    }
    let (b, js) = (text.as_bytes(), lang == "js");
    let mut out = if js { all(&re().js_arrow) } else { vec![] };
    for m in (if js { &re().js_head } else { &re().head }).find_iter(text) {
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
        let mut name = &text[start..end];
        let given = |from: usize| re().js_given.captures(&text[from..end]).map(|m| m.get(1).unwrap().as_str());
        if js && matches!(name, "" | "function" | "async") {
            name = given(end.saturating_sub(200)).unwrap_or(""); // exports.sign = function (key) {
            if name.is_empty() {
                continue;
            }
        } else if js && text[start.saturating_sub(12)..start].trim_end_matches([' ', '\t', '*']).ends_with("function")
            && let Some(other) = given(start.saturating_sub(200)).filter(|g| *g != name)
        {
            out.push((other, i)); // sign: function sign2(key) {: both names
        }
        if !name.is_empty() && !name.as_bytes()[0].is_ascii_digit() && !NO_CALL.contains(&name)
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
    if lang == "py" {
        return python(text, at);
    }
    let b = text.as_bytes();
    let find = |c: u8, from: usize| b.get(from..).and_then(|part| memchr::memchr(c, part)).map(|i| from + i);
    let (mut out, mut i, mut depth, mut round, mut began) = (String::new(), at, 0i64, 0i64, is_macro);
    if is_macro && b.get(i) == Some(&b'(') {
        i = find(b')', i)? + 1;
    }
    let (js, kt) = (lang == "js", lang == "kt");
    let mut short = js && at >= 2 && &b[at - 2..at] == b"=>"; // x => y(x), and Kotlin's fun f(x) = y(x)
    if short {
        while b.get(i).is_some_and(|c| blank(*c)) {
            i += 1;
        }
        short = b.get(i) != Some(&b'{');
        began = short;
    }
    // Python counts the pieces, not their characters: `$"` is one.
    let mut doubled = 0;
    while i < b.len() && out.len() - doubled < LONGEST {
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
        if c == b'/' && js && regular(b, i) {
            i = over_regular(b, i);
            out.push('"');
            continue;
        }
        if short {
            if depth <= 0 && (matches!(c, b';' | b',' | b')' | b']' | b'}') || c == b'\n' && ends(b, i, &out)) {
                return Some(out);
            }
            depth += matches!(c, b'(' | b'[' | b'{') as i64 - matches!(c, b')' | b']' | b'}') as i64;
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
            let from = i;
            if kt && b[i..].starts_with(b"\"\"\"") {
                i = memchr::memmem::find(b.get(i + 3..)?, b"\"\"\"")? + i + 6;
            } else {
                i += 1;
                while i < b.len() && b[i] != c {
                    i += if b[i] == b'\\' && (c != b'`' || js) { 2 } else { 1 };
                }
                i += 1;
            }
            if (js || kt) && cut(text, from, i).contains("${") {
                out.push('$'); // `${sign(x)}`: a call that is not read
                doubled += 1;
            }
            out.push('"');
            continue;
        }
        if !is_macro {
            if !began {
                round += (c == b'(') as i64 - (c == b')') as i64;
                if kt && round <= 0 && c == b'=' {
                    (began, short) = (true, true);
                    i += 1;
                    continue;
                }
                if kt && round <= 0 && c == b'\n' && !matches!(first_of(b, i), b'{' | b'=' | b':') {
                    return None; // an interface's function
                }
                if round <= 0 && (matches!(c, b';' | b'}') || c == b'\n' && lang == "go") {
                    return None; // a declaration
                }
                if c == b'{' && round <= 0 {
                    (began, depth) = (true, 1);
                }
                i += 1;
                continue;
            }
            if !short {
                depth += (c == b'{') as i64 - (c == b'}') as i64;
                if depth == 0 {
                    return Some(out);
                }
            }
        }
        out.push(c as char);
        i += 1;
    }
    ((is_macro || short) && i >= b.len()).then_some(out)
}

/// The next character that is no space, within 200, or 0.
fn first_of(b: &[u8], at: usize) -> u8 {
    b[at.min(b.len())..(at + 200).min(b.len())].iter().copied().find(|c| !blank(*c)).unwrap_or(0)
}

/// Whether the `/` begins a regular expression of JavaScript: where a value is expected.
fn regular(b: &[u8], at: usize) -> bool {
    let mut i = at;
    while i > 0 && matches!(b[i - 1], b' ' | b'\t') {
        i -= 1;
    }
    i == 0 || b"=(,:[!&|?{};\n".contains(&b[i - 1]) || b[..i].ends_with(b"return")
}

fn over_regular(b: &[u8], at: usize) -> usize {
    let (mut i, mut inside) = (at + 1, false);
    while i < b.len() && b[i] != b'\n' {
        match b[i] {
            b'\\' => i += 1,
            b'[' => inside = true,
            b']' => inside = false,
            b'/' if !inside => return i + 1,
            _ => {}
        }
        i += 1;
    }
    at + 1
}

/// Whether the expression ends with this line: nothing before the line's end or after it carries on.
fn ends(b: &[u8], at: usize, out: &str) -> bool {
    let before = out[out.len().saturating_sub(40)..].trim_end_matches(SPACE).bytes().last();
    before.is_some_and(|c| !b"=(,+-*/&|?:<>{[".contains(&c)) && !b".?:&|+-*/{=".contains(&first_of(b, at))
}

/// The body of the `def` whose parameters begin at `at`, its strings and comments blanked.
fn python(text: &str, at: usize) -> Option<String> {
    let b = text.as_bytes();
    let head = &text[line_start(text, at)..at];
    let indent = head.len() - head.trim_start_matches([' ', '\t']).len();
    let (mut out, mut i, mut depth, mut began, mut block, mut doubled) = (String::new(), at, 0i64, false, true, 0);
    while i < b.len() && out.len() - doubled < LONGEST {
        let c = b[i];
        if c == b'#' {
            i = memchr::memchr(b'\n', &b[i..])? + i;
            continue;
        }
        if matches!(c, b'"' | b'\'') {
            let three = b[i..].starts_with(&[c, c, c]);
            let close: &[u8] = if three { &[c, c, c] } else { &[c] };
            let formatted = b[i.saturating_sub(2)..i].iter().any(|c| matches!(c, b'f' | b'F'));
            let from = i;
            i += close.len();
            while i < b.len() && !b[i..].starts_with(close) && (three || b[i] != b'\n') {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i += close.len();
            if began {
                if formatted && cut(text, from, i).contains('(') {
                    out.push('$'); // f"{sign(x)}": a call that is not read
                    doubled += 1;
                }
                out.push('"');
            }
            continue;
        }
        depth += matches!(c, b'(' | b'[' | b'{') as i64 - matches!(c, b')' | b']' | b'}') as i64;
        if c == b'\n' && depth <= 0 && began {
            let mut j = i + 1;
            let k = loop {
                // the next line that says something
                let mut k = j;
                while matches!(b.get(k), Some(b' ' | b'\t')) {
                    k += 1;
                }
                if !matches!(b.get(k), Some(b'\n' | b'\r' | b'#')) {
                    break k;
                }
                let Some(end) = memchr::memchr(b'\n', &b[k..]) else { return Some(out) };
                j = k + end + 1;
            };
            if k >= b.len() || k - j <= indent || !block {
                return Some(out);
            }
        }
        if !began {
            if c == b':' && depth <= 0 {
                began = true;
                let rest = cut(text, i + 1, i + 300);
                block = rest.split('\n').next().unwrap_or("").split('#').next().unwrap_or("").trim_matches([' ', '\t', '\r']).is_empty(); // def f(x): return y
            }
            i += 1;
            continue;
        }
        out.push(c as char);
        i += 1;
    }
    (began && i >= b.len()).then_some(out)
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
        let defined = parts.len() == 1 && {
            let start = parts[0].as_ptr() as usize - code.as_ptr() as usize;
            let before = code[..start].trim_end_matches([' ', '\t', '\r', '\n', '*']);
            DEFINES.contains(&&before[before.len() - before.bytes().rev().take_while(|c| wordy(*c)).count()..])
        };
        if parts.last().is_some_and(|p| !NO_CALL.contains(p)) && !defined {
            out.push(parts);
        }
    }
    (out, pointer)
}

/// Whether a body works on bits or modulo a number: two such operators or more.
fn computes(code: &str, lang: &str) -> bool {
    let (plain, mut n);
    let mut code = code;
    if lang == "py" {
        plain = code.replace("\" %", "\" "); // "%s" % x: a text that is filled in
        code = &plain;
        // pow(m, e, n)
        let mut at = 0;
        n = 0;
        while let Some(m) = re().py_power.find_at(code, at) {
            let alone = m.start() == 0 || !(wordy(code.as_bytes()[m.start() - 1]) || code.as_bytes()[m.start() - 1] == b'.');
            n += 2 * alone as i32;
            at = if alone { m.end() } else { m.start() + 1 };
        }
    } else if lang == "kt" {
        n = named(code).into_iter().filter(|w| matches!(*w, "xor" | "shl" | "shr" | "ushr")).count() as i32;
    } else {
        n = 0;
    }
    let b = code.as_bytes();
    for (i, c) in b.iter().enumerate() {
        if matches!(c, b'^' | b'%') {
            n += 1;
        } else if matches!(c, b'<' | b'>') && b.get(i + 1) == Some(c) && !(i > 0 && b[i - 1] == *c) {
            let mut at = i + 2;
            while matches!(b.get(at), Some(b' ' | b'=' | b'>')) {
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

/// A type's functions are looked for in the files that define the type.
const TYPED: [&str; 4] = ["rs", "js", "py", "kt"];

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
    /// Java and Kotlin: a class -> its packages.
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
    bared: Mutex<HashMap<String, Arc<String>>>,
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
            bared: Mutex::default(),
        }
    }

    fn read(&self, path: &str) -> String {
        let Ok(raw) = std::fs::read(self.root.join(path)) else { return String::new() };
        let text = crate::text::splitlines(&crate::text::decode_text(&raw)).join("\n");
        let text = if text.is_ascii() { text } else { text.chars().map(|c| if c.is_ascii() { c } else { '\x01' }).collect() };
        crate::literals::plain(text, &format!(".{}", last_of(path, '.').to_lowercase()))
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

    /// The text with its strings and comments blanked: a word there is no type (`["rc4"]`).
    fn bare(&self, path: &str) -> Arc<String> {
        if let Some(t) = self.bared.lock().unwrap().get(path) {
            return t.clone();
        }
        let ext = format!(".{}", last_of(path, '.').to_lowercase());
        let t = Arc::new(crate::declared::File::new(&self.text(path).replace('\u{1}', "_"), &ext).bare);
        let mut kept = self.bared.lock().unwrap();
        if kept.len() > 64 {
            kept.clear();
        }
        kept.insert(path.to_string(), t.clone());
        t
    }

    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            let files: Vec<String> = self.files.iter().filter(|p| lang_of(&crate::preproc::suffix_lower(p)).is_some()).cloned().collect();
            let found = crate::each::par_map(&files, |path| {
                let lang = lang_of(&crate::preproc::suffix_lower(path)).unwrap();
                let text = self.read(path);
                let class = if lang == "rs" { &re().rs_type } else { &re().class };
                let types: Vec<String> = if TYPED.contains(&lang) { class.captures_iter(&text).map(|m| m[1].to_string()).collect() } else { vec![] };
                let names: Vec<(String, usize, bool)> = definitions(&text, lang).into_iter()
                    .filter(|(_, at)| !matches!(lang, "js" | "py" | "kt") || !minified(&text, *at))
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
        if matches!(lang, "js" | "py") {
            return self.module(parts, path, lang, found);
        }
        let capital = head.as_bytes().first().is_some_and(u8::is_ascii_uppercase);
        if capital && !TYPED.contains(&lang) {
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

    /// Python and JavaScript: the definitions in the module a name is imported from, in this file, or of the class.
    fn module(&self, parts: &[&str], path: &str, lang: &str, found: &[Def]) -> (String, Vec<Def>) {
        let keep = |f: &dyn Fn(&str) -> bool| found.iter().filter(|d| f(&self.files[d.0])).copied().collect::<Vec<Def>>();
        let (head, n) = (parts[0], parts.len());
        if let Some(module) = self.imported(path, lang).of.get(head) {
            let last = module_name(module, lang == "py", n > 1);
            let near = keep(&|f| last.contains(&stem(f)));
            let outside = if lang == "js" {
                !module.starts_with(['.', '@', '~', '#', '/'])
            } else {
                let first = format!("{}/", module.split('.').next().unwrap_or(""));
                let within = format!("/{first}");
                !module.starts_with('.') && !self.files.iter().any(|p| p.ends_with(".py") && (p.starts_with(&first) || p.contains(&within)))
            };
            // A package from outside has no definition here.
            return (module.clone(), if near.is_empty() && !outside { found.to_vec() } else { near });
        }
        let holder = if n > 1 { parts[n - 2] } else { "" };
        if matches!(holder, "self" | "this" | "cls") {
            let here = keep(&|f| f == path);
            return (String::new(), if here.is_empty() { found.to_vec() } else { here });
        }
        if holder.as_bytes().first().is_some_and(u8::is_ascii_uppercase) {
            let types = self.index().types.get(holder);
            return (holder.to_string(), found.iter().filter(|d| types.is_some_and(|t| t.contains(&d.0))).copied().collect());
        }
        if n == 1 {
            return (path.to_string(), keep(&|f| f == path)); // not imported: this file's, or nobody's we can see
        }
        (String::new(), found.to_vec())
    }

    /// Go's own functions and the packages it comes with that are no cryptography: `len(x)`, `fmt.Errorf`.
    fn harmless(&self, parts: &[&str], path: &str, lang: &str) -> bool {
        let of = match lang {
            "py" => Some(PY_BUILT_IN),
            "js" => Some(JS_BUILT_IN),
            "kt" => Some(KT_BUILT_IN),
            _ => None,
        };
        if let Some(of) = of {
            return if parts.len() == 1 { of.contains(&parts[0]) } else { lang == "js" && JS_HEADS.contains(&parts[0]) };
        }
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
            "kt" => {
                for m in re().kt_import.captures_iter(&text) {
                    found.packages.entry(m.get(3).map_or(&m[2], |g| g.as_str()).to_string()).or_default().push(m[1].to_string());
                }
            }
            "py" => {
                for m in re().py_from.captures_iter(&text) {
                    for (name, alias) in names_of(m[2].trim_matches(['(', ')'])) {
                        let whole = format!("{}{}{name}", &m[1], if m[1].ends_with('.') { "" } else { "." });
                        found.of.insert(if alias.is_empty() { name } else { alias }, whole);
                    }
                }
                for m in re().py_import.captures_iter(&text) {
                    for (name, alias) in names_of(&m[1]) {
                        let first = name.split('.').next().unwrap_or("").to_string();
                        if alias.is_empty() { found.of.insert(first.clone(), first) } else { found.of.insert(alias, name) };
                    }
                }
            }
            "js" => {
                for m in re().js_import.captures_iter(&text).chain(re().js_require.captures_iter(&text)) {
                    for (name, alias) in names_of(&m[1].replace(['{', '}'], ",").replace(':', " as ")) {
                        found.of.insert(if alias.is_empty() { name } else { alias }, m[2].to_string());
                    }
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
            "py" => found.of.get(head).is_some_and(|m| of_library(m, &r.python, '.')),
            "js" => found.of.get(head).map_or_else(|| r.js_globals.contains(head), |m| of_library(m, &r.js, '/')),
            "java" | "kt" => {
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
        if lang == "cs" && roots().cs_names.contains(last) {
            return true;
        }
        if parts.len() == 1 && matches!(lang, "go" | "rs" | "py" | "js") && !self.imported(path, lang).of.contains_key(parts[0]) {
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
        let text = self.bare(path);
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
            (false, "") if self.of_the_import(parts, path, lang) => "use",
            (true, "open") => "use",
            (true, "idle") | (_, "") => "open",
            (_, said) => said,
        }
    }

    /// Python: what the file imports under this name, in full, or the empty string.
    pub fn import_of(&self, name: &str, path: &str) -> String {
        self.imported(path, "py").of.get(name).cloned().unwrap_or_default()
    }

    /// Python and JavaScript write no types: `rsa_key.sign(data)` in a file that imports a known library with keys, where the
    /// tree has no function of that name, is that library's.
    fn of_the_import(&self, parts: &[&str], path: &str, lang: &str) -> bool {
        let low = parts[parts.len() - 1].to_ascii_lowercase();
        if !matches!(lang, "py" | "js") || parts.len() < 2
            || !["sign", "verif", "crypt", "exchange", "derive", "encaps", "decaps", "unwrap"].iter().any(|w| low.contains(w))
        {
            return false;
        }
        let (of, r) = (&self.imported(path, lang).of, roots());
        !of.contains_key(parts[0]) && of.values().any(|m| {
            !matches!(m.split('.').next(), Some("hashlib" | "hmac" | "secrets")) && if lang == "py" { of_library(m, &r.python, '.') } else { of_library(m, &r.js, '/') }
        })
    }

    /// Go: what the function does where the import is a folder of this tree that defines it, or the empty string: the
    /// last part of a path is no proof of a library.
    pub fn of_own_package(&self, parts: &[&str], path: &str, ext: &str) -> &'static str {
        if ext != ".go" || parts.len() < 2 {
            return "";
        }
        let imported = self.imported(path, "go");
        let Some(whole) = imported.of.get(parts[0]) else { return "" };
        let here = self.defined("go", parts[parts.len() - 1]).iter().any(|d| {
            self.files[d.0].rsplit_once('/').is_some_and(|(folder, _)| whole.strip_suffix(folder).is_some_and(|before| before.ends_with('/')))
        });
        if here { self.body(parts, path, "go", DEEP).0 } else { "" }
    }

    /// The same for a name that the calling file defines: no library is asked.
    pub fn own(&self, parts: &[&str], path: &str, ext: &str) -> &'static str {
        let Some(lang) = lang_of(ext) else { return "open" };
        Some(self.body(parts, path, lang, DEEP).0).filter(|s| !s.is_empty()).unwrap_or("open")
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
        (verb == "use" || verb.is_empty() && lang != "c" && computes_by_name(last)) && self.known(parts, path, lang) && (lang != "c" || self.defined(lang, last).is_empty())
    }

    fn reads(&self, code: &str, path: &str, lang: &'static str, deep: usize, given: &str) -> &'static str {
        let (mut made, mut unsettled) = calls(code);
        let late = matches!(lang, "js" | "py" | "kt");
        unsettled |= late && code.contains('$');
        if made.is_empty() {
            let word = code.trim_matches([' ', '\t', '\r', '\n', '(', ')', ';', '\\']);
            if !word.is_empty() && word.bytes().all(wordy) && !word.as_bytes()[0].is_ascii_digit() && (!self.defined(lang, word).is_empty() || self.known(&[word], path, lang)) {
                made = vec![vec![word]]; // #define a_sign b_sign
            }
        }
        let mut own = computes(code, lang);
        let mut settled = false;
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
            settled = true;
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
        if late && !settled && !compares(code) {
            unsettled = true; // raise NotImplementedError(): others say what it does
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

fn minified(text: &str, at: usize) -> bool {
    // no line's end within reach is answer enough
    let (b, from, to) = (text.as_bytes(), at.saturating_sub(MINIFIED + 1), (at + MINIFIED + 1).min(text.len()));
    memchr::memchr(b'\n', &b[at..to]).map_or(to, |i| at + i) - memchr::memrchr(b'\n', &b[from..at]).map_or(from, |i| from + i + 1) > MINIFIED
}

/// The module a file is: its name, or its folder's where the file only stands for it.
fn stem(path: &str) -> &str {
    let name = last_of(path, '/').split('.').next().unwrap_or("");
    if matches!(name, "__init__" | "index") && path.contains('/') { last_of(dir_of(path), '/') } else { name }
}

/// The last part of a module's name; Python's `from a import b` may name the module b or a function of a.
fn module_name(module: &str, python: bool, member: bool) -> Vec<&str> {
    if python {
        let parts: Vec<&str> = module.trim_matches('.').split('.').collect();
        return if member && parts.len() < 2 { vec![parts[parts.len() - 1]] } else { parts[parts.len().saturating_sub(2)..].to_vec() };
    }
    vec![last_of(module.trim_end_matches('/'), '/').split('.').next().unwrap_or("")]
}

/// `a, b as c` -> (a, ""), (b, c).
fn names_of(text: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for piece in text.replace('\\', " ").split(',') {
        let words: Vec<&str> = piece.split('#').next().unwrap_or("").split_ascii_whitespace().filter(|w| !matches!(*w, "type" | "*" | "default")).collect();
        let name = |w: &str| !w.as_bytes()[0].is_ascii_digit() && w.bytes().all(|c| wordy(c) || matches!(c, b'.' | b'$'));
        if words.len() == 1 && name(words[0]) {
            out.push((words[0].to_string(), String::new()));
        } else if words.len() > 1 && words[..2].contains(&"as") {
            out.push((words[0].to_string(), words[words.len() - 1].to_string()));
        }
    }
    out
}

fn of_library(module: &str, roots: &[String], by: char) -> bool {
    let module = module.strip_prefix("node:").unwrap_or(module);
    roots.iter().any(|r| module.strip_prefix(r.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with(by)))
}

/// A function of a library named after what it computes: hashlib.sha256(x), sha1.Sum(x).
fn computes_by_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let digit = |rest: &str| rest.as_bytes().first().is_some_and(u8::is_ascii_digit);
    matches!(low.as_str(), "md2" | "md4" | "md5") || low.strip_prefix("sum").is_some_and(|r| r.bytes().all(|c| c.is_ascii_digit()))
        || low.strip_prefix("sha").is_some_and(|r| digit(r.strip_prefix('_').unwrap_or(r)))
        || ["blake", "ripemd", "hmac", "pbkdf2", "scrypt", "bcrypt", "hkdf", "argon2"].iter().any(|w| low.starts_with(w))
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
    if matches!(lang, "js" | "py" | "kt") && first == b':' && rest.as_bytes().get(1) != Some(&b':') {
        out.extend(named(rest.split('=').next().unwrap_or("")).into_iter().take(3));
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
