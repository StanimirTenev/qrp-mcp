//! Row 787 (qrp-mcp's `rust_tests`): Rust code compiled only for tests, by its attributes.
//! `#[cfg(test)]` or a cfg that cannot hold without `test` on an item, statement or field,
//! `#![cfg(test)]` on a block or a file, `#[test]` / `#[x::test]` / `#[bench]`, and the files a
//! test `mod name;` brings in. A line is test code when all the code on it is.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).unwrap())
}

fn blank(token: &str) -> String {
    token.chars().map(|c| if c == '\n' { "\n".into() } else { " ".repeat(c.len_utf8()) }).collect()
}

/// `code_of`: comments, strings and characters blanked, the same length and lines.
fn code_of(text: &str) -> String {
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    static EDGE: OnceLock<Regex> = OnceLock::new();
    let token = re(&TOKEN, r##"//[^\n]*|/\*|\b(?:b|c)?r(#*)"|"(?:\\(?s:.)|[^"\\])*"|'(?:\\[^\n][^'\n]*|[^'\\\n])'"##);
    let edge = re(&EDGE, r"/\*|\*/");
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(m) = token.captures_at(text, at) {
        let whole = m.get(0).unwrap();
        let (start, mut end) = (whole.start(), whole.end());
        out += &text[at..start];
        if whole.as_str() == "/*" {
            let mut depth = 1;
            while depth > 0 {
                let Some(e) = edge.find_at(text, end) else { break };
                depth += if e.as_str() == "/*" { 1 } else { -1 };
                end = e.end();
            }
            if depth > 0 {
                end = text.len();
            }
            out += &blank(&text[start..end]);
        } else if whole.as_str().starts_with("//") {
            out += &blank(whole.as_str());
        } else {
            if let Some(hashes) = m.get(1) {
                end = text[end..].find(&format!("\"{}", hashes.as_str())).map_or(text.len(), |i| end + i + 1 + hashes.len());
            }
            let inside = blank(&text[start..end]);
            if inside.len() > 1 {
                out.push('"');
                out += &inside[1..inside.len() - 1];
                out.push('"');
            } else {
                out += &inside;
            }
        }
        at = end;
    }
    out + &text[at..]
}

fn closes(code: &str, opener: usize) -> usize {
    let mut depth = 0;
    for (i, c) in code.bytes().enumerate().skip(opener) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    code.len()
}

fn parts(text: &str) -> Vec<&str> {
    let (mut out, mut depth, mut at) = (vec![], 0, 0);
    for (i, c) in text.bytes().enumerate() {
        depth += (c == b'(') as i32 - (c == b')') as i32;
        if c == b',' && depth == 0 {
            out.push(&text[at..i]);
            at = i + 1;
        }
    }
    out.push(&text[at..]);
    out.retain(|p| !p.trim().is_empty());
    out
}

/// `needs_test`: the predicate can be `when` only if `test` is set.
fn needs_test(predicate: &str, when: bool) -> bool {
    static P: OnceLock<Regex> = OnceLock::new();
    let Some(m) = re(&P, r"\A\s*(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*(\(|=)?").captures(predicate) else { return false };
    let name = &m[1];
    if m.get(2).is_none_or(|t| t.as_str() != "(") {
        return name == "test" && m.get(2).is_none() && when;
    }
    let end = m.get(0).unwrap().end();
    let inner = parts(&predicate[end..closes(predicate, end - 1).max(end)]);
    match name {
        "not" => inner.len() == 1 && needs_test(inner[0], !when),
        "all" | "any" if !inner.is_empty() => {
            if (name == "all") == when {
                inner.iter().any(|p| needs_test(p, when))
            } else {
                inner.iter().all(|p| needs_test(p, when))
            }
        }
        _ => false,
    }
}

fn is_test(attribute: &str) -> bool {
    static CFG: OnceLock<Regex> = OnceLock::new();
    static TEST: OnceLock<Regex> = OnceLock::new();
    if let Some(m) = re(&CFG, r"\A\s*cfg\s*\(").find(attribute) {
        return needs_test(&attribute[m.end()..closes(attribute, m.end() - 1).max(m.end())], true);
    }
    re(&TEST, r"\A\s*(?:unsafe\s*\(\s*)?(?:::\s*)?(?:[A-Za-z0-9_]+\s*::\s*)*(?:test|bench)\s*(?:\(|\)|\z)").is_match(attribute)
}

/// The keyword of the item that starts here, or "". `_ITEM` without its look-aheads.
fn item_kind(code: &str) -> &str {
    static VIS: OnceLock<Regex> = OnceLock::new();
    static WORD: OnceLock<Regex> = OnceLock::new();
    static CRATE: OnceLock<Regex> = OnceLock::new();
    static ABI: OnceLock<Regex> = OnceLock::new();
    let word = re(&WORD, r"\A\s*(?:([A-Za-z_][A-Za-z0-9_]*)|(\{))");
    let mut rest = code;
    if let Some(m) = re(&VIS, r"\A\s*pub\b(?:\s*\([^()]*\))?").find(rest) {
        rest = &rest[m.end()..];
    }
    while let Some(m) = word.captures(rest) {
        if m.get(2).is_some() {
            return "{";
        }
        let after = &rest[m.get(0).unwrap().end()..];
        let next = word.captures(after).and_then(|n| n.get(1)).map_or("", |n| n.as_str());
        match &m[1] {
            "default" | "async" | "unsafe" | "safe" if after.starts_with(char::is_whitespace) => rest = after,
            "const" if matches!(next, "unsafe" | "async" | "extern" | "fn") => rest = after,
            "extern" => {
                if re(&CRATE, r"\A\s+crate(?:[^A-Za-z0-9_]|\z)").is_match(after) {
                    return "extern crate";
                }
                let abi = re(&ABI, r#"\A\s*(?:"[^"]*"\s*)?"#).find(after).map_or(0, |a| a.end());
                rest = &after[abi..];
                let next = word.captures(rest);
                if !next.is_some_and(|n| n.get(2).is_some() || matches!(&n[1], "fn" | "unsafe")) {
                    return "";
                }
            }
            "use" => return "use",
            "static" => return "static",
            "type" => return "type",
            "let" => return "let",
            "const" => return "const",
            "mod" | "fn" | "impl" | "struct" | "enum" | "union" | "trait" | "macro_rules" => return "item",
            _ => return "",
        }
    }
    ""
}

fn item_end(code: &str, at: usize) -> usize {
    let kind = item_kind(&code[at..]);
    let semicolon = matches!(kind, "use" | "static" | "type" | "let" | "const" | "extern crate");
    let bytes = code.as_bytes();
    let mut i = at;
    while i < bytes.len() {
        match bytes[i] {
            c @ (b'(' | b'[' | b'{') => {
                i = closes(code, i);
                if c == b'{' && !semicolon {
                    return (i + 1).min(code.len());
                }
            }
            b')' | b']' | b'}' => return i,
            b';' => return i + 1,
            b',' if kind.is_empty() => return i + 1,
            _ => {}
        }
        i += 1;
    }
    code.len()
}

fn test_spans(code: &str) -> Vec<(usize, usize)> {
    static A: OnceLock<Regex> = OnceLock::new();
    static NEXT: OnceLock<Regex> = OnceLock::new();
    let attribute = re(&A, r"#(!?)[ \t\r\n]*\[");
    let mut spans = vec![];
    let (mut at, mut first, mut test) = (0, None, false);
    while let Some(m) = attribute.captures_at(code, at) {
        let whole = m.get(0).unwrap();
        if first.is_some() && !code[at..whole.start()].trim().is_empty() {
            (first, test) = (None, false);
        }
        let close = closes(code, whole.end() - 1);
        let found = is_test(&code[whole.end()..close.max(whole.end())]);
        at = (close + 1).min(code.len());
        if !m[1].is_empty() {
            if found {
                let mut depth = 0;
                let mut start = whole.start();
                while start > 0 && depth >= 0 {
                    start -= 1;
                    match code.as_bytes()[start] {
                        b')' | b']' | b'}' => depth += 1,
                        b'(' | b'[' | b'{' => depth -= 1,
                        _ => {}
                    }
                }
                let (begin, end) = if depth < 0 { (start, closes(code, start)) } else { (0, code.len()) };
                spans.push((begin, end));
                at = at.max(end);
            }
            continue;
        }
        let begin = *first.get_or_insert(whole.start());
        test |= found;
        if test && !re(&NEXT, r"\A\s*#!?[ \t\r\n]*\[").is_match(&code[at..]) {
            let end = item_end(code, at);
            spans.push((begin, end));
            at = at.max(end);
            (first, test) = (None, false);
        }
    }
    spans
}

struct Source {
    code: String,
    spans: Vec<(usize, usize)>,
    starts: Vec<usize>,
}

impl Source {
    fn new(text: &str) -> Source {
        let code = code_of(text);
        let spans = test_spans(&code);
        let starts = std::iter::once(0).chain(code.match_indices('\n').map(|(i, _)| i + 1)).collect();
        Source { code, spans, starts }
    }

    fn test_line(&self, line: usize) -> bool {
        if self.spans.is_empty() || line == 0 || line > self.starts.len() {
            return false;
        }
        let mut start = self.starts[line - 1];
        let end = self.starts.get(line).map_or(self.code.len(), |n| n - 1);
        let mut inside = false;
        for &(a, b) in &self.spans {
            if a < end.max(start + 1) && b > start {
                inside = true;
                if !self.code[start..a.max(start).min(self.code.len())].trim().is_empty() {
                    return false;
                }
                start = b.min(end);
            }
        }
        inside && self.code[start..end].trim().is_empty()
    }

    fn modules<'a>(&'a self, name: &'a str) -> impl Iterator<Item = usize> + 'a {
        static M: OnceLock<Regex> = OnceLock::new();
        re(&M, r"\bmod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;").captures_iter(&self.code).filter(move |m| &m[1] == name).map(|m| m.get(0).unwrap().start())
    }
}

pub struct RustTests {
    root: PathBuf,
    read: HashSet<String>,
    files: HashMap<String, Option<Source>>,
    whole: HashMap<String, bool>,
}

impl RustTests {
    pub fn new(root: &Path, files_read: &[String]) -> RustTests {
        RustTests { root: root.to_path_buf(), read: files_read.iter().filter(|p| p.ends_with(".rs")).cloned().collect(), files: HashMap::new(), whole: HashMap::new() }
    }

    fn file(&mut self, rel: &str) -> Option<&Source> {
        if !self.files.contains_key(rel) {
            let source = std::fs::read(self.root.join(rel)).ok().map(|raw| Source::new(&String::from_utf8_lossy(&raw)));
            self.files.insert(rel.to_string(), source);
        }
        self.files[rel].as_ref()
    }

    /// Whether the `mod name;` that brings the file in is a test item, or stands in a test file.
    fn whole(&mut self, rel: &str) -> bool {
        if let Some(known) = self.whole.get(rel) {
            return *known;
        }
        self.whole.insert(rel.to_string(), false);
        let mut parts: Vec<&str> = rel[..rel.len() - 3].split('/').collect();
        if parts.last() == Some(&"mod") {
            parts.pop();
        }
        let Some(name) = parts.pop().filter(|n| *n != "lib" && *n != "main") else { return false };
        let near = parts.join("/");
        let mut parents: Vec<String> = ["mod", "lib", "main"].iter().map(|n| if near.is_empty() { format!("{n}.rs") } else { format!("{near}/{n}.rs") }).collect();
        if !near.is_empty() {
            parents.push(format!("{near}.rs"));
        }
        for parent in parents {
            if parent == rel || !self.read.contains(&parent) {
                continue;
            }
            let Some(f) = self.file(&parent) else { continue };
            let places: Vec<usize> = f.modules(name).collect();
            let test = places.iter().any(|p| f.spans.iter().any(|(a, b)| a <= p && p < b));
            if test || (!places.is_empty() && self.whole(&parent)) {
                self.whole.insert(rel.to_string(), true);
                return true;
            }
        }
        false
    }

    pub fn covers(&mut self, rel: &str, line: Option<u64>) -> bool {
        if !self.read.contains(rel) {
            return false;
        }
        self.whole(rel) || line.is_some_and(|n| self.file(rel).is_some_and(|f| f.test_line(n as usize)))
    }

    /// `in_test_code` on a row that says false and is.
    pub fn mark(&mut self, row: &mut serde_json::Map<String, serde_json::Value>) {
        if row.get("in_test_code") == Some(&serde_json::Value::Bool(false)) {
            let path = row.get("path").and_then(|p| p.as_str()).unwrap_or("").to_string();
            if self.covers(&path, row.get("line").and_then(serde_json::Value::as_u64)) {
                row.insert("in_test_code".into(), true.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    /// The inputs of tests/test_batch062_0787.py with Python's answers (tests/_cases_0787.py).
    #[test]
    fn r787_rusts_inline_tests_are_test_code() {
        let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/fixtures/row787.json")).unwrap();
        assert!(cases.len() > 30);
        let mut wrong = vec![];
        for case in &cases {
            let doc = crate::testtree::document(&case["files"]);
            let got = json!([doc["test_code"], doc["evidence"]["source_code"], doc["randomness"]]);
            let want = json!([case["test_code"], case["source_code"], case["randomness"]]);
            if got != want {
                wrong.push(format!("{}\n got {got}\nwant {want}", case["name"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
