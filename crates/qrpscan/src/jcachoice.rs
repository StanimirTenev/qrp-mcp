//! `jcachoice.py` (row 1025): a JCA getInstance call whose algorithm the file does not settle.
use crate::detect::{FileCtx, Finding};
use crate::indirection::is_algorithm_name;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use serde_json::{Map, json};
use std::collections::BTreeSet;
use std::sync::OnceLock;

const NOT_SETTLED: &str = "public-key algorithm not settled by the file";

struct P {
    call: Regex,
    literal: Regex,
    name: Regex,
    outside: Regex,
    with: Regex,
}

fn re(p: &str, flags: &str) -> Regex {
    crate::pyre::compile(p, flags).expect("jcachoice pattern")
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| P {
        call: re(r"\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher)\s*\.\s*getInstance\s*\(", ""),
        literal: re(r#""([^"\\\n]*)""#, ""),
        name: re(r"^(?:this\.)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]|\.get\([^()]*\))?$", ""),
        outside: re(r"\bgetenv\b|\bgetProperty\b", ""),
        with: re(r"^[A-Za-z0-9-]+with[A-Za-z0-9-]+(?:andMGF1)?$|^[A-Za-z0-9_-]+/[A-Za-z0-9_]+/[A-Za-z0-9_-]+$", "i"),
    })
}

fn does(kind: &str) -> &'static str {
    match kind {
        "KeyPairGenerator" => "generates a key pair",
        "KeyFactory" => "reads a key",
        "KeyAgreement" => "agrees on a key",
        "Signature" => "signs or verifies",
        _ => "encrypts or decrypts",
    }
}

fn hit(r: &Regex, s: &str) -> bool {
    r.is_match(s).unwrap_or(false)
}

/// `_without_comments`: comments blanked, strings and line ends kept.
fn without_comments(text: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < n {
        let c = t[i];
        if c == '"' || c == '\'' {
            let mut j = i + 1;
            while j < n && t[j] != c && t[j] != '\n' {
                j += if t[j] == '\\' { 2 } else { 1 };
            }
            out.extend(&t[i..n.min(j + 1)]);
            i = j + 1;
        } else if c == '/' && t.get(i + 1) == Some(&'/') {
            while i < n && t[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && t.get(i + 1) == Some(&'*') {
            let end = (i + 2..n.saturating_sub(1)).find(|&k| t[k] == '*' && t[k + 1] == '/').map_or(n, |k| k + 2);
            for &ch in &t[i..end] {
                out.push(if ch == '\n' { '\n' } else { ' ' });
            }
            i = end;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// `_expression`: from the byte `start` to the first of `ends` outside brackets and strings.
fn expression(text: &str, start: usize, ends: &str) -> String {
    let t: Vec<char> = text[start..].chars().take(4000).collect();
    let (mut depth, mut i) = (0, 0);
    while i < t.len() {
        let c = t[i];
        if c == '"' {
            i += 1;
            while i < t.len() && t[i] != '"' && t[i] != '\n' {
                i += if t[i] == '\\' { 2 } else { 1 };
            }
        } else if depth == 0 && ends.contains(c) {
            break;
        } else if "([{".contains(c) {
            depth += 1;
        } else if ")]}".contains(c) {
            if depth == 0 {
                break;
            }
            depth -= 1;
        }
        i += 1;
    }
    py_strip(&t[..i.min(t.len())].iter().collect::<String>()).to_string()
}

/// `_values`; None where the name is read outside the files.
fn values(expr: &str, text: &str, at: usize, ends: &str, depth: usize) -> Option<Vec<String>> {
    let p = p();
    if hit(&p.outside, expr) {
        return None;
    }
    let shown: Vec<String> =
        p.literal.captures_iter(expr).filter_map(Result::ok).map(|c| c[1].to_string()).filter(|v| hit(&p.with, v) || is_algorithm_name(v)).collect();
    let named = p.name.captures(expr).ok().flatten();
    let (true, Some(named), true) = (shown.is_empty(), named, depth <= 3) else { return Some(shown) };
    let name = named[1].to_string();
    let mut bound: Vec<(usize, String)> = vec![];
    for m in re(&format!(r"[\w>\]?]\s+{name}\s*(?:\[\s*\]\s*)?(?::\s*[\w<>?]+\s*)?=(?!=)"), "").find_iter(text).filter_map(Result::ok) {
        bound.push((m.end(), expression(text, m.end(), ends)));
    }
    for m in re(&format!(r"\bfor\s*\(\s*(?:final\s+)?(?:[\w<>]+\s+)?{name}\s*(?::|\bin\b)"), "").find_iter(text).filter_map(Result::ok) {
        bound.push((m.end(), expression(text, m.end(), "")));
    }
    let word = re(&format!(r"\b{name}\b"), "");
    for c in re(&format!(r"\b(\w+)\s*\(([^()]*(?:\bString\s+{name}\b|\b{name}\s*:\s*String\b)[^()]*)\)"), "").captures_iter(text).filter_map(Result::ok) {
        let m = c.get(0).unwrap();
        if ["for", "if", "while", "switch", "catch", "try"].contains(&&c[1]) {
            continue;
        }
        let Some(index) = c[2].split(',').position(|x| hit(&word, x)) else { continue };
        let mut passed: Vec<String> = vec![];
        for call in re(&format!(r"(?<!\w){}\s*\(([^()]*)\)", &c[1]), "").captures_iter(text).filter_map(Result::ok) {
            if call.get(0).unwrap().start() != m.start() {
                if let Some(a) = call[1].split(',').nth(index) {
                    passed.push(py_strip(a).to_string());
                }
            }
        }
        let literal = |a: &String| p.literal.find(a).ok().flatten().is_some_and(|f| f.start() == 0 && f.end() == a.len());
        bound.push((m.end(), if passed.iter().all(literal) { passed.join(", ") } else { String::new() }));
    }
    let before = bound.iter().filter(|b| b.0 < at).max().cloned();
    let mut chosen: Vec<(usize, String)> = before.or_else(|| bound.first().cloned()).into_iter().collect();
    if let Some(first) = chosen.first().map(|c| c.0) {
        for m in re(&format!(r"(?:^|[;{{}})]|\bthis\.)\s*{name}\s*=(?!=)"), "m").find_iter(text).filter_map(Result::ok) {
            if m.end() < at && m.end() > first {
                chosen.push((m.end(), expression(text, m.end(), ends)));
            }
        }
    }
    let mut out: Vec<String> = vec![];
    for (position, rhs) in chosen {
        for v in values(&rhs, text, position.min(at), ends, depth + 1)? {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    Some(out)
}

/// `jcachoice.calls`: `found` and `through` are the file's rows already made.
pub fn calls(found: &[Finding], through: &[Finding], ctx: &FileCtx, ext: &str) -> Vec<Finding> {
    let mut out = vec![];
    if ![".java", ".kt", ".kts"].contains(&ext) || !ctx.lines.iter().any(|l| l.contains("getInstance")) {
        return out;
    }
    let text = without_comments(&ctx.lines.join("\n"));
    let ends = if ext == ".java" { ";" } else { ";\n" };
    let mut held: BTreeSet<usize> = found.iter().chain(through).filter(|f| f.evidence_kind != "comment").map(|f| f.line).collect();
    for c in p().call.captures_iter(text.as_str()).filter_map(Result::ok) {
        let m = c.get(0).unwrap();
        let line = text[..m.start()].matches('\n').count() + 1;
        let argument = expression(&text, m.end(), ",");
        let bare = p().literal.replace_all(&argument, "").to_string();
        // The argument may stand on the next line, and its row with it.
        let end = text[m.end()..].find(argument.as_str()).map_or(m.end(), |i| m.end() + i + argument.len());
        let last = text[..end].matches('\n').count() + 1;
        if held.range(line..=last).next().is_some() || argument.is_empty() || bare.trim_matches([' ', '+', '\n', '\t']).is_empty() {
            continue;
        }
        let Some(possible) = values(&argument, &text, m.start(), ends, 0) else { continue };
        let kind = &c[1];
        if kind == "Cipher" && !possible.iter().any(|v| crate::suites::is_jca_name(v.split('/').next().unwrap())) {
            continue;
        }
        held.insert(line);
        let which = match possible.len() {
            0 => "not established".to_string(),
            1 => format!("{} in this file, or another; not established", possible[0]),
            _ => format!("one of {} in this file; which one is not established", possible.join(", ")),
        };
        let mut extra = Map::new();
        if !possible.is_empty() {
            extra.insert("possible_algorithms".into(), json!(possible));
        }
        out.push(Finding {
            path: ctx.rel_path.to_string(),
            line,
            algorithm: NOT_SETTLED.into(),
            description: format!("{kind}.getInstance {}; the algorithm is {which}", does(kind)),
            excerpt: take_chars(py_strip(&ctx.lines[line - 1]), 200),
            evidence_kind: "call".into(),
            in_test_code: ctx.in_test_code,
            extra,
        });
    }
    out
}
