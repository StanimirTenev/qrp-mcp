//! The rule loop's tests that make a match an `identifier` row, as qrp-mcp 0.57.0 has them in
//! `detectors.py`: `_names_an_assigned_variable` (row 368), `_only_names_the_assigned_variable`
//! (row 421), `_only_names_defined_here` with `names_defined_in` (row 463), and
//! `_settle_names_defined_here`. The patterns are exported from qrp-mcp (`identifiers`).

use crate::detect::Finding;
use fancy_regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::OnceLock;

struct P {
    switch_name: Regex,
    switch_name_camel: Regex,
    assigned_after_name: Regex,
    string_literal: Regex,
    defines: Regex,
    assigned_names: Regex,
    declared_before: Regex,
    assignment_follows: Regex,
    pqc_names: HashSet<String>,
    sha1_compound_name: String,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let t = &crate::certificates::pki_tables()["identifiers"];
        let c = |k: &str| crate::pyre::compile(t[k]["pattern"].as_str().unwrap(), t[k]["flags"].as_str().unwrap()).unwrap();
        // Anchored at the start (re.match at a position, re.fullmatch).
        let anchored = |pat: &str, end: bool| crate::pyre::compile(&format!("^(?:{pat}){}", if end { "$" } else { "" }), "").unwrap();
        P {
            switch_name: c("switch_name"),
            switch_name_camel: c("switch_name_camel"),
            assigned_after_name: anchored(t["assigned_after_name"]["pattern"].as_str().unwrap(), false),
            string_literal: c("string_literal"),
            defines: c("defines"),
            assigned_names: c("assigned_names"),
            declared_before: anchored(t["declared_before"].as_str().unwrap(), true),
            assignment_follows: anchored(t["assignment_follows"].as_str().unwrap(), false),
            pqc_names: t["pqc_names"].as_array().unwrap().iter().filter_map(Value::as_str).map(str::to_string).collect(),
            sha1_compound_name: t["sha1_compound_name"].as_str().unwrap().to_string(),
        }
    })
}

pub fn sha1_compound_name() -> &'static str {
    &p().sha1_compound_name
}

pub fn is_pqc_name(alg: &str) -> bool {
    p().pqc_names.contains(alg)
}

/// `str.isalnum` for one character: a letter (L*) or a number (N*).
pub fn isalnum(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    static R: OnceLock<regex::Regex> = OnceLock::new();
    let r = R.get_or_init(|| regex::Regex::new(r"^[\p{L}\p{N}]$").unwrap());
    let mut b = [0u8; 4];
    r.is_match(c.encode_utf8(&mut b))
}

/// The word a match is a piece of: (start, end) widened over letters, digits and the given marks.
fn widen(line: &str, s: usize, e: usize, back: &[char], fwd: &[char]) -> (usize, usize) {
    let mut start = s;
    while let Some(c) = line[..start].chars().next_back() {
        if isalnum(c) || back.contains(&c) {
            start -= c.len_utf8();
        } else {
            break;
        }
    }
    let mut end = e;
    while let Some(c) = line[end..].chars().next() {
        if isalnum(c) || fwd.contains(&c) {
            end += c.len_utf8();
        } else {
            break;
        }
    }
    (start, end)
}

fn is(re: &Regex, s: &str) -> bool {
    re.is_match(s).unwrap_or(false)
}

/// `_names_an_assigned_variable`: the match is a piece of a word that is assigned to.
pub fn names_an_assigned_variable(line: &str, s: usize, e: usize) -> bool {
    let (start, end) = widen(line, s, e, &['_'], &['_']);
    if is(&p().assignment_follows, &line[end..]) { start < s || end > e } else { false }
}

/// `_only_names_the_assigned_variable`
pub fn only_names_the_assigned_variable(line: &str, matches: &[(usize, usize)]) -> bool {
    let p = p();
    for &(s, e) in matches {
        let (start, end) = widen(line, s, e, &['_', '$'], &['_']);
        if !(start < s || end > e) {
            return false;
        }
        let name = line[start..end].trim_start_matches('$');
        if is(&p.switch_name, name) || is(&p.switch_name_camel, name) {
            return false;
        }
        if !is(&p.assigned_after_name, &line[end..]) {
            return false;
        }
        let before = line[..start].trim_end_matches(crate::text::is_py_space);
        if !before.is_empty() && !is(&p.declared_before, before) {
            return false;
        }
    }
    true
}

/// `names_defined_in`: the names a file defines, declared or assigned at the start of a line.
pub fn names_defined_in(lines: &[String]) -> HashSet<String> {
    let p = p();
    let text = lines.join("\n");
    let mut names = HashSet::new();
    for m in p.defines.captures_iter(&text).filter_map(Result::ok) {
        for i in 1..m.len() {
            if let Some(g) = m.get(i).filter(|g| !g.as_str().is_empty()) {
                names.insert(g.as_str().to_string());
            }
        }
    }
    for m in p.assigned_names.captures_iter(&text).filter_map(Result::ok) {
        for part in m.get(1).unwrap().as_str().split(',') {
            names.insert(crate::text::py_strip(part).to_string());
        }
    }
    names
}

/// `_only_names_defined_here`: every match a piece of a word the file defines, outside strings.
pub fn only_names_defined_here(line: &str, matches: &[(usize, usize)], code: &str, defined: &HashSet<String>) -> bool {
    let strings: Vec<(usize, usize)> = p().string_literal.find_iter(code).filter_map(Result::ok).map(|m| (m.start(), m.end())).collect();
    for &(s, e) in matches {
        if strings.iter().any(|&(a, b)| a <= s && s < b) {
            return false;
        }
        let (start, end) = widen(line, s, e, &['_', '$'], &['_', '$']);
        let word = &line[start..end];
        if !defined.contains(word.trim_start_matches('$')) && !defined.contains(word) {
            return false;
        }
    }
    true
}

/// `_settle_names_defined_here`: a provisional identifier keeps its kind where its family has
/// another use in the file.
pub fn settle_names_defined_here(findings: &mut [Finding]) {
    let used: HashSet<String> =
        findings.iter().filter(|f| !matches!(f.evidence_kind.as_str(), "comment" | "ban" | "identifier")).map(|f| f.algorithm.clone()).collect();
    for f in findings.iter_mut() {
        if let Some(kind) = f.extra.shift_remove("_kind_if_used") {
            if used.contains(&f.algorithm) {
                f.evidence_kind = kind.as_str().unwrap_or("").to_string();
            }
        }
    }
}
