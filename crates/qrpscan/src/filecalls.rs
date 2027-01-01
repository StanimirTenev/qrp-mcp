//! `filecalls.py` (S4, 0.63.0): library calls hidden by a language's own spelling: Perl's Digest::*,
//! Crypt::OpenSSL::RSA and Crypt::PK::*, Swift's CryptoKit. The libraries are in rules/filecalls.json,
//! the same bytes as qrp-mcp's data/filecalls.json.

use crate::detect::Finding;
use crate::pyre::{self, Regex};
use crate::sizes::{fold_sizes, is_size};
use crate::text::{py_lstrip, py_strip, take_chars};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

pub const TABLE: &str = include_str!("../rules/filecalls.json");
/// What notuse.rs knows a proven call by.
pub const CALLED: &str = " called through ";
const RECEIVER: &str = r#"\$\w+(?:\s*->\s*\{\s*["']?\w+["']?\s*\})?"#;

type Code = Vec<(String, Vec<(usize, usize)>)>;

fn table() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(TABLE).expect("filecalls.json"))
}

fn strs<'a>(v: &'a Value, key: &str) -> Vec<&'a str> {
    v[key].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

/// A pattern of the table or built from the file's names, compiled once per thread.
fn rx(p: &str) -> Regex {
    thread_local! {
        static CACHE: std::cell::RefCell<HashMap<String, Regex>> = std::cell::RefCell::new(HashMap::new());
    }
    if let Some(hit) = CACHE.with(|c| c.borrow().get(p).cloned()) {
        return hit;
    }
    let re = pyre::compile(p, "").unwrap_or_else(|e| panic!("filecalls pattern {p}: {e}"));
    CACHE.with(|c| c.borrow_mut().insert(p.to_string(), re.clone()));
    re
}

fn hit(p: &str, text: &str) -> bool {
    rx(p).is_match(text).unwrap_or(false)
}

/// `_lexed`: the line without its comment, and where its strings stand.
fn lexed(line: &str, comment: &str) -> (String, Vec<(usize, usize)>) {
    let b = line.as_bytes();
    let (mut strings, mut i) = (vec![], 0);
    while i < b.len() {
        let c = b[i];
        if b[i..].starts_with(comment.as_bytes()) && (comment != "#" || i == 0 || b" \t;})".contains(&b[i - 1])) {
            return (line[..i].to_string(), strings);
        }
        let in_a_word = |i: usize| line[..i].chars().next_back().is_some_and(|p| p.is_alphanumeric() || "_&$".contains(p));
        if c == b'"' || c == b'\'' && !in_a_word(i) {
            let mut j = i + 1;
            while j < b.len() && b[j] != c {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            if j < b.len() {
                strings.push((i, j + 1));
                i = j;
            }
        }
        i += 1;
    }
    (line.to_string(), strings)
}

/// `_code_lines`: each line's code; documentation (POD, what follows __END__) and block comments are empty.
fn code_lines(lines: &[String], comment: &str) -> Code {
    let (perl, mut inside) = (comment == "#", false);
    let mut out: Code = vec![];
    for line in if perl { lines.into() } else { crate::literals::quiet(lines, ".swift") }.iter() {
        if perl {
            if line.starts_with("__END__") || line.starts_with("__DATA__") {
                break;
            }
            let b = line.as_bytes();
            if inside || b.len() > 1 && b[0] == b'=' && b[1].is_ascii_alphabetic() {
                inside = !line.starts_with("=cut");
                out.push((String::new(), vec![]));
                continue;
            }
        } else if inside || py_lstrip(line).starts_with("/*") {
            inside = !line.contains("*/");
            out.push((String::new(), vec![]));
            continue;
        }
        out.push(lexed(line, comment));
    }
    out.resize(lines.len(), (String::new(), vec![]));
    out
}

fn statement(code: &Code, at: usize) -> String {
    let mut text = String::new();
    for (line, _) in &code[at..(at + 20).min(code.len())] {
        text += line;
        text += " ";
        if line.contains(';') {
            break;
        }
    }
    text.split(';').next().unwrap_or("").to_string()
}

/// `_imports_to`: where the `use Module qw(...);` of a line ends.
fn imports_to(code: &Code) -> HashMap<usize, usize> {
    let mut out = HashMap::new();
    for (n, (line, _)) in code.iter().enumerate() {
        if hit(r"\A\s*(?:use|no)\s+(?!constant\b)[A-Za-z]", line) {
            for at in n..(n + 20).min(code.len()) {
                let end = code[at].0.find(';');
                out.insert(at, end.unwrap_or(code[at].0.len()));
                if end.is_some() {
                    break;
                }
            }
        }
    }
    out
}

fn short_number(word: &str) -> Option<i64> {
    (!word.is_empty() && word.len() < 7 && word.bytes().all(|c| c.is_ascii_digit())).then(|| word.parse().ok()).flatten()
}

/// `_number`: a number, or the one number the file gives this name.
fn number(word: &str, text: &str) -> Option<i64> {
    let word = fold_sizes(py_strip(word), true).into_owned();
    if let Some(n) = short_number(&word) {
        return Some(n);
    }
    let given = if hit(r"\A\$\w+\Z", &word) {
        format!(r"{}\s*=(?![=~>])\s*([^;]*);", regex::escape(&word))
    } else if hit(r"\A[A-Z]\w*\Z", &word) {
        format!(r"\buse\s+constant\s+{word}\s*=>\s*([^;]*);")
    } else {
        return None;
    };
    let found: Vec<String> = rx(&given).captures_iter(text).filter_map(Result::ok).map(|c| c[1].to_string()).collect();
    if found.len() != 1 {
        return None;
    }
    short_number(&fold_sizes(py_strip(&found[0]), true))
}

/// `_size`
fn size(after: &str, spec: &Value, text: &str) -> Option<i64> {
    let m = rx(r"\A\s*\(([^()]*)").captures(after).ok().flatten();
    let inside = m.map(|m| m[1].to_string()).filter(|s| !py_strip(s).is_empty());
    let Some(inside) = inside else { return spec["default"].as_i64() };
    let arguments: Vec<&str> = inside.split(',').collect();
    let argument = arguments.get(spec["arg"].as_u64()? as usize)?;
    let group = rx(r#"\A\s*["']ike(\d{3,5})["']\s*\Z"#).captures(argument).ok().flatten(); // Crypt::PK::DH: 'ike2048'
    let value = match group {
        Some(g) => g[1].parse().unwrap_or(0),
        None => number(argument, text).unwrap_or(0) * spec["unit"].as_i64().unwrap_or(1),
    };
    is_size(value).then_some(value)
}

/// `calls`
pub fn calls(mut findings: Vec<Finding>, lines: &[String], rel_path: &str, ext: &str, in_test_code: bool) -> Vec<Finding> {
    let Some(lang) = table()["languages"].as_array().unwrap().iter().find(|l| strs(l, "suffixes").contains(&ext)) else { return findings };
    let hints = strs(lang, "hint");
    if !lines.iter().any(|line| hints.iter().any(|h| line.contains(h))) {
        return findings;
    }
    let code = code_lines(lines, lang["comment"].as_str().unwrap());
    let text = code.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>().join("\n");
    let imports_to = imports_to(&code);
    let interpolates = lang["interpolates"].as_str().unwrap();
    let mut found: Vec<((usize, String), (String, Option<i64>))> = vec![];
    let mut imported: Vec<((usize, String), String)> = vec![];
    let in_code = |n: usize, at: usize| !code[n].1.iter().any(|(a, b)| *a < at && at < *b && !code[n].0[*a..at].contains(interpolates));
    for lib in lang["libraries"].as_array().unwrap() {
        let family = lib["family"].as_str().unwrap();
        let what = lib["what"].as_str().unwrap();
        if lib.get("needs").and_then(Value::as_str).is_some_and(|n| !hit(n, &text)) {
            continue;
        }
        let mut patterns: Vec<(Regex, bool)> = strs(lib, "calls").iter().map(|p| (rx(p), false)).collect();
        if let Some(module) = lib.get("module").or(lib.get("from")).and_then(Value::as_str).filter(|m| text.contains(m)) {
            let mut names: BTreeSet<String> = BTreeSet::new();
            for (n, (line, _)) in code.iter().enumerate() {
                if hit(&format!(r"\A\s*use\s+{module}\b(?!::)"), line) {
                    names.extend(rx(r"\w+").find_iter(&statement(&code, n)).filter_map(Result::ok).map(|m| m.as_str().to_string()));
                    let key = (n, family.to_string());
                    if lib.get("module").is_some() && !imported.iter().any(|(k, _)| *k == key) {
                        imported.push((key, what.to_string()));
                    }
                }
            }
            let wanted: Vec<&str> = lib["functions"].as_str().unwrap_or("").split('|').filter(|f| names.contains(*f)).collect();
            if !wanted.is_empty() {
                let any = wanted.join("|");
                patterns.push((rx(&format!(r#"(?<![\w:$@%>\-&])(?<!sub )&?(?:{any})\b(?=\s*[(\$@"'&\w\\])(?!\s*(?:=>|x?=[^~=]))"#)), false));
            }
        }
        if let Some(owner) = lib.get("class").or(lib.get("receiver")).and_then(Value::as_str) {
            if !text.contains(owner) {
                continue;
            }
            let sized = lib.get("size").is_some();
            let made = format!(r"(?:(?<![\w:$]){owner}\s*->\s*(?:new\w*|generate_key)\b|\bnew\s+{owner}\b(?!::))");
            if lib.get("class").is_some() {
                patterns.push((rx(&made), sized));
            }
            let assigned = rx(&format!(r"({RECEIVER})\s*=\s*{made}"));
            let held: BTreeSet<String> = code.iter().flat_map(|(line, _)| assigned.captures_iter(line).filter_map(Result::ok).map(|c| c[1].to_string()).collect::<Vec<_>>()).collect();
            for name in held {
                let methods = lib["methods"].as_str().unwrap();
                patterns.push((rx(&format!(r"(?<![\w\\]){}\s*->\s*(?:{methods})\b", regex::escape(&name))), sized));
            }
        }
        for (pattern, sized) in &patterns {
            for (n, (line, _)) in code.iter().enumerate() {
                for m in pattern.find_iter(line).filter_map(Result::ok) {
                    if m.start() < imports_to.get(&n).copied().unwrap_or(0) || !in_code(n, m.start()) {
                        continue;
                    }
                    let bits = if *sized { line[m.start()..].find("generate_key").and_then(|at| size(&line[m.start() + at + 12..], &lib["size"], &text)) } else { None };
                    match found.iter_mut().find(|(k, _)| k.0 == n && k.1 == family) {
                        None => found.push(((n, family.to_string()), (what.to_string(), bits))),
                        Some((_, before)) => {
                            if let Some(b) = bits.filter(|b| before.1.is_none_or(|old| *b < old)) {
                                before.1 = Some(b);
                            }
                        }
                    }
                }
            }
        }
    }
    if found.is_empty() && imported.is_empty() {
        return findings;
    }
    let mut held_rows: HashMap<(usize, String), usize> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        held_rows.entry((f.line.wrapping_sub(1), f.algorithm.clone())).or_insert(i);
    }
    let new = |n: usize, family: &str, description: String, kind: &str| Finding {
        path: rel_path.to_string(),
        line: n + 1,
        algorithm: family.to_string(),
        description,
        excerpt: take_chars(py_strip(&lines[n]), 200),
        evidence_kind: kind.into(),
        in_test_code,
        extra: Map::new(),
    };
    let mut added = vec![];
    for ((n, family), (what, bits)) in &found {
        let description = format!("{family}{CALLED}{what}");
        let row = match held_rows.get(&(*n, family.clone())) {
            Some(i) => &mut findings[*i],
            None => {
                added.push(new(*n, family, String::new(), "call"));
                added.last_mut().unwrap()
            }
        };
        if row.evidence_kind == "ban" {
            continue;
        }
        row.description = description;
        row.evidence_kind = "call".into();
        row.extra.shift_remove("not_a_use_rule");
        let unset = matches!(row.extra.get("key_size"), None | Some(Value::Null)) || row.extra.get("key_size") == Some(&json!("undetermined"));
        if let Some(b) = bits.filter(|_| unset) {
            row.extra.insert("key_size".into(), json!(b));
        }
    }
    for ((n, family), what) in &imported {
        if !found.iter().any(|(k, _)| k.0 == *n && k.1 == *family) && !held_rows.contains_key(&(*n, family.clone())) {
            added.push(new(*n, family, format!("{family} usage ({what}, which this file imports)"), "import"));
        }
    }
    if !added.is_empty() {
        findings.extend(added);
        findings.sort_by_key(|f| f.line);
    }
    findings
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_table_for_both_engines() {
        let ours = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/qrp_mcp/data/filecalls.json");
        let theirs = std::fs::read_to_string(ours).unwrap().replace("\r\n", "\n");
        assert_eq!(theirs, super::TABLE.replace("\r\n", "\n"));
    }
}
