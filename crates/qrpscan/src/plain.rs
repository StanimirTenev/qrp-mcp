//! `plain.py`: an algorithm that stands in the brackets of a documented call (rules/plain_calls.json), or in what
//! the call is made on; a PEM block handed to a loader; Tink's templates by name. A port function by function, on
//! the file folded to ASCII; no regular expression.

use crate::declared::{File, LONGEST_LINE};
use crate::detect::Finding;
use crate::libpaths::{CALL, Reader};
use crate::notuse::hits;
use crate::text::{py_strip, take_chars};
use crate::unseen::{language, wordy};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::sync::OnceLock;

/// The same bytes as qrp-mcp's data/plain_calls.json.
const TABLE: &str = include_str!("../rules/plain_calls.json");
const CRYPTOGRAPHY: &str = "System.Security.Cryptography.";
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

fn table() -> &'static Value {
    static S: OnceLock<Value> = OnceLock::new();
    S.get_or_init(|| serde_json::from_str(TABLE).expect("plain_calls.json"))
}

fn list(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

fn has(v: &Value, name: &str) -> bool {
    list(v).any(|x| x == name)
}

fn reader_of(ext: &str) -> Option<&'static str> {
    match ext {
        ".py" => Some("py"),
        ".go" => Some("go"),
        e if crate::declared::JS.contains(&e) => Some("js"),
        _ => None,
    }
}

/// `EXTENSIONS`: the files whose documented calls are read.
pub(crate) fn reads(ext: &str) -> bool {
    reader_of(ext).is_some() || matches!(ext, ".java" | ".kt" | ".kts" | ".rb" | ".rake" | ".php" | ".cs")
}

struct Place {
    start: usize,
    end: usize,
    /// The text that names the family, where it is elsewhere.
    said: Option<(usize, usize)>,
    /// Or the families the call itself means.
    families: Vec<String>,
}

fn place(start: usize, end: usize) -> Place {
    Place { start, end, said: None, families: vec![] }
}

fn spacy(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn at(f: &File, i: usize) -> u8 {
    f.bare.as_bytes().get(i).copied().unwrap_or(0)
}

/// The position of the character of code before this one.
fn back(f: &File, at: usize) -> Option<usize> {
    let b = f.bare.as_bytes();
    (0..at.min(b.len())).rev().find(|i| !spacy(b[*i]))
}

fn next(f: &File, mut i: usize) -> usize {
    while i < f.bare.len() && spacy(at(f, i)) {
        i += 1;
    }
    i
}

/// Where the word that ends here starts.
fn word_to(f: &File, mut end: usize) -> usize {
    while end > 0 && wordy(at(f, end - 1)) {
        end -= 1;
    }
    end
}

/// The word that ends before this position, over white space.
fn word_before<'a>(f: &'a File, at: usize) -> &'a str {
    let end = back(f, at).map_or(0, |i| i + 1);
    &f.bare[word_to(f, end)..end]
}

/// The name before the `.` or `::` in front of this one.
fn owner<'a>(f: &'a File, start: usize) -> &'a str {
    match back(f, start) {
        Some(p) if at(f, p) == b'.' => word_before(f, p),
        Some(p) if p > 0 && &f.bare[p - 1..=p] == "::" => word_before(f, p - 1),
        _ => "",
    }
}

/// The arguments between two positions, without the space around them.
fn pieces(f: &File, a: usize, b: usize) -> Vec<(usize, usize)> {
    let (mut out, mut from, mut i) = (vec![], a, a);
    while i <= b {
        if i == b || at(f, i) == b',' {
            let (x, mut y) = (next(f, from), i);
            while y > x && spacy(at(f, y - 1)) {
                y -= 1;
            }
            if x < y {
                out.push((x, y));
            }
            from = i + 1;
        } else if matches!(at(f, i), b'(' | b'[' | b'{') {
            i = f.closer(i).min(b - 1);
        }
        i += 1;
    }
    out
}

/// (the key, where its value starts) of `algorithm: x`, `algorithm=x`, `'alg' => x`, `:algorithm => x`.
fn keyed<'a>(f: &'a File, a: usize, b: usize) -> Option<(&'a str, usize)> {
    let mut i = a;
    if at(f, i) == b':' {
        i += 1;
    }
    let key;
    if matches!(at(f, i), b'\'' | b'"') {
        let (x, y) = f.string_at(i).filter(|s| s.1 <= b)?;
        key = f.text.get(x + 1..y - 1)?;
        i = y;
    } else {
        let mut end = i;
        while end < b && wordy(at(f, end)) {
            end += 1;
        }
        key = &f.bare[i..end];
        i = end;
    }
    i = next(f, i);
    if key.is_empty() || i >= b {
        return None;
    }
    let two = at(f, i + 1);
    match at(f, i) {
        b'=' if two == b'>' => Some((key, next(f, i + 2))),
        b':' if two != b':' => Some((key, next(f, i + 1))),
        b'=' if two != b'=' && two != b'~' => Some((key, next(f, i + 1))),
        _ => None,
    }
}

/// The arguments that say the algorithm: number `n_at`, one under a key, one under a key of object `inside`.
fn given(f: &File, a: usize, b: usize, n_at: i64, keys: &[&str], inside: i64) -> Vec<Place> {
    let mut out = vec![];
    for (n, (x, y)) in pieces(f, a, b).into_iter().enumerate() {
        if matches!(at(f, x), b'{' | b'[') && n as i64 == inside {
            for (i, j) in pieces(f, x + 1, f.closer(x).min(y)) {
                if let Some((k, v)) = keyed(f, i, j).filter(|k| keys.contains(&k.0)) {
                    let _ = k;
                    out.push((v, j));
                }
            }
            continue;
        }
        match keyed(f, x, y) {
            Some((k, v)) if keys.contains(&k) => out.push((v, y)),
            None if n as i64 == n_at && at(f, x) != b'{' => out.push((x, y)),
            _ => {}
        }
    }
    // A value that is compared chooses; it is not the algorithm.
    out.into_iter().filter(|(x, y)| x <= y && !f.bare[*x..*y].contains("==") && !f.bare[*x..*y].contains("!=")).map(|(x, y)| place(x, y)).collect()
}

fn matches_path(pattern: &str, path: &[String]) -> bool {
    match pattern.split_once(".*.") {
        Some((first, last)) => path.len() > 2 && path[0] == first && path[path.len() - 1] == last,
        None => path.join(".") == pattern,
    }
}

fn read<'a>(text: &str, ext: &'a str, lang: &'static str) -> (File<'a>, Vec<Place>) {
    let named = |e: &&'static Value| list(&e[0]).any(|m| text.contains(m));
    let entries: Vec<&'static Value> = table()["reader"][lang].as_array().into_iter().flatten().filter(named).collect();
    let made: Vec<&'static Value> = table()["made"].as_array().into_iter().flatten().filter(|e| lang == "go" && named(e)).collect();
    if entries.is_empty() && made.is_empty() {
        return (File::new("", ext), vec![]);
    }
    let modules = entries.iter().chain(&made).flat_map(|e| list(&e[0])).map(str::to_string).collect();
    let reader = Reader::new(text, ext, lang, modules);
    let (f, mut out) = (&reader.f, vec![]);
    for o in reader.operations() {
        let path = &o.value.path;
        for e in entries.iter().filter(|e| has(&e[0], &o.value.module)) {
            for (pattern, how) in e[1].as_object().into_iter().flatten() {
                if matches_path(pattern, path) {
                    let keys: Vec<&str> = list(&how[1]).collect();
                    let opener = o.opener as usize;
                    out.extend(given(f, opener + 1, f.closer(opener), how[0].as_i64().unwrap_or(-1), &keys, how[2].as_i64().unwrap_or(-1)));
                }
            }
        }
        for e in made.iter().filter(|e| has(&e[0], &o.value.module)) {
            if path.len() == 3 && path[1] == CALL && has(&e[1], &path[2]) && o.value.made >= 0 {
                let opener = o.value.made as usize;
                out.push(place(word_to(f, back(f, opener).map_or(0, |i| i + 1)), f.closer(opener)));
            }
        }
    }
    (reader.f, out)
}

/// Whether the file has a class or a function of its own with this name.
fn declared(f: &File, name: &str) -> bool {
    f.places(name).iter().any(|i| matches!(word_before(f, *i), "class" | "object" | "interface" | "fun" | "module" | "enum"))
}

fn java(f: &File) -> Vec<Place> {
    let mut out = vec![];
    for row in table()["java"].as_array().unwrap() {
        let (of, name) = (row[0].as_str().unwrap(), row[1].as_str().unwrap());
        if !f.bare.contains(row[2].as_str().unwrap()) {
            continue;
        }
        for i in f.places(name) {
            let opener = next(f, i + name.len());
            if at(f, opener) != b'(' || !of.is_empty() && owner(f, *i) != of || of.is_empty() && back(f, *i).is_some_and(|p| at(f, p) != b'.') {
                continue;
            }
            let families: Vec<String> = list(&row[4]).map(str::to_string).collect();
            for (n, (x, y)) in pieces(f, opener + 1, f.closer(opener)).into_iter().enumerate() {
                let which = row[3].as_i64().unwrap();
                if (which == -1 || which == n as i64) && !f.bare[x..y].contains("==") && (families.is_empty() || at(f, x) == b'"' && f.string_at(x) == Some((x, y))) {
                    out.push(Place { start: x, end: y, said: None, families: families.clone() });
                }
            }
        }
    }
    if f.bare.contains("io.jsonwebtoken") {
        for &i in f.places("keyPair") {
            // Jwts.SIG.ES384.keyPair()
            let named = owner(f, i);
            if at(f, next(f, i + 7)) == b'(' && !named.is_empty() {
                let start = f.bare[..i].rfind(named).unwrap_or(0);
                if owner(f, start) == "SIG" {
                    out.push(place(start, i));
                }
            }
        }
    }
    if f.suffix != ".java" && f.bare.contains("org.bouncycastle") {
        // Kotlin makes an object without `new`.
        for &i in f.places("import") {
            let end = f.span(f.line_of(i)).1;
            let path = f.bare[(i + 6).min(end)..end].trim_matches([' ', '\t', '\r', '\n', ';']);
            let name = path.rsplit('.').next().unwrap_or("");
            if !path.starts_with("org.bouncycastle.") {
                continue;
            }
            let star = matches!(path, "org.bouncycastle.crypto.generators.*" | "org.bouncycastle.crypto.agreement.*" | "org.bouncycastle.crypto.signers.*" | "org.bouncycastle.crypto.engines.*");
            let mut names: Vec<&str> = if name != "*" { vec![name] } else { vec![] };
            if star {
                names = f.bare.match_indices('(').map(|(o, _)| word_before(f, o)).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
            }
            for name in names {
                if !list(&table()["bouncy_castle"]).any(|s| name.ends_with(s)) || declared(f, name) {
                    continue;
                }
                for &i in f.places(name) {
                    if at(f, i + name.len()) == b'(' && !back(f, i).is_some_and(|p| matches!(at(f, p), b'.' | b':')) {
                        out.push(place(i, i + name.len()));
                    }
                }
            }
        }
    }
    out
}

/// `using R = System.Security.Cryptography.RSA;`, then `new R(1024)`, `R.Create()`.
fn dotnet(f: &File) -> Vec<Place> {
    let (b, mut out) = (&f.bare, vec![]);
    for &i in f.places("using") {
        let Some(end) = b[i..].find(';').map(|n| n + i) else { continue };
        let Some((head, path)) = b[(i + 5).min(end)..end].split_once('=') else { continue };
        let (alias, path) = (head.trim_matches(SPACE), path.trim_matches(SPACE));
        let path = path.strip_prefix("global::").unwrap_or(path);
        let Some(name) = path.strip_prefix(CRYPTOGRAPHY).filter(|n| has(&table()["dotnet"], n)) else { continue };
        if alias.is_empty() || !alias.bytes().all(wordy) {
            continue;
        }
        let to = back(f, end).map_or(0, |p| p + 1);
        for &i in f.places(alias) {
            let after = next(f, i + alias.len());
            if i < end || back(f, i).is_some_and(|p| at(f, p) == b'.') {
                continue;
            }
            let mut new = word_before(f, i) == "new" && matches!(at(f, after), b'(' | b'{');
            if at(f, after) == b'.' {
                let k = next(f, after + 1);
                let mut j = k;
                while wordy(at(f, j)) {
                    j += 1;
                }
                new = has(&table()["dotnet_makes"], &b[k..j]) && at(f, next(f, j)) == b'(';
            }
            if new {
                out.push(Place { start: i, end: after, said: Some((to - name.len(), to)), families: vec![] });
            }
        }
    }
    out
}

/// Ruby: the end of the arguments of a call without brackets.
fn bare_end(f: &File, mut i: usize) -> usize {
    while i < f.bare.len() && !matches!(at(f, i), b')' | b']' | b'}' | b';') {
        match at(f, i) {
            b'(' | b'[' | b'{' => i = f.closer(i),
            b'\n' if back(f, i).is_none_or(|p| at(f, p) != b',') => break,
            _ => {}
        }
        i += 1;
    }
    i.min(f.bare.len())
}

fn ruby(f: &File) -> Vec<Place> {
    let mut out = vec![];
    if declared(f, "JWT") {
        return out;
    }
    for &i in f.places("JWT") {
        if back(f, i).is_some_and(|p| matches!(at(f, p), b'.' | b':')) && &f.bare[i.saturating_sub(2)..i] != "::" || !owner(f, i).is_empty() || at(f, i + 3) != b'.' {
            continue;
        }
        let Some(name) = ["encode", "decode"].into_iter().find(|n| f.bare[i + 4..].starts_with(n) && matches!(at(f, i + 10), b' ' | b'(')) else { continue };
        let a = i + 11;
        let end = if at(f, i + 10) == b'(' { f.closer(i + 10) } else { bare_end(f, a) };
        out.extend(if name == "encode" { given(f, a, end, 2, &["algorithm"], -1) } else { given(f, a, end, -1, &["algorithm", "algorithms"], 3) });
    }
    out
}

fn php(f: &File) -> Vec<Place> {
    let (b, mut out) = (&f.bare, vec![]);
    if !b.contains("Firebase\\JWT") {
        return out;
    }
    for name in ["encode", "decode"] {
        for &i in f.places(name) {
            let opener = next(f, i + 6);
            if owner(f, i) == "JWT" && at(f, opener) == b'(' {
                out.extend(given(f, opener + 1, f.closer(opener), 2, &[], -1));
            }
        }
    }
    let known = f.places("Key").iter().any(|i| b[..*i].ends_with("Firebase\\JWT\\") || b[f.span(f.line_of(*i)).0..*i].contains("Firebase\\JWT\\{"));
    for &i in f.places("Key").iter().filter(|_| known) {
        let (opener, mut start) = (next(f, i + 3), i);
        while start > 0 && (wordy(at(f, start - 1)) || at(f, start - 1) == b'\\') {
            start -= 1;
        }
        if at(f, opener) == b'(' && word_before(f, start) == "new" {
            out.extend(given(f, opener + 1, f.closer(opener), 1, &[], -1));
        }
    }
    out
}

/// The documented calls of one file.
pub(crate) struct Uses<'a> {
    f: File<'a>,
    low: String,
    places: Vec<Place>,
}

impl<'a> Uses<'a> {
    pub(crate) fn new(text: &str, ext: &'a str) -> Uses<'a> {
        let (f, places) = if !reads(ext) || text.split('\n').any(|l| l.chars().count() > LONGEST_LINE) {
            (File::new("", ext), vec![])
        } else if let Some(lang) = reader_of(ext) {
            read(text, ext, lang)
        } else {
            let f = File::new(text, ext);
            let places = match ext {
                ".cs" => dotnet(&f),
                ".php" => php(&f),
                ".rb" | ".rake" => ruby(&f),
                _ => java(&f),
            };
            (f, places)
        };
        Uses { low: f.text.to_ascii_lowercase(), f, places }
    }

    /// Whether a documented call on this line (from 1) works with the family.
    pub(crate) fn holds(&self, line: usize, family: &str) -> bool {
        if self.places.is_empty() || line == 0 || line > self.f.starts.len() {
            return false;
        }
        let (start, end) = self.f.span(line - 1);
        self.places.iter().any(|p| {
            let (a, b) = (start.max(p.start), end.min(p.end));
            if a >= b {
                return false;
            }
            if !p.families.is_empty() {
                return p.families.iter().any(|x| x == family);
            }
            let (a, b) = p.said.unwrap_or((a, b));
            hits(&self.f.text, &self.low, a, b, family).iter().any(|h| *h >= 0)
        })
    }
}

/// Whether what stands here is handed to a loader, itself or as bytes.
fn loader(f: &File, position: usize, lang: &str) -> bool {
    let (mut position, mut opener) = (position, f.opener(position));
    for _ in 0..6 {
        let Some(o) = opener.filter(|o| f.byte(*o) != b'[') else { return false };
        if f.byte(o) == b'{' {
            // createPublicKey({ key: PEM })
            let Some(p) = back(f, position).filter(|p| lang == "js" && at(f, *p) == b':') else { return false };
            if word_before(f, p) != "key" {
                return false;
            }
        } else {
            let end = back(f, o).map_or(0, |p| p + 1);
            let start = word_to(f, end);
            let (name, of) = (&f.bare[start..end], owner(f, start));
            if table()["loaders"][lang].as_array().into_iter().flatten().any(|l| l[1] == name && (l[0] == "" || l[0] == of)) {
                return (name != "BIO_new_mem_buf" || f.bare.contains("PEM_read_bio_")) && !declared(f, name);
            }
            if !has(&table()["wrappers"], name) {
                return false;
            }
        }
        position = o;
        opener = f.opener(o);
    }
    false
}

/// The name Go gives a string in a group: `const (` and on its own line `pub = "..."`.
fn grouped<'a>(f: &'a File, line: usize, quote: usize) -> Option<(&'a str, usize)> {
    let start = f.span(line).0;
    let opener = f.opener(start)?;
    if f.suffix != ".go" || quote < start || at(f, opener) != b'(' {
        return None;
    }
    let word = f.bare[..back(f, opener)? + 1].rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$')).next()?;
    let own = next(f, start);
    let end = own + f.bare.as_bytes()[own..].iter().take_while(|c| wordy(**c)).count();
    if !matches!(word, "const" | "var") || end == own || end > quote || f.bare[end..quote].contains(',') || at(f, back(f, quote)?) != b'=' {
        return None;
    }
    Some((&f.bare[own..end], own))
}

/// Whether the PEM block that begins on this line (from 0) is handed to a loader of the same file.
pub(crate) fn loaded(f: &File, text: &str, line: usize) -> bool {
    let lang = language(f.suffix);
    let (start, end) = f.span(line);
    let Some(begin) = f.text[start..end].find("-----BEGIN ").map(|i| i + start) else { return false };
    // Rust's and C#'s strings may go over lines, which the reader of strings does not follow.
    let quote = f.string_at(begin).map(|s| s.0).or_else(|| (begin > 0 && matches!(f.text.as_bytes()[begin - 1], b'"' | b'\'' | b'`')).then(|| begin - 1));
    let on = if let Some(quote) = quote {
        if loader(f, quote, lang) {
            return true;
        }
        let mut p = back(f, quote);
        while let Some(i) = p.filter(|i| wordy(at(f, *i)) && *i + 3 > quote) {
            p = i.checked_sub(1);                               // b"""...
        }
        f.line_of(p.unwrap_or(0))
    } else if lang == ".rb" && line > 0 && f.bare[f.span(line - 1).0..start].contains("<<") {
        line - 1                                                // PEM = <<~KEY
    } else {
        return false;
    };
    let Some((name, own)) = f.declares(on).map(|(n, o, _)| (n, o)).or_else(|| grouped(f, on, quote?)) else { return false };
    let spelled = if lang == ".php" { vec![name.to_string(), format!("${name}")] } else { vec![name.to_string()] };
    let mut near = spelled.iter().flat_map(|n| f.places(n).iter().map(move |i| (n, *i))).filter(|(_, i)| *i != own && loader(f, *i, lang)).peekable();
    if near.peek().is_none() {
        return false;
    }
    crate::notuse::reads_the_constant(text, f.suffix, own, &near.map(|(n, i)| (n.as_str(), i)).collect::<Vec<_>>())
}

/// The rows of `KeysetHandle.generateNew(KeyTemplates.get("..."))` whose name the pattern table leaves out.
pub(crate) fn templates(mut findings: Vec<Finding>, lines: &[String], rel_path: &str, ext: &str, in_test_code: bool) -> Vec<Finding> {
    const TINK: [(&str, &str); 5] = [("ECDSA_P", "ECDSA"), ("RSA_SSA_", "RSA"), ("ED25519", "Ed25519"), ("ECIES_P", "ECIES"), ("DHKEM_X25519", "X25519")];
    if !matches!(ext, ".java" | ".kt" | ".kts") || !lines.iter().any(|l| l.contains("generateNew")) || !lines.iter().any(|l| l.contains("com.google.crypto.tink")) {
        return findings;
    }
    let text = lines.join("\n");
    let f = File::new(&text, ext);
    let mut have: HashSet<(usize, String)> = findings.iter().map(|r| (r.line, r.algorithm.clone())).collect();
    let before = findings.len();
    for &i in f.places("generateNew") {
        let opener = next(&f, i + 11);
        if owner(&f, i) != "KeysetHandle" || at(&f, opener) != b'(' {
            continue;
        }
        for &(a, _) in f.strings_from(opener, f.closer(opener)) {
            let line = f.line_of(a) + 1;
            for (prefix, family) in TINK {
                if f.text[a + 1..].starts_with(prefix) && have.insert((line, family.to_string())) {
                    findings.push(Finding {
                        path: rel_path.to_string(),
                        line,
                        algorithm: family.to_string(),
                        description: format!("{family} usage (a Tink key template)"),
                        excerpt: take_chars(py_strip(&lines[line - 1]), 200),
                        evidence_kind: "call".into(),
                        in_test_code,
                        extra: Map::new(),
                    });
                }
            }
        }
    }
    if findings.len() > before {
        findings.sort_by_key(|r| r.line);
    }
    findings
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_calls_are_python_s_file() {
        let ours = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/qrp_mcp/data/plain_calls.json");
        if ours.is_file() {
            assert_eq!(super::TABLE.as_bytes(), std::fs::read(ours).unwrap());
        }
    }
}
