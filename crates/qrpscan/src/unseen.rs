//! `unseen.py`: a family that is only imported, defined or passed on in a file. Saying "not used" needs
//! proof: such a row becomes `not_established`, with the reason `consumer_not_seen`, unless the name it
//! gives was followed and nothing refers to it. Over the finished rows of `notuse::label`; a port
//! function by function, on the file folded to ASCII.

use crate::declared::{C_LIKE, File, JS, LONGEST_LINE};
use crate::preproc::suffix_lower;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub const REASON: &str = "consumer_not_seen";
pub(crate) const C: [&str; 8] = [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"];
/// The general name of a key, and the names its operations are read under.
pub(crate) const COVERED_BY: [(&str, [&str; 2]); 2] = [("EC", ["ECDSA", "ECDH"]), ("EdDSA", ["Ed25519", "Ed448"])];
/// A line whose row says this was read to its end: what stands there is no operation.
const SEEN: [&str; 8] = ["comparison", "text", "ban", "build", "free", "accessor", "test_name", "file_name"];
const IMPORTS: [&str; 8] = ["import", "from", "use", "using", "require", "require_once", "include", "require_relative"];
/// The operations of a module that is one algorithm, as its import gives them (`flat`).
const CALLED: [&str; 17] = ["keypair", "keygen", "newkeys", "generatekeypair", "generatekeys", "generatekey", "generateprivatekey", "sign", "signdetached",
    "verify", "verifydetached", "encapsulate", "decapsulate", "encaps", "decaps", "encrypt", "decrypt"];
const AS_WRITTEN: [&str; 10] = ["generate_keypair", "keypair", "encapsulate", "decapsulate", "encaps", "decaps", "sign", "verify", "encrypt", "decrypt"];
const OPEN: [&str; 5] = ["declaration", "constant", "type", "table", "passed_on"];

pub(crate) fn code(ext: &str) -> bool {
    matches!(ext, ".py" | ".rb" | ".rake" | ".php" | ".go") || JS.contains(&ext) || C_LIKE.contains(&ext)
}

pub(crate) fn language(ext: &str) -> &str {
    match ext {
        e if JS.contains(&e) => "js",
        e if C.contains(&e) => "c",
        ".kt" | ".kts" | ".java" | ".scala" => "java",
        ".rake" => ".rb",
        e => e,
    }
}

pub(crate) fn wordy(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// (word, start, end) of each word.
pub(crate) fn words(text: &str) -> Vec<(&str, usize, usize)> {
    let (b, mut out, mut at) = (text.as_bytes(), vec![], None);
    for (i, &c) in b.iter().enumerate() {
        if wordy(c) {
            at.get_or_insert(i);
        } else if let Some(a) = at.take() {
            out.push((&text[a..i], a, i));
        }
    }
    if let Some(a) = at {
        out.push((&text[a..], a, text.len()));
    }
    out
}

pub(crate) fn flat(name: &str) -> String {
    name.chars().filter(|c| !"_-$ ./".contains(*c)).collect::<String>().to_lowercase()
}

/// The 0-based lines whose code holds this name as a word of its own.
fn references(f: &File, name: &str) -> impl Iterator<Item = usize> {
    f.places(name).iter().map(|i| f.line_of(*i))
}

/// Whether the file reads this name of another one: `Algs.RS`, `algs::RS`.
fn qualified(f: &File, name: &str) -> bool {
    let b = f.bare.as_bytes();
    f.places(name).iter().any(|i| [&b"."[..], b"::"].iter().any(|mark| b[..*i].strip_suffix(*mark).and_then(<[u8]>::last).is_some_and(|c| wordy(*c))))
}

/// (start, end) of the import statement this line is in.
fn statement(f: &File, line: usize, ext: &str) -> Option<(usize, usize)> {
    let (start, mut end) = f.span(line);
    let all = words(&f.bare[start..end]);
    let mut head = all.first().map_or("", |w| w.0);
    if matches!(head, "pub" | "export" | "global" | "public") && all.get(1).is_some_and(|w| IMPORTS.contains(&w.0)) {
        head = all[1].0;
    }
    let at = start;
    if !(IMPORTS.contains(&head) || JS.contains(&ext) && all.iter().any(|w| w.0 == "require")) {
        // A line inside the brackets of one: `import (`, `from x import (`, `use x::{`, `import {`.
        let mut opener = f.opener(start)?;
        while let Some(around) = f.opener(opener) {
            opener = around;
        }
        let at = f.span(f.line_of(opener)).0;
        let before = words(&f.bare[at..opener]);
        let first = before.first().map_or("", |w| w.0);
        let close = f.closer(opener);
        if !(IMPORTS.contains(&first)
            || before.get(1).is_some_and(|w| IMPORTS.contains(&w.0)) && matches!(first, "pub" | "export")
            || JS.contains(&ext) && matches!(first, "const" | "let" | "var") && f.bare[close..f.bare.len().min(close + 40)].contains("require"))
        {
            return None;
        }
        return Some((at, if close < f.bare.len() { f.span(f.line_of(close)).1 } else { f.bare.len() }));
    }
    if let Some(i) = f.bare[at..end].find(['(', '{']) {
        let close = f.closer(at + i);
        if close < f.bare.len() {
            end = end.max(f.span(f.line_of(close)).1);
        }
    }
    Some((at, end))
}

/// The names an import line gives the file, or None where it names nothing that can be followed.
fn bound(f: &File, line: usize, ext: &str, (at, stop): (usize, usize), family: &str) -> Option<Vec<String>> {
    let (start, end) = f.span(line);
    if C.contains(&ext) || matches!(ext, ".rb" | ".rake" | ".swift" | ".cs") {
        return None;
    }
    if ext == ".go" {
        let string = f.strings_from(start, end).first()?;
        let before = &f.bare[start..string.0];
        if let Some(w) = words(before).into_iter().find(|w| w.0 != "import") {
            return (w.0 != "_").then(|| vec![w.0.to_string()]);
        }
        if before.contains('.') {
            return None; // . "crypto/md5": every name of the package
        }
        let mut parts: Vec<&str> = f.text[string.0 + 1..string.1 - 1].split('/').collect();
        while parts.len() > 1 && parts.last().is_some_and(|p| p.len() > 1 && p.starts_with('v') && p[1..].bytes().all(|c| c.is_ascii_digit())) {
            parts.pop(); // secp256k1/v4
        }
        return Some(words(parts.last()?.split('.').next()?).into_iter().map(|w| w.0.to_string()).collect());
    }
    let text = &f.bare[at..stop];
    let opened = text.trim_start_matches([' ', '\t']);
    if text.contains('*') || ext == ".rs" && opened.starts_with("pub") || JS.contains(&ext) && opened.starts_with("export") {
        return None;
    }
    let b = text.as_bytes();
    // A name, its position, the name it had there.
    let mut found: Vec<(&str, usize, &str)> = vec![];
    let all = words(text);
    let word = |i: usize| all.get(i).map_or("", |w| w.0);
    if ext == ".py" {
        let plain = word(0) == "import";
        let mut i = all.iter().position(|w| w.0 == "import").map_or(0, |i| i + 1);
        while i < all.len() {
            let (w, a, mut to) = all[i];
            if i + 2 < all.len() && word(i + 1) == "as" {
                found.push((word(i + 2), at + all[i + 2].1, w));
                i += 3;
                continue;
            }
            found.push((w, at + a, w));
            if plain && b.get(to) == Some(&b'.') {
                while b.get(to) == Some(&b'.') && i + 1 < all.len() {
                    i += 1;
                    to = all[i].2;
                }
                if i + 2 < all.len() && word(i + 1) == "as" {
                    *found.last_mut().unwrap() = (word(i + 2), at + all[i + 2].1, word(i));
                    i += 2;
                }
            }
            i += 1;
        }
    } else if ext == ".rs" {
        for (i, &(w, a, to)) in all.iter().enumerate() {
            if text[to..].starts_with("::") || matches!(w, "use" | "as" | "crate" | "super") || word(i + 1) == "as" {
                continue;
            }
            let mut name = w;
            if w == "self" {
                let owner = text[..a].trim_end_matches([' ', '\t', '\r', '\n', ':', '{', ',']).len();
                name = all.iter().find(|x| x.2 == owner).map_or(w, |x| x.0);
            }
            found.push((name, at + a, if i > 1 && word(i - 1) == "as" { word(i - 2) } else { name }));
        }
    } else if JS.contains(&ext) {
        for (i, &(w, a, to)) in all.iter().enumerate() {
            if matches!(w, "import" | "from" | "require" | "const" | "let" | "var" | "type" | "as" | "await" | "default") || word(i + 1) == "as" {
                continue;
            }
            if text[to..].trim_start_matches([' ', '\t', '\r', '\n']).starts_with(':') {
                continue; // { sign: s } = require(...)
            }
            let before = if i > 0 && text[all[i - 1].2..a].trim_matches([' ', '\t', '\r', '\n']) == ":" { word(i - 1) } else { w };
            found.push((w, at + a, if i > 1 && word(i - 1) == "as" { word(i - 2) } else { before }));
        }
    } else if let Some(&(w, a, _)) = all.last() {
        let n = all.len();
        found.push((w, at + a, if n > 2 && word(n - 2) == "as" { word(n - 3) } else { w }));
    }
    let mut here: Vec<&(&str, usize, &str)> = found.iter().filter(|x| start <= x.1 && x.1 < end).collect();
    if here.is_empty() {
        here = found.iter().collect();
    }
    let family = flat(family);
    let spelled: Vec<String> = here.iter().filter(|x| flat(x.0).contains(&family) || flat(x.2).contains(&family)).map(|x| x.0.to_string()).collect();
    let names = if spelled.is_empty() { here.iter().map(|x| x.0.to_string()).collect() } else { spelled };
    (!names.is_empty()).then_some(names)
}

/// The name of the enum this position stands directly in, and the line it is declared on.
pub(crate) fn enumeration(f: &File, position: usize) -> Option<(String, usize)> {
    let opener = f.opener(position).filter(|o| f.byte(*o) == b'{')?;
    let head = f.bare[..opener].rfind([';', '{', '}']).map_or(0, |i| i + 1);
    let all = words(&f.bare[head..opener]);
    let i = all.iter().position(|w| w.0 == "enum")?;
    let name = all[i + 1..].iter().find(|w| !matches!(w.0, "class" | "struct")).map_or("", |w| w.0);
    Some((name.to_string(), f.line_of(opener)))
}

/// The name of the variable whose value the brackets around this position are.
pub(crate) fn table(f: &File, position: usize) -> Option<String> {
    let mut opener = f.opener(position);
    while let Some(o) = opener {
        if let Some(given) = f.declares(f.line_of(o)).filter(|g| g.2 <= o) {
            return Some(given.0.to_string());
        }
        if f.byte(o) == b'(' {
            return None;
        }
        opener = f.opener(o);
    }
    None
}

/// Whether the value given on this line is a key or a prime itself: a PEM, or a long run of base64 or hex.
/// Such a constant is what a program carries, whoever reads it.
pub(crate) fn material(f: &File, line: usize) -> bool {
    let (start, mut end) = f.span(line);
    if end - start > LONGEST_LINE {
        return false;
    }
    if f.bare[start..end].trim_end_matches([' ', '\t', '\r', '\n']).ends_with(['=', '(']) && line + 1 < f.starts.len() {
        end = f.span(line + 1).1; // the value stands on the next line
    }
    f.strings_from(start, end).iter().any(|s| {
        let text = f.text[s.0..s.1].trim_matches(['"', '\'', '`']).replace("\\n", " ");
        let words: Vec<&str> = text.split_whitespace().collect();
        // The string is the run and nothing else, or holds an SSH key: ssh-rsa AAAAB3NzaC1yc2E... (RFC 4253 6.6)
        text.contains("-----BEGIN ")
            || words.iter().any(|w| w.len() >= 40 && w.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c)) && (words.len() == 1 || w.starts_with("AAAA")))
    })
}

type Given = (Option<Vec<String>>, bool);

/// What a row gives on: its names (None where they cannot be followed), and whether other files may
/// read them. None: the row is no import, definition, entry or name passed on.
fn given(f: &File, line: usize, ext: &str, family: &str, reason: &str) -> Option<Given> {
    let (start, end) = f.span(line);
    let first = end - f.bare[start..end].trim_start_matches([' ', '\t']).len();
    let one = |name: &str| Some((Some(vec![name.to_string()]), true));
    if reason == "passed_on" {
        return Some((None, false));
    }
    if reason == "declaration" {
        if let Some(said) = statement(f, line, ext) {
            return Some((bound(f, line, ext, said, family), false));
        }
        let head = &f.bare[first..end];
        if head.starts_with('#') && head[..head.len().min(12)].contains("include") {
            return Some((None, false));
        }
        return f.declares(line).and_then(|g| one(g.0));
    }
    if matches!(reason, "constant" | "type")
        && let Some((name, _)) = enumeration(f, first)
    {
        let all = words(&f.bare[first..end]);
        let &(w, _, to) = all.first()?;
        if language(ext) == "java" && f.bare.as_bytes().get(first + to) == Some(&b'(') {
            return Some((None, false)); // FAST("MD5"): given to the constructor
        }
        return Some((Some([w.to_string(), name].into_iter().filter(|n| !n.is_empty()).collect()), true));
    }
    match reason {
        "constant" | "type" if material(f, line) => Some((None, false)),
        "constant" | "type" => f.declares(line).and_then(|g| one(g.0)),
        "table" => match f.declares(line).map(|g| g.0.to_string()).or_else(|| table(f, first)) {
            Some(name) => one(&name),
            None => Some((None, false)),
        },
        _ => None,
    }
}

type Row = (String, usize);

struct Wait {
    row: Row,
    path: String,
    names: Vec<String>,
}

fn text_of<'a>(row: &'a Value, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

/// `_calls_what_it_imports`
fn calls_what_it_imports(f: &File, line: i64, ext: &str, family: &str) -> bool {
    if line < 0 || line as usize >= f.starts.len() || f.span(line as usize).1 - f.span(line as usize).0 > LONGEST_LINE {
        return false;
    }
    let Some(said) = statement(f, line as usize, ext) else { return false };
    let b = f.bare.as_bytes();
    let mut names = bound(f, line as usize, ext, said, family);
    if names.is_none() && ext == ".py" && f.bare[said.0..said.1].contains("import *") {
        names = Some(AS_WRITTEN.iter().map(|n| n.to_string()).collect());
    }
    names.unwrap_or_default().iter().filter(|n| CALLED.contains(&flat(n).as_str())).any(|name| {
        f.places(name).iter().any(|&i| {
            b.get(i + name.len()) == Some(&b'(') && !(said.0..said.1).contains(&i) && !(i > 0 && matches!(b[i - 1], b'.' | b':'))
                && !["def ", "fn ", "func ", "function "].iter().any(|w| b[i.saturating_sub(9)..i].ends_with(w.as_bytes()))
        })
    })
}

/// Take back the mentions whose consumer nobody saw, and count `use_counts` again.
pub fn settle(evidence: &mut Map<String, Value>, counts: &mut Value, files_read: &[String], root: &Path) {
    let mut groups: BTreeMap<String, BTreeMap<String, Vec<Row>>> = BTreeMap::new();
    for (cat, items) in evidence.iter() {
        for (i, row) in items.as_array().into_iter().flatten().enumerate() {
            let (path, family) = (text_of(row, "path"), text_of(row, "algorithm"));
            if !family.is_empty() && row.get("line").is_some_and(Value::is_i64) && code(&suffix_lower(path)) {
                groups.entry(path.to_string()).or_default().entry(family.to_string()).or_default().push((cat.clone(), i));
            }
        }
    }
    let evidence_ref: &Map<String, Value> = evidence;
    let at = |r: &Row| &evidence_ref[&r.0][r.1];
    let read = |path: &str| std::fs::read(root.join(path)).ok().map(|raw| crate::text::splitlines(&crate::text::decode_text(&raw)).join("\n"));
    let paths: Vec<String> = groups.keys().cloned().collect();
    // By file: the rows that change, and those that wait for the other files.
    let answers: Vec<(Vec<Row>, Vec<Wait>, Vec<Row>)> = crate::each::par_map(&paths, |path| {
        let (ext, families) = (suffix_lower(path), &groups[path]);
        let (mut now, mut waits, mut uses, mut file) = (vec![], vec![], vec![], None);
        for (family, rows) in families {
            let shut = |r: &Value| matches!(text_of(r, "evidence_kind"), "comment" | "ban");
            let given_by: Vec<&Row> = rows
                .iter()
                .filter(|r| {
                    let r = at(r);
                    matches!(text_of(r, "use_reason"), "declaration" | "defines_an_operation") && !crate::post::truthy(r.get("banned")) && !shut(r) && text_of(r, "build_state") != "off"
                })
                .collect();
            if !given_by.is_empty() && !rows.iter().any(|r| text_of(at(r), "use") == "use")
                && let Some(f) = file.get_or_insert_with(|| read(path).map(|t| File::new(&t, &ext))).as_ref()
            {
                uses.extend(given_by.into_iter().filter(|r| calls_what_it_imports(f, at(r)["line"].as_i64().unwrap() - 1, &ext, family)).cloned());
            }
            let near = COVERED_BY.iter().filter(|(k, _)| k == family).flat_map(|(_, by)| by.iter()).filter_map(|k| families.get(*k)).flatten();
            if rows.iter().chain(near).any(|r| text_of(at(r), "use") != "mention") {
                continue;
            }
            let open: Vec<&Row> = rows
                .iter()
                .filter(|r| {
                    let r = at(r);
                    !crate::post::truthy(r.get("banned")) && !shut(r) && text_of(r, "build_state") != "off" && OPEN.contains(&text_of(r, "use_reason"))
                })
                .collect();
            if open.is_empty() {
                continue;
            }
            let Some(f) = file.get_or_insert_with(|| read(path).map(|t| File::new(&t, &ext))).as_ref() else { continue };
            let line_of = |r: &Value| r["line"].as_i64().unwrap() - 1;
            let seen: BTreeSet<i64> = rows.iter().map(at).filter(|r| SEEN.contains(&text_of(r, "use_reason")) || shut(r)).map(line_of).collect();
            for row in open {
                let (line, reason) = (line_of(at(row)), text_of(at(row), "use_reason"));
                if line < 0 || line as usize >= f.starts.len() {
                    continue;
                }
                let line = line as usize;
                let (start, end) = f.span(line);
                if end - start > LONGEST_LINE {
                    continue;
                }
                let Some((names, abroad)) = given(f, line, &ext, family, reason) else { continue };
                let mut own = BTreeSet::from([line]);
                if matches!(reason, "constant" | "type") {
                    own.extend(enumeration(f, start).map(|e| e.1));
                }
                if reason == "table" {
                    // NAMES = {: the line that gives the name.
                    let mut around = f.opener(start);
                    while let Some(o) = around {
                        own.insert(f.line_of(o));
                        around = f.opener(o);
                    }
                }
                if reason == "declaration"
                    && let Some((a, b)) = statement(f, line, &ext)
                {
                    own = (f.line_of(a)..=f.line_of(b)).collect();
                }
                match names {
                    Some(names) if !names.iter().any(|n| references(f, n).any(|l| !own.contains(&l) && !seen.contains(&(l as i64)))) => {
                        if abroad {
                            waits.push(Wait { row: row.clone(), path: path.clone(), names });
                        }
                    }
                    _ => now.push(row.clone()),
                }
            }
        }
        (now, waits, uses)
    });
    let (mut changed, mut waits, mut uses) = (vec![], vec![], vec![]);
    for (now, wait, used) in answers {
        changed.extend(now);
        uses.extend(used);
        waits.extend(wait);
    }
    if !waits.is_empty() {
        changed.extend(abroad(&waits, files_read, &read));
    }
    if changed.is_empty() && uses.is_empty() {
        return;
    }
    for (cat, i) in &changed {
        let row = evidence[cat][*i].as_object_mut().unwrap();
        row.insert("use".into(), json!("not_established"));
        row.insert("use_reason".into(), json!(REASON));
    }
    for (cat, i) in &uses {
        let row = evidence[cat][*i].as_object_mut().unwrap();
        row.insert("use".into(), json!("use"));
        row.insert("use_reason".into(), json!("operation"));
    }
    count(evidence, counts);
}

/// The names no line of their own file refers to: those another file read does.
fn abroad(waits: &[Wait], files_read: &[String], read: &(impl Fn(&str) -> Option<String> + Sync)) -> Vec<Row> {
    let wanted: BTreeSet<&str> = waits.iter().flat_map(|w| &w.names).map(String::as_str).collect();
    let files: Vec<String> = files_read.iter().filter(|p| code(&suffix_lower(p))).cloned().collect();
    let found = crate::each::par_map(&files, |path| {
        let Some(text) = read(path) else { return vec![] };
        let text = crate::declared::folded(&text);
        let here: Vec<&str> = wanted.iter().copied().filter(|n| memchr::memmem::find(text.as_bytes(), n.as_bytes()).is_some()).collect();
        if here.is_empty() {
            return vec![];
        }
        let ext = suffix_lower(path);
        let f = File::new(&text, &ext);
        // A short name may be another's: read only where it is written with its owner's, or in C, where a
        // macro and a global have one name everywhere.
        here.into_iter().filter(|n| if n.len() >= 8 || C.contains(&ext.as_str()) && n.len() >= 4 { !f.places(n).is_empty() } else { qualified(&f, n) }).collect()
    });
    let mut readers: HashMap<&str, Vec<&String>> = HashMap::new();
    for (path, names) in files.iter().zip(found) {
        for n in names {
            readers.entry(n).or_default().push(path);
        }
    }
    waits
        .iter()
        .filter(|w| {
            let mine = suffix_lower(&w.path);
            w.names.iter().filter_map(|n| readers.get(n.as_str())).flatten().any(|p| **p != w.path && language(&suffix_lower(p)) == language(&mine))
        })
        .map(|w| w.row.clone())
        .collect()
}

pub(crate) fn count(evidence: &Map<String, Value>, counts: &mut Value) {
    let mut totals: BTreeMap<&str, u64> = BTreeMap::new();
    let mut reasons: BTreeMap<&str, BTreeMap<&str, u64>> = BTreeMap::new();
    for row in evidence.values().filter_map(Value::as_array).flatten().filter(|r| r.get("path").is_some()) {
        let said = text_of(row, "use");
        *totals.entry(said).or_default() += 1;
        if said != "use" {
            *reasons.entry(said).or_default().entry(text_of(row, "use_reason")).or_default() += 1;
        }
    }
    let of = |k: &str| totals.get(k).copied().unwrap_or(0);
    counts["occurrences"] = json!({"use": of("use"), "mention": of("mention"), "not_established": of("not_established")});
    counts["reasons"] = json!(reasons);
}

/// The inputs of tests/_cases_w5_net.py with the Python engine's answers on them.
#[cfg(test)]
pub(crate) mod tests {
    use crate::tests063b_1031::tests::scan;
    use serde_json::{Value, json};

    /// Each case: its files, the row looked at, and what the Python engine says of it.
    pub fn same(tag: &str, fixture: &str, at_least: usize) {
        let cases: Value = serde_json::from_str(fixture).unwrap();
        let cases = cases.as_object().unwrap();
        assert!(cases.len() >= at_least);
        let mut wrong = vec![];
        for (name, case) in cases {
            let files: Vec<(&str, &str)> = case["files"].as_object().unwrap().iter().map(|(k, v)| (k.as_str(), v.as_str().unwrap())).collect();
            let doc = scan(&format!("{tag}-{name}"), &files);
            let got: Vec<Value> = doc["evidence"]
                .as_object()
                .unwrap()
                .values()
                .filter_map(Value::as_array)
                .flatten()
                .filter(|x| x["path"] == case["path"] && x["line"] == case["line"] && x["algorithm"] == case["family"])
                .map(|x| json!([x["use"], x["use_reason"]]))
                .collect();
            if json!(got) != case["rows"] {
                wrong.push(format!("{name}: got {} want {}", json!(got), case["rows"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn w5_the_net_is_python_s_answer() {
        same("w5net", include_str!("../tests/fixtures/w5_net.json"), 34);
    }
}
