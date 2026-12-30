//! `inherited.py`: an algorithm handed to the constructor of the class above, `super(pass, "PBEWithMD5AndDES")`, is a
//! use where that constructor keeps it and hands it to the Java Cryptography Architecture; and so is one kept under a name
//! and handed by it to a library of web tokens, `JWT::encode($p, $k, self::ALG)`. A port function by function.

use crate::declared::{File, LONGEST_LINE};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

const JCA: [&str; 12] = ["Cipher", "SecretKeyFactory", "KeyGenerator", "KeyPairGenerator", "KeyFactory", "KeyAgreement", "Signature", "MessageDigest", "Mac",
    "AlgorithmParameters", "AlgorithmParameterGenerator", "KEM"];
const KEPT: [&str; 6] = ["field", "consumer_not_seen", "table", "type", "not_settled", "constant"];
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

/// `_TOKENS_TAKE`: what the file must hold, and the calls whose brackets take the algorithm.
fn tokens_take(ext: &str) -> Option<(&'static str, &'static [&'static str])> {
    Some(match ext {
        ".php" => ("JWT", &["encode", "decode", "Key"]),
        ".java" => ("io.jsonwebtoken", &["signWith"]),
        ".cs" => ("SigningCredentials", &["SigningCredentials"]),
        ".js" | ".mjs" | ".cjs" | ".ts" | ".mts" | ".cts" => ("jsonwebtoken", &["sign", "verify"]),
        _ => return None,
    })
}

/// `_handed_on`
fn handed_on(f: &File, line: usize, takes: &[&str]) -> bool {
    let (b, (start, end)) = (f.bare.as_bytes(), f.span(line));
    let Some((left, _)) = f.bare[start..end].split_once('=') else { return false };
    let Some(name) = words(left.split(':').next().unwrap()).last().map(|w| w.to_string()) else { return false };
    f.places(&name).iter().chain(name.strip_prefix('$').map_or(&[][..], |n| f.places(n))).any(|&at| {
        let mut opener = f.opener(at);
        if let Some(o) = opener.filter(|o| b[*o] == b'[') {
            opener = f.opener(o);
        }
        let Some(o) = opener.filter(|o| b[*o] == b'(' && !(start <= at && at < end)) else { return false };
        f.bare[..o].trim_end_matches(SPACE).bytes().last().is_some_and(crate::unseen::wordy) && back(f, o, 40).last().is_some_and(|w| takes.contains(&w.as_str()))
    })
}

fn words(text: &str) -> Vec<&str> {
    crate::unseen::words(text).into_iter().map(|w| w.0).collect()
}

fn back(f: &File, at: usize, n: usize) -> Vec<String> {
    words(&f.bare[at.saturating_sub(n)..at]).into_iter().map(str::to_string).collect()
}

/// What the commas between these brackets part.
fn parts(f: &File, opener: usize) -> Vec<(usize, usize)> {
    let (b, end, mut out, mut start, mut i) = (f.bare.as_bytes(), f.closer(opener), vec![], opener + 1, opener + 1);
    while i < end {
        match b[i] {
            b'(' | b'[' | b'{' => i = f.closer(i),
            b',' => {
                out.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push((start, end));
    if f.bare.get(opener + 1..end).is_some_and(|t| !t.trim_matches(SPACE).is_empty()) { out } else { vec![] }
}

/// The class that the class around this place extends.
fn parent(f: &File, at: usize) -> Option<String> {
    let mut opener = f.opener(at);
    while let Some(o) = opener {
        if f.bare.as_bytes()[o] == b'{' {
            let head = &f.bare[f.bare[..o].rfind([';', '{', '}']).map_or(0, |i| i + 1)..o];
            let mut plain = String::new();
            for (i, part) in head.split('<').enumerate() {
                plain.push(' ');
                plain.push_str(if i == 0 { part } else { part.rsplit('>').next().unwrap() });
            }
            let w = words(&plain);
            if w.contains(&"class") {
                return w.iter().position(|x| *x == "extends").and_then(|i| w.get(i + 1)).map(|s| s.to_string());
            }
        }
        opener = f.opener(o);
    }
    None
}

/// Whether the constructor of `name` with so many parameters gives this one to the JCA.
fn reaches(f: &File, name: &str, count: usize, position: usize) -> bool {
    let b = f.bare.as_bytes();
    let mut found = vec![];
    for &at in f.places(name) {
        let mut opener = at + name.len();
        while opener < b.len() && matches!(b[opener], b' ' | b'\t' | b'\r' | b'\n') {
            opener += 1;
        }
        if b.get(opener) != Some(&b'(') || back(f, at, 40).last().is_some_and(|w| w == "new") {
            continue;
        }
        let (given, end) = (parts(f, opener), (f.closer(opener) + 1).min(b.len()));
        if let Some(body) = f.bare[end..].find('{').map(|i| end + i)
            && given.len() == count
            && !f.bare[end..body].contains([';', '=', '('])
        {
            found.push((given, body));
        }
    }
    let [(given, body)] = &found[..] else { return false };
    let Some(parameter) = words(&f.bare[given[position].0..given[position].1]).last().map(|w| w.to_string()) else { return false };
    let close = f.closer(*body);
    let mut held = BTreeSet::new();
    for statement in f.bare[body + 1..close].split(';').filter(|s| s.matches('=').count() == 1) {
        let (left, right) = statement.split_once('=').unwrap();
        if words(right) == [parameter.as_str()] {
            held.extend(words(left).last().map(|w| w.to_string()));
        }
    }
    let of_the_body = !held.contains(&parameter) && given_to_jca(f, &parameter, (*body, close));
    of_the_body || held.iter().any(|n| given_to_jca(f, n, (0, b.len())))
}

fn given_to_jca(f: &File, name: &str, within: (usize, usize)) -> bool {
    f.places(name).iter().any(|&at| {
        let Some(opener) = f.opener(at).filter(|_| within.0 <= at && at < within.1) else { return false };
        if f.bare.as_bytes()[opener] != b'(' || !f.bare[..opener].trim_end_matches(SPACE).ends_with("getInstance") {
            return false;
        }
        let given = words(&f.bare[opener + 1..at + name.len()]);
        let before = back(f, opener, 80);
        (given == [name] || given == ["this", name]) && before.len() > 1 && JCA.contains(&before[before.len() - 2].as_str())
    })
}

/// The suffix a file is read under, for as long as the program runs.
fn ext_of(path: &str) -> &'static str {
    const ALL: [&str; 10] = [".py", ".php", ".java", ".cs", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"];
    let ext = crate::preproc::suffix_lower(path);
    ALL.into_iter().find(|e| *e == ext).unwrap_or(".java")
}

pub fn label(evidence: &mut Map<String, Value>, files_read: &[String], root: &Path) {
    let mut files: HashMap<String, Option<File>> = HashMap::new();
    let read = |path: &str| std::fs::read(root.join(path)).ok().map(|raw| File::new(&crate::text::splitlines(&crate::text::decode_text(&raw)).join("\n"), ext_of(path)));
    for row in evidence.get_mut("source_code").and_then(Value::as_array_mut).into_iter().flatten() {
        let path = row["path"].as_str().unwrap_or("").to_string();
        let Some(line) = row["line"].as_u64().map(|n| n as usize).filter(|n| {
            *n > 0 && row["use"] != "use" && !matches!(row["evidence_kind"].as_str(), Some("comment" | "ban")) && !crate::post::truthy(row.get("banned")) && row["build_state"] != "off"
        }) else { continue };
        let python = path.to_lowercase().ends_with(".py");
        let Some((needs, takes)) = tokens_take(&crate::preproc::suffix_lower(&path)).or(python.then_some(("JWT", &[]))) else { continue };
        let mut calls = vec![];
        {
            let Some(f) = files.entry(path.clone()).or_insert_with(|| read(&path)).as_ref().filter(|f| line <= f.starts.len()) else { continue };
            let (start, end) = f.span(line - 1);
            if end - start > LONGEST_LINE {
                continue;
            }
            if python {
                let text = f.text[start..end].split(':').next().unwrap();
                if KEPT.contains(&row["use_reason"].as_str().unwrap_or("")) && text.contains("ALGORITHM") && f.bare.contains("JWT")
                    && crate::unseen::table(f, start).is_some_and(|t| matches!(t.as_str(), "SIMPLE_JWT" | "JWT_AUTH" | "GRAPHQL_JWT"))
                {
                    row["use"] = json!("use");
                    row["use_reason"] = json!("setting");
                }
                continue;
            }
            if KEPT.contains(&row["use_reason"].as_str().unwrap_or("")) && f.text.contains(needs) && handed_on(f, line - 1, takes) {
                row["use"] = json!("use");
                row["use_reason"] = json!("constant_of_an_operation");
                continue;
            }
            for &(a, b) in f.strings_from(start, end).iter().filter(|_| takes == ["signWith"] && row["use"] == "not_established") {
                let Some(opener) = f.opener(a).filter(|o| f.bare.as_bytes()[*o] == b'(' && back(f, *o, 40).last().is_some_and(|w| w == "super")) else { continue };
                let given = parts(f, opener);
                let position = given.iter().position(|(x, y)| f.bare[*x..*y].trim_matches([' ', '\t', '\r', '\n', '"']).is_empty() && *x <= a && b <= *y);
                if let (Some(name), Some(position)) = (parent(f, opener), position) {
                    calls.push((name, given.len(), position));
                }
            }
        }
        for (name, count, position) in calls {
            let file = format!("{name}.java");
            let above: Vec<&String> = files_read.iter().filter(|p| **p == file || p.ends_with(&format!("/{file}"))).collect();
            let [above] = above[..] else { continue };
            if files.entry(above.clone()).or_insert_with(|| read(above)).as_ref().is_some_and(|of| reaches(of, &name, count, position)) {
                row["use"] = json!("use");
                row["use_reason"] = json!("argument_of_an_operation");
            }
        }
    }
}
