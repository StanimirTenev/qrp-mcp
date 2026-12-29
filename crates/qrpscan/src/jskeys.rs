//! `jskeys.py` (row 1015): key generation and its size in JavaScript and TypeScript, read as calls
//! over any number of lines. The sources are quoted there; the patterns come from rules.json.
use crate::detect::{FileCtx, Finding};
use crate::pyre::Regex;
use crate::text::{py_strip, take_chars};
use fancy_regex::Captures;
use serde_json::{Map, json};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const BRACES: &str = r"\{(?:[^{}]|\{[^{}]*\})*\}";
const GROUPS: [(&str, i64); 8] =
    [("modp1", 768), ("modp2", 1024), ("modp5", 1536), ("modp14", 2048), ("modp15", 3072), ("modp16", 4096), ("modp17", 6144), ("modp18", 8192)];

fn rx(name: &str) -> &'static Regex {
    static R: OnceLock<crate::calltext::Patterns> = OnceLock::new();
    R.get_or_init(|| crate::calltext::Patterns::of("jskeys")).get(name)
}

fn one<'t>(re: &Regex, text: &'t str) -> Option<Captures<'t, str>> {
    re.captures(text).ok().flatten()
}

/// Python's `match`: the pattern found where the text begins.
fn begins<'t>(name: &str, text: &'t str) -> Option<Captures<'t, str>> {
    one(rx(name), text).filter(|c| c.get(0).unwrap().start() == 0)
}

fn made(pattern: &str) -> Regex {
    crate::pyre::compile(pattern, "").unwrap()
}

/// What this file gives the name, where it gives it once.
fn only(code: &str, name: &str, value: &str) -> Option<String> {
    let given = made(&format!(r"(?<![\w$.]){}\s*(?::\s*[\w$.]+\s*)?=(?!=|>)\s*({value})?", name.replace('$', r"\$")));
    let mut found = given.captures_iter(code).filter_map(Result::ok);
    let first = found.next()?;
    if found.next().is_some() { None } else { first.get(1).map(|m| m.as_str().to_string()) }
}

fn decimal(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit())
}

fn number(code: &str, word: Option<&str>) -> Option<i64> {
    let word = word?;
    let word = if decimal(word) { word.to_string() } else { only(code, word, r"\d{3,5}(?![\w.])")? };
    word.parse().ok().filter(|n| decimal(&word) && word.len() < 6 && crate::sizes::is_size(*n))
}

/// The object an argument is, or is the name of.
fn options(code: &str, args: &str) -> Option<String> {
    let given = match (begins("_OBJECT", args), begins("_WORD", args)) {
        (Some(m), _) => m[1].to_string(),
        (_, Some(w)) if !decimal(&w[1]) => only(code, &w[1], BRACES)?,
        _ => return None,
    };
    Some(rx("_INNER").replace_all(&given[1..given.len() - 1], " ").into_owned())
}

fn option(code: &str, options: &Option<String>, name: &str) -> Option<i64> {
    let re = made(&format!(r#"(?<![\w$])["']?({name})["']?\s*(?::\s*["']?([\w$]+)|(?=,|\s*$))"#));
    let m = one(&re, options.as_deref()?)?;
    number(code, m.get(2).or(m.get(1)).map(|m| m.as_str()))
}

fn group(name: &str) -> Option<i64> {
    GROUPS.iter().find(|(g, _)| *g == name).map(|(_, bits)| *bits)
}

fn group_option(options: &Option<String>) -> Option<i64> {
    let re = made(r#"(?<![\w$])["']?group(?:Name)?["']?\s*:\s*["'`](\w+)["'`]"#);
    group(&one(&re, options.as_deref()?)?[1])
}

/// (start, end, where the type is named, family, size, what is said) of each call that makes a key.
fn calls(code: &str, bare: &str) -> Vec<(usize, usize, usize, &'static str, Option<i64>, String)> {
    let mut out = vec![];
    let mut classes: HashMap<String, String> = HashMap::from([("NodeRSA".into(), "node-rsa".into()), ("JSEncrypt".into(), "jsencrypt".into())]);
    for m in rx("_BOUND").captures_iter(code).filter_map(Result::ok) {
        classes.insert(m.get(1).or(m.get(2)).unwrap().as_str().to_string(), m[3].to_string());
    }
    let (forge, jose) = (code.contains("forge"), code.contains("node-jose"));
    let mut node_rsa: HashSet<String> = HashSet::new();
    for m in rx("_CALL").captures_iter(bare).filter_map(Result::ok) {
        let (start, from) = (m.get(0).unwrap().start(), m.get(0).unwrap().end());
        let new = m.get(1).is_some();
        let receiver: String = m[2].chars().filter(|c| !crate::text::is_py_space(*c) && *c != '?').collect();
        let name = &m[3];
        let class = if new { classes.get(name) } else { None };
        let key_call = matches!(name, "generateKeyPair" | "generateKeyPairSync");
        let group_call = matches!(name, "getDiffieHellman" | "createDiffieHellmanGroup" | "DiffieHellmanGroup");
        if class.is_none() && !key_call && !group_call && !matches!(name, "createKeyPairGenerationState" | "generateKeypair" | "generate" | "createKey") {
            continue;
        }
        let Some(mut end) = crate::calltext::closes(bare, from - 1) else { continue };
        let args = &code[from..end];
        let last = receiver.trim_end_matches('.').rsplit('.').next().unwrap_or("");
        let first = begins("_QUOTED", args);
        let rest = first.as_ref().map_or(args, |f| &args[f.get(0).unwrap().end()..]);
        let quoted = first.as_ref().map(|f| f[1].to_string());
        let word = begins("_WORD", rest).map(|w| w[1].to_string());
        let word_size = || number(code, word.as_deref());
        let family = quoted.as_deref().and_then(|q| match q.to_lowercase().as_str() {
            "rsa" | "rsa-pss" => Some("RSA"),
            "dsa" => Some("DSA"),
            "dh" => Some("DH"),
            _ => None,
        });
        let mut said: Option<(&'static str, Option<i64>, String)> = None;
        if let Some(module) = class {
            let size = option(code, &options(code, args), if module == "node-rsa" { "b" } else { "default_key_size" });
            if module == "node-rsa" {
                let begin = bare[..start].rfind([';', '{', '}']).map_or(0, |i| i + 1);
                if let Some(var) = one(rx("_MADE"), &bare[begin..start]) {
                    node_rsa.insert(var[1].to_string());
                }
            }
            if size.is_some() {
                said = Some(("RSA", size, format!("RSA key pair of {module}")));
            }
        } else if let (true, Some(family)) = (key_call, family) {
            let given = options(code, rest);
            let size = if family == "DH" { option(code, &given, "primeLength").or_else(|| group_option(&given)) } else { option(code, &given, "modulusLength") };
            said = Some((family, size, format!("{family} key pair: {name}")));
        } else if (key_call || name == "createKeyPairGenerationState") && quoted.is_none() {
            if forge && last == "rsa" {
                said = Some(("RSA", word_size().or_else(|| option(code, &options(code, args), "bits")), format!("RSA key pair: node-forge {name}")));
            } else if node_rsa.contains(last) && name == "generateKeyPair" {
                said = Some(("RSA", word_size(), "RSA key pair of node-rsa".into()));
            }
        } else if let (true, Some(bits)) = (group_call, quoted.as_deref().and_then(group)) {
            said = Some(("DH", Some(bits), format!("DH group {}: {name}", quoted.as_deref().unwrap())));
        } else if quoted.as_deref().is_some_and(|q| q.to_uppercase() == "RSA")
            && (if name == "generateKeypair" { last == "KEYUTIL" } else { jose && matches!(name, "generate" | "createKey") })
        {
            said = Some(("RSA", word_size(), format!("RSA key pair: {last}.{name}")));
        }
        if let Some((family, size, what)) = said {
            if let Some(callback) = rx("_CALLBACK").find(&bare[from..end]).ok().flatten() {
                end = from + callback.start(); // what the callback does with the key is not the call
            }
            out.push((start, end, first.as_ref().map_or(start, |f| from + f.get(1).unwrap().start()), family, size, what));
        }
    }
    out
}

fn no_size(f: &Finding) -> bool {
    f.extra.get("key_size").is_none_or(|v| v.is_null() || v == "undetermined")
}

/// The rows of a generateKeyPair or a WebCrypto call of any number of lines, as if it were on one.
fn whole(mut out: Vec<Finding>, code: &str, bare: &str, at: &crate::text::Lines, one_line: impl Fn(String) -> Vec<Finding>) -> Vec<Finding> {
    let mut added = vec![];
    for m in rx("_CALL").captures_iter(bare).filter_map(Result::ok) {
        let web = matches!(&m[3], "generateKey" | "importKey") && rx("_SUBTLE").is_match(&m[2]).unwrap_or(false);
        if !(web || matches!(&m[3], "generateKeyPair" | "generateKeyPairSync")) {
            continue;
        }
        let (start, from) = (m.get(0).unwrap().start(), m.get(0).unwrap().end());
        let Some(mut end) = crate::calltext::closes(bare, from - 1) else { continue };
        let mut cut = code[end..].find('\n').map_or(code.len(), |i| end + i);
        if let Some(callback) = rx("_CALLBACK").find(&bare[from..end]).ok().flatten() {
            end = from + callback.start();
            cut = end;
        }
        let (first, last) = (at.at(start), at.at(end));
        if first == last {
            continue;
        }
        let named = if web { None } else { begins("_QUOTED", &code[from..end]) };
        let line = named.map_or(first, |f| at.at(from + f.get(1).unwrap().start()));
        let own: Vec<String> = code[code[..start].rfind('\n').map_or(0, |i| i + 1)..cut].split('\n').map(str::to_string).collect();
        for mut item in one_line(crate::statements::joined(&own, (0, own.len() - 1), ".js")) {
            if item.evidence_kind != "call" {
                continue;
            }
            let held: Vec<usize> = (0..out.len())
                .filter(|&n| first <= out[n].line && out[n].line <= last && out[n].algorithm == item.algorithm && out[n].evidence_kind != "comment" && out[n].evidence_kind != "ban")
                .collect();
            let used = held.iter().copied().find(|&n| out[n].evidence_kind == "call");
            item.description.push_str(" (the call is written over several lines)");
            match held.first() {
                None => added.push(Finding { line, ..item }),
                Some(&n) if used.is_none_or(|u| !no_size(&item) && no_size(&out[u])) => {
                    let n = used.unwrap_or(n);
                    item.line = out[n].line;
                    out[n] = item;
                }
                Some(_) => {}
            }
        }
    }
    out.extend(added);
    out.sort_by_key(|f| f.line);
    out
}

pub fn read(findings: Vec<Finding>, ctx: &FileCtx, one_line: impl Fn(String) -> Vec<Finding>) -> Vec<Finding> {
    let text = ctx.lines.join("\n");
    if !rx("_HINT").is_match(&text).unwrap_or(false) {
        return findings;
    }
    let (code, bare) = crate::calltext::views(&text, true);
    let at = crate::text::Lines::new(text.as_bytes());
    let mut out = whole(findings, &code, &bare, &at, one_line);
    let mut added: Vec<Finding> = vec![];
    for (start, end, named, family, size, said) in calls(&code, &bare) {
        let (first, last, line) = (at.at(start), at.at(end), at.at(named));
        let mut held = false;
        for f in out.iter_mut().filter(|f| first <= f.line && f.line <= last && f.algorithm == family && f.evidence_kind != "comment" && f.evidence_kind != "ban") {
            held = true;
            if let (Some(size), true) = (size, no_size(f)) {
                f.extra.insert("key_size".into(), json!(size));
            }
            if f.evidence_kind == "identifier" || f.evidence_kind == "reference" {
                f.evidence_kind = "call".into();
                f.extra.remove("not_a_use_rule");
            }
        }
        // Behind a block comment on its line the call was taken for a part of the comment.
        if let (false, Some(f)) = (held, out.iter_mut().find(|f| f.line == first && f.algorithm == family && f.evidence_kind == "comment")) {
            f.evidence_kind = "call".into();
            f.description = said;
            if let Some(size) = size {
                f.extra.insert("key_size".into(), json!(size));
            }
            f.extra.remove("not_a_use_rule");
            continue;
        }
        if held || added.iter().any(|a| a.line == line && a.algorithm == family) {
            continue;
        }
        let mut extra = Map::new();
        if let Some(size) = size {
            extra.insert("key_size".into(), json!(size));
        }
        added.push(Finding {
            path: ctx.rel_path.to_string(),
            line,
            algorithm: family.into(),
            description: said,
            excerpt: take_chars(py_strip(&ctx.lines[line - 1]), 200),
            evidence_kind: "call".into(),
            in_test_code: ctx.in_test_code,
            extra,
        });
    }
    out.extend(added);
    out.sort_by_key(|f| f.line);
    out
}
