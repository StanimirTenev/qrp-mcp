//! Where the algorithm is chosen outside the files read (rows 156, 176, 436, 440, 443, 518, 528,
//! 536, 546, 560, external/Go): `detectors.runtime_choices`, `remote_signing`, `go_settings`,
//! `remote_timestamps` and `certificate_references`, read per file as qrp-mcp 0.57.0 reads them,
//! for `chosen_outside_files.places`.

use crate::signkeys::{at_start, rx, search};
use crate::text::{py_rstrip, py_strip, take_chars};
use crate::tlsnames::t2c;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

type Caps<'a> = fancy_regex::Captures<'a, str>;

fn g<'a>(c: &Caps<'a>, i: usize) -> Option<&'a str> {
    c.get(i).map(|m| m.as_str())
}

/// The first group that took part (`next(g for g in m.groups() if g)`).
fn first_group<'a>(c: &Caps<'a>) -> Option<&'a str> {
    (1..c.len()).find_map(|i| g(c, i).filter(|s| !s.is_empty()))
}

fn table(name: &str) -> &'static Value {
    &t2c()["tables"][name]
}

fn text(name: &str) -> &'static str {
    t2c()["texts"][name].as_str().unwrap()
}

fn is_comment(stripped: &str, starts: &[&str]) -> bool {
    stripped.is_empty() || starts.iter().any(|s| stripped.starts_with(s))
}

const COMMENTS: &[&str] = &["#", "//", "*", "/*", ";", "--"];

fn place(rel: &str, n: usize, in_test: bool) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("path".into(), json!(rel));
    m.insert("line".into(), json!(n));
    let _ = in_test;
    m
}

fn rxs(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

// -- runtime_choices ------------------------------------------------------------------------

/// `_runtime_env_name`
fn runtime_env_name(text: &str) -> Option<(String, String)> {
    static EQ: OnceLock<Regex> = OnceLock::new();
    let eq = EQ.get_or_init(|| rxs(r"^\s*\]?\s*=(?!=)"));
    for c in rx("_RUNTIME_ENV_NAME").captures_iter(text).filter_map(Result::ok) {
        let name = first_group(&c).unwrap_or("");
        if eq.is_match(&text[c.get(0).unwrap().end()..]).unwrap_or(false) {
            continue;
        }
        let said = name.replace('.', "_"); // a Java property's name: `rsa.key.size`
        if search(rx("_RUNTIME_SETTING"), &said).is_some() && search(rx("_NOT_A_CHOICE"), &said).is_none() {
            return Some((name.to_string(), py_strip(c.get(0).unwrap().as_str()).to_string()));
        }
    }
    None
}

/// `_runtime_default`: (setting, read_from, default, default_family).
fn runtime_default(text: &str, spring: bool) -> Option<(String, String, String, String)> {
    let mut matches: Vec<Caps> = rx("_RUNTIME_DEFAULT").captures_iter(text).filter_map(Result::ok).collect();
    if spring {
        matches.extend(rx("_SPRING_DEFAULT").captures_iter(text).filter_map(Result::ok));
    }
    for m in &matches {
        let groups: Vec<&str> = (1..m.len()).filter_map(|i| g(m, i)).collect();
        if groups.is_empty() {
            continue;
        }
        let name = groups[0];
        let default = py_strip(groups[groups.len() - 1]);
        if at_start(rx("_DEFAULT_SHAPE"), default).is_none() {
            continue;
        }
        let read_from = py_strip(m.get(0).unwrap().as_str()).to_string();
        if let Some(j) = at_start(rx("_JOSE_DEFAULT"), default) {
            let family = if g(&j, 1).is_some() { "RSA" } else if g(&j, 3).is_some() { "ECDSA" } else { "EdDSA" };
            return Some((name.into(), read_from, default.into(), family.into()));
        }
        let family = crate::classifier::classify_algorithm(default, "", "", None).algorithm_family;
        if family.is_empty() || family == "unknown" {
            continue;
        }
        let spelled: String = family.chars().map(|c| if c == '-' { "[-_]?".to_string() } else { regex::escape(&c.to_string()) }).collect();
        let re = crate::pyre::compile(&format!(r"(?:(?<![A-Za-z0-9])|(?<=[0-9]with)){spelled}(?![a-z])"), "i").unwrap();
        if re.is_match(default).unwrap_or(false) {
            return Some((name.into(), read_from, default.into(), family));
        }
    }
    None
}

/// `_go_env_constants`
fn go_env_constants(lines: &[String]) -> HashMap<String, String> {
    static OPEN: OnceLock<Regex> = OnceLock::new();
    let open = OPEN.get_or_init(|| rxs(r"^const\s*\($"));
    let mut consts = HashMap::new();
    let mut block = false;
    for t in lines {
        let stripped = py_strip(t);
        if open.is_match(stripped).unwrap_or(false) {
            block = true;
            continue;
        }
        if block && stripped == ")" {
            block = false;
            continue;
        }
        if block || stripped.starts_with("const ") {
            if let Some(c) = at_start(rx("_GO_STRING_CONST"), t) {
                consts.insert(g(&c, 1).unwrap().to_string(), g(&c, 2).unwrap().to_string());
            }
        }
    }
    consts
}

/// `_go_environ_places`
fn go_environ_places(rel: &str, lines: &[String], in_test: bool) -> Vec<Map<String, Value>> {
    let mut out = vec![];
    for (i, t) in lines.iter().enumerate() {
        let stripped = py_strip(t);
        if stripped.starts_with("//") {
            continue;
        }
        for c in rx("_GO_ENVIRON_NAME").captures_iter(t.as_str()).filter_map(Result::ok) {
            let name = g(&c, 1).or(g(&c, 2)).unwrap_or("");
            if search(rx("_RUNTIME_SETTING"), name).is_some() && search(rx("_NOT_A_CHOICE"), name).is_none() {
                let mut m = place(rel, i + 1, in_test);
                m.insert("setting".into(), json!(name));
                m.insert("read_from".into(), json!("os.Environ()"));
                m.insert("excerpt".into(), json!(take_chars(stripped, 200)));
                m.insert("in_test_code".into(), json!(in_test));
                out.push(m);
                break;
            }
        }
    }
    out
}

/// `runtime_choices`
pub fn runtime_choices(rel: &str, lines: &[String], in_test: bool) -> Vec<Map<String, Value>> {
    let mut out = vec![];
    let cmake = rel.rsplit('/').next() == Some("CMakeLists.txt") || rel.ends_with(".cmake");
    let go = rel.ends_with(".go");
    let go_consts = if go { go_env_constants(lines) } else { HashMap::new() };
    let low = rel.to_lowercase();
    let spring = ![".sh", ".bash", ".zsh", ".ksh"].iter().any(|e| low.ends_with(e));
    for (i, raw) in lines.iter().enumerate() {
        let stripped = py_strip(raw);
        if is_comment(stripped, COMMENTS) {
            continue;
        }
        let mut t = raw.clone();
        if cmake {
            t = rx("_CMAKE_VARIABLE").replace_all(&t, "").into_owned();
        }
        if !go_consts.is_empty() {
            t = rx("_GO_ENV_BY_CONST")
                .replace_all(&t, |c: &Caps| match go_consts.get(g(c, 2).unwrap()) {
                    Some(v) => format!("os.{}(\"{v}\")", g(c, 1).unwrap()),
                    None => c.get(0).unwrap().as_str().to_string(),
                })
                .into_owned();
        }
        if !crate::signkeys::possible("_RUNTIME_REFERENCE", &t) || search(rx("_RUNTIME_REFERENCE"), &t).is_none() {
            continue;
        }
        let found = search(rx("_RUNTIME_ASSIGNMENT"), &t)
            .or_else(|| search(rx("_RUNTIME_CRYPTO_CALL"), &t))
            .or_else(|| search(rx("_RUNTIME_JCA"), &t));
        let default = runtime_default(&t, spring);
        let by_name = if found.is_some() || default.is_some() { None } else { runtime_env_name(&t) };
        let (setting, read_from) = if let Some(f) = &found {
            (g(f, 1).unwrap_or("").to_string(), py_strip(g(f, 2).unwrap_or("")).to_string())
        } else if let Some(d) = &default {
            (d.0.clone(), d.1.clone())
        } else if let Some(b) = by_name {
            b
        } else {
            continue;
        };
        let mut m = place(rel, i + 1, in_test);
        m.insert("setting".into(), json!(setting));
        m.insert("read_from".into(), json!(read_from));
        m.insert("excerpt".into(), json!(take_chars(stripped, 200)));
        m.insert("in_test_code".into(), json!(in_test));
        if let Some(d) = default {
            m.insert("default".into(), json!(d.2));
            m.insert("default_family".into(), json!(d.3));
            m.insert("overridable".into(), json!(true));
        }
        out.push(m);
    }
    if go && lines.join("\n").contains("os.Environ()") {
        let taken: HashSet<i64> = out.iter().map(|p| p["line"].as_i64().unwrap()).collect();
        out.extend(go_environ_places(rel, lines, in_test).into_iter().filter(|p| !taken.contains(&p["line"].as_i64().unwrap())));
    }
    out
}

// -- go_settings ------------------------------------------------------------------------------

fn go_crypto_setting(name: &str) -> bool {
    table("godebug_crypto").as_array().unwrap().iter().any(|p| name.starts_with(p.as_str().unwrap()))
}

/// `go_settings`
pub fn go_settings(rel: &str, lines: &[String], in_test: bool) -> Vec<Map<String, Value>> {
    static OPEN: OnceLock<Regex> = OnceLock::new();
    let open = OPEN.get_or_init(|| rxs(r"^godebug\s*\($"));
    let mut out = vec![];
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let module_file = name == "go.mod" || name == "go.work";
    let mut block = false;
    let mut add = |n: usize, setting: &str, value: &str, read_from: &str| {
        let mut m = place(rel, n, in_test);
        m.insert("setting".into(), json!(setting));
        m.insert("value".into(), json!(value));
        m.insert("read_from".into(), json!(read_from));
        m.insert("kind".into(), json!("go_setting"));
        m.insert("excerpt".into(), json!(take_chars(py_strip(&lines[n - 1]), 200)));
        m.insert("in_test_code".into(), json!(in_test));
        out.push(m);
    };
    for (i, t) in lines.iter().enumerate() {
        let n = i + 1;
        let stripped = py_strip(t);
        if module_file {
            if block {
                if stripped == ")" {
                    block = false;
                    continue;
                }
                if let Some(c) = at_start(rx("_GO_MOD_GODEBUG_LINE"), t) {
                    if go_crypto_setting(g(&c, 1).unwrap()) {
                        add(n, g(&c, 1).unwrap(), g(&c, 2).unwrap(), &format!("godebug ({name})"));
                    }
                }
                continue;
            }
            if open.is_match(stripped).unwrap_or(false) {
                block = true;
                continue;
            }
            if let Some(c) = at_start(rx("_GO_MOD_GODEBUG"), t) {
                if go_crypto_setting(g(&c, 1).unwrap()) {
                    add(n, g(&c, 1).unwrap(), g(&c, 2).unwrap(), &format!("godebug ({name})"));
                }
            }
            continue;
        }
        if rel.ends_with(".go") {
            if let Some(c) = at_start(rx("_GO_DEBUG_DIRECTIVE"), stripped) {
                if go_crypto_setting(g(&c, 1).unwrap()) {
                    add(n, g(&c, 1).unwrap(), g(&c, 2).unwrap(), "//go:debug");
                }
            }
            continue;
        }
        if stripped.starts_with('#') || stripped.starts_with("//") {
            continue;
        }
        for c in rx("_GO_ENV_SETTING").captures_iter(t.as_str()).filter_map(Result::ok) {
            if g(&c, 1) == Some("GOFIPS140") {
                add(n, "GOFIPS140", g(&c, 2).unwrap(), "GOFIPS140");
                continue;
            }
            for pair in g(&c, 2).unwrap().split(',') {
                if let Some((key, value)) = pair.split_once('=') {
                    if !value.is_empty() && go_crypto_setting(key) {
                        add(n, key, value, "GODEBUG");
                    }
                }
            }
        }
    }
    out
}

// -- remote_signing ----------------------------------------------------------------------------

/// `remote_signing`
pub fn remote_signing(rel: &str, lines: &[String], in_test: bool) -> Vec<Map<String, Value>> {
    static P: OnceLock<Vec<(Regex, String, String, Option<Regex>)>> = OnceLock::new();
    let pats = P.get_or_init(|| {
        let c = |v: &Value| crate::pyre::compile(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).unwrap();
        t2c()["remote_signing"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (c(&e[0]), e[1].as_str().unwrap().to_string(), e[2].as_str().unwrap().to_string(), if e[3].is_null() { None } else { Some(c(&e[3])) }))
            .collect()
    });
    let whole = lines.join("\n");
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        let stripped = py_strip(line);
        if is_comment(stripped, COMMENTS) {
            continue;
        }
        let window = lines[i..lines.len().min(i + 5)].join(" ");
        for (pattern, where_, location, needs) in pats {
            let Some(hit) = pattern.find(&window).ok().flatten() else { continue };
            if hit.start() < line.len() && needs.as_ref().is_none_or(|n| n.is_match(&whole).unwrap_or(false)) {
                let mut m = place(rel, i + 1, in_test);
                m.insert("setting".into(), json!("signing algorithm"));
                m.insert("read_from".into(), json!(where_));
                m.insert("kind".into(), json!("remote_signing"));
                m.insert("key_location".into(), json!(location));
                m.insert("excerpt".into(), json!(take_chars(stripped, 200)));
                m.insert("in_test_code".into(), json!(in_test));
                out.push(m);
                break;
            }
        }
    }
    out
}

// -- certificate_references -------------------------------------------------------------------

/// `Path(rel).suffix.lower()`
fn suffix(rel: &str) -> String {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => name[i..].to_lowercase(),
        _ => String::new(),
    }
}

/// `_cfn_resources_of_type`
fn cfn_resources_of_type(lines: &[String]) -> HashSet<String> {
    static NAME: OnceLock<Regex> = OnceLock::new();
    let name = NAME.get_or_init(|| rxs(r#"^\s*"?(\w+)"?\s*:\s*\{?\s*$"#));
    let mut names = HashSet::new();
    for (n, line) in lines.iter().enumerate() {
        if search(rx("_CFN_CERT_RESOURCE"), line).is_some() && line.contains("Type") {
            let lo = n as i64 - 3;
            let mut back = n as i64 - 1;
            while back > lo.max(-1) {
                if let Some(c) = search(name, &lines[back as usize]) {
                    names.insert(g(&c, 1).unwrap().to_string());
                    break;
                }
                back -= 1;
            }
        }
    }
    names
}

/// `certificate_references`
pub fn certificate_references(rel: &str, lines: &[String], in_test: bool) -> Vec<Map<String, Value>> {
    let sfx = suffix(rel);
    let terraform = sfx == ".tf" || sfx == ".tf.json";
    let template = [".yaml", ".yml", ".json", ".template"].contains(&sfx.as_str());
    let cdk = [".ts", ".js", ".mjs", ".py"].contains(&sfx.as_str());
    let own = if template { cfn_resources_of_type(lines) } else { HashSet::new() };
    let mut out = vec![];
    let mut add = |n: usize, setting: &str, value: &str| {
        let arn = search(rx("_ARN_SERVICE"), value);
        let location = table("cert_setting_location")
            .get(setting)
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| arn.as_ref().and_then(|a| g(a, 1)).map(str::to_string))
            .unwrap_or_else(|| "not determined".into());
        let mut m = place(rel, n, in_test);
        m.insert("setting".into(), json!(setting));
        m.insert("read_from".into(), json!(take_chars(value, 200)));
        m.insert("kind".into(), json!("certificate_reference"));
        m.insert("key_location".into(), json!(location));
        m.insert("excerpt".into(), json!(take_chars(py_strip(&lines[n - 1]), 200)));
        m.insert("in_test_code".into(), json!(in_test));
        out.push(m);
    };
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let stripped = py_strip(line);
        if is_comment(stripped, &["#", "//", "*", "/*"]) {
            continue;
        }
        if terraform {
            if let Some(c) = at_start(rx("_TF_CERT"), line) {
                if at_start(rx("_TF_OUTSIDE"), g(&c, 2).unwrap()).is_some() {
                    add(n, g(&c, 1).unwrap(), g(&c, 2).unwrap());
                }
            }
            continue;
        }
        if template {
            let Some(c) = at_start(rx("_CFN_CERT"), line) else { continue };
            let value = g(&c, 2).unwrap_or("");
            if value.is_empty() || value == "{" || value == "|" {
                let nxt = if n < lines.len() { lines[n].as_str() } else { "" };
                if let Some(f) = at_start(rx("_CFN_NEXT"), nxt) {
                    if !g(&f, 1).is_some_and(|r| own.contains(r)) {
                        add(n, g(&c, 1).unwrap(), py_strip(nxt));
                    }
                }
                continue;
            }
            if let Some(r) = at_start(rx("_CFN_OUTSIDE"), value) {
                if !g(&r, 1).or(g(&r, 2)).is_some_and(|x| own.contains(x)) {
                    add(n, g(&c, 1).unwrap(), value);
                }
            }
            continue;
        }
        if cdk {
            if let Some(m) = search(rx("_CDK_CERT"), line) {
                let setting = m.get(0).unwrap().as_str().trim_end_matches(['(', ' ']);
                add(n, setting, stripped);
            }
        }
    }
    out
}

// -- remote_timestamps ------------------------------------------------------------------------

/// `_a_digest_name`
fn a_digest_name(name: &str) -> bool {
    let key: String = name.to_lowercase().chars().filter(|c| *c != '-' && *c != '_').collect();
    let key = key.strip_prefix("id").unwrap_or(&key);
    table("digest_names").as_array().unwrap().iter().any(|d| d == key)
}

/// `_call_arguments`: the text inside the parentheses that open at or after `start`.
fn call_arguments(window: &str, start: usize) -> Option<String> {
    let open = start + window[start..].find('(')?;
    let mut depth = 0i64;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in window[open..].char_indices() {
        let i = open + i;
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else {
                escaped = c == '\\';
                if c == q {
                    quote = None;
                }
            }
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(window[open + 1..i].to_string());
            }
        }
    }
    None
}

/// `remote_timestamps`
pub fn remote_timestamps(rel: &str, lines: &[String], in_test: bool) -> Vec<Map<String, Value>> {
    static DATA: OnceLock<Regex> = OnceLock::new();
    let data_or_digest = DATA.get_or_init(|| rxs(r"\s-(?:data|digest)\s"));
    let whole = lines.join("\n");
    let bc = whole.contains("TimeStampRequestGenerator");
    let generators: HashSet<String> = if bc {
        rx("_BC_TSP_DECLARED").captures_iter(whole.as_str()).filter_map(Result::ok).filter_map(|c| g(&c, 1).or(g(&c, 2)).map(str::to_string)).collect()
    } else {
        HashSet::new()
    };
    let rfc3161ng = whole.contains("rfc3161ng");
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let stripped = py_strip(line);
        if is_comment(stripped, COMMENTS) {
            continue;
        }
        let window = lines[i..lines.len().min(i + 5)].join(" ");
        let mut found: Option<(String, String)> = None;
        let mut ts = search(rx("_OPENSSL_TS_QUERY"), line);
        if let Some(t) = &ts {
            let rest = g(t, 1).unwrap_or("");
            if search(rx("_OPENSSL_TS_PRINT"), rest).is_some() && !data_or_digest.is_match(rest).unwrap_or(false) {
                ts = None;
            }
        }
        if let Some(t) = ts {
            let mut command = g(&t, 1).unwrap_or("").to_string();
            let mut at = n;
            while py_rstrip(&command).ends_with('\\') && at < lines.len() && at < n + 4 {
                let head = py_rstrip(&command);
                command = format!("{} {}", &head[..head.len() - 1], lines[at]);
                at += 1;
            }
            let chosen = if let Some(f) = search(rx("_OPENSSL_DIGEST_FLAG"), &command) {
                g(&f, 1).unwrap().to_lowercase()
            } else if search(rx("_OPENSSL_VARIABLE_FLAG"), &command).is_some() {
                text("_HASH_NOT_A_VALUE").into()
            } else if py_rstrip(&command).ends_with('\\') {
                text("_HASH_NOT_READ").into()
            } else {
                "default of the OpenSSL in use".into()
            };
            found = Some(("RFC 3161 time-stamping authority (openssl ts -query)".into(), chosen));
        } else if rfc3161ng && search(rx("_RFC3161NG"), line).is_some() {
            let arguments = window.find("RemoteTimestamper").and_then(|s| call_arguments(&window, s));
            let chosen = match &arguments {
                None => text("_HASH_NOT_READ").to_string(),
                Some(a) => match search(rx("_HASHNAME"), a) {
                    None => "default of the rfc3161ng in use".into(),
                    Some(named) => match g(&named, 1) {
                        Some(h) if !h.is_empty() && a_digest_name(h) => h.to_lowercase(),
                        _ => text("_HASH_NOT_A_VALUE").into(),
                    },
                },
            };
            found = Some(("RFC 3161 time-stamping authority (rfc3161ng RemoteTimestamper)".into(), chosen));
        } else if bc {
            let hits: Vec<Caps> = rx("_BC_TSP_GENERATE")
                .captures_iter(line.as_str())
                .filter_map(Result::ok)
                .filter(|m| g(m, 1).is_none_or(|v| generators.contains(v)))
                .collect();
            if let Some(first) = hits.first() {
                let name = g(first, 2).unwrap_or("");
                let chosen = if at_start(rx("_BC_DIGEST_NAME"), name).is_some() && a_digest_name(name.rsplit('.').next().unwrap()) {
                    name.to_string()
                } else {
                    text("_HASH_NOT_A_VALUE").into()
                };
                found = Some(("RFC 3161 time-stamping authority (Bouncy Castle TimeStampRequestGenerator)".into(), chosen));
            }
        }
        if found.is_none() && search(rx("_DOTNET_TSP"), line).is_some() {
            let start = rx("_DOTNET_TSP").find(&window).ok().flatten().map(|m| m.start());
            let arguments = start.and_then(|s| call_arguments(&window, s));
            let chosen = match &arguments {
                None => text("_HASH_NOT_READ").to_string(),
                Some(a) => match search(rx("_HASH_ALGORITHM_NAME"), a) {
                    Some(named) if a_digest_name(named.get(0).unwrap().as_str().rsplit('.').next().unwrap()) => named.get(0).unwrap().as_str().to_string(),
                    _ => text("_HASH_NOT_A_VALUE").into(),
                },
            };
            found = Some(("RFC 3161 time-stamping authority (.NET Rfc3161TimestampRequest)".into(), chosen));
        }
        if let Some((where_, chosen)) = found {
            let mut m = place(rel, n, in_test);
            m.insert("setting".into(), json!("time-stamp signature algorithm"));
            m.insert("read_from".into(), json!(where_));
            m.insert("kind".into(), json!("remote_timestamp"));
            m.insert("key_location".into(), json!("tsa"));
            m.insert("hash_choice".into(), json!(chosen));
            m.insert("excerpt".into(), json!(take_chars(stripped, 200)));
            m.insert("in_test_code".into(), json!(in_test));
            out.push(m);
        }
    }
    out
}

// -- the gates on the bytes and the order of the readers --------------------------------------

fn bytes_rx(name: &str) -> &'static regex::bytes::Regex {
    static C: OnceLock<HashMap<String, regex::bytes::Regex>> = OnceLock::new();
    let all = C.get_or_init(|| {
        ["GO_SETTING_BYTES", "TIMESTAMP_BYTES", "CERTIFICATE_REFERENCE_BYTES"]
            .iter()
            .map(|n| (n.to_string(), regex::bytes::Regex::new(&format!("(?-u){}", t2c()["rx"][*n]["pattern"].as_str().unwrap())).unwrap()))
            .collect()
    });
    &all[name]
}

fn has_any(raw: &[u8], key: &str) -> bool {
    t2c()[key].as_array().unwrap().iter().any(|b| memchr::memmem::find(raw, b.as_str().unwrap().as_bytes()).is_some())
}

/// The readers of `detectors._read_one` in qrp-mcp's order, each gated on the raw bytes; a place
/// already found on a line is not found again by the later readers that dedupe.
pub fn places(rel: &str, raw: &[u8], lines: &[String], in_test: bool) -> Vec<Map<String, Value>> {
    let mut out: Vec<Map<String, Value>> = vec![];
    let taken = |out: &Vec<Map<String, Value>>| -> HashSet<i64> { out.iter().map(|p| p["line"].as_i64().unwrap()).collect() };
    if has_any(raw, "runtime_bytes") {
        out.extend({ let _t = std::time::Instant::now(); let x = runtime_choices(rel, lines, in_test); crate::detect::tick_sub(0, _t); x });
    }
    if has_any(raw, "remote_sign_bytes") {
        let t = taken(&out);
        out.extend({ let _t = std::time::Instant::now(); let x = remote_signing(rel, lines, in_test); crate::detect::tick_sub(1, _t); x }.into_iter().filter(|p| !t.contains(&p["line"].as_i64().unwrap())));
    }
    if bytes_rx("GO_SETTING_BYTES").is_match(raw) {
        out.extend({ let _t = std::time::Instant::now(); let x = go_settings(rel, lines, in_test); crate::detect::tick_sub(2, _t); x });
    }
    if bytes_rx("TIMESTAMP_BYTES").is_match(raw) {
        let t = taken(&out);
        out.extend({ let _t = std::time::Instant::now(); let x = remote_timestamps(rel, lines, in_test); crate::detect::tick_sub(3, _t); x }.into_iter().filter(|p| !t.contains(&p["line"].as_i64().unwrap())));
    }
    if bytes_rx("CERTIFICATE_REFERENCE_BYTES").is_match(raw) {
        let t = taken(&out);
        out.extend(certificate_references(rel, lines, in_test).into_iter().filter(|p| !t.contains(&p["line"].as_i64().unwrap())));
    }
    out
}

/// `chosen_outside_files` as scan.py builds it from the places (the `leads` of adaptive.py are
/// added after it).
pub fn section(places: &[Map<String, Value>]) -> Value {
    json!({"meaning": text("CHOSEN_OUTSIDE_MEANING"), "count": places.len(), "places": places})
}
