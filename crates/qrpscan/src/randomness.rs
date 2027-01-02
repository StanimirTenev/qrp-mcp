//! `randomness.section` (qrp-mcp 0.57.0, rows 531 and 539): the random number generators the code
//! calls, as context outside the findings -- `calls`, the `places` to check beside a public-key
//! operation, the FIPS 203 / FIPS 204 requirements beside an ML-KEM or ML-DSA call, and the counts.
//!
//! Positions are counted in characters, as Python's are: the code line keeps the original's
//! characters one for one (string contents and comments blanked with one space per character),
//! so a column in one is a column in the other.

use crate::tlsnames::t2c;
use crate::pyre::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

type Caps<'a> = fancy_regex::Captures<'a, str>;

fn t() -> &'static Value {
    &t2c()["rnd"]
}

fn compile(v: &Value) -> Regex {
    crate::pyre::compile(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).unwrap()
}

/// `\A(?:pattern)`: Python's `pattern.match(s, pos)` on `s[pos..]` (none of these looks behind).
fn anchored(v: &Value) -> Regex {
    let flags = v["flags"].as_str().unwrap();
    let body = crate::pyre::translate_body(v["pattern"].as_str().unwrap(), flags);
    let prefix = if flags.is_empty() { String::new() } else { format!("(?{flags})") };
    Regex::new(&format!(r"{prefix}\A(?:{body})")).unwrap()
}

struct P {
    rx: HashMap<String, Regex>,
    literal_arg: Regex,
    first_quote: Regex,
    c_second_string: Regex,
    py_def: Regex,
    pqc_method: Regex,
    java_rules: Vec<(Regex, String, String)>,
    js_rules: Vec<(Regex, String, String, Map<String, Value>)>,
    c_rules: Vec<(Regex, String, String, Map<String, Value>)>,
    net_rules: Vec<(Regex, String, String)>,
}

fn p() -> &'static P {
    static X: OnceLock<P> = OnceLock::new();
    X.get_or_init(|| {
        let rx = t()["rx"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), compile(v))).collect();
        let three = |k: &str| t()[k].as_array().unwrap().iter().map(|e| (compile(&e[0]), e[1].as_str().unwrap().to_string(), e[2].as_str().unwrap().to_string())).collect();
        let four = |k: &str| {
            t()[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| (compile(&e[0]), e[1].as_str().unwrap().to_string(), e[2].as_str().unwrap().to_string(), e[3].as_object().unwrap().clone()))
                .collect()
        };
        P {
            rx,
            literal_arg: anchored(&t()["rx"]["_LITERAL_ARG"]),
            first_quote: Regex::new(r#"\A\s*(["'])"#).unwrap(),
            c_second_string: anchored(&t()["rx"]["_C_SECOND_STRING"]),
            py_def: Regex::new(r"\A(?:async\s+)?def\s").unwrap(),
            pqc_method: Regex::new(r"(?<![\w.$])([A-Za-z_$][\w$]*)\s*(?:\.|->)\s*([A-Za-z_$][\w$]*)\s*\(").unwrap(),
            java_rules: three("java_rules"),
            js_rules: four("js_rules"),
            c_rules: four("c_rules"),
            net_rules: three("net_rules"),
        }
    })
}

fn rx(name: &str) -> &'static Regex {
    &p().rx[name]
}

/// The string lists of the export, each built once.
fn strs(key: &str) -> &'static Vec<&'static str> {
    static C: OnceLock<HashMap<String, Vec<&'static str>>> = OnceLock::new();
    let all = C.get_or_init(|| {
        t().as_object()
            .unwrap()
            .iter()
            .filter_map(|(k, v)| v.as_array().filter(|a| a.iter().all(Value::is_string)).map(|a| (k.clone(), a.iter().map(|x| x.as_str().unwrap()).collect())))
            .collect()
    });
    &all[key]
}

fn g<'a>(c: &Caps<'a>, i: usize) -> Option<&'a str> {
    c.get(i).map(|m| m.as_str())
}

/// The character index of byte offset `b` in `s`.
fn ci(s: &str, b: usize) -> usize {
    if s.is_ascii() { b } else { s[..b].chars().count() }
}

/// The byte offset of character index `c` in `s` (its length past the end).
fn bi(s: &str, c: usize) -> usize {
    if s.is_ascii() { c.min(s.len()) } else { s.char_indices().nth(c).map(|(b, _)| b).unwrap_or(s.len()) }
}

fn chars_slice(s: &str, from: usize, to: usize) -> &str {
    &s[bi(s, from)..bi(s, to)]
}

/// `str.find(sub, start)` in characters; -1 when absent.
fn find_from(s: &str, sub: &str, start_c: usize) -> i64 {
    let b = bi(s, start_c);
    match s[b..].find(sub) {
        Some(i) => ci(s, b + i) as i64,
        None => -1,
    }
}

fn py_strip(s: &str) -> &str {
    crate::text::py_strip(s)
}

// -- the code lines -------------------------------------------------------------------------------

fn blank_by_hand(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = chars.clone();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == '\\' {
                out[i] = ' ';
                if i + 1 < chars.len() {
                    out[i + 1] = ' ';
                }
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            } else {
                out[i] = ' ';
            }
        } else if c == '"' || c == '\'' || c == '`' {
            quote = Some(c);
        }
        i += 1;
    }
    out.into_iter().collect()
}

fn blank_strings(line: &str) -> String {
    rx("_STRING")
        .replace_all(line, |c: &Caps| {
            let s = c.get(0).unwrap().as_str();
            let n = s.chars().count();
            let first = s.chars().next().unwrap();
            let last = s.chars().last().unwrap();
            format!("{first}{}{last}", " ".repeat(n.saturating_sub(2)))
        })
        .into_owned()
}

fn spaces_for(s: &str) -> String {
    " ".repeat(s.chars().count())
}

fn without_block_comments(code: &str) -> (String, bool) {
    let mut pieces = String::new();
    let mut at = 0;
    let mut start = code.find("/*");
    while let Some(s) = start {
        let Some(e) = code[s + 2..].find("*/").map(|e| e + s + 2) else {
            pieces.push_str(&code[at..s]);
            return (pieces, true);
        };
        pieces.push_str(&code[at..s]);
        pieces.push_str(&spaces_for(&code[s..e + 2]));
        at = e + 2;
        start = code[at..].find("/*").map(|x| x + at);
    }
    pieces.push_str(&code[at..]);
    (pieces, false)
}

/// `_without_long_texts`: a line of Python with its docstrings and long texts blanked, and the quotes still open after
/// it. None where the line is all text.
fn without_long_texts(line: &str, open: Option<char>) -> (Option<String>, Option<char>) {
    let mut c: Vec<char> = line.chars().collect();
    let find = |c: &[char], q: char, from: usize| (from..c.len().saturating_sub(2)).find(|i| c[*i] == q && c[*i + 1] == q && c[*i + 2] == q);
    let mut at = 0;
    if let Some(q) = open {
        let Some(end) = find(&c, q, 0) else { return (None, open) };
        at = end + 3;
        c[..at].fill(' ');
    }
    loop {
        let Some(start) = [find(&c, '"', at), find(&c, '\'', at)].into_iter().flatten().min() else { return (Some(c.into_iter().collect()), None) };
        let (mut quote, mut i) = (None, at);
        while i < start {
            match (c[i], quote) {
                ('\\', _) => i += 1,
                (x, Some(q)) => {
                    if x == q {
                        quote = None;
                    }
                }
                (x @ ('"' | '\''), None) => quote = Some(x),
                ('#', None) => return (Some(c.into_iter().collect()), None),
                _ => {}
            }
            i += 1;
        }
        if quote.is_some() {
            return (Some(c.into_iter().collect()), None);
        }
        let q = c[start];
        let Some(end) = find(&c, q, start + 3) else { return (Some(c[..start].iter().collect()), Some(q)) };
        c[start..end + 3].fill(' ');
        c[start] = '"';
        c[end + 2] = '"';
        at = end + 3;
    }
}

/// `_code_lines`: (line number, line, code) for every line that may hold a call.
fn code_lines(text: &str, eco: &str) -> Vec<(usize, String, String)> {
    let hash_comment = eco == "Py" || eco == "PHP";
    let slash_comment = eco != "Py";
    let mut in_block = false;
    let mut open_text = None;
    let mut out = vec![];
    let lines = crate::text::splitlines(text);
    let ext = match eco {
        "Go" => ".go",
        "Java" => ".java",
        "JS" => ".js",
        "C" => ".cpp",
        "NET" => ".cs",
        "PHP" => ".php",
        _ => "",
    };
    let told = crate::literals::quiet(&lines, ext);
    for (i, line) in lines.iter().enumerate() {
        let mut held = None;
        if eco == "Py" && (open_text.is_some() || line.contains("\"\"\"") || line.contains("'''")) {
            (held, open_text) = without_long_texts(line, open_text);
            if held.is_none() {
                continue;
            }
        }
        let held = held.as_deref().unwrap_or(&told[i]);
        let mut code = if held.contains('\\') { blank_by_hand(held) } else { blank_strings(held) };
        if slash_comment {
            if in_block {
                let Some(end) = code.find("*/") else { continue };
                code = format!("{}{}", spaces_for(&code[..end + 2]), &code[end + 2..]);
                in_block = false;
            }
            let (c, open) = without_block_comments(&code);
            code = c;
            in_block = open;
            if let Some(cut) = code.find("//") {
                code.truncate(cut);
            }
        }
        if hash_comment {
            if let Some(cut) = code.find('#') {
                code.truncate(cut);
            }
        }
        if !py_strip(&code).is_empty() {
            out.push((i + 1, line.clone(), code));
        }
    }
    out
}

/// `_literal_after`: the first argument of the call whose `(` ends at byte `end` is a literal.
fn literal_after(code: &str, end: usize) -> bool {
    p().literal_arg.is_match(&code[end..]).unwrap_or(false)
}

/// `_first_string`: the contents of a string literal that is the first argument after `end`.
fn first_string(line: &str, code: &str, end: usize) -> Option<String> {
    let m = p().first_quote.captures(&code[end..]).ok().flatten()?;
    let quote = m.get(1).unwrap().as_str();
    let start_b = end + m.get(0).unwrap().end();
    let close_b = code[start_b..].find(quote).map(|i| i + start_b)?;
    let (s, e) = (ci(code, start_b), ci(code, close_b));
    if e == 0 {
        return None;
    }
    Some(chars_slice(line, s, e).to_string())
}

/// One generator call: (line, its excerpt, column in characters, api, class, extra fields).
pub(crate) type Hit = (usize, String, usize, String, String, Map<String, Value>);

fn hit(n: usize, line: &str, code: &str, byte: usize, api: &str, cls: &str, extra: Map<String, Value>) -> Hit {
    // The excerpt, not the line: a copy of the line for each call on it took 3.3 GB for 20,000 calls.
    (n, crate::text::take_chars(py_strip(line), 200), ci(code, byte), api.to_string(), cls.to_string(), extra)
}

fn extra(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

// -- the readers ---------------------------------------------------------------------------------

fn py_names(text: &str) -> (Vec<(String, String)>, Vec<(String, String)>) {
    let mods = strs("py_modules");
    let mut modules: Vec<(String, String)> = vec![];
    let mut names: Vec<(String, String)> = vec![];
    let set = |v: &mut Vec<(String, String)>, k: String, val: String| {
        if let Some(e) = v.iter_mut().find(|e| e.0 == k) {
            e.1 = val;
        } else {
            v.push((k, val));
        }
    };
    for c in rx("_PY_IMPORT").captures_iter(text).filter_map(Result::ok) {
        for part in g(&c, 1).unwrap().split(',') {
            let bits: Vec<&str> = part.split_whitespace().collect();
            if bits.is_empty() {
                continue;
            }
            let module = bits[0];
            let first = module.split('.').next().unwrap();
            let alias = if bits.len() >= 3 && bits[1] == "as" { bits[2] } else { first };
            if mods.contains(&module) {
                set(&mut modules, alias.into(), if bits.len() >= 3 { module.into() } else { first.into() });
            }
        }
    }
    for c in rx("_PY_FROM").captures_iter(text).filter_map(Result::ok) {
        let module = g(&c, 1).unwrap();
        let list = g(&c, 2).or(g(&c, 3)).unwrap_or("").replace('\n', " ");
        for part in list.split(',') {
            let bits: Vec<&str> = part.split_whitespace().collect();
            if bits.is_empty() {
                continue;
            }
            let alias = if bits.len() >= 3 && bits[1] == "as" { bits[2] } else { bits[0] };
            let full = format!("{module}.{}", bits[0]);
            if mods.contains(&full.as_str()) {
                set(&mut modules, alias.into(), full);
            } else if mods.contains(&module) {
                set(&mut names, alias.into(), full);
            }
        }
    }
    (modules, names)
}

fn py_class(full: &str) -> Option<(String, &'static str)> {
    if full.starts_with("numpy.random.") {
        return Some(("numpy.random".into(), "weak"));
    }
    let (module, attr) = full.rsplit_once('.').unwrap_or(("", full));
    if module == "random" {
        if attr == "SystemRandom" {
            return Some((full.into(), "csprng"));
        }
        if strs("py_random").contains(&attr) {
            return Some((full.into(), "weak"));
        }
    }
    if module == "secrets" && strs("py_secrets").contains(&attr) {
        return Some((full.into(), "csprng"));
    }
    if full == "os.urandom" || full == "os.getrandom" {
        return Some((full.into(), "csprng"));
    }
    None
}

fn python(text: &str) -> Vec<Hit> {
    let (modules, names) = py_names(text);
    if modules.is_empty() && names.is_empty() {
        return vec![];
    }
    let seeding = strs("py_seeding");
    let mut out = vec![];
    for (n, line, code) in code_lines(text, "Py") {
        if !modules.iter().chain(names.iter()).any(|(a, _)| code.contains(a.as_str())) {
            continue;
        }
        for c in rx("_PY_CALL").captures_iter(code.as_str()).filter_map(Result::ok) {
            let parts: Vec<&str> = g(&c, 1).unwrap().split('.').map(py_strip).collect();
            let full = if parts.len() == 1 && names.iter().any(|(a, _)| a == parts[0]) {
                names.iter().find(|(a, _)| a == parts[0]).unwrap().1.clone()
            } else if parts.len() > 1 && modules.iter().any(|(a, _)| a == parts[0]) {
                let m = &modules.iter().find(|(a, _)| a == parts[0]).unwrap().1;
                std::iter::once(m.as_str()).chain(parts[1..].iter().copied()).collect::<Vec<_>>().join(".")
            } else {
                continue;
            };
            if let Some((api, cls)) = py_class(&full) {
                let mut e = Map::new();
                if seeding.contains(&api.as_str()) && literal_after(&code, c.get(0).unwrap().end()) {
                    e.insert("seed".into(), json!("literal"));
                }
                out.push(hit(n, &line, &code, c.get(0).unwrap().start(), &api, cls, e));
            }
        }
    }
    out
}

fn go(text: &str) -> Vec<Hit> {
    let mut aliases: Vec<(String, String)> = vec![];
    for c in rx("_GO_IMPORT").captures_iter(text).filter_map(Result::ok) {
        let path = g(&c, 2).unwrap().to_string();
        let alias = match g(&c, 1) {
            None | Some("import") => "rand",
            Some(a) => a,
        };
        if alias != "." && alias != "_" {
            if let Some(e) = aliases.iter_mut().find(|e| e.0 == alias) {
                e.1 = path;
            } else {
                aliases.push((alias.to_string(), path));
            }
        }
    }
    if aliases.is_empty() {
        return vec![];
    }
    let alternation = aliases.iter().map(|(a, _)| regex::escape(a)).collect::<Vec<_>>().join("|");
    let pattern = Regex::new(&format!(r"(?<![\w.])({alternation})\.([A-Z]\w*)\b")).unwrap();
    let seeding = strs("go_seeding");
    let mut out = vec![];
    for (n, line, code) in code_lines(text, "Go") {
        for c in pattern.captures_iter(code.as_str()).filter_map(Result::ok) {
            let path = &aliases.iter().find(|(a, _)| a == g(&c, 1).unwrap()).unwrap().1;
            let name = g(&c, 2).unwrap();
            if !t()["go_exports"][path].as_array().unwrap().iter().any(|v| v == name) {
                continue;
            }
            let end = c.get(0).unwrap().end();
            let after = crate::text::py_lstrip(&code[end..]);
            if name != "Reader" && !after.starts_with('(') {
                continue;
            }
            let mut e = Map::new();
            let cls = if path == "crypto/rand" {
                "csprng"
            } else if name == "NewChaCha8" {
                e.insert("why".into(), json!("strong_type_in_a_package_not_for_security"));
                "check"
            } else {
                "weak"
            };
            if seeding.contains(&name) {
                if let Some(open) = code[end..].find('(') {
                    if literal_after(&code, end + open + 1) {
                        e.insert("seed".into(), json!("literal"));
                    }
                }
            }
            out.push(hit(n, &line, &code, c.get(0).unwrap().start(), &format!("{path}.{name}"), cls, e));
        }
    }
    out
}

fn java(text: &str, rel: &str) -> Vec<Hit> {
    let x = p();
    let util_random = rx("_JAVA_UTIL_IMPORT").is_match(text).unwrap_or(false);
    let kotlin = rel.ends_with(".kt");
    let secure_in_file = text.contains("SecureRandom");
    let sets_seed = secure_in_file && rx("_JAVA_SET_SEED").is_match(text).unwrap_or(false);
    let names = strs("java_secure_random_names");
    let mut out = vec![];
    for (n, line, code) in code_lines(text, "Java") {
        for c in rx("_JAVA_NEW_RANDOM").captures_iter(code.as_str()).filter_map(Result::ok) {
            let qualified = g(&c, 1).is_some() || g(&c, 2).is_some();
            if !(qualified || util_random) {
                continue;
            }
            if !kotlin && !c.get(0).unwrap().as_str().starts_with("new") {
                continue;
            }
            let e = if literal_after(&code, c.get(0).unwrap().end()) { extra(&[("seed", json!("literal"))]) } else { Map::new() };
            out.push(hit(n, &line, &code, c.get(0).unwrap().start(), "java.util.Random", "weak", e));
        }
        for (re, api, cls) in &x.java_rules {
            for m in re.find_iter(code.as_str()).filter_map(Result::ok) {
                out.push(hit(n, &line, &code, m.start(), api, cls, Map::new()));
            }
        }
        if !secure_in_file {
            continue;
        }
        for m in rx("_JAVA_NEW_SECURE").find_iter(code.as_str()).filter_map(Result::ok) {
            let rest = crate::text::py_lstrip(&code[m.end()..]);
            let (cls, e) = if rest.starts_with(')') {
                ("csprng", Map::new())
            } else if literal_after(&code, m.end()) {
                ("check", extra(&[("why", json!("fixed_seed")), ("seed", json!("literal"))]))
            } else {
                ("check", extra(&[("why", json!("seed_supplied")), ("seed", json!("supplied"))]))
            };
            out.push(hit(n, &line, &code, m.start(), "java.security.SecureRandom", cls, e));
        }
        for m in rx("_JAVA_GET_INSTANCE").find_iter(code.as_str()).filter_map(Result::ok) {
            let api = "java.security.SecureRandom.getInstance";
            let Some(name) = first_string(&line, &code, m.end()) else {
                out.push(hit(n, &line, &code, m.start(), api, "check", extra(&[("why", json!("algorithm_chosen_at_run_time"))])));
                continue;
            };
            let known = if names.contains(&name.as_str()) { name.clone() } else { "not_a_standard_name".into() };
            let (cls, e) = if name == "SHA1PRNG" {
                ("check", extra(&[("algorithm", json!(known)), ("why", json!(if sets_seed { "sha1prng_with_setseed" } else { "sha1prng_seed_not_ruled_out" }))]))
            } else if known == "not_a_standard_name" {
                ("check", extra(&[("algorithm", json!(known)), ("why", json!("not_a_standard_name"))]))
            } else {
                ("csprng", extra(&[("algorithm", json!(known))]))
            };
            out.push(hit(n, &line, &code, m.start(), api, cls, e));
        }
        for m in rx("_JAVA_SET_SEED").find_iter(code.as_str()).filter_map(Result::ok) {
            if literal_after(&code, m.end()) {
                out.push(hit(n, &line, &code, m.start(), "java.security.SecureRandom.setSeed", "check", extra(&[("why", json!("fixed_seed")), ("seed", json!("literal"))])));
            }
        }
    }
    out
}

fn js(text: &str) -> Vec<Hit> {
    let mut out = vec![];
    for (n, line, code) in code_lines(text, "JS") {
        for (re, api, cls, e) in &p().js_rules {
            for m in re.find_iter(code.as_str()).filter_map(Result::ok) {
                out.push(hit(n, &line, &code, m.start(), api, cls, e.clone()));
            }
        }
        for c in rx("_JS_NODE").captures_iter(code.as_str()).filter_map(Result::ok) {
            out.push(hit(n, &line, &code, c.get(0).unwrap().start(), &format!("crypto.{}", g(&c, 1).unwrap()), "csprng", Map::new()));
        }
    }
    out
}

fn c_lang(text: &str) -> Vec<Hit> {
    let drbg = t()["openssl_drbg"].as_object().unwrap();
    let mut out = vec![];
    for (n, line, code) in code_lines(text, "C") {
        for (re, api, cls, e) in &p().c_rules {
            for m in re.find_iter(code.as_str()).filter_map(Result::ok) {
                let mut said = e.clone();
                if api == "srand" && literal_after(&code, m.end()) {
                    said.insert("seed".into(), json!("literal"));
                }
                if api == "getrandom" && code.contains("GRND_NONBLOCK") {
                    said.insert("nonblocking".into(), json!(true));
                    said.insert("why".into(), json!("may_return_before_the_pool_is_initialised"));
                    out.push(hit(n, &line, &code, m.start(), api, "check", said));
                    continue;
                }
                out.push(hit(n, &line, &code, m.start(), api, cls, said));
            }
        }
        for c in rx("_C_OPENSSL").captures_iter(code.as_str()).filter_map(Result::ok) {
            let api = format!("{}{}", g(&c, 1).unwrap(), g(&c, 2).unwrap_or(""));
            out.push(hit(n, &line, &code, c.get(0).unwrap().start(), &api, "csprng", Map::new()));
        }
        for m in rx("_C_EVP_RAND").find_iter(code.as_str()).filter_map(Result::ok) {
            // `_C_SECOND_STRING.match(line, match.end() - 1)`: the code's column on the line.
            let at = bi(&line, ci(&code, m.end() - 1));
            let named = p().c_second_string.captures(&line[at..]).ok().flatten();
            match named {
                Some(c) if drbg.contains_key(g(&c, 1).unwrap()) => {
                    out.push(hit(n, &line, &code, m.start(), "EVP_RAND_fetch", "csprng", extra(&[("drbg_family", drbg[g(&c, 1).unwrap()].clone())])));
                }
                None => out.push(hit(n, &line, &code, m.start(), "EVP_RAND_fetch", "check", extra(&[("why", json!("algorithm_chosen_at_run_time"))]))),
                _ => {}
            }
        }
    }
    out
}

fn dotnet(text: &str) -> Vec<Hit> {
    let mut out = vec![];
    for (n, line, code) in code_lines(text, "NET") {
        for m in rx("_NET_NEW_RANDOM").find_iter(code.as_str()).filter_map(Result::ok) {
            let e = if literal_after(&code, m.end()) { extra(&[("seed", json!("literal"))]) } else { Map::new() };
            out.push(hit(n, &line, &code, m.start(), "System.Random", "weak", e));
        }
        for (re, api, cls) in &p().net_rules {
            for m in re.find_iter(code.as_str()).filter_map(Result::ok) {
                out.push(hit(n, &line, &code, m.start(), api, cls, Map::new()));
            }
        }
    }
    out
}

pub(crate) fn php(text: &str) -> Vec<Hit> {
    let mut out = vec![];
    for (n, line, code) in code_lines(text, "PHP") {
        for c in rx("_PHP_CALL").captures_iter(code.as_str()).filter_map(Result::ok) {
            let start = c.get(0).unwrap().start();
            let sc = ci(&code, start);
            let before = chars_slice(&code, sc.saturating_sub(40), sc);
            if rx("_PHP_DECLARATION").is_match(before).unwrap_or(false) {
                continue;
            }
            let name = g(&c, 1).unwrap();
            let cls = if name.starts_with("random_") { "csprng" } else { "weak" };
            let e = if (name == "srand" || name == "mt_srand") && literal_after(&code, c.get(0).unwrap().end()) {
                extra(&[("seed", json!("literal"))])
            } else {
                Map::new()
            };
            out.push(hit(n, &line, &code, start, name, cls, e));
        }
    }
    out
}

fn read(root: &Path, rel: &str) -> String {
    // open(..., encoding="utf-8", errors="replace").read(): universal newlines.
    match std::fs::read(root.join(rel)) {
        Ok(raw) => crate::text::decode_text_replace(&raw).replace("\r\n", "\n").replace('\r', "\n"),
        Err(_) => String::new(),
    }
}

fn name_parts(s: &str) -> Vec<String> {
    rx("_NAME_PARTS").find_iter(s).filter_map(Result::ok).map(|m| m.as_str().to_string()).collect()
}

fn seen_word(name: &str) -> bool {
    let low = name.to_lowercase();
    if strs("seen_inside").iter().any(|w| low.contains(w)) {
        return true;
    }
    let words = strs("seen_words");
    name.split('_').flat_map(name_parts).any(|part| words.contains(&part.to_lowercase().as_str()))
}

struct Call {
    row: Map<String, Value>,
    column: usize,
    code: String,
}

fn ecosystem_of(rel: &str) -> Option<String> {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let sfx = match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => name[i..].to_lowercase(),
        _ => return None,
    };
    t()["suffixes"].as_object().unwrap().iter().find(|(_, v)| v.as_array().unwrap().iter().any(|s| s == sfx.as_str())).map(|(k, _)| k.clone())
}

/// One file of `_rows`: its calls, whether it was looked at, and the calls seen but not classified.
struct FileRows {
    calls: Vec<Call>,
    looked_at: bool,
    not_classified: i64,
    text: Option<(String, String)>,
}

fn file_rows(rel: &String, root: &Path) -> FileRows {
    let none = FileRows { calls: vec![], looked_at: false, not_classified: 0, text: None };
    let hints = strs("seen_hints");
    let Some(eco) = ecosystem_of(rel) else { return none };
    let text = read(root, rel);
    let lowered = text.to_lowercase();
    if !hints.iter().chain(["secrets"].iter()).any(|h| lowered.contains(h)) {
        return none;
    }
    let mut calls = vec![];
    let mut not_classified = 0;
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    let code_of: Vec<(usize, String)> = code_lines(&text, &eco).into_iter().map(|(n, _, c)| (n, c)).collect();
    let code_map: HashMap<usize, &String> = code_of.iter().map(|(n, c)| (*n, c)).collect();
    let mut starts: HashMap<usize, Vec<usize>> = HashMap::new();
    let file_hints: Vec<&str> = t()["file_hints"][&eco].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    if file_hints.iter().any(|h| text.contains(h)) {
        let hits = match eco.as_str() {
            "Py" => python(&text),
            "Go" => go(&text),
            "Java" => java(&text, rel),
            "JS" => js(&text),
            "C" => c_lang(&text),
            "NET" => dotnet(&text),
            _ => php(&text),
        };
        let in_test = crate::claim::claim().in_test_code(rel);
        for (n, line, column, api, cls, e) in hits {
            starts.entry(n).or_default().push(column);
            if !seen.insert((n, api.clone())) {
                continue;
            }
            let mut row = Map::new();
            row.insert("path".into(), json!(rel));
            row.insert("line".into(), json!(n));
            row.insert("ecosystem".into(), json!(eco));
            row.insert("class".into(), json!(cls));
            row.insert("api".into(), json!(api));
            for (k, v) in e {
                row.insert(k, v);
            }
            row.insert("excerpt".into(), json!(line));
            row.insert("in_test_code".into(), json!(in_test));
            calls.push(Call { row, column, code: code_map.get(&n).map(|s| s.to_string()).unwrap_or_default() });
        }
    }
    for (n, code) in &code_of {
        let low = code.to_lowercase();
        if !hints.iter().any(|h| low.contains(h)) {
            continue;
        }
        let mut covered: Vec<usize> = starts.get(n).cloned().unwrap_or_default();
        covered.sort();
        covered.dedup();
        let reach: Vec<i64> = covered.iter().map(|s| find_from(code, "(", *s)).collect();
        for c in rx("_CALLED").captures_iter(code.as_str()).filter_map(Result::ok) {
            if !seen_word(g(&c, 1).unwrap()) {
                continue;
            }
            let start = ci(code, c.get(0).unwrap().start());
            let at = covered.partition_point(|s| *s <= start) as i64 - 1;
            if at >= 0 && (reach[at as usize] < 0 || start as i64 <= reach[at as usize]) {
                continue;
            }
            not_classified += 1;
        }
    }
    let text = if calls.is_empty() { None } else { Some((text, eco)) };
    FileRows { calls, looked_at: true, not_classified, text }
}

/// `_rows`, file by file across threads.
fn rows(files_read: &[String], root: &Path, texts: &mut HashMap<String, (String, String)>, counts: &mut (i64, i64)) -> Vec<Call> {
    let mut calls: Vec<Call> = vec![];
    for (rel, f) in files_read.iter().zip(crate::each::par_map(files_read, |rel| file_rows(rel, root))) {
        counts.0 += i64::from(f.looked_at);
        counts.1 += f.not_classified;
        if let Some(t) = f.text {
            texts.insert(rel.clone(), t);
        }
        calls.extend(f.calls);
    }
    calls.sort_by(|a, b| {
        (a.row["path"].as_str(), a.row["line"].as_i64(), a.row["api"].as_str()).cmp(&(b.row["path"].as_str(), b.row["line"].as_i64(), b.row["api"].as_str()))
    });
    calls
}

// -- functions -------------------------------------------------------------------------------------

/// For each line, [(column, the line of the function open there)].
type Functions = BTreeMap<usize, Vec<(usize, Option<usize>)>>;

fn python_functions(text: &str) -> Functions {
    let mut out = Functions::new();
    let mut stack: Vec<(usize, usize)> = vec![];
    for (i, line) in crate::text::splitlines(text).into_iter().enumerate() {
        let n = i + 1;
        let stripped = crate::text::py_lstrip(&line);
        if stripped.is_empty() || stripped.starts_with('#') {
            out.insert(n, vec![(0, stack.last().map(|s| s.1))]);
            continue;
        }
        let indent = line.chars().count() - stripped.chars().count();
        while stack.last().is_some_and(|s| s.0 >= indent) {
            stack.pop();
        }
        if p().py_def.is_match(stripped).unwrap_or(false) {
            stack.push((indent, n));
        }
        out.insert(n, vec![(0, stack.last().map(|s| s.1))]);
    }
    out
}

fn not_header(s: &str) -> bool {
    rx("_NOT_HEADER").find(s).ok().flatten().is_some_and(|m| m.start() == 0)
}

fn brace_functions(text: &str, eco: &str) -> Functions {
    let mut out = Functions::new();
    let mut stack: Vec<Option<usize>> = vec![];
    let mut previous: Vec<char> = vec![];
    let top = |stack: &Vec<Option<usize>>| stack.last().copied().flatten();
    for (n, _line, code) in code_lines(text, eco) {
        let chars: Vec<char> = code.chars().collect();
        let mut events = vec![(0usize, top(&stack))];
        let (mut separator, mut block): (i64, i64) = (-1, -1);
        let first = chars.len() - crate::text::py_lstrip(&code).chars().count();
        let slice = |a: i64, b: usize| -> String { chars[(a + 1) as usize..b].iter().collect() };
        for (column, &c) in chars.iter().enumerate() {
            if c != '{' && c != '}' && c != ';' {
                continue;
            }
            if c == ';' {
                separator = column as i64;
                continue;
            }
            if c == '{' {
                let (statement, opened) = if column == first {
                    let cut = previous.iter().rposition(|c| *c == ';' || *c == '{' || *c == '}').map(|i| i + 1).unwrap_or(0);
                    let s: String = previous[cut..].iter().collect();
                    let s = py_strip(&s).to_string();
                    (s.clone(), s)
                } else {
                    (py_strip(&slice(separator, column)).to_string(), py_strip(&slice(block, column)).to_string())
                };
                let sc: Vec<char> = statement.chars().collect();
                let last = sc.iter().rposition(|c| *c == '(' || *c == ')');
                let function = (statement.ends_with("=>") || last.is_some_and(|l| sc[l] == ')')) && !not_header(&statement) && !not_header(&opened);
                let v = if function { Some(n) } else { top(&stack) };
                stack.push(v);
                events.push((column + 1, top(&stack)));
            } else {
                stack.pop();
                events.push((column + 1, top(&stack)));
            }
            separator = column as i64;
            block = column as i64;
        }
        out.insert(n, events);
        previous = chars;
    }
    out
}

fn function_at(functions: &Functions, line: usize, column: Option<usize>) -> Option<usize> {
    let events = functions.get(&line)?;
    if events.is_empty() {
        return None;
    }
    let Some(column) = column else { return events[0].1 };
    let mut current = None;
    for (start, f) in events {
        if *start > column {
            break;
        }
        current = *f;
    }
    current
}

fn functions_of<'a>(texts: &HashMap<String, (String, String)>, cache: &'a mut HashMap<String, Functions>, path: &str) -> &'a Functions {
    cache.entry(path.to_string()).or_insert_with(|| {
        let (text, eco) = &texts[path];
        if eco == "Py" { python_functions(text) } else { brace_functions(text, eco) }
    })
}

/// `_nearest`: up to `cap` of `items` (sorted by line) closest to `line`, nearest first.
fn nearest<T: Clone>(items: &[(usize, T)], line: usize, cap: usize) -> Vec<(usize, T)> {
    let mut hi = items.partition_point(|i| i.0 < line);
    let mut lo = hi as i64 - 1;
    let mut out = vec![];
    while out.len() < cap && (lo >= 0 || hi < items.len()) {
        if hi >= items.len() || (lo >= 0 && line as i64 - items[lo as usize].0 as i64 <= items[hi].0 as i64 - line as i64) {
            out.push(items[lo as usize].clone());
            lo -= 1;
        } else {
            out.push(items[hi].clone());
            hi += 1;
        }
    }
    out
}

// -- places ----------------------------------------------------------------------------------------

fn name_word(code: &str, column: usize) -> Option<String> {
    let window = chars_slice(code, column.saturating_sub(200), column);
    let c = rx("_ASSIGNED").captures(window).ok().flatten()?;
    let words = strs("key_words");
    for part in name_parts(g(&c, 1).unwrap()) {
        let low = part.to_lowercase();
        if words.contains(&low.as_str()) {
            return Some(t()["word"].get(&low).and_then(Value::as_str).map(str::to_string).unwrap_or(low));
        }
    }
    None
}

fn anchor_rows(doc: &Value) -> HashMap<String, Vec<(usize, String)>> {
    let sizes = doc["algorithm_key_sizes"].as_object().cloned().unwrap_or_default();
    let classes = strs("anchor_classes");
    let mut by_raw: HashMap<String, &Value> = HashMap::new();
    for f in doc["findings"].as_array().into_iter().flatten() {
        by_raw.insert(crate::tail::as_text(&f["raw_value"]), f);
    }
    let mut family: HashMap<String, String> = HashMap::new();
    for alg in doc["detected_algorithms"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        let key = match sizes.get(alg) {
            Some(s) => format!("{alg}-{}", crate::tail::as_text(s)),
            None => alg.to_string(),
        };
        if let Some(f) = by_raw.get(&key) {
            if f["classification"].as_str().is_some_and(|c| classes.contains(&c)) {
                family.insert(alg.to_string(), f["algorithm_family"].as_str().unwrap_or("").to_string());
            }
        }
    }
    let mut out: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    for row in doc["evidence"]["source_code"].as_array().into_iter().flatten() {
        if row["evidence_kind"] == "call" {
            if let Some(f) = row["algorithm"].as_str().and_then(|a| family.get(a)) {
                out.entry(row["path"].as_str().unwrap_or("").to_string()).or_default().push((row["line"].as_u64().unwrap_or(0) as usize, f.clone()));
            }
        }
    }
    out
}

/// A file's anchors for `places`, worked out once per file: sorted by line (a stable sort, as
/// before), and grouped by line and by the function each anchor's line starts in. Done per call
/// it was a clone, a sort and a `function_at` for every anchor of the file on every call --
/// O(calls x anchors), 7 min 48 s on a 1.2 MB a.py with ~20 000 of each (round 4).
struct FileAnchors {
    every: Vec<(usize, String)>,
    by_line: HashMap<usize, Vec<(usize, String)>>,
    by_function: HashMap<usize, Vec<(usize, String)>>,
}

fn places(calls: &[Call], anchors: &HashMap<String, Vec<(usize, String)>>, texts: &HashMap<String, (String, String)>) -> Vec<Value> {
    let mut out = vec![];
    let mut cache: HashMap<String, Functions> = HashMap::new();
    let mut files: HashMap<String, FileAnchors> = HashMap::new();
    let none: Vec<(usize, String)> = vec![];
    for call in calls {
        let row = &call.row;
        if row["class"] == "csprng" {
            continue;
        }
        let word = name_word(&call.code, call.column);
        let path = row["path"].as_str().unwrap();
        let line = row["line"].as_u64().unwrap() as usize;
        let rows = anchors.get(path).map(Vec::as_slice).unwrap_or(&[]);
        let (mut same_line, mut in_function): (&[(usize, String)], &[(usize, String)]) = (&none, &none);
        let mut every: &[(usize, String)] = &none;
        if !rows.is_empty() {
            let functions = functions_of(texts, &mut cache, path);
            let here = function_at(functions, line, Some(call.column));
            let file = files.entry(path.to_string()).or_insert_with(|| {
                let mut every: Vec<(usize, String)> = rows.to_vec();
                every.sort_by_key(|a| a.0);
                let (mut by_line, mut by_function): (HashMap<usize, Vec<(usize, String)>>, HashMap<usize, Vec<(usize, String)>>) = Default::default();
                for a in &every {
                    by_line.entry(a.0).or_default().push(a.clone());
                    if let Some(f) = function_at(functions, a.0, None) {
                        by_function.entry(f).or_default().push(a.clone());
                    }
                }
                FileAnchors { every, by_line, by_function }
            });
            every = &file.every;
            same_line = file.by_line.get(&line).map(Vec::as_slice).unwrap_or(&none);
            if let Some(h) = here {
                in_function = file.by_function.get(&h).map(Vec::as_slice).unwrap_or(&none);
            }
        }
        let scope = if word.is_some() || !same_line.is_empty() {
            "same_line"
        } else if !in_function.is_empty() {
            "same_function"
        } else if !every.is_empty() {
            "same_file"
        } else {
            continue;
        };
        let near = if !same_line.is_empty() { &same_line } else if !in_function.is_empty() { &in_function } else { &every };
        let chosen = nearest(near, line, 3);
        let mut found: Vec<Value> = vec![];
        if let Some(w) = &word {
            found.push(json!({"kind": "assigned_to_name", "line": line, "word": w}));
        }
        for (l, fam) in &chosen {
            found.push(json!({"kind": "public_key_operation", "line": l, "family": fam}));
        }
        let closest = &found[0];
        let what = if closest["kind"] == "assigned_to_name" {
            format!("its value assigned to a name that says {}", closest["word"].as_str().unwrap())
        } else {
            format!("a {} operation on line {}", closest["family"].as_str().unwrap(), closest["line"])
        };
        let mut m = Map::new();
        for k in ["path", "line", "ecosystem", "class", "api"] {
            m.insert(k.into(), row[k].clone());
        }
        if let Some(w) = row.get("why") {
            m.insert("why".into(), w.clone());
        }
        m.insert("link".into(), json!("co-location"));
        m.insert("link_scope".into(), json!(scope));
        m.insert("anchors".into(), json!(found));
        m.insert("anchors_count".into(), json!(every.len() + usize::from(word.is_some())));
        m.insert(
            "statement".into(),
            json!(format!(
                "a {} generator ({}), {} as {what}: a place to check, not a verdict. Co-location only; the value is not followed from the generator to the key",
                row["class"].as_str().unwrap(),
                row["api"].as_str().unwrap(),
                scope.replace('_', " ")
            )),
        );
        m.insert("excerpt".into(), row["excerpt"].clone());
        m.insert("in_test_code".into(), row["in_test_code"].clone());
        out.push(Value::Object(m));
    }
    out
}

// -- FIPS 203 and FIPS 204 ------------------------------------------------------------------------

fn pqc_operation(name: &str) -> Option<&'static str> {
    let parts: Vec<String> = name.split('_').flat_map(name_parts).map(|p| p.to_lowercase()).collect();
    if parts.iter().any(|p| strs("pqc_no_draw").contains(&p.as_str())) {
        return None;
    }
    let joined = parts.concat();
    if strs("pqc_keygen").iter().any(|w| joined.contains(w)) {
        return Some("keygen");
    }
    if parts.iter().any(|p| strs("pqc_encaps").contains(&p.as_str())) {
        return Some("encapsulate");
    }
    if parts.iter().any(|p| p == "sign") {
        return Some("sign");
    }
    None
}

fn requirements(family: &str, pset: Option<&str>, operations: &std::collections::BTreeSet<&str>) -> Vec<Value> {
    let only = |bits: &[(&str, i64)]| -> Map<String, Value> { bits.iter().filter(|(k, _)| pset.is_none_or(|p| p == *k)).map(|(k, v)| (k.to_string(), json!(v))).collect() };
    let with = |base: &str, level: &str, bits: Option<Map<String, Value>>| -> Value {
        let mut m = t()[base].as_object().unwrap().clone();
        m.insert("level".into(), json!(level));
        if let Some(b) = bits {
            m.insert("min_strength_bits".into(), Value::Object(b));
        }
        Value::Object(m)
    };
    if family == "ML-KEM" {
        return vec![with("FIPS_203", "shall", Some(only(&[("512", 128), ("768", 192), ("1024", 256)])))];
    }
    let mut out = vec![];
    if operations.contains("keygen") {
        let hi = only(&[("65", 192), ("87", 256)]);
        if !hi.is_empty() {
            out.push(with("FIPS_204_XI", "shall", Some(hi)));
        }
        if !only(&[("44", 128)]).is_empty() {
            out.push(with("FIPS_204_XI_44", "shall", Some(extra(&[("44", json!(128))]))));
            out.push(with("FIPS_204_XI_44", "should", Some(extra(&[("44", json!(192))]))));
        }
    }
    if operations.contains("sign") {
        out.push(with("FIPS_204_RND", "should", None));
    }
    out
}

fn pqc_requirements(doc: &Value, calls: &[Call], texts: &HashMap<String, (String, String)>) -> Vec<Value> {
    let mut by_path: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, c) in calls.iter().enumerate() {
        by_path.entry(c.row["path"].as_str().unwrap()).or_default().push(i);
    }
    let mut cache: HashMap<String, Functions> = HashMap::new();
    struct Grouped {
        by_line: HashMap<usize, Vec<(usize, usize)>>,
        by_function: HashMap<usize, Vec<(usize, usize)>>,
        function_of: HashMap<usize, Option<usize>>,
        code_of: HashMap<usize, String>,
        members: HashMap<usize, Vec<usize>>,
    }
    let mut grouped: HashMap<String, Grouped> = HashMap::new();
    let mut methods_cache: HashMap<(String, Option<usize>), HashMap<String, std::collections::BTreeSet<&'static str>>> = HashMap::new();
    // (path, function or line, family, parameter set) -> (row, operations, lines)
    #[derive(Clone, PartialEq, Eq, Hash)]
    enum There {
        F(usize),
        Line(usize),
    }
    let mut keys: Vec<(String, There, String, Option<String>)> = vec![];
    let mut groups: HashMap<(String, There, String, Option<String>), (Value, std::collections::BTreeSet<&'static str>, std::collections::BTreeSet<usize>)> = HashMap::new();
    for row in doc["evidence"]["source_code"].as_array().into_iter().flatten() {
        let alg = row["algorithm"].as_str().unwrap_or("");
        let path = row["path"].as_str().unwrap_or("");
        if (alg != "ML-KEM" && alg != "ML-DSA") || row["evidence_kind"] != "call" || !by_path.contains_key(path) {
            continue;
        }
        // Borrowed, not cloned per row: the clone of the file's whole function map on every
        // ML-KEM / ML-DSA call row was the `pqc` half of the round-4 slow tree.
        functions_of(texts, &mut cache, path);
        let functions = &cache[path];
        if !grouped.contains_key(path) {
            let mut gr = Grouped { by_line: HashMap::new(), by_function: HashMap::new(), function_of: HashMap::new(), code_of: HashMap::new(), members: HashMap::new() };
            for &i in &by_path[path] {
                let line = calls[i].row["line"].as_u64().unwrap() as usize;
                let f = function_at(functions, line, Some(calls[i].column));
                gr.function_of.insert(i, f);
                gr.by_line.entry(line).or_default().push((line, i));
                if let Some(f) = f {
                    gr.by_function.entry(f).or_default().push((line, i));
                }
            }
            let (text, eco) = &texts[path];
            gr.code_of = code_lines(text, eco).into_iter().map(|(n, _, c)| (n, c)).collect();
            for (line, events) in functions {
                let fs: HashSet<usize> = events.iter().filter_map(|e| e.1).collect();
                for f in fs {
                    gr.members.entry(f).or_default().push(*line);
                }
            }
            grouped.insert(path.to_string(), gr);
        }
        let gr = &grouped[path];
        let line = row["line"].as_u64().unwrap_or(0) as usize;
        let there = function_at(functions, line, None);
        let code = gr.code_of.get(&line).cloned().unwrap_or_default();
        let mut operations: std::collections::BTreeSet<&'static str> =
            rx("_PQC_CALLED").captures_iter(code.as_str()).filter_map(Result::ok).filter_map(|c| pqc_operation(g(&c, 1).unwrap())).collect();
        if let Some(h) = rx("_PQC_HANDLE").captures(code.as_str()).ok().flatten().filter(|c| c.get(0).unwrap().start() == 0) {
            let key = (path.to_string(), there);
            let methods = methods_cache.entry(key).or_insert_with(|| {
                let lines: Vec<usize> = match there {
                    Some(f) => gr.members.get(&f).cloned().unwrap_or_default(),
                    None => vec![line],
                };
                let mut out: HashMap<String, std::collections::BTreeSet<&'static str>> = HashMap::new();
                for l in lines {
                    let c = gr.code_of.get(&l).cloned().unwrap_or_default();
                    for m in p().pqc_method.captures_iter(c.as_str()).filter_map(Result::ok) {
                        if let Some(op) = pqc_operation(g(&m, 2).unwrap()) {
                            out.entry(g(&m, 1).unwrap().to_string()).or_default().insert(op);
                        }
                    }
                }
                out
            });
            if let Some(ops) = methods.get(g(&h, 1).unwrap()) {
                operations.extend(ops.iter().copied());
            }
        }
        if operations.is_empty() {
            continue;
        }
        let allowed: &[&str] = if alg == "ML-KEM" { &["512", "768", "1024"] } else { &["44", "65", "87"] };
        let pset = row["parameter_set"].as_str().filter(|p| allowed.contains(p)).map(str::to_string);
        let key = (path.to_string(), match there { Some(f) => There::F(f), None => There::Line(line) }, alg.to_string(), pset);
        if !groups.contains_key(&key) {
            keys.push(key.clone());
            groups.insert(key.clone(), (row.clone(), Default::default(), Default::default()));
        }
        let gref = groups.get_mut(&key).unwrap();
        gref.1.extend(operations);
        gref.2.insert(line);
    }
    let mut out = vec![];
    for key in keys {
        let (path, there, family, pset) = &key;
        let (row, operations, lines) = &groups[&key];
        let gr = &grouped[path];
        let same_line: Vec<(usize, usize)> = lines
            .iter()
            .flat_map(|n| gr.by_line.get(n).cloned().unwrap_or_default())
            .filter(|(_, i)| match there {
                There::F(f) => gr.function_of[i] != Some(*f),
                There::Line(_) => true,
            })
            .collect();
        let in_function: Vec<(usize, usize)> = match there {
            There::F(f) => gr.by_function.get(f).cloned().unwrap_or_default(),
            There::Line(_) => vec![],
        };
        let row_line = row["line"].as_u64().unwrap_or(0) as usize;
        let mut chosen: Vec<(usize, usize)> = same_line.iter().take(3).cloned().collect();
        chosen.extend(nearest(&in_function, row_line, 3));
        chosen.sort();
        let generators: Vec<Value> = chosen
            .iter()
            .map(|(_, i)| {
                let c = &calls[*i].row;
                let l = c["line"].as_u64().unwrap() as usize;
                json!({"line": l, "class": c["class"], "api": c["api"], "link_scope": if lines.contains(&l) { "same_line" } else { "same_function" }})
            })
            .collect();
        let count = same_line.len() + in_function.len();
        let reqs = requirements(family, pset.as_deref(), operations);
        if generators.is_empty() || reqs.is_empty() {
            continue;
        }
        out.push(json!({
            "path": path, "line": row_line, "family": family, "parameter_set": pset,
            "operations": operations.iter().collect::<Vec<_>>(),
            "generators": generators, "generators_count": count, "requirements": reqs,
            "statement": format!("{family} with a generator in the same function: the requirement is named, not checked -- the scan does not establish that the generator is an approved RBG or what its security strength is"),
            "in_test_code": crate::claim::claim().in_test_code(path),
        }));
    }
    out.sort_by(|a, b| (a["path"].as_str(), a["line"].as_u64(), a["family"].as_str()).cmp(&(b["path"].as_str(), b["line"].as_u64(), b["family"].as_str())));
    out
}

/// `randomness.section` on the finished document.
pub fn section(doc: &Value, root: &Path) -> Value {
    let files_read: Vec<String> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    let mut texts: HashMap<String, (String, String)> = HashMap::new();
    let mut counts = (0i64, 0i64);
    let t0 = std::time::Instant::now();
    let calls = rows(&files_read, root, &mut texts, &mut counts);
    let t1 = t0.elapsed().as_secs_f64();
    let places = places(&calls, &anchor_rows(doc), &texts);
    let t2 = t0.elapsed().as_secs_f64();
    let pqc = pqc_requirements(doc, &calls, &texts);
    if std::env::var_os("QRPSCAN_TIMING").is_some() {
        eprintln!("  randomness rows {t1:.3}s places {:.3}s pqc {:.3}s", t2 - t1, t0.elapsed().as_secs_f64() - t2);
    }
    let by = |c: &str| calls.iter().filter(|r| r.row["class"] == c).count();
    let rows: Vec<Value> = calls.iter().map(|c| Value::Object(c.row.clone())).collect();
    json!({
        "meaning": t()["MEANING"], "count": rows.len(), "calls": rows,
        "places_meaning": t()["PLACES_MEANING"], "places": places,
        "pqc_requirements_meaning": t()["PQC_MEANING"], "pqc_requirements": pqc,
        "not_read": t()["NOT_READ"],
        "counts": {
            "meaning": t()["COUNTS_MEANING"],
            "calls_seen": calls.len() as i64 + counts.1,
            "calls_classified": calls.len(),
            "calls_seen_not_classified": counts.1,
            "by_class": {"weak": by("weak"), "csprng": by("csprng"), "check": by("check")},
            "chosen_at_run_time": calls.iter().filter(|c| c.row.get("why").and_then(Value::as_str) == Some("algorithm_chosen_at_run_time")).count(),
            "files_looked_at": counts.0,
        },
    })
}
