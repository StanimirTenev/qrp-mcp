//! `qrp_mcp.keyuse` (W18): calls that work with a key where the key decides the algorithm, and documented calls of a
//! known family. The calls are in rules/key_calls.json, the same bytes as qrp-mcp's data/key_calls.json; what each
//! field means is said there and in keyuse.py.

use crate::detect::{FileCtx, Finding};
use crate::pyre::{self, Regex};
use crate::text::{py_strip, take_chars};
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

pub const TABLE: &str = include_str!("../rules/key_calls.json");
const NOT_SETTLED: &str = "public-key algorithm not settled by the file";
/// What notuse.rs knows such a call, and such a setting, by.
pub const DOCUMENTED: &str = " (a documented call with a key)";
pub const SETTING: &str = " (a documented setting for a private key)";
const LONGEST: usize = 4000;
const WORDS_BEFORE_A_CALL: &[&str] = &[
    "return", "else", "case", "await", "throw", "not", "and", "or", "in", "if", "yield", "do", "go", "defer", "new", "try", "echo", "print", "unless", "while",
    "until", "when", "then", "endif", "assert", "elif", "match", "is", "unsafe", "co_return", "co_await",
];
/// Languages whose statements end with the line: a word on the line above is no type of what follows.
const NEW_LINE_ENDS: &[&str] = &[".go", ".py", ".rb", ".rake", ".swift", ".kt", ".kts", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"];

pub(crate) fn table() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(TABLE).expect("key_calls.json"))
}

fn strs<'a>(v: &'a Value, key: &str) -> Vec<&'a str> {
    v[key].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

fn rx(p: &str) -> Regex {
    thread_local! {
        static CACHE: std::cell::RefCell<HashMap<String, Regex>> = std::cell::RefCell::new(HashMap::new());
    }
    if let Some(hit) = CACHE.with(|c| c.borrow().get(p).cloned()) {
        return hit;
    }
    let re = pyre::compile(p, "").unwrap_or_else(|e| panic!("keyuse pattern {p}: {e}"));
    CACHE.with(|c| c.borrow_mut().insert(p.to_string(), re.clone()));
    re
}

fn hit(p: &str, text: &str) -> bool {
    rx(p).is_match(text).unwrap_or(false)
}

/// A field of an entry that must be found in `text`; true where the entry has none.
fn found_or_absent(entry: &Value, key: &str, text: &str) -> bool {
    entry[key].as_str().is_none_or(|p| hit(p, text))
}

fn forbidden(entry: &Value, key: &str, text: &str) -> bool {
    entry[key].as_str().is_some_and(|p| hit(p, text))
}

fn is_public_key(name: &str) -> bool {
    static S: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| strs(table(), "public_key").into_iter().chain([NOT_SETTLED, "public-key signature, key family not settled by the file"]).collect())
        .contains(name)
}

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `blanked`: the text without its comments, and without what its strings say either. ASCII in, the same length out.
fn blanked(text: &str, marks: &str, triple: bool, characters: bool) -> (String, String) {
    let b = text.as_bytes();
    let n = b.len();
    let (mut code, mut words) = (b.to_vec(), b.to_vec());
    let blank = |into: &mut Vec<u8>, a: usize, z: usize| {
        for k in a..z.min(n) {
            if b[k] != b'\n' {
                into[k] = b' ';
            }
        }
    };
    let (hash, slash) = (marks.contains('#'), marks.contains('/'));
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let mut i = 0;
    while i < n {
        let c = b[i];
        let end = if c == b'#' && hash && at(i + 1) != b'[' || c == b'/' && slash && at(i + 1) == b'/' {
            memchr::memchr(b'\n', &b[i..]).map_or(n, |k| i + k)
        } else if c == b'/' && slash && at(i + 1) == b'*' {
            b.get(i + 2..).and_then(|r| memchr::memmem::find(r, b"*/")).map_or(n, |k| i + k + 4)
        } else if matches!(c, b'"' | b'\'' | b'`') {
            if characters && c == b'\'' && !(at(i + 1) == b'\\' || at(i + 2) == b'\'') {
                i += 1; // a lifetime, or a digit's separator
                continue;
            }
            let long = triple && at(i + 1) == c && at(i + 2) == c;
            let size = if long { 3 } else { 1 };
            let closes = |j: usize| at(j) == c && (!long || at(j + 1) == c && at(j + 2) == c);
            let mut j = i + size;
            while j < n && !closes(j) && (long || c == b'`' || b[j] != b'\n') {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            blank(&mut code, i + size, j);
            i = if j < n && b[j] != b'\n' || long { n.min(j + size) } else { j };
            continue;
        } else {
            i += 1;
            continue;
        };
        blank(&mut code, i, end);
        blank(&mut words, i, end);
        i = end;
    }
    (String::from_utf8(code).unwrap_or_default(), String::from_utf8(words).unwrap_or_default())
}

pub(crate) fn closer(code: &str, opener: usize) -> usize {
    let b = code.as_bytes();
    let mut depth = 0i32;
    for (i, c) in b.iter().enumerate().take(opener + LONGEST).skip(opener) {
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
    line_end(code, opener)
}

fn line_end(code: &str, from: usize) -> usize {
    memchr::memchr(b'\n', &code.as_bytes()[from.min(code.len())..]).map_or(code.len(), |k| from + k)
}

fn arguments(given: &str) -> usize {
    let (mut depth, mut count, mut any) = (0i32, 0, false);
    for c in given.bytes() {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        if c == b',' && depth == 0 {
            count += any as usize;
            any = false;
        } else if !b" \t\r\n".contains(&c) {
            any = true;
        }
    }
    count + any as usize
}

/// Whether the name is being defined or declared here, not called.
pub(crate) fn defines(code: &str, start: usize, closer: usize, ext: &str) -> bool {
    let b = code.as_bytes();
    let mut after = closer + 1;
    while after < b.len() && b" \t\r\n".contains(&b[after]) {
        after += 1;
    }
    if b.get(after) == Some(&b'{') && ![".go", ".swift", ".rs", ".rb", ".rake"].contains(&ext) {
        return true;
    }
    if b.get(start) == Some(&b'.') {
        return false;
    }
    let mut i = start;
    while i > 0 && b" \t*&".contains(&b[i - 1]) {
        i -= 1;
    }
    if i > 0 && b[i - 1] == b'\n' && !NEW_LINE_ENDS.contains(&ext) {
        let mut back = i - 1;
        while back > 0 && b" \t\r\n".contains(&b[back - 1]) {
            back -= 1;
        }
        let from = memchr::memrchr(b'\n', &b[..back]).map_or(0, |k| k + 1);
        if code[from..back].trim_start_matches([' ', '\t']).starts_with('#') {
            return false;
        }
        i = back;
    }
    let end = i;
    while i > 0 && word(b[i - 1]) {
        i -= 1;
    }
    let before = &code[i..end];
    if before.eq_ignore_ascii_case("php") && code[..i].ends_with("<?") {
        return false; // <?php openssl_sign(...): the opening tag
    }
    !before.is_empty() && !before.as_bytes()[0].is_ascii_digit() && !WORDS_BEFORE_A_CALL.contains(&before)
}

/// `a, b: c, utils: { d }`, `a, b as c` -> (bound name, exported name), a later one over an earlier.
fn names(clause: &str) -> Vec<(String, String)> {
    let flat = rx(r"(\w+)\s*:\s*\{").replace_all(clause, "").replace(['{', '}'], "");
    let mut out: Vec<(String, String)> = vec![];
    for part in flat.split(',') {
        let m = rx(r"\s*(?:type\s+)?([\w$]+)(?:\s*:\s*|\s+as\s+)?([\w$]+)?\s*(?:=[^,]*)?$").captures(part).ok().flatten();
        if let Some(m) = m.filter(|m| m.get(0).unwrap().start() == 0) {
            let bound = m.get(2).or(m.get(1)).unwrap().as_str().to_string();
            out.retain(|(b, _)| *b != bound);
            out.push((bound, m[1].to_string()));
        }
    }
    out
}

fn any_of(set: &BTreeSet<String>) -> String {
    set.iter().map(String::as_str).collect::<Vec<_>>().join("|")
}

/// `_bound`: the pattern of a call of the entry's functions, under the names this file binds the module to.
fn bound(entry: &Value, words: &str, ext: &str) -> Option<String> {
    let (module, wanted) = (entry["from"].as_str()?, entry["names"].as_str()?);
    let space = entry["space"].as_str();
    let (mut aliases, mut own): (BTreeSet<String>, BTreeSet<String>) = Default::default();
    let each = |p: &str| -> Vec<Vec<Option<String>>> {
        rx(p).captures_iter(words).filter_map(Result::ok).map(|c| (0..c.len()).map(|n| c.get(n).map(|g| g.as_str().to_string())).collect()).collect()
    };
    if ext == ".go" {
        for m in each(&format!(r#"(?m)^[ \t]*(?:import[ \t]+)?(?:([\w.]+)[ \t]+)?"({module})""#)) {
            let path = m[2].clone().unwrap_or_default();
            let last = path.split('/').rfind(|p| !p.strip_prefix('v').is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))).unwrap_or("").to_string();
            let alias = m[1].clone().unwrap_or(last);
            if alias != "_" && alias != "." {
                aliases.insert(escape(&alias));
            }
        }
    } else if ext == ".rs" {
        aliases.insert(module.to_string());
        for m in each(&format!(r"\buse\s+(?:{module})\s+as\s+(\w+)\s*;")) {
            aliases.insert(m[1].clone().unwrap());
        }
        for m in each(&format!(r"\buse\s+(?:{module})::([^;]*);")) {
            let clause = m[1].clone().unwrap();
            let clause = if clause.contains('{') { clause.as_str() } else { clause.rsplit("::").next().unwrap_or("") };
            for (bound, name) in names(clause) {
                for whole in wanted.split('|') {
                    if whole == name {
                        own.insert(bound.clone());
                    } else if let Some(rest) = whole.strip_prefix(name.as_str()).filter(|r| r.starts_with("::")) {
                        own.insert(format!("{bound}{rest}"));
                    }
                }
            }
        }
        if !hit(&format!(r"\b(?:{module})\b"), words) {
            return None;
        }
        let own: String = own.iter().map(|o| format!("|{o}")).collect();
        return Some(format!(r"(?<![\w.:])(?:(?:{})::(?:{wanted}){own})\s*\(", any_of(&aliases)));
    } else {
        let q = format!(r#"["'](?:{module})["']"#);
        for m in each(&format!(
            r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*{q}\s*\)|\bimport\s+(?:[\w$]+\s*,\s*)?(?:\*\s*as\s+)?([\w$]+)(?:\s*,\s*\{{[^}}]*\}})?\s+from\s+{q}"
        )) {
            aliases.insert(escape(m[1].as_ref().or(m[2].as_ref()).unwrap()));
        }
        for m in each(&format!(
            r"\b(?:const|let|var)\s*(\{{[^=;]*\}})\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*{q}\s*\)|\bimport\s+(?:[\w$]+\s*,\s*)?(\{{[^}}]*\}})\s+from\s+{q}"
        )) {
            for (bound, name) in names(m[1].as_ref().or(m[2].as_ref()).unwrap()) {
                if space == Some(name.as_str()) {
                    own.insert(format!(r"{}\s*\.\s*(?:{wanted})", escape(&bound)));
                } else if !name.is_empty() && wanted.split('|').any(|w| w == name) {
                    own.insert(escape(&bound));
                }
            }
        }
    }
    let mut ways = vec![];
    if !aliases.is_empty() {
        let space = space.map_or(String::new(), |s| format!(r"\s*\.\s*{s}"));
        ways.push(format!(r"(?:{}){space}\s*\.\s*(?:{wanted})", any_of(&aliases)));
        if wanted.starts_with('|') {
            ways.push(format!("(?:{})", any_of(&aliases)));
        }
    }
    ways.extend(own);
    (!ways.is_empty()).then(|| format!(r"(?<![\w$.])(?:{})\s*(?:<[^>()]*>\s*)?\(", ways.join("|")))
}

fn escape(name: &str) -> String {
    name.replace('$', r"\$").replace('.', r"\.")
}

/// `_receivers`: the pattern of a call of the entry's methods on a name that a declaration or an assignment binds.
fn receivers(entry: &Value, code: &str) -> Option<String> {
    let mut found: BTreeSet<String> = BTreeSet::new();
    if let Some(typed) = entry["typed"].as_str() {
        found.extend(rx(typed).captures_iter(code).filter_map(Result::ok).map(|c| c[1].to_string()));
    }
    let b = code.as_bytes();
    for m in rx(entry["assigned"].as_str()?).find_iter(code).filter_map(Result::ok) {
        let from = memchr::memrchr3(b'\n', b';', b'{', &b[..m.start()]).map_or(0, |k| k + 1);
        let head = &code[from..m.start()];
        let given = rx(r"(?:^|[\s(@.])([A-Za-z_$][\w$]*)(?:\s*,\s*[\w$]+)*\s*(?::[^=]*)?:?=(?![=>~])").captures(head).ok().flatten();
        if let Some(g) = given.filter(|g| !head[g.get(0).unwrap().end()..].contains('(')) {
            found.insert(g[1].to_string());
        }
    }
    found.remove("_");
    found.remove("err");
    let found: Vec<String> = found.iter().map(|n| escape(n)).collect();
    (!found.is_empty()).then(|| format!(r"(?<![\w$])(?:{})\s*!?\??\.\s*(?:{})\s*\(", found.join("|"), entry["methods"].as_str().unwrap()))
}

fn family(entry: &Value, given: &str, count: usize, code: &str) -> Option<String> {
    if let Some(f) = entry["family"].as_str() {
        return Some(f.to_string());
    }
    let pairs = |key: &str| entry[key].as_array().into_iter().flatten().map(|x| (x[0].as_str().unwrap(), x[1].as_str().unwrap())).collect::<Vec<_>>();
    if let Some((_, f)) = pairs("beside").into_iter().find(|(p, _)| hit(p, given)) {
        return Some(f.to_string());
    }
    if entry["fewer"][0].as_u64().is_some_and(|n| count < n as usize) {
        return entry["fewer"][1].as_str().map(str::to_string);
    }
    let named: BTreeSet<&str> = pairs("file").into_iter().filter(|(p, _)| hit(p, code)).map(|(_, f)| f).collect();
    if named.len() == 1 { named.first().map(|f| f.to_string()) } else { None }
}

/// The file's text in ASCII, one character for each, `blanked` by its language's rules; None for a file of no language here.
pub(crate) fn blanked_of(ctx: &FileCtx, ext: &str) -> Option<(String, String)> {
    let language = table()["languages"].as_array().unwrap().iter().find(|l| strs(l, "suffixes").contains(&ext))?;
    let text: String = ctx.lines.join("\n").chars().map(|c| if c.is_ascii() { c } else { '?' }).collect();
    if ext != ".py" && crate::literals::knows(ext) {
        return Some(crate::literals::views(&text, ext));
    }
    let characters = ["C", "Rust", "Java", "C#", "Swift"].contains(&language["name"].as_str().unwrap());
    Some(blanked(&text, language["comment"].as_str().unwrap(), [".py", ".swift", ".kt", ".kts"].contains(&ext), characters))
}

/// `calls`: the rows of the documented calls that have none; the rows already made are told where they stand on one.
pub fn calls(rows: &mut [&mut Finding], ctx: &FileCtx, ext: &str) -> Vec<Finding> {
    let mut out: Vec<Finding> = vec![];
    let Some(language) = table()["languages"].as_array().unwrap().iter().find(|l| strs(l, "suffixes").contains(&ext)) else { return out };
    let hints = strs(language, "hints");
    if !ctx.lines.iter().any(|l| hints.iter().any(|h| l.contains(h))) || [".d.ts", ".d.mts", ".d.cts"].iter().any(|e| ctx.rel_path.ends_with(e)) {
        return out;
    }
    let Some((code, words)) = blanked_of(ctx, ext) else { return out };
    let mut starts = vec![0usize];
    for line in ctx.lines {
        starts.push(starts.last().unwrap() + line.chars().count() + 1);
    }
    let mut on_line: HashMap<usize, Vec<usize>> = HashMap::new(); // a row's place; those made here follow the others
    for (n, f) in rows.iter().enumerate() {
        on_line.entry(f.line).or_default().push(n);
    }
    for entry in language["calls"].as_array().unwrap() {
        if !found_or_absent(entry, "needs", &words) || forbidden(entry, "unless", &words) {
            continue;
        }
        let pattern = match entry["call"].as_str() {
            Some(p) => Some(p.to_string()),
            None if entry["from"].is_string() => bound(entry, &words, ext),
            None => receivers(entry, &code),
        };
        let Some(pattern) = pattern else { continue };
        let mut line = 0;
        for m in rx(&pattern).find_iter(&code).filter_map(Result::ok) {
            let opener = m.end() - 1;
            let end = if code.as_bytes()[opener] == b'(' { closer(&code, opener) } else { line_end(&code, m.end()) };
            let given = words.get(m.end()..end).unwrap_or("");
            if defines(&code, m.start(), end, ext) || !found_or_absent(entry, "args", given) || forbidden(entry, "not_args", given) {
                continue;
            }
            while starts[line + 1] <= m.start() {
                line += 1;
            }
            let mut last = line;
            while starts[last + 1] <= end.min(code.len() - 1) {
                last += 1;
            }
            let family = family(entry, given, arguments(code.get(m.end()..end).unwrap_or("")), &code);
            let takes: Vec<&str> = if entry["takes"].is_array() { strs(entry, "takes") } else { family.as_deref().into_iter().collect() };
            let with_args = entry["with_args"].as_bool() == Some(true);
            let (mut held, mut told) = (false, false);
            let made = rows.len();
            for n in (line + 1..last + 2).flat_map(|l| on_line.get(&l).into_iter().flatten().copied()) {
                let f: &mut Finding = if n < made { rows[n] } else { &mut out[n - made] };
                if !is_public_key(&f.algorithm) || !matches!(f.evidence_kind.as_str(), "call" | "registry_name") {
                    continue;
                }
                held = true;
                if takes.contains(&f.algorithm.as_str()) || with_args && f.algorithm != NOT_SETTLED {
                    told = true;
                    if !f.description.contains(DOCUMENTED) {
                        f.description += DOCUMENTED;
                    }
                }
            }
            if told || held && family.is_none() && entry["beside_others"].as_bool() != Some(true) {
                continue;
            }
            let name = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
            let name = name.trim_end_matches(['(', ' ']).trim_start_matches(['.', '\\', ' ']);
            let doubt = if family.is_some() { "" } else { "; the algorithm is the key's, not established" };
            on_line.entry(line + 1).or_default().push(made + out.len());
            out.push(row(ctx, line, family.unwrap_or_else(|| NOT_SETTLED.into()), format!("{name} {}{doubt}{DOCUMENTED}", entry["does"].as_str().unwrap()), "call"));
        }
    }
    out.sort_by_key(|f| f.line);
    out
}

pub(crate) fn row(ctx: &FileCtx, line: usize, algorithm: String, description: String, kind: &str) -> Finding {
    Finding {
        path: ctx.rel_path.to_string(),
        line: line + 1,
        algorithm,
        description,
        excerpt: take_chars(py_strip(&ctx.lines[line]), 200),
        evidence_kind: kind.into(),
        in_test_code: ctx.in_test_code,
        extra: Map::new(),
    }
}

/// `settled`: the findings without the calls `more` gives a family to.
pub fn settled(findings: &mut Vec<Finding>, more: &[Finding]) {
    let known: BTreeSet<(&str, usize)> =
        more.iter().filter(|f| is_public_key(&f.algorithm) && f.algorithm != NOT_SETTLED).map(|f| (f.path.as_str(), f.line)).collect();
    if !known.is_empty() {
        findings.retain(|f| f.algorithm != NOT_SETTLED || !known.contains(&(f.path.as_str(), f.line)) || !f.description.contains(DOCUMENTED));
    }
}

/// `settings`: the rows of a server's settings that name its private key's file.
pub fn settings(rows: &[Finding], ctx: &FileCtx) -> Vec<Finding> {
    static P: OnceLock<String> = OnceLock::new();
    let pattern = P.get_or_init(|| {
        let keys: Vec<&str> = table()["settings"].as_array().unwrap().iter().filter_map(|s| s["key"].as_str()).collect();
        format!(r#"^[ \t]*({})[ \t]*(?:=[ \t]*|[ \t])["']?[^\s"';#=]"#, keys.join("|"))
    });
    let held: BTreeSet<usize> =
        rows.iter().filter(|f| is_public_key(&f.algorithm) && !matches!(f.evidence_kind.as_str(), "comment" | "ban" | "identifier")).map(|f| f.line).collect();
    let mut out = vec![];
    for (n, line) in ctx.lines.iter().enumerate() {
        if !line.contains("ey") || held.contains(&(n + 1)) {
            continue;
        }
        if let Some(m) = rx(pattern).captures(line).ok().flatten() {
            let said = format!("{} names the private key of a TLS server or client; the algorithm is the key's, not established{SETTING}", &m[1]);
            out.push(row(ctx, n, NOT_SETTLED.into(), said, "declaration"));
        }
    }
    out
}
