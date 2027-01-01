//! The --symmetric module (qrp-mcp's symuse.py, function by function): hashes, MACs, ciphers, key
//! derivation, password hashing and random generators, each place proven. Off by default; it adds
//! a section and moves nothing of the core.
//!
//! The rules and every pattern are in rules/symuse.json, the same bytes as qrp-mcp's
//! data/symuse.json (tests in both languages). The text is first made ASCII, one character for
//! one (`ascii`), so a place is the same number in both engines and a byte is a character. The
//! module opens no file: the core hands it the text (`read`) and its generator rows.
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

pub const TABLE: &str = include_str!("../rules/symuse.json");

pub fn table() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| serde_json::from_str(TABLE).expect("symuse.json"))
}

fn st(v: &'static Value) -> &'static str {
    v.as_str().unwrap_or("")
}

// --- Python's re over ASCII text --------------------------------------------------------------------

enum Engine {
    Plain(regex::Regex),
    Fancy(Box<crate::pyre::Regex>),
}

/// The groups of one match, as places.
type Groups = Vec<Option<(usize, usize)>>;

pub struct Rx {
    any: Engine,
    start: OnceLock<Engine>,
    full: OnceLock<Engine>,
    pattern: String,
}

/// `\w`, `\s`, `\d` and `\b` over ASCII: the text is ASCII, and the Unicode classes are large.
fn ascii_classes(pattern: &str) -> String {
    let (mut out, mut chars, mut class) = (String::new(), pattern.chars().peekable(), false);
    while let Some(c) = chars.next() {
        if c == '\\' {
            let n = chars.next().unwrap_or('\\');
            let set = match n {
                'w' | 'W' => "0-9A-Za-z_",
                's' | 'S' => r" \t\n\x0b\x0c\r",
                'd' => "0-9",
                'b' if !class => {
                    out.push_str(r"(?-u:\b)");
                    continue;
                }
                _ => {
                    out.extend(['\\', n]);
                    continue;
                }
            };
            out.push_str(&if class { set.to_string() } else { format!("[{}{set}]", if n.is_uppercase() { "^" } else { "" }) });
            continue;
        }
        class = if class { c != ']' } else { c == '[' };
        out.push(c);
    }
    out
}

fn engine(pattern: &str) -> Engine {
    let p = crate::pyre::translate(pattern, "s");
    match regex::RegexBuilder::new(&ascii_classes(&p)).size_limit(1 << 27).build() {
        Ok(r) => Engine::Plain(r),
        Err(_) => Engine::Fancy(Box::new(crate::pyre::compile(pattern, "s").unwrap_or_else(|e| panic!("{pattern}: {e}")))),
    }
}

impl Engine {
    fn caps(&self, s: &str) -> Option<Groups> {
        match self {
            Engine::Plain(r) => r.captures(s).map(|c| c.iter().map(|m| m.map(|m| (m.start(), m.end()))).collect()),
            Engine::Fancy(r) => r.captures(s).ok().flatten().map(|c| c.iter().map(|m| m.map(|m| (m.start(), m.end()))).collect()),
        }
    }
    fn is(&self, s: &str) -> bool {
        match self {
            Engine::Plain(r) => r.is_match(s),
            Engine::Fancy(r) => r.is_match(s).unwrap_or(false),
        }
    }
    fn all(&self, s: &str) -> Vec<Groups> {
        match self {
            Engine::Plain(r) => r.captures_iter(s).map(|c| c.iter().map(|m| m.map(|m| (m.start(), m.end()))).collect()).collect(),
            Engine::Fancy(r) => r.captures_iter(s).filter_map(Result::ok).map(|c| c.iter().map(|m| m.map(|m| (m.start(), m.end()))).collect()).collect(),
        }
    }
    fn group(&self, name: &str) -> Option<usize> {
        match self {
            Engine::Plain(r) => r.capture_names().position(|n| n == Some(name)),
            Engine::Fancy(r) => r.capture_names().position(|n| n == Some(name)),
        }
    }
}

impl Rx {
    pub fn new(pattern: &str) -> Rx {
        Rx { any: engine(pattern), start: OnceLock::new(), full: OnceLock::new(), pattern: pattern.to_string() }
    }
    fn at_start(&self) -> &Engine {
        self.start.get_or_init(|| engine(&format!(r"\A(?:{})", self.pattern)))
    }
    fn whole(&self) -> &Engine {
        self.full.get_or_init(|| engine(&format!(r"\A(?:{})\Z", self.pattern)))
    }
    /// `re.search`
    fn search(&self, s: &str) -> Option<Groups> {
        self.any.caps(s)
    }
    fn has(&self, s: &str) -> bool {
        self.any.is(s)
    }
    /// `re.match`
    fn begins(&self, s: &str) -> Option<Groups> {
        self.at_start().caps(s)
    }
    /// `re.fullmatch`
    fn fits(&self, s: &str) -> Option<Groups> {
        self.whole().caps(s)
    }
    fn is_whole(&self, s: &str) -> bool {
        self.whole().is(s)
    }
    /// `re.finditer`
    fn all(&self, s: &str) -> Vec<Groups> {
        self.any.all(s)
    }
    fn strip(&self, s: &str, with: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for g in self.all(s) {
            let (a, b) = g[0].unwrap();
            out.push_str(&s[last..a]);
            out.push_str(with);
            last = b;
        }
        out.push_str(&s[last..]);
        out
    }
}

fn g<'a>(s: &'a str, groups: &Groups, n: usize) -> &'a str {
    groups.get(n).copied().flatten().map_or("", |(a, b)| &s[a..b])
}

/// A pattern written in the code, compiled once.
macro_rules! re {
    ($p:expr) => {{
        static X: OnceLock<Rx> = OnceLock::new();
        X.get_or_init(|| Rx::new($p))
    }};
}

/// A pattern of the table, compiled once.
fn rx(pattern: &str) -> &'static Rx {
    static ALL: OnceLock<std::sync::RwLock<HashMap<String, &'static Rx>>> = OnceLock::new();
    let all = ALL.get_or_init(Default::default);
    if let Some(r) = all.read().unwrap().get(pattern) {
        return r;
    }
    let made: &'static Rx = Box::leak(Box::new(Rx::new(pattern)));
    all.write().unwrap().entry(pattern.to_string()).or_insert(made)
}

/// The patterns of `places`, by name.
fn p(name: &'static str) -> &'static Rx {
    static ALL: OnceLock<HashMap<&'static str, Rx>> = OnceLock::new();
    &ALL.get_or_init(|| table()["places"].as_object().unwrap().iter().map(|(k, v)| (k.as_str(), Rx::new(st(v)))).collect())[name]
}

// --- One algorithm from one whole name ----------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Found {
    pub algorithm: String,
    digest: Option<String>,
    mode: Option<String>,
    bits: Option<String>,
    padding: Option<String>,
    named: Option<String>,
}

struct Names {
    strip: Rx,
    tail: Rx,
    hashes: Vec<(Rx, &'static str)>,
    forms: Vec<(Rx, &'static str)>,
    kinds: Vec<(&'static str, Rx)>,
}

fn names() -> &'static Names {
    static N: OnceLock<Names> = OnceLock::new();
    N.get_or_init(|| {
        let t = &table()["names"];
        let pairs = |k: &str| t[k].as_array().unwrap().iter().map(|x| (st(&x[0]), st(&x[1]))).collect::<Vec<_>>();
        let expand = |s: &str| t["macros"].as_object().unwrap().iter().fold(s.to_string(), |s, (k, v)| s.replace(&format!("{{{k}}}"), st(v)));
        Names {
            strip: Rx::new(st(&t["strip"])),
            tail: Rx::new(st(&t["tail"])),
            hashes: pairs("hashes").into_iter().map(|(a, b)| (Rx::new(a), b)).collect(),
            forms: pairs("forms").into_iter().map(|(a, b)| (Rx::new(&expand(a)), b)).collect(),
            kinds: pairs("kinds").into_iter().map(|(a, b)| (a, Rx::new(b))).collect(),
        }
    })
}

fn hash_name(s: &str) -> Option<String> {
    names().hashes.iter().find_map(|(r, name)| r.fits(s).map(|m| name.replace("$1", g(s, &m, 1))))
}

/// The algorithm a whole name says, or None. A public-key name is None: not this section's.
pub fn named(text: &str) -> Option<Found> {
    thread_local!(static KNOWN: std::cell::RefCell<HashMap<String, Option<Found>>> = Default::default());
    if let Some(f) = KNOWN.with(|k| k.borrow().get(text).cloned()) {
        return f;
    }
    let f = read_name(text);
    KNOWN.with(|k| k.borrow_mut().insert(text.to_string(), f.clone()));
    f
}

fn read_name(text: &str) -> Option<Found> {
    let n = names();
    let s = n.strip.strip(&text.to_lowercase(), "");
    let t = n.tail.strip(&s, "");
    for t in [&s, &t] {
        if let Some(algorithm) = hash_name(t) {
            return Some(Found { algorithm, ..Default::default() });
        }
        for (r, algorithm) in &n.forms {
            let Some(m) = r.fits(t) else { continue };
            let get = |k: &str| r.whole().group(k).map(|i| g(t, &m, i)).filter(|x| !x.is_empty()).map(str::to_string);
            return Some(Found {
                algorithm: algorithm.to_string(),
                digest: get("digest").and_then(|d| hash_name(&d)),
                mode: get("mode"),
                bits: get("b1").or_else(|| get("b2")),
                padding: get("pad"),
                named: None,
            });
        }
    }
    None
}

pub fn kind(algorithm: &str) -> &'static str {
    names().kinds.iter().find(|(_, r)| r.is_whole(algorithm)).map_or("cipher", |(k, _)| k)
}

// --- The rules ------------------------------------------------------------------------------------------

struct Rule {
    rx: Rx,
    key: &'static str,
    value: &'static str,
    flags: BTreeMap<&'static str, &'static str>,
}

pub struct Spec {
    lang: &'static str,
    t: &'static Value,
    rules: Vec<Rule>,
    imports: &'static str,
    known: std::sync::RwLock<HashMap<String, Option<Look>>>,
}

#[derive(Clone)]
struct Look {
    by_argument: &'static str,
    found: Found,
    flags: BTreeMap<&'static str, String>,
}

fn specs() -> &'static BTreeMap<&'static str, Spec> {
    static S: OnceLock<BTreeMap<&'static str, Spec>> = OnceLock::new();
    S.get_or_init(|| {
        table()["languages"].as_object().unwrap().iter().map(|(lang, t)| {
            let rules = t["rules"].as_object().unwrap().iter().map(|(key, value)| {
                let mut parts = st(value).split(" | ");
                let value = parts.next().unwrap();
                Rule {
                    rx: Rx::new(&key.replace('.', r"\.").replace("(|", "(?:|").replace("{}", r"(?P<alg>\w+?)")),
                    key,
                    value,
                    flags: parts.map(|f| f.split_once('=').unwrap_or((f, ""))).collect(),
                }
            }).collect();
            (lang.as_str(), Spec { lang, t, rules, imports: st(&t["imports"]), known: Default::default() })
        }).collect()
    })
}

impl Spec {
    /// A pattern of the language, where it has one.
    fn rx(&self, name: &str) -> Option<&'static Rx> {
        self.t.get(name).map(|v| rx(st(v)))
    }
    fn is(&self, name: &str) -> bool {
        self.t.get(name).is_some_and(|v| v == true)
    }

    /// `_look`: what the arguments must name or "", the algorithm, the flags.
    fn look(&self, name: &str) -> Option<Look> {
        if let Some(l) = self.known.read().unwrap().get(name) {
            return l.clone();
        }
        let l = self.look_up(name);
        self.known.write().unwrap().insert(name.to_string(), l.clone());
        l
    }

    fn look_up(&self, name: &str) -> Option<Look> {
        for rule in &self.rules {
            let Some(m) = rule.rx.fits(name) else { continue };
            let mut flags: BTreeMap<&'static str, String> = rule.flags.iter().map(|(k, v)| (*k, v.to_string())).collect();
            if let Some(n) = rule.flags.get("mode").and_then(|v| v.strip_prefix('$')) {
                let mode = g(name, &m, n.parse().unwrap()).to_lowercase();
                flags.insert("mode", table()["modes"].get(&mode).map_or(mode, |v| st(v).to_string()));
            }
            if rule.value.starts_with('@') {
                return Some(Look { by_argument: rule.value, found: Found::default(), flags });
            }
            let alg = rule.rx.whole().group("alg").map_or("", |i| g(name, &m, i));
            let part = if !alg.is_empty() { alg } else if rule.value.contains("$1") { g(name, &m, 1) } else { "" };
            let said = rule.value.replace("{}", part).replace("$1", part);
            let found = match named(&said) {
                Some(f) => f,
                None if said != rule.value => continue,
                None => Found { algorithm: rule.value.to_string(), ..Default::default() },
            };
            return Some(Look { by_argument: "", found, flags });
        }
        None
    }
}

// --- The text ----------------------------------------------------------------------------------------------

/// One ASCII character for each character: places are the same in characters and in bytes.
pub fn ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                '\n'
            }
            '\t' | '\n' | '\x0b' | '\x0c' | ' '..='~' => c,
            _ => '\x01',
        });
    }
    out
}

fn spaces(s: &str) -> String {
    s.bytes().map(|b| if b == b'\n' { '\n' } else { ' ' }).collect()
}

fn blank_out(code: &mut String, a: usize, b: usize) {
    let s = spaces(&code[a..b]);
    code.replace_range(a..b, &s);
}

/// (`code`: comments and the insides of strings blanked; `said`: comments blanked; the strings).
fn lexed(text: &str, spec: &Spec) -> (String, String, Vec<(usize, usize)>) {
    let (mut code, mut said, mut strings, mut last) = (String::with_capacity(text.len()), String::with_capacity(text.len()), vec![], 0);
    let inter = spec.t.get("inter").map(|v| (rx(st(&v[0])), rx(st(&v[1]))));
    for m in spec.rx("blank").unwrap().all(text) {
        let (a, b) = m[0].unwrap();
        let s = &text[a..b];
        code.push_str(&text[last..a]);
        said.push_str(&text[last..a]);
        last = b;
        if s.is_empty() {
            continue;
        }
        if m[1].is_some() {
            let gone = spaces(s);
            code.push_str(&gone);
            said.push_str(&gone);
            continue;
        }
        let n = s.len();
        let mut blank = if n > 1 { format!("{}{}{}", &s[..1], spaces(&s[1..n - 1]), &s[n - 1..]) } else { s.to_string() };
        if let Some((prefix, span)) = inter.filter(|(prefix, _)| n > 1 && prefix.begins(s).is_some()) {
            let _ = prefix;
            for i in span.all(&s[1..n - 1]) {
                let (x, y) = i[0].unwrap();
                blank.replace_range(x + 1..y + 1, &s[x + 1..y + 1]);
            }
        }
        code.push_str(&blank);
        said.push_str(s);
        strings.push((a, b));
    }
    code.push_str(&text[last..]);
    said.push_str(&text[last..]);
    (code, said, strings)
}

/// A pattern of the table's `joined`, of one language or of all.
fn joined_of(lang: &str, name: &str) -> Option<&'static str> {
    table()["joined"][lang].get(name).map(st)
}

/// `_joined`: `said` and the strings, with the literals that stand together (`"sha" "384"`, `"sha" + "384"`) as the one name
/// they are, in the same length. A literal that is only a part of a name (`"sha" + bits`) says no name: its inside is blanked.
fn joined(lang: &str, code: &str, said: &str, strings: &[(usize, usize)]) -> (String, Vec<(usize, usize)>) {
    let Some(op) = joined_of(lang, "op") else { return (said.to_string(), strings.to_vec()) };
    // Possessive: the class holds no quote, so nothing is given back, and a string of a megabyte takes no stack.
    let literal = rx(&st(&table()["joined"]["literal"]).replace("]*)", "]*+)"));
    // (start, end, start of the inside, end of the inside)
    let read = |(a, b): (usize, usize)| literal.fits(&said[a..b]).map(|m| (a, b, a + m[3].unwrap().0, a + m[3].unwrap().1));
    let is_name = |m: &(usize, usize, usize, usize)| named(&said[m.2..m.3]).is_some();
    let (mut out, mut spans, mut last, mut n) = (String::with_capacity(said.len()), vec![], 0, 0);
    while n < strings.len() {
        let (first, mut end) = strings[n];
        n += 1;
        let Some(m) = read((first, end)) else {
            spans.push((first, end));
            continue;
        };
        let mut parts = vec![m];
        while n < strings.len() && together(lang, op, code, end, strings[n].0) {
            let Some(more) = read(strings[n]) else { break };
            parts.push(more);
            end = strings[n].1;
            n += 1;
        }
        let whole: String = parts.iter().map(|m| &said[m.2..m.3]).collect();
        let is_whole = named(&whole).is_some();
        if !is_whole && !parts.iter().any(is_name) {
            spans.extend(parts.iter().map(|m| (m.0, m.1)));
        } else if !is_whole || is_a_part(lang, op, code, first, end) && !is_a_family(&whole, op, code, first) {
            spans.extend(parts.iter().map(|m| (m.0, m.1)));
            let family = starts_hmac(&said[parts[0].2..parts[0].3]) && !behind(op, code, first); // "HmacSHA" + bits: an HMAC
            for (i, m) in parts.iter().enumerate().filter(|(i, m)| family && *i == 0 || is_name(m)) {
                if family && i == 0 {
                    out.push_str(&said[last..m.2 + 4]);
                    out.push_str(&said[m.3..m.1]);
                    out.push_str(&" ".repeat(m.3 - m.2 - 4));
                    last = m.1;
                    continue;
                }
                out.push_str(&said[last..m.2]);
                out.push_str(&"\x01".repeat(m.3 - m.2));
                last = m.3;
            }
        } else if parts.len() > 1 {
            let text = format!("{}{whole}{}", &said[first..parts[0].2], &said[parts[0].3..parts[0].1]);
            let lines = said[first..end].bytes().filter(|b| *b == b'\n').count();
            out.push_str(&said[last..first]);
            out.push_str(&text);
            out.push_str(&"\n".repeat(lines));
            out.push_str(&" ".repeat(end - first - text.len() - lines));
            spans.push((first, first + text.len()));
            last = end;
        } else {
            spans.push((first, end));
        }
    }
    out.push_str(&said[last..]);
    (out, spans)
}

/// Whether two literals are one: `"a" + "b"`, or side by side where the language joins those.
fn together(lang: &str, op: &str, code: &str, end: usize, start: usize) -> bool {
    let between = code[end..start].replace("\\\n", " ");
    if !between.trim_matches(SPACE).is_empty() {
        return rx(&format!(r"\s*{op}\s*")).is_whole(&between);
    }
    match joined_of(lang, "beside") {
        None => false,
        Some("any") => true,
        Some(beside) => !between.contains('\n') || beside == "bracket" && !around(code, end).is_empty(),
    }
}

/// What `\s` and `str.strip` take of an ASCII text (without \x1c-\x1f, which `ascii` leaves out).
const SPACE: [char; 6] = [' ', '\t', '\n', '\x0b', '\x0c', '\r'];

/// `"aes-" + bits + "-gcm"`: AES, whatever follows. Not `"des-"`, which also begins `des-ede3`, and no hash: `"sha-"`.
fn is_a_family(name: &str, op: &str, code: &str, start: usize) -> bool {
    name.ends_with(['-', '_', '/'])
        && named(name).is_some_and(|f| kind(&f.algorithm) == "cipher" && f.algorithm != "DES")
        && !behind(op, code, start)
}

/// Whether something is joined in front of what starts here.
fn behind(op: &str, code: &str, start: usize) -> bool {
    rx(&format!(r"{op}=?\s*\Z")).has(before(code, start, 40))
}

fn starts_hmac(name: &str) -> bool {
    name.get(..4).is_some_and(|x| x.eq_ignore_ascii_case("hmac"))
}

/// Whether the literal is joined to something that is no literal.
fn is_a_part(lang: &str, op: &str, code: &str, mut start: usize, mut end: usize) -> bool {
    while re!(r"(?:\A|[^\w)\]>\s])\s*\(\s*\Z").has(before(code, start, 20)) && re!(r"\s*\)").begins(&code[end..]).is_some() {
        start = code[..start].rfind('(').unwrap();
        end += code[end..].find(')').unwrap() + 1;
    }
    let left = before(code, start, 40);
    let right = &code[end..];
    rx(&format!(r"{op}=?\s*\Z")).has(left)
        || rx(&format!(r"\s*{op}")).begins(right).is_some()
        || !matches!(lang, "PHP" | "Perl") && rx(st(&table()["joined"]["then"])).begins(right).is_some()
        || joined_of(lang, "beside") == Some("any") && (re!(r"\s*[A-Za-z_]\w*").begins(right).is_some() || re!(r"\b[A-Z_][A-Z0-9_]+\s+\Z").has(left))
}

/// The end of the bracket that opens at `at` (its own closing bracket, or the limit).
pub(crate) fn call_end(code: &str, at: usize) -> usize {
    let (b, end, mut depth) = (code.as_bytes(), code.len().min(at + 1500), 0i32);
    for (i, c) in b.iter().enumerate().take(end).skip(at) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    end
}

/// The brackets open at `at`, the innermost first.
fn around(code: &str, at: usize) -> Vec<usize> {
    let (b, mut out, mut depth) = (code.as_bytes(), vec![], 0);
    for i in (at.saturating_sub(2000)..at).rev() {
        match b[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' | b'[' | b'{' => {
                out.push(i);
                if out.len() == 5 {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}

fn before(code: &str, at: usize, n: usize) -> &str {
    &code[at.saturating_sub(n)..at]
}

fn callee(code: &str, bracket: usize) -> String {
    let s = before(code, bracket, 60);
    match re!(r"([A-Za-z_]\w*)[ \t]*(?:<[^()<>]*>)?[ \t]*\Z").search(s) {
        Some(m) if code.as_bytes()[bracket] == b'(' => g(s, &m, 1).to_string(),
        _ => String::new(),
    }
}

/// C: the spans inside braces, `extern "C" {` and `namespace x {` aside.
fn bodies(code: &str) -> Vec<(usize, usize)> {
    let mut code = code.to_string();
    for m in re!(r#"\b(?:extern\s*"[^"]*"|namespace(?:\s+[\w:]+)?)\s*\{"#).all(&code.clone()) {
        let (a, b) = m[0].unwrap();
        code.replace_range(a..b, &" ".repeat(b - a));
    }
    let (mut depth, mut spans, mut start) = (0, vec![], 0);
    for (i, c) in code.bytes().enumerate() {
        if c == b'{' {
            depth += 1;
            if depth == 1 {
                start = i;
            }
        } else if c == b'}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                spans.push((start, i));
            }
        }
    }
    if depth > 0 {
        spans.push((start, code.len()));
    }
    spans
}

// --- Imports ---------------------------------------------------------------------------------------------------

fn last_part(path: &str, by: char) -> &str {
    path.rsplit(by).next().unwrap_or(path)
}

fn imports(style: &str, code: &str, said: &str) -> (HashMap<String, String>, String) {
    let mut out: HashMap<String, String> = HashMap::new();
    let mut spans: Vec<(usize, usize)> = vec![];
    let mut code = code.to_string();
    let star = |out: &mut HashMap<String, String>, package: &str| {
        let e = out.entry("*".into()).or_default();
        e.push_str(package);
        e.push(' ');
    };
    match style {
        "python" => {
            for m in re!(r"(?m)^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import[ \t]*(\([^)]*\)|(?:[^\n\\]|\\\n)*)|import[ \t]+((?:[^\n\\]|\\\n)*))").all(&code) {
                spans.push(m[0].unwrap());
                let from = g(&code, &m, 1);
                let what = if m[2].is_some_and(|(a, b)| b > a) { g(&code, &m, 2) } else { g(&code, &m, 3) };
                for part in re!(r"[()\\\n;]").strip(what, " ").split(',') {
                    let w: Vec<&str> = part.split_ascii_whitespace().collect();
                    if w.is_empty() || from.starts_with('.') {
                        continue;
                    }
                    let local = if w.len() > 2 && w[1] == "as" { w[2] } else { "" };
                    let pick = |other: &str| if local.is_empty() { other.to_string() } else { local.to_string() };
                    if !from.is_empty() && w[0] == "*" {
                        star(&mut out, from);
                    } else if !from.is_empty() {
                        out.insert(pick(w[0]), format!("{from}.{}", w[0]));
                    } else {
                        let head = w[0].split('.').next().unwrap();
                        out.insert(pick(head), if local.is_empty() { head } else { w[0] }.to_string());
                    }
                }
            }
        }
        "go" => {
            for m in re!(r"(?m)^import\s*(?:\(([^)]*)\)|([^\n(]+))").all(said) {
                spans.push(m[0].unwrap());
                let what = if m[1].is_some_and(|(a, b)| b > a) { g(said, &m, 1) } else { g(said, &m, 2) };
                for i in re!(r#"(?:^|\n)\s*(?:([\w.]+)\s+)?"([\w./-]+)""#).all(what) {
                    let (local, path) = (g(what, &i, 1), g(what, &i, 2));
                    let short = re!(r"/v\d+\Z").strip(path, "");
                    let last = last_part(&short, '/');
                    let last = last.strip_suffix("-simd").unwrap_or(last);
                    out.insert(if local.is_empty() { last } else { local }.to_string(), path.to_string());
                }
            }
        }
        "js" => {
            for (a, b) in [("crypto", "crypto"), ("subtle", "crypto.subtle"), ("CryptoJS", "crypto-js")] {
                out.insert(a.into(), b.into());
            }
            for m in re!(r#"\b(?:import|export)\s+([^;'"()=]+?)\s+from\s*['"]([^'"\n]+)['"]|\b(?:const|let|var)\s+([\w$]+|\{[^}]*\})\s*=\s*(?:await\s+)?(?:\w+\()?(?:require|import)\(\s*['"]([^'"\n]+)['"]\s*\)(?!\s*\.)"#).all(said) {
                spans.push(m[0].unwrap());
                let (what, module) = if m[1].is_some() { (g(said, &m, 1), g(said, &m, 2)) } else { (g(said, &m, 3), g(said, &m, 4)) };
                let module = module.strip_prefix("node:").unwrap_or(module);
                if let Some(b) = re!(r"\{([^}]*)\}").search(what) {
                    for part in g(what, &b, 1).split(',') {
                        let part = part.trim();
                        let cuts = re!(r"\s+as\s+|\s*:\s*").all(part);
                        let first = cuts.first().map_or(part, |c| &part[..c[0].unwrap().0]);
                        let last = cuts.last().map_or(part, |c| &part[c[0].unwrap().1..]);
                        if !first.is_empty() {
                            out.insert(last.to_string(), format!("{module}.{first}"));
                        }
                    }
                }
                if let Some(w) = re!(r"(?:\*\s+as\s+)?([\w$]+)").begins(what) {
                    let w = g(what, &w, 1);
                    if w != "type" {
                        out.insert(w.to_string(), module.to_string());
                    }
                }
            }
            for m in re!(r#"\brequire\(\s*['"](?:node:)?(crypto|bcrypt|bcryptjs|argon2)['"]\s*\)(?=\s*\.)"#).all(said) {
                let (a, b) = m[0].unwrap();
                let name = g(said, &m, 1);
                out.entry(name.to_string()).or_insert_with(|| name.to_string());
                code.replace_range(a..b, &format!("{name:<0$}", b - a));
            }
        }
        "java" | "cs" => {
            let r = if style == "java" {
                re!(r"(?m)^[ \t]*import(?:\s+static)?[ \t]+(?:(\w+)[ \t]*=[ \t]*)?([\w.]+?)(\.\*)?[ \t]*(?:as[ \t]+(\w+)[ \t]*)?;?[ \t]*$")
            } else {
                re!(r"(?m)^[ \t]*(?:global\s+)?using[ \t]+(?:(\w+)[ \t]*=[ \t]*)?([\w.]+?)(\.\*)?[ \t]*(?:as[ \t]+(\w+)[ \t]*)?;?[ \t]*$")
            };
            for m in r.all(&code) {
                spans.push(m[0].unwrap());
                let path = g(&code, &m, 2);
                if m[3].is_some() || (style == "cs" && m[1].is_none()) {
                    star(&mut out, path);
                } else {
                    let local = [g(&code, &m, 1), g(&code, &m, 4), last_part(path, '.')].into_iter().find(|x| !x.is_empty()).unwrap_or("");
                    out.insert(local.to_string(), path.to_string());
                }
            }
        }
        "rust" => {
            for m in re!(r"\buse\s+([^;]+);").all(&code) {
                spans.push(m[0].unwrap());
                let mut found = vec![];
                rust_use(g(&code, &m, 1), "", &mut found);
                out.extend(found);
            }
            static CRATES: OnceLock<HashSet<&'static str>> = OnceLock::new();
            let crates = CRATES.get_or_init(|| specs()["Rust"].rules.iter().flat_map(|r| first(r.key)).collect());
            for m in re!(r"([A-Za-z_]\w*)\s*::").all(&code) {
                let name = g(&code, &m, 1);
                if crates.contains(name) && !out.contains_key(name) {
                    out.insert(name.to_string(), name.to_string());
                }
            }
        }
        "php" => {
            for m in re!(r"(?m)^[ \t]*use[ \t]+\\?([\w\\]+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*;").all(&code) {
                spans.push(m[0].unwrap());
                let path = g(&code, &m, 1).replace('\\', ".");
                let local = g(&code, &m, 2);
                out.insert(if local.is_empty() { last_part(&path, '.') } else { local }.to_string(), path.clone());
            }
        }
        "perl" => {
            for m in re!(r"(?m)^[ \t]*use[ \t]+([A-Z]\w*(?:::\w+)*)\b([^;]*);").all(said) {
                spans.push(m[0].unwrap());
                let names = g(said, &m, 2);
                for w in re!(r"[A-Za-z_]\w*").all(names) {
                    let w = g(names, &w, 0);
                    if w != "qw" {
                        out.insert(w.to_string(), format!("{}.{w}", g(said, &m, 1).replace("::", ".")));
                    }
                }
            }
        }
        "swift" => {
            for m in re!(r"(?m)^[ \t]*(?:@\w+[ \t]+)*(?:\w+[ \t]+)?import[ \t]+(?:struct[ \t]+|enum[ \t]+)?(CryptoKit|Crypto)\b[^\n;]*").all(&code) {
                spans.push(m[0].unwrap());
                out.insert(g(&code, &m, 1).to_string(), "CryptoKit".into()); // swift-crypto's `Crypto` is the same API
            }
        }
        _ => {}
    }
    for (a, b) in spans {
        blank_out(&mut code, a, b);
    }
    (out, code)
}

/// The first part of a key: `(md5|sha1).{}` gives both.
fn first(key: &'static str) -> Vec<&'static str> {
    match re!(r"\(+([\w|]+)|(\w+)").begins(key) {
        Some(m) => if m[1].is_some() { g(key, &m, 1) } else { g(key, &m, 2) }.split('|').collect(),
        None => vec![],
    }
}

pub fn rust_use(tree: &str, prefix: &str, out: &mut Vec<(String, String)>) {
    let tree = tree.trim();
    let flat = |s: &str| re!(r"\s").strip(s, "").replace("::", ".");
    if let Some(m) = re!(r"((?:\w+\s*::\s*)*)\{(.*)\}\Z").begins(tree) {
        let base = format!("{prefix}{}", flat(g(tree, &m, 1)));
        let inner = g(tree, &m, 2);
        let (mut depth, mut start) = (0, 0);
        for (i, c) in inner.bytes().chain([b',']).enumerate() {
            match c {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                b',' if depth == 0 => {
                    if !inner[start..i].trim().is_empty() {
                        rust_use(&inner[start..i], &base, out);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        return;
    }
    let Some(m) = re!(r"([\w:\s]+?)(?:\s+as\s+(\w+))?\Z").begins(tree) else { return };
    let path = format!("{prefix}{}", flat(g(tree, &m, 1)));
    let path = path.strip_suffix(".self").unwrap_or(&path);
    let local = g(tree, &m, 2);
    out.push((if local.is_empty() { last_part(path, '.') } else { local }.to_string(), path.to_string()));
}

/// Whether the table names `head` in the package: for `import p.*` and `using p`.
fn in_package(spec: &Spec, package: &str, head: &str) -> bool {
    spec.rules.iter().any(|r| {
        r.key.strip_prefix(package).and_then(|k| k.strip_prefix('.')).is_some_and(|rest| rest.starts_with("{}") || first(rest).iter().any(|f| head.starts_with(f)))
    })
}

fn resolved(spec: &Spec, name: &str, imports: &HashMap<String, String>) -> Vec<String> {
    if spec.imports.is_empty() {
        return vec![name.strip_prefix("::").unwrap_or(name).to_string()];
    }
    let (head, rest) = name.split_once('.').unwrap_or((name, ""));
    let dot = if name.contains('.') { "." } else { "" };
    if let Some(from) = imports.get(head) {
        let mut q = format!("{from}{dot}{rest}");
        if spec.imports == "js" {
            q = re!(r"^crypto\.webcrypto\b").strip(&q, "crypto").replace(".default.", ".");
            q = q.strip_suffix(".default").unwrap_or(&q).to_string();
        }
        return vec![q];
    }
    match spec.imports {
        "perl" => if dot.is_empty() { vec![] } else { vec![name.to_string()] },
        "swift" => if imports.is_empty() { vec![] } else { vec![format!("CryptoKit.{name}")] },
        "js" if matches!(head, "window" | "globalThis" | "self" | "global") => vec![rest.to_string()],
        "js" => vec![],
        "php" => vec![if dot.is_empty() { name.to_lowercase() } else { name.to_string() }],
        style => {
            let mut out: Vec<String> = imports.get("*").map_or("", String::as_str).split_ascii_whitespace().filter(|x| in_package(spec, x, head)).map(|x| format!("{x}.{name}")).collect();
            if (style == "java" || style == "cs") && rest.contains('.') {
                out.push(name.to_string());
            }
            out
        }
    }
}

// --- What the arguments name -------------------------------------------------------------------------------------

/// The names bound to a string that is wholly an algorithm's name, and to nothing else in the file.
fn constants(code: &str, said: &str, strings: &[(usize, usize)]) -> BTreeMap<String, String> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for &(a, b) in strings {
        let s = &said[a..b];
        let Some(m) = p("value").fits(s).filter(|m| named(g(s, m, 1)).is_some()) else { continue };
        let line = before(said, a, 80);
        let Some(to) = p("given").search(line) else { continue };
        if to[3].is_none() && (re!(r"\([^()\n]*\Z").has(line) || (line.trim_end().ends_with('=') && re!(r"[ \t]*,").begins(&said[b..]).is_some())) {
            continue; // f(algo="sha1"): an argument, not a constant
        }
        let name = (1..4).map(|n| g(line, &to, n)).find(|x| !x.is_empty()).unwrap_or("");
        found.entry(name.to_string()).or_default().insert(g(s, &m, 1).to_string());
    }
    found.into_iter().filter(|(name, values)| values.len() == 1 && !bound_elsewhere(name, code, said)).map(|(k, v)| (k, v.into_iter().next().unwrap())).collect()
}

fn bound_elsewhere(name: &str, code: &str, said: &str) -> bool {
    if Rx::new(&format!(r"\b(?:String|string|str|auto|char|CharSequence)\b\??[ \t*&]*\$?{name}\s*[,)]")).has(code)
        || Rx::new(&format!(r"\b(?:def|function|func|fn|fun)\b[^\n{{;]*[(,][ \t]*[$&]*{name}[ \t]*(?::[^,)=\n]*)?(?:[,)]|=)")).has(code)
    {
        return true;
    }
    Rx::new(&format!(r"\b{name}[ \t]*(?:(?::[ \t]*[\w.<>&' ]+)?(?::=|=(?![=>]))|:(?![=:]))[ \t]*")).all(code).iter().any(|m| {
        let rest = &said[m[0].unwrap().1..];
        re!("[\"'`]([^\"'`\\n]*)[\"'`]").begins(rest).is_none_or(|v| named(g(rest, &v, 1)).is_none())
    }) || Rx::new(&format!(r"\b{name}[ \t]*(?:\+|\.)=")).has(code) // alg = "sha"; alg += bits
}

/// The arguments themselves: what stands in the brackets of a nested call is blanked.
fn flat(raw: &str, code: &str) -> String {
    let mut depth = 0;
    raw.bytes().zip(code.bytes()).map(|(r, c)| {
        if c == b')' {
            depth -= 1;
        }
        let out = if depth < 2 || r == b'\n' { r as char } else { ' ' };
        if c == b'(' {
            depth += 1;
        }
        out
    }).collect()
}

/// (keyword or "", start, end) of each argument between two places: inside the brackets, or up to where the statement of a
/// call without brackets ends.
fn arguments(code: &str, start: usize, end: usize) -> Vec<(&str, usize, usize)> {
    let (b, mut out, mut depth, mut a) = (code.as_bytes(), vec![], 0, start);
    for i in start..=end.max(start) {
        let c = if i < end { b[i] } else { 0 };
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth > 0 => depth -= 1,
            _ if i >= end || depth == 0 && matches!(c, b',' | b')' | b']' | b'}' | b';') => {
                let text = &code[a..i];
                if !text.trim_matches(SPACE).is_empty() {
                    match re!(r"\s*:?(\w+)\s*(?:=>|=(?![=~])|(?<!\?):(?!:))\s*").begins(text) {
                        Some(k) => out.push((g(text, &k, 1), a + k[0].unwrap().1, i)),
                        None => out.push(("", a, i)),
                    }
                }
                a = i + 1;
                if c != b',' {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}

/// `_chosen`: which arguments of this call choose the algorithm. "" for none; None where the table does not say.
fn chosen(lang: &str, symbol: &str) -> Option<&'static str> {
    static ALL: OnceLock<HashMap<&'static str, Vec<(Rx, &'static str)>>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        table()["chosen"].as_object().unwrap().iter().filter_map(|(lang, of)| {
            Some((lang.as_str(), of.as_object()?.iter().map(|(k, by)| (Rx::new(&k.replace('.', r"\.").replace("(|", "(?:|")), st(by))).collect()))
        }).collect()
    });
    all[lang].iter().find(|(r, _)| r.is_whole(symbol)).map(|(_, by)| *by)
}

/// (the arguments that choose the algorithm, the others) of the call whose arguments stand between two places.
fn choosing(lang: &str, symbol: &str, code: &str, start: usize, end: usize) -> (Vec<Span>, Vec<Span>) {
    let given = arguments(code, start, end);
    let unsure = joined_of(lang, "spread").and_then(|s| {
        let r = rx(&format!(r"\s*{s}"));
        given.iter().position(|x| r.begins(&code[x.1..x.2]).is_some())
    }).unwrap_or(given.len());
    let mut by: Vec<usize> = vec![];
    for one in chosen(lang, symbol).unwrap_or("").split(',') {
        let (place, word) = one.split_once('|').unwrap_or((one, ""));
        let n = if place == "-1" { given.len().checked_sub(1) } else { place.parse().ok() };
        match n.filter(|n| *n < unsure && given[*n].0.is_empty()) {
            Some(n) => by.push(n),
            None => by.extend(given.iter().position(|x| !word.is_empty() && x.0 == word)),
        }
    }
    let others = given.iter().enumerate().filter(|(n, _)| !by.contains(n) && *n < unsure).map(|(_, x)| (x.1, x.2)).collect();
    (by.into_iter().map(|n| (given[n].1, given[n].2)).collect(), others)
}

/// Whether a rule says only the kind of the algorithm: an argument of the call may still choose it.
fn is_open(found: &Found) -> bool {
    found.digest.is_none() && rx(st(&table()["chosen"]["given"]["open"])).is_whole(&found.algorithm)
}

fn fits(algorithm: &str, wanted: &str) -> bool {
    let k = kind(algorithm);
    wanted.is_empty() || k == wanted || matches!((k, wanted), ("kdf", "password") | ("password", "kdf"))
}

/// (the algorithm the arguments name, the identifiers that may hold it).
fn from_arguments(raw: &str, spec: &Spec, constants: &BTreeMap<String, String>, wanted: &str, op: Option<&str>) -> (Option<Found>, Vec<String>) {
    if p("public_key").has(raw) {
        return (None, vec![]); // a public-key name: the other rules' work
    }
    let mut said: Vec<(usize, Found)> = vec![];
    for m in p("word").all(raw) {
        if let Some(f) = named(g(raw, &m, 1)) {
            said.push((m[0].unwrap().0, Found { named: Some(g(raw, &m, 1).to_string()), ..f }));
        }
    }
    if let Some(r) = spec.rx("arg") {
        for m in r.all(raw) {
            if let Some(f) = named(&format!("{}{}", spec.t.get("arg_prefix").map_or("", st), g(raw, &m, 1))) {
                said.push((m[0].unwrap().0, f));
            }
        }
    }
    said.sort_by_key(|x| x.0);
    // A name that is joined to something else holds a part of a name.
    let bare = re!("[\"'`][^\"'`\\n]*[\"'`]").strip(raw, "\"\"");
    let names: Vec<String> = re!(r"[A-Za-z_]\w*").all(&bare).iter().filter(|m| {
        let (a, b) = m[0].unwrap();
        op.is_none_or(|op| !rx(&format!(r"{op}\s*[$&]*\Z")).has(&bare[..a]) && rx(&format!(r"\s*{op}")).begins(&bare[b..]).is_none())
    }).map(|m| g(&bare, m, 0).to_string()).collect();
    if said.is_empty() {
        said = names.iter().filter_map(|n| constants.get(n)).map(|v| (0, Found { named: Some(v.clone()), ..named(v).unwrap() })).collect();
    }
    if wanted == "hash" {
        for (_, f) in &mut said {
            if let Some(d) = &f.digest {
                f.algorithm = d.clone();
            }
        }
    }
    let fit: Vec<&Found> = said.iter().map(|x| &x.1).filter(|f| fits(&f.algorithm, wanted)).collect();
    let Some(one) = fit.iter().find(|f| wanted.is_empty() && matches!(kind(&f.algorithm), "mac" | "kdf")).or(fit.first()) else { return (None, names) };
    let mut one = (*one).clone();
    if matches!(kind(&one.algorithm), "mac" | "kdf") && one.digest.is_none() {
        one.digest = said.iter().find(|(_, f)| kind(&f.algorithm) == "hash").map(|(_, f)| f.algorithm.clone());
    }
    (Some(one), names)
}

// --- What a name holds -------------------------------------------------------------------------------------------
//
// The length of a key and the digest of a MAC are often in a name: `k := make([]byte, 32)`, `h = hashlib.sha256`.
// The patterns are the table's `held`; its `about` is the rule. symuse.py's `_Held`, function by function.

type Span = (usize, usize);
/// The functions of a file: (start of the head, start of the body, end).
type Function = (usize, usize, usize);

fn held(name: &'static str) -> &'static Rx {
    static ALL: OnceLock<HashMap<&'static str, Rx>> = OnceLock::new();
    &ALL.get_or_init(|| {
        table()["held"].as_object().unwrap().iter().filter(|(k, v)| v.is_string() && *k != "about").map(|(k, v)| (k.as_str(), Rx::new(st(v)))).collect()
    })[name]
}

/// `key`, `calls` or `members` of a language: what the first name that fits says.
fn held_rule(lang: &'static str, what: &'static str, name: &str) -> Option<&'static Value> {
    type Rules = HashMap<(&'static str, &'static str), Vec<(Rx, &'static Value)>>;
    static ALL: OnceLock<Rules> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        let mut out = Rules::new();
        for (lang, spec) in table()["held"]["languages"].as_object().unwrap() {
            for what in ["key", "calls", "members"] {
                let rules = spec.get(what).and_then(Value::as_object).into_iter().flatten();
                out.insert((lang, what), rules.map(|(k, v)| (Rx::new(&k.replace('.', r"\.").replace("(|", "(?:|")), v)).collect());
            }
        }
        out
    });
    all.get(&(lang, what))?.iter().find(|(r, _)| r.is_whole(name)).map(|(_, v)| *v)
}

/// Where `name` stands as a whole word.
fn word_at(code: &str, name: &str, start: usize, end: usize) -> Vec<usize> {
    let (b, mut out, mut from) = (code.as_bytes(), vec![], start);
    let part = |i: Option<usize>| i.and_then(|i| b.get(i)).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'));
    while from < end {
        let Some(i) = memchr::memmem::find(&b[from..end], name.as_bytes()) else { break };
        let at = from + i;
        if !part(at.checked_sub(1)) && !part(Some(at + name.len())) {
            out.push(at);
        }
        from = at + 1;
    }
    out
}

/// The one value of a set.
fn only<T: Ord>(mut set: BTreeSet<Option<T>>) -> Option<T> {
    if set.len() == 1 { set.pop_first().flatten() } else { None }
}

/// The name a call's result is given to.
fn made_as(code: &str, at: usize) -> String {
    let line = &code[code[..at].rfind('\n').map_or(0, |i| i + 1)..at];
    re!(r"([A-Za-z_$][\w$]*)(?:\s*,\s*\w+)?(?:[ \t]*:[ \t]*[\w.<>]+)?\s*:?=\s*(?:await\s+)?(?:new\s+)?\Z").search(line).map_or(String::new(), |m| g(line, &m, 1).to_string())
}

/// A digest that is computed here, not one handed on.
fn computed(h: &Row) -> bool {
    h.how == "call" && computes(&h.symbol)
}

fn computes(symbol: &str) -> bool {
    rx(st(&table()["computes"])).is_whole(symbol)
}

/// The names of one file. `code` and `said` are the lexed text; `hits` the rows found in it.
struct Held<'a> {
    spec: &'a Spec,
    t: &'static Value,
    code: &'a str,
    said: &'a str,
    imports: &'a HashMap<String, String>,
    known: std::cell::OnceCell<Vec<Function>>,
    read: std::cell::RefCell<HashMap<(String, usize, usize, bool), Option<Vec<Span>>>>,
}

impl Held<'_> {
    fn rx(&self, name: &str) -> Option<&'static Rx> {
        self.t.get(name).map(|v| rx(st(v)))
    }

    fn functions(&self) -> &[Function] {
        self.known.get_or_init(|| match self.t.get("scope").map(st) {
            Some("none") => vec![],
            Some("indent") => self.indented(re!(r"(?m)^([ \t]*)(?:async[ \t]+)?def\b[^(\n]*")),
            scope => self.braced(scope == Some("func")),
        })
    }

    fn indented(&self, opens: &Rx) -> Vec<Function> {
        let code = self.code;
        opens.all(code).iter().map(|m| {
            let (start, head) = m[0].unwrap();
            let body = if code[head..].starts_with('(') { call_end(code, head) } else { head };
            let mut end = code.len();
            let mut at = code[body..].find('\n').map_or(0, |i| body + i + 1);
            while 0 < at && at < code.len() {
                let stop = code[at..].find('\n').map(|i| at + i);
                let line = &code[at..stop.unwrap_or(code.len())];
                if !line.trim().is_empty() && line.len() - line.trim_start().len() <= g(code, m, 1).len() {
                    end = at;
                    break;
                }
                at = stop.map_or(0, |s| s + 1);
            }
            (start, body, end)
        }).collect()
    }

    fn braced(&self, keyword: bool) -> Vec<Function> {
        let (code, mut out, mut open) = (self.code, vec![], vec![]);
        for (i, c) in code.bytes().enumerate() {
            if c == b'{' {
                open.push(i);
            } else if let Some(body) = (c == b'}').then(|| open.pop()).flatten() {
                let head = self.head(body);
                let said = &code[head..body];
                if held("function").has(said) || !keyword && said.contains('(') && held("control").begins(said).is_none() {
                    out.push((head, body, i + 1));
                }
            }
        }
        out.sort();
        out
    }

    /// Where the statement that opens this brace begins.
    fn head(&self, body: usize) -> usize {
        let (b, mut depth, mut at) = (self.code.as_bytes(), 0, body);
        while at > body.saturating_sub(600) {
            match b[at - 1] {
                b')' | b']' => depth += 1,
                b'}' if depth > 0 => depth += 1,
                b'(' | b'[' if depth == 0 => break,
                b'(' | b'[' => depth -= 1,
                b'{' if depth > 0 => depth -= 1,
                b';' | b'{' | b'}' if depth == 0 => break,
                _ => {}
            }
            at -= 1;
        }
        at
    }

    /// The functions `at` is in, the innermost first.
    fn around(&self, at: usize) -> impl Iterator<Item = Function> + '_ {
        self.functions().iter().rev().copied().filter(move |f| f.0 <= at && at < f.2)
    }

    /// What is assigned to `name` as it is seen at `at`; None where that is not certain.
    fn values(&self, name: &str, at: usize) -> Option<Vec<Span>> {
        let whole = |name: &str| self.assigned(name, 0, self.code.len(), true).filter(|v| !v.is_empty());
        if let Some(own) = name.strip_prefix("this.").or_else(|| name.strip_prefix("self.")) {
            return whole(own);
        }
        for (head, body, end) in self.around(at) {
            let from = self.code[head..body].find('(').map_or(head, |i| head + i);
            if !word_at(self.code, name, from, body).is_empty() {
                return None; // a parameter
            }
            let got = self.assigned(name, body, end, false);
            if got.as_ref().is_none_or(|v| !v.is_empty()) {
                return got;
            }
        }
        whole(name)
    }

    fn assigned(&self, name: &str, start: usize, end: usize, own: bool) -> Option<Vec<Span>> {
        let asked = (name.to_string(), start, end, own);
        if let Some(got) = self.read.borrow().get(&asked) {
            return got.clone(); // 3,000 calls on one name ask the same
        }
        let got = self.assigned_in(name, start, end, own);
        self.read.borrow_mut().insert(asked, got.clone());
        got
    }

    fn assigned_in(&self, name: &str, start: usize, end: usize, own: bool) -> Option<Vec<Span>> {
        let (code, mut out) = (self.code, vec![]);
        for at in word_at(code, name, start, end) {
            let left = &code[code[..at].rfind('\n').map_or(0, |i| i + 1)..at];
            let bare = left.trim_end();
            if [".", "->", "::"].iter().any(|x| bare.ends_with(x)) && !(own && held("own").has(left)) {
                continue;
            }
            let right = &code[at + name.len()..];
            let declared = self.rx("declared").filter(|r| r.has(left)).and_then(|_| self.rx("declared_as")?.begins(right));
            let m = declared.or_else(|| held("assigned").begins(right)).or_else(|| held("several").begins(right)).map(|m| m[0].unwrap().1);
            if let Some(n) = m.filter(|_| self.spec.lang == "Python") {
                if around(code, at).first().is_some_and(|&x| code.as_bytes()[x] == b'(') && !right[..n].contains(":=") {
                    continue; // f(key=...): an argument
                }
            }
            if held("changed").begins(right).is_some()
                || held("changed_before").has(left) && (m.is_some() || !bare.ends_with(','))
                || held("loop_before").has(left) && held("loop_after").begins(right).is_some()
                || self.rx("pointer").is_some_and(|r| r.has(left))
            {
                return None;
            }
            if let Some(n) = m {
                let a = at + name.len() + n;
                out.push((a, self.expression(a)));
            }
        }
        Some(out)
    }

    /// The end of the expression that starts here.
    fn expression(&self, start: usize) -> usize {
        let (b, end, mut depth) = (self.code.as_bytes(), self.code.len().min(start + 600), 0);
        for i in start..end {
            match b[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth == 0 => return i,
                b')' | b']' | b'}' => depth -= 1,
                b';' | b',' if depth == 0 => return i,
                b'\n' if depth == 0 && !self.code[i..].trim_start().starts_with('.') => return i,
                _ => {}
            }
        }
        end
    }

    fn trim(&self, (a, b): Span) -> Span {
        let text = &self.code[a..b];
        let lead = a + re!(r"\s*(?:await\s+)?").begins(text).map_or(0, |m| m[0].unwrap().1);
        (lead, if text.trim().is_empty() { lead } else { lead.max(a + text.trim_end().len()) })
    }

    fn number(&self, span: Span, at: usize, deep: usize) -> Option<i64> {
        let (a, b) = self.trim(span);
        let text = &self.said[a..b];
        let make = |n: i64, times: bool, by: i64| if times { Some(n * by) } else { n.checked_div(by) };
        if held("number").is_whole(text) {
            let n: Vec<i64> = re!(r"\d+").all(text).iter().map(|m| g(text, m, 0).parse().unwrap()).collect();
            return make(n[0], text.contains('*'), n.get(1).copied().unwrap_or(1));
        }
        let m = re!(r"([A-Za-z_$][\w$]*)(?:[ \t]*(\*|//?)[ \t]*(\d{1,6}))?").fits(text).filter(|_| deep <= 3)?;
        let got = self.values(g(text, &m, 1), at).unwrap_or_default().into_iter().map(|s| self.number(s, s.0, deep + 1)).collect();
        make(only(got)?, g(text, &m, 2) == "*", g(text, &m, 3).parse().unwrap_or(1))
    }

    /// (keyword or "", start, end) of each argument of the call whose bracket opens here.
    fn arguments(&self, bracket: usize, end: usize) -> Vec<(&str, usize, usize)> {
        let (b, mut out, mut depth, mut start) = (self.code.as_bytes(), vec![], 0, bracket + 1);
        for i in bracket + 1..end {
            match b[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth > 0 => depth -= 1,
                c if c == b',' && depth == 0 || i == end - 1 => {
                    let text = &self.code[start..i];
                    if !text.trim().is_empty() {
                        match re!(r"\s*(\w+)\s*(?:=(?!=)|:(?!:))\s*").begins(text) {
                            Some(k) => out.push((g(text, &k, 1), start + k[0].unwrap().1, i)),
                            None => out.push(("", start, i)),
                        }
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        out
    }

    /// `0`, `0|key` (a place, then a keyword) or `1/2` (the second of exactly two).
    fn argument(&self, bracket: usize, end: usize, wanted: &str) -> Option<Span> {
        let (place, word) = wanted.split_once('|').unwrap_or((wanted, ""));
        let (place, count) = place.split_once('/').unwrap_or((place, ""));
        let args = self.arguments(bracket, end);
        if !count.is_empty() && count.parse() != Ok(args.len()) {
            return None;
        }
        if let Some(x) = place.parse().ok().and_then(|n: usize| args.get(n)).filter(|x| x.0.is_empty()) {
            return Some((x.1, x.2));
        }
        args.iter().find(|x| !word.is_empty() && x.0 == word).map(|x| (x.1, x.2))
    }

    /// The length in bits of what the expression gives, where the code says it.
    fn size(&self, span: Span, at: usize, hits: &[Row], deep: usize) -> Option<i64> {
        let (a, b) = self.trim(span);
        let text = &self.said[a..b];
        if deep > 5 || text.is_empty() {
            return None;
        }
        if re!(r"(?:(?:this|self)\.)?[A-Za-z_$][\w$]*").is_whole(text) {
            return only(self.values(text, at).unwrap_or_default().into_iter().map(|s| self.size(s, s.0, hits, deep + 1)).collect());
        }
        for form in self.t.get("forms").and_then(Value::as_array).into_iter().flatten() {
            if let Some(m) = rx(st(&form[0])).fits(text) {
                let (x, y) = m.get(1).copied().flatten().unwrap_or((0, text.len()));
                return self.told(st(&form[1]), (a + x, a + y), at, hits, deep);
            }
        }
        let code = &self.code[a..b];
        let m = re!(r"(?:new\s+)?([\w$]+(?:\s*\??\.\s*[\w$]+)*)\s*\(").begins(code)?;
        let bracket = a + m[0].unwrap().1 - 1;
        if call_end(self.code, bracket) != b {
            return None;
        }
        let name = re!(r"[\s?]").strip(g(code, &m, 1), "");
        for symbol in resolved(self.spec, &name, self.imports) {
            for what in held_rule(self.spec.lang, "calls", &symbol).map_or("", st).split(',') {
                if let Some(n) = what.strip_prefix('=') {
                    return n.parse().ok();
                }
                if what == "written" {
                    let args = flat(&self.said[bracket..b], &self.code[bracket..b]);
                    return self.spec.rx("bits")?.search(&args).and_then(|m| g(&args, &m, 1).parse().ok());
                }
                let (kind, place) = what.split_once(':').unwrap_or((what, ""));
                if let Some(found) = (!place.is_empty()).then(|| self.argument(bracket, b, place)).flatten() {
                    return self.told(kind, found, at, hits, deep);
                }
            }
        }
        None
    }

    fn told(&self, what: &str, span: Span, at: usize, hits: &[Row], deep: usize) -> Option<i64> {
        let text = &self.said[span.0..span.1];
        let length = |unit: usize| (!text.contains('\x01')).then_some((text.len() * unit) as i64);
        match what {
            "bytes" => self.number(span, at, 0).map(|n| n * 8),
            "bits" => self.number(span, at, 0),
            "text" => length(8),
            "hex" => length(4),
            // kg.generateKey(): what kg was made to give
            "made" => only(self.values(text, at).unwrap_or_default().iter().flat_map(|v| hits.iter().filter(|h| h.at == v.0)).map(|h| h.f.bits.clone()).collect())?.parse().ok(),
            _ => match what.strip_prefix('=') {
                Some(n) => n.parse().ok(),
                None => self.size(span, at, hits, deep + 1),
            },
        }
    }

    /// The body of the function that assigns `name`, seen from `at`.
    fn home(&self, name: &str, at: usize) -> Option<Span> {
        self.around(at).find(|f| self.assigned(name, f.1, f.2, false).is_some_and(|v| !v.is_empty())).map(|f| (f.1, f.2))
    }

    /// What is set on the object this row makes: `aes.KeySize = 256`, `c.init(mode, key)`.
    fn members(&self, row: &Row, of: &'static Value, hits: &[Row]) -> BTreeMap<&'static str, String> {
        let (code, mut out, mut places) = (self.code, BTreeMap::<&str, BTreeSet<Option<String>>>::new(), vec![]);
        if let Some(m) = re!(r"\s*\{").begins(&code[row.stop..]) {
            let open = row.stop + m[0].unwrap().1 - 1; // new AesManaged() { KeySize = 256 }
            places.push((open, call_end(code, open), false));
        }
        let name = made_as(code, row.at);
        if !name.is_empty() {
            if self.values(&name, row.at).is_none_or(|v| v.len() != 1) {
                return BTreeMap::new();
            }
            let (a, b) = self.home(&name, row.at).unwrap_or((0, code.len()));
            places.extend(word_at(code, &name, a, b).into_iter().map(|at| (at + name.len(), 0, true)));
        }
        for x in of.as_array().unwrap() {
            let (pattern, what, place) = (st(&x[0]), st(&x[1]), st(&x[2]));
            let mut got = BTreeSet::new();
            for &(start, stop, dotted) in &places {
                let found: Vec<Span> = if dotted {
                    rx(pattern).begins(&code[start..]).map(|m| (start, start + m[0].unwrap().1)).into_iter().collect()
                } else {
                    rx(&pattern.replacen(r"\.", r"\b", 1)).all(&code[start..stop]).iter().map(|m| (start + m[0].unwrap().0, start + m[0].unwrap().1)).collect()
                };
                for (from, to) in found {
                    let span = if place == "=" { Some((to, self.expression(to))) } else { self.argument(to - 1, call_end(code, to - 1), place) };
                    got.insert(span.and_then(|span| match what {
                        "bits" => self.number(span, from, 0).map(|n| n.to_string()),
                        "key" => self.size(span, from, hits, 0).map(|n| n.to_string()),
                        _ => {
                            let (a, b) = self.trim(span);
                            self.rx(what)?.fits(&self.said[a..b]).map(|m| g(&self.said[a..b], &m, 1).to_lowercase())
                        }
                    }));
                }
            }
            if !got.is_empty() {
                out.entry(if what == "key" { "bits" } else { what }).or_default().extend(got);
            }
        }
        out.into_iter().filter_map(|(k, v)| only(v).map(|v| (k, v))).collect()
    }

    /// The length, mode and padding the code says elsewhere than in the call.
    fn describe(&self, hits: &mut [Row], n: usize) {
        let row = &hits[n];
        if kind(&row.f.algorithm) != "cipher" || row.how != "call" || self.t.as_object().is_none_or(Map::is_empty) {
            return;
        }
        let lengths = table()["held"]["sizes"].get(&row.f.algorithm).map_or("", st);
        let mut said = held_rule(self.spec.lang, "members", &row.symbol).map_or_else(BTreeMap::new, |of| self.members(row, of, hits));
        let bracket = self.code[row.at..row.stop].find('(').map(|i| row.at + i);
        if let (Some(at), Some(place)) = (bracket, held_rule(self.spec.lang, "key", &row.symbol)) {
            if let Some(size) = self.argument(at, row.stop, st(place)).and_then(|span| self.size(span, row.at, hits, 0)).filter(|n| *n != 0) {
                said.insert("bits", size.to_string());
            }
        }
        if row.f.mode.is_none() && !said.contains_key("mode") {
            if let Some(mode) = self.through(row) {
                said.insert("mode", mode);
            }
        }
        let mode = row.f.mode.clone().or_else(|| said.get("mode").cloned()).unwrap_or_default();
        if mode == st(&table()["held"]["halved"]) {
            if let Some(b) = said.get_mut("bits") {
                *b = (b.parse::<i64>().unwrap() / 2).to_string(); // XTS: two keys in one
            }
        }
        let f = &mut hits[n].f;
        for (k, v) in said {
            match k {
                "bits" if f.bits.is_none() && mode != "siv" && lengths.split(' ').any(|x| x == v) => f.bits = Some(v),
                "mode" if f.mode.is_none() && named(&format!("aes{v}")).is_some() => f.mode = Some(v),
                "padding" if f.padding.is_none() => f.padding = Some(v),
                _ => {}
            }
        }
    }

    /// The mode of a cipher that is kept in a field: `self.alg = AES(key)`, `Cipher(self.alg, modes.CBC(iv))` in any method.
    /// Only where the class gives the field nothing else, no other place touches it, and every `Cipher` of it has the same mode.
    fn through(&self, row: &Row) -> Option<String> {
        let (code, of) = (self.code, self.t.get("field")?);
        rx(st(&of[0])).fits(&row.symbol)?;
        let line = |at: usize| code[..at].rfind('\n').map_or(0, |i| i + 1);
        let left = &code[line(row.at)..row.at];
        let made = re!(r"(?m)^[ \t]*self\.(\w+)(?:[ \t]*:[ \t]*[\w.]+)?[ \t]*=[ \t]*\Z").search(left)?;
        let name = g(left, &made, 1);
        let classes = self.indented(re!(r"(?m)^([ \t]*)class\b[^(:\n]*"));
        let home = *classes.iter().rfind(|c| c.0 <= row.at && row.at < c.2)?;
        let mut modes = BTreeSet::new();
        for at in word_at(code, name, 0, code.len()) {
            let after = &code[at + name.len()..];
            let here = classes.iter().rfind(|c| c.0 <= at && at < c.2).copied();
            if !code[..at].ends_with('.') {
                let in_class = self.around(at).next().is_none_or(|f| f.0 <= home.0);
                if here == Some(home) && in_class && re!(r"[ \t]*(?::[^=\n]*)?=(?!=)").begins(after).is_some() {
                    return None; // `alg = ...` in the body of the class
                }
                continue;
            }
            let own = re!(r"\bself\.\Z").has(&code[line(at)..at]);
            if here != Some(home) {
                let theirs = here.is_some_and(|c| {
                    word_at(code, name, c.1, c.2).into_iter().any(|x| {
                        code[line(x)..x].trim_start_matches([' ', '\t']) == "self." && re!(r"[ \t]*=(?!=)").begins(&code[x + name.len()..]).is_some()
                    })
                });
                if own && theirs {
                    continue; // another class with a field of that name
                }
                return None;
            }
            if !own {
                return None;
            }
            if line(at) == line(row.at) && at < row.at || re!(r"\.(?:block_size|key_size|name)\b").begins(after).is_some() {
                continue;
            }
            let bracket = *around(code, at).first().filter(|&&x| code.as_bytes()[x] == b'(')?;
            let head = &code[line(bracket)..bracket];
            let called = g(head, &re!(r"[A-Za-z_][\w.]*\Z").search(head)?, 0);
            re!(r"\s*(?:algorithm\s*=\s*)?self\.").fits(&code[bracket + 1..at])?;
            if !resolved(self.spec, called, self.imports).iter().any(|q| rx(st(&of[1])).fits(q).is_some()) {
                return None;
            }
            let m = rx(st(&self.spec.t["after"])).begins(after)?;
            modes.insert(g(after, &m, 1).to_lowercase());
        }
        (modes.len() == 1).then(|| modes.pop_first()).flatten()
    }

    /// Whether what this row makes is handed to these calls and to nothing else.
    fn only_in(&self, row: &Row, calls: &[Span]) -> bool {
        let name = made_as(self.code, row.at);
        let Some((a, b)) = (!name.is_empty()).then(|| self.home(&name, row.at)).flatten() else { return false };
        word_at(self.code, &name, a, b).into_iter().all(|at| {
            at < row.at && !self.code[at..row.at].contains('\n')
                || calls.iter().any(|c| c.0 < at && at < c.1)
                || re!(r"\s*\.\s*BlockSize\b").begins(&self.code[at + name.len()..]).is_some()
        })
    }
    /// The arguments of the methods that only take data, called on the object this row makes: in the chain behind the call
    /// (`createHmac('sha256', k).update('sha1')`), or on the name it is given to and to nothing else.
    fn given(&self, row: &Row) -> Vec<Span> {
        let (code, mut out, mut starts) = (self.code, vec![], vec![row.past]);
        if row.how != "call" || !matches!(kind(&row.f.algorithm), "hash" | "mac" | "cipher") {
            return out;
        }
        let spec = &table()["chosen"]["given"];
        let (takes, objects, method) = (rx(st(&spec[self.spec.lang])), rx(st(&spec["objects"])), p("method"));
        let name = made_as(code, row.at);
        if !name.is_empty() {
            let line = &code[code[..row.at].rfind('\n').map_or(0, |i| i + 1)..row.at];
            let own = word_at(line, &name, 0, line.len()).into_iter().any(|at| held("own").has(&line[..at]));
            let whole = format!("{}{name}", if own { "self." } else { "" });
            let begins = row.at - re!(r"(?:await\s+)?(?:new\s+)?\\?\Z").search(before(code, row.at, 80)).map_or(0, |m| m[0].map_or(0, |(a, b)| b - a));
            for at in word_at(code, &name, row.past, code.len()) {
                let left = before(code, at, 20);
                let right = if own { held("own").has(left) } else { ![".", "->", "::"].iter().any(|x| left.trim_end().ends_with(x)) };
                if right && method.begins(&code[at + name.len()..]).is_some() && self.values(&whole, at).is_some_and(|v| v.len() == 1 && v[0].0 == begins) {
                    starts.push(at + name.len());
                }
            }
        }
        for mut at in starts {
            while let Some(m) = method.begins(&code[at..]) {
                let (called, bracket) = (g(&code[at..], &m, 1), at + m[0].unwrap().1 - 1);
                let end = call_end(code, bracket);
                if takes.is_whole(called) {
                    out.extend(arguments(code, bracket + 1, end - 1).into_iter().map(|x| (x.1, x.2)));
                }
                if !objects.is_whole(called) {
                    break;
                }
                at = end;
            }
        }
        out
    }

    /// The digest handed to a MAC or a key derivation by a name.
    fn digest(&self, row: &Row, hits: &[Row]) -> Option<String> {
        if row.f.digest.is_some() || !matches!(kind(&row.f.algorithm), "mac" | "kdf") || row.how != "call" {
            return None;
        }
        let mut found = BTreeSet::new();
        for span in &row.by {
            let (a, b) = self.trim(*span);
            let text = &self.code[a..b];
            if re!(r"[$&]*(?:(?:this|self)\.)?[A-Za-z_][\w$]*").is_whole(text) {
                found.extend(self.hash(text.trim_start_matches('&'), a, hits).map(Some));
            }
        }
        only(found)
    }

    fn hash(&self, name: &str, at: usize, hits: &[Row]) -> Option<String> {
        only(self.values(name, at).unwrap_or_default().into_iter().map(|span| {
            let (a, b) = self.trim(span);
            let text = self.said[a..b].trim_matches(SPACE);
            let value = match p("value").fits(text) {
                Some(m) => named(g(text, &m, 1)).map(|f| f.digest.unwrap_or(f.algorithm)),
                None => hits.iter().find(|h| {
                    a <= h.at && h.at < b && b == h.stop && matches!(self.code[a..h.at].trim_matches([' ', '&']), "" | "new") && h.waits.is_none() && !computed(h)
                }).map(|h| h.f.algorithm.clone()),
            };
            value.filter(|v| kind(v) == "hash")
        }).collect())
    }
}

// --- One file ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Row {
    at: usize,
    stop: usize,
    /// Where the name and its brackets end: before `stop` for a call without brackets.
    past: usize,
    line: usize,
    symbol: String,
    how: &'static str,
    f: Found,
    role: String,
    role_basis: String,
    /// The file defines the called name itself.
    own: bool,
    /// The arguments that choose the algorithm, and the others.
    by: Vec<Span>,
    others: Vec<Span>,
    /// A row that waits for a constant of another file: the names that may hold it, the kind it
    /// must be, and its general name ("" = no row where none is found).
    waits: Option<(Vec<String>, &'static str, &'static str)>,
}

impl Row {
    /// `row.update(found)`
    fn take(&mut self, f: Found) {
        self.f.algorithm = f.algorithm;
        for (to, from) in [(&mut self.f.digest, f.digest), (&mut self.f.mode, f.mode), (&mut self.f.bits, f.bits), (&mut self.f.padding, f.padding), (&mut self.f.named, f.named)] {
            if from.is_some() {
                *to = from;
            }
        }
    }
}

/// A name that is not called: handed on, never where a type or a table of names may stand.
fn selected(code: &str, start: usize, end: usize, spec: &Spec, id: bool) -> bool {
    let left = before(code, start, 80);
    if !p("selected_after").has(left) || p("selected_before").begins(&code[end..]).is_none() {
        return false;
    }
    let colon = re!(r":\s*&?\Z").has(left);
    let open = around(code, start);
    let Some(&at) = open.first() else { return !colon };
    let b = code.as_bytes();
    match b[at] {
        b'{' => !((id || spec.is("braces")) && !p("key").has(left)),
        b'[' => !(id || re!(r"[\w\])]\s*\Z").has(before(code, at, 20)) || colon),
        _ => {
            let asked = open.iter().find_map(|&x| {
                let c = callee(code, x);
                (!c.is_empty() || b[x] != b'(').then_some(c)
            }).unwrap_or_default();
            !(p("asks").is_whole(&asked) || (re!(r"\b(?:class|def|fn|func|function)\s+\w+\s*\Z").has(before(code, at, 60)) && !re!(r"=\s*\Z").has(left)) || colon)
        }
    }
}

fn own_role(algorithm: &str) -> &'static str {
    let roles = &table()["roles"];
    roles["algorithms"].get(algorithm).or_else(|| roles["kinds"].get(kind(algorithm))).map_or("not established", st)
}

/// From the API, the function it is handed to, or a registered name on the line; never from a
/// variable's name.
fn role(row: &mut Row, given: Option<&String>, code: &str, arguments: &str, line: &str) {
    let roles = &table()["roles"];
    let list = |k: &str| roles[k].as_array().unwrap().iter().map(|x| (st(&x[0]), st(&x[1]))).collect::<Vec<_>>();
    let mut set = |role: &str, basis: String| (row.role, row.role_basis) = (role.to_string(), basis);
    for (pattern, role) in list("arguments") {
        if let Some(m) = rx(pattern).search(arguments) {
            return set(role, re!(r"\s").strip(g(arguments, &m, 0), ""));
        }
    }
    if kind(&row.f.algorithm) == "hash" && given.is_none() {
        for bracket in if code.is_empty() { vec![] } else { around(code, row.at) } {
            let to = callee(code, bracket);
            for (pattern, role) in list("passed_to") {
                if !to.is_empty() && rx(pattern).is_whole(&to) {
                    return set(role, format!("passed to {to}()"));
                }
            }
        }
        for (pattern, role) in list("line") {
            if let Some(m) = rx(&format!("(?i){pattern}")).search(line) {
                return set(role, format!("named {}", g(line, &m, 0)));
            }
        }
        return set("not established", "the code does not say".into());
    }
    let own = given.map_or_else(|| own_role(&row.f.algorithm), String::as_str);
    let basis = if row.how == "configured" { "the setting" } else { "the function called" };
    set(own, basis.into());
}

fn line_of(text: &str, at: usize) -> &str {
    let start = text[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = text[at..].find('\n').map_or(text.len(), |i| at + i);
    &text[start..end]
}

// --- A definition is not a call; a name the file defines is its own ---------------------------------------------------

/// Which `name(` of one file are definitions or declarations of that name, and which names the file defines
/// itself. The grammar of a language is the table's `defines`, `own` and `explains`.
struct Declared<'a> {
    t: &'static Value,
    of: Option<&'static Value>,
    code: &'a str,
    said: &'a str,
    /// After each brace: its end, and the innermost `{` then open.
    braces: OnceLock<Vec<(usize, Option<usize>)>>,
    types: std::cell::RefCell<HashMap<usize, bool>>,
    names: std::cell::RefCell<HashMap<String, bool>>,
}

impl Declared<'_> {
    fn new<'a>(spec: &Spec, code: &'a str, said: &'a str) -> Declared<'a> {
        Declared { t: spec.t, of: spec.t.get("defines"), code, said, braces: OnceLock::new(), types: Default::default(), names: Default::default() }
    }

    fn rx(&self, name: &str) -> Option<&'static Rx> {
        self.of?.get(name).map(|v| rx(st(v)))
    }

    /// The innermost `{` open at `at`.
    fn brace(&self, at: usize) -> Option<usize> {
        let braces = self.braces.get_or_init(|| {
            let (mut out, mut open) = (vec![], vec![]);
            for (i, b) in self.code.bytes().enumerate() {
                match b {
                    b'{' => open.push(i),
                    b'}' => _ = open.pop(),
                    _ => continue,
                }
                out.push((i + 1, open.last().copied()));
            }
            out
        });
        let n = braces.partition_point(|x| x.0 <= at);
        if n > 0 { braces[n - 1].1 } else { None }
    }

    /// Where the statement or the member of a type that `at` is in begins; None inside round or square brackets.
    fn head(&self, at: usize) -> Option<usize> {
        let (b, mut depth, lines) = (self.code.as_bytes(), 0, self.of.is_some_and(|o| o.get("lines").is_some()));
        for i in (at.saturating_sub(599)..at).rev() {
            match b[i] {
                b')' | b']' => depth += 1,
                b'}' if depth > 0 => depth += 1,
                b'{' if depth == 0 => return Some(i + 1),
                b'(' | b'[' if depth == 0 => return None,
                b'(' | b'[' | b'{' => depth -= 1,
                b';' | b'}' if depth == 0 => return Some(i + 1),
                b',' | b'\n' if depth == 0 && lines => return Some(i + 1),
                _ => {}
            }
        }
        Some(at.saturating_sub(599))
    }

    /// Whether this `{` opens a class, a struct or an interface.
    fn is_type(&self, brace: usize) -> bool {
        *self.types.borrow_mut().entry(brace).or_insert_with(|| {
            let text = before(self.code, brace, 600);
            let text = &text[text.rfind([';', '}']).map_or(0, |i| i + 1)..];
            self.rx("type_head").is_some_and(|r| r.has(&p("attributes").strip(text, " ")))
        })
    }

    /// Whether the name at `start`, whose `(` is at `bracket`, is defined or declared here, not called.
    fn defines(&self, start: usize, bracket: usize, suffix: &str) -> bool {
        let (Some(of), code) = (self.of, self.code) else { return false };
        let Some(begins) = self.head(start) else { return false };
        let (mut head, close) = (&code[begins..start], call_end(code, bracket));
        if let Some(m) = self.rx("label").and_then(|r| r.begins(head)) {
            head = &head[m[0].unwrap().1..];
        }
        if self.rx("typed").is_some_and(|r| r.has(head)) {
            return true;
        }
        let ordinary = || !self.rx("not_head").is_some_and(|r| r.has(head));
        if let Some(tail) = self.rx("tail").filter(|_| of.get("tail_in").is_none_or(|v| st(v).split(' ').any(|x| x == suffix))) {
            if ordinary() && tail.begins(&code[close..]).is_some() {
                return true;
            }
        }
        if self.rx("given").is_some_and(|r| r.has(head)) && ordinary() && self.rx("parameters").unwrap().is_whole(&code[bracket..close]) {
            return true;
        }
        if !self.rx("member").is_some_and(|r| r.is_whole(&p("attributes").strip(head, " "))) || self.rx("not_before").is_some_and(|r| r.has(before(code, begins, 80))) {
            return false;
        }
        self.rx("member_tail").is_some_and(|r| r.begins(&code[close..]).is_some()) || self.brace(start).is_some_and(|b| self.is_type(b))
    }

    /// Whether the file itself defines the function or the class `name`, and shows no library that brings it.
    fn own(&self, name: &str) -> bool {
        if let Some(known) = self.names.borrow().get(name) {
            return *known;
        }
        let answer = self.is_own(name);
        self.names.borrow_mut().insert(name.to_string(), answer);
        answer
    }

    fn is_own(&self, name: &str) -> bool {
        let Some(own) = self.t.get("own").and_then(Value::as_array) else { return false };
        if self.t.get("explains").is_some_and(|v| rx(st(v)).has(self.said)) {
            return false;
        }
        if own.iter().any(|x| Rx::new(&st(x).replace("{name}", name)).has(self.said)) {
            return true;
        }
        let Some(body) = self.rx("body") else { return false };
        Rx::new(&format!(r"\b{name}\s*\(")).all(self.code).iter().any(|m| {
            let (a, b) = m[0].unwrap();
            self.brace(a).is_none() && body.begins(&self.code[call_end(self.code, b - 1)..]).is_some()
        })
    }
}

/// Whether the called name is the file's own: no import names it, and the file defines it. A package that is
/// imported whole (`import static p.*`) gives way to it (JLS 6.4.1; C# 7.8; Python binds the last one).
fn defined_here(spec: &Spec, name: &str, from: &HashMap<String, String>, declared: &Declared) -> bool {
    let bare = name.strip_prefix("::").unwrap_or(name);
    if spec.lang == "Ruby" {
        return bare.split('.').next().unwrap_or("").split("::").all(|part| declared.own(part));
    }
    let head = &bare[..bare.bytes().position(|b| !(b == b'_' || b.is_ascii_alphanumeric())).unwrap_or(bare.len())];
    if from.get(head).is_some_and(|q| !(spec.imports == "rust" && q == head)) || spec.imports.is_empty() && name.contains("::") {
        return false;
    }
    declared.own(head)
}

/// The names of the table in a using position.
/// `data` collects the arguments that choose nothing.
fn source(spec: &Spec, suffix: &str, code: &str, said: &str, constants: &BTreeMap<String, String>, mut data: Option<&mut Vec<Span>>) -> Vec<Row> {
    let op = joined_of(spec.lang, "op");
    let (from, mut code) = imports(spec.imports, code, said);
    let narrow = matches!(spec.imports, "python" | "go" | "rust");
    if narrow && from.is_empty() {
        return vec![];
    }
    let c = spec.is("bodies");
    let mut inside: Vec<(usize, usize)> = vec![];
    if c {
        for m in re!(r"(?m)^[ \t]*#(?:\\\n|[^\n])*").all(&code.clone()) {
            let (a, b) = m[0].unwrap();
            blank_out(&mut code, a, b);
        }
        inside = bodies(&code);
    }
    let code = code.as_str();
    let (rust, ruby, php) = (spec.lang == "Rust", spec.lang == "Ruby", spec.lang == "PHP");
    let (perl, swift) = (spec.lang == "Perl", spec.lang == "Swift");
    let declared = Declared::new(spec, code, said);
    let mut alias: HashMap<&str, &str> = HashMap::new();
    if rust {
        for m in re!(r"\btype\s+(\w+)(?:<[^=]*>)?\s*=\s*([^;]+);").all(code) {
            alias.insert(g(code, &m, 1), g(code, &m, 2));
        }
    }
    static WORDS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let words = WORDS.get_or_init(|| st(&table()["places"]["words"]).split_ascii_whitespace().collect());
    let only = spec.rx("only");
    let star = from.contains_key("*");
    let mut hits: Vec<Row> = vec![];
    for m in spec.rx("name").unwrap().any.places(code) {
        let (start, end) = m;
        let written = &code[start..end];
        if only.is_some_and(|o| o.begins(written).is_none()) {
            continue;
        }
        if narrow && !star {
            let head = &written[..written.bytes().position(|b| !(b == b'_' || b.is_ascii_alphanumeric())).unwrap_or(written.len())];
            if !from.contains_key(head) && !alias.contains_key(head) {
                continue;
            }
        }
        if re!(r"(?:[\w.$]|->|::)\Z").has(before(code, start, 2)) {
            continue;
        }
        let mut generic = String::new();
        let name = if rust {
            let head = &written[..written.bytes().position(|b| !(b == b'_' || b.is_ascii_alphanumeric())).unwrap_or(written.len())];
            let tail = &written[head.len()..];
            let whole = format!("{}{tail}", alias.get(head).copied().unwrap_or(head).trim());
            let more: String = re!(r"[A-Za-z_]\w*").all(tail).iter().map(|w| alias.get(g(tail, w, 0)).copied().unwrap_or("")).collect();
            let all = format!("{whole}{more}");
            if let Some(x) = re!(r"<\s*(?:[\w:]*::)?(\w+)\s*[<>,]").search(&all) {
                generic = g(&all, &x, 1).to_string();
            }
            re!(r"\s").strip(&re!(r"(?:::\s*)?<.*?>+").strip(&whole, ""), "").replace("::", ".")
        } else if swift {
            if let Some(x) = re!(r"<\s*(?:\w+\s*\.\s*)*(\w+)\s*>").search(written) {
                generic = g(written, &x, 1).to_string();
            }
            re!(r"\s|<[^<>]*>").strip(written, "")
        } else if perl {
            if re!(r"\s*=>").begins(&code[end..]).is_some() || re!(r"\bsub\s+\Z").has(before(code, start, 20))
                || before(code, start, 1) == "{" && code[end..].starts_with('}')
            {
                continue; // a key of a hash, or a definition
            }
            re!(r"\s").strip(written, "").replace("::", ".").replace("->", ".")
        } else if php {
            written.strip_prefix('\\').unwrap_or(written).replace("::", ".").replace('\\', ".")
        } else if ruby {
            re!(r"[\s&]").strip(written, "")
        } else {
            re!(r"[\s?]").strip(written, "")
        };
        let Some((symbol, Look { by_argument, found, flags })) = resolved(spec, &name, &from).into_iter().find_map(|s| spec.look(&s).map(|l| (s, l))) else { continue };
        let call = p("called").begins(&code[end..]).map(|m| m[0].unwrap().1);
        let mut called = call.is_some();
        if c && !inside.iter().any(|(a, b)| *a < start && start < *b) {
            continue;
        }
        let mut after = call.map_or(end, |n| call_end(code, end + n - 1));
        if let Some(n) = call.filter(|_| rust && generic.is_empty()) {
            let s = &code[end..end + n];
            if let Some(x) = re!(r"<\s*(?:[\w:]*::)?(\w+)").search(s) {
                generic = g(s, &x, 1).to_string();
            }
        }
        if spec.is("line_args") {
            if !name.contains('.') && !perl {
                continue;
            }
            // Perl: `Digest::SHA` alone is a package's name; a call has brackets, an arrow or `new`.
            if perl && written.contains("::") && !written.contains("->") && call.is_none() && !p("new").has(before(code, start, 80)) {
                continue;
            }
            called = true;
            if call.is_none() {
                after = code[end..].find('\n').map_or(code.len(), |i| end + i);
            }
        }
        let left = before(code, start, 80);
        let same_line = left.rsplit('\n').next().unwrap_or("");
        if p("not_after").has(same_line) || p("not_before").begins(&code[after..]).is_some() {
            continue;
        }
        let empty = call.is_some_and(|n| re!(r"\(\s*\)").begins(&code[end + n - 1..]).is_some());
        if (!called || c && empty) && (p("equal_before").has(left) || p("equal_after").begins(&code[after..]).is_some()) {
            continue;
        }
        let new = p("new").has(left);
        let has = |k: &str| flags.contains_key(k);
        if has("new") && !(called && (new || st(spec.t.get("bare_new").unwrap_or(&Value::Null)).split_ascii_whitespace().any(|s| s == suffix))) {
            continue;
        }
        if called && !new && !ruby && (!perl && !swift && p("declared").search(same_line).is_some_and(|d| !words.contains(g(same_line, &d, 1)))
            || call.is_some_and(|n| declared.defines(start, end + n - 1, suffix)))
        {
            continue;
        }
        if !called {
            let select = spec.t.get("select").map(st);
            if !by_argument.is_empty() || has("call") || (!(has("id") || has("value")) && select != Some(".*")) {
                continue;
            }
            if rust && !spec.rx("select").unwrap().is_whole(&symbol) {
                continue;
            }
            if !selected(code, start, end, spec, has("id")) {
                continue;
            }
        }
        let raw = &said[end..after];
        let flat = if spec.is("line_args") { raw.to_string() } else { flat(raw, &code[end..after]) };
        let mut row = Row { at: start, stop: after, past: if call.is_some() { after } else { end }, symbol, how: if called { "call" } else { "selected" }, ..Default::default() };
        if called {
            let (a, b) = call.map_or((end, after), |n| (end + n, after - 1));
            (row.by, row.others) = choosing(spec.lang, &row.symbol, code, a, b);
        }
        let choice = format!("({})", row.by.iter().map(|(a, b)| &flat[a - end..b - end]).collect::<Vec<_>>().join(","));
        if let Some(data) = data.as_mut() {
            if chosen(spec.lang, &row.symbol).is_some() {
                data.extend(&row.others);
            } else if called && by_argument.is_empty() && !is_open(&found) {
                let (a, b) = call.map_or((end, after), |n| (end + n, after - 1)); // hashlib.sha256(b"md5")
                data.extend(arguments(code, a, b).into_iter().map(|x| (x.1, x.2)));
            }
        }
        if by_argument == "@generic" {
            match named(&generic).filter(|f| kind(&f.algorithm) == "cipher") {
                Some(f) => row.take(f),
                None => row.f.algorithm = "block cipher".into(),
            }
        } else if has("empty") && (call.is_none() || flat.trim_matches(['(', ')', ' ', '\t', '\n']).is_empty()) {
            row.f.algorithm = flags["empty"].clone(); // what the library takes where nothing is said
        } else if !by_argument.is_empty() {
            let wanted = &by_argument[1..];
            match from_arguments(&choice, spec, constants, wanted, op) {
                (Some(f), _) => row.take(f),
                (None, names) => {
                    if p("public_key").has(&choice) {
                        continue;
                    }
                    let general = table()["names"]["general"].get(wanted).map_or("", st);
                    row.f.algorithm = if general.is_empty() { "hash" } else { general }.into();
                    row.waits = Some((names, wanted, general));
                }
            }
        } else {
            row.take(found);
        }
        let k = kind(&row.f.algorithm);
        if matches!(k, "mac" | "kdf") && row.f.digest.is_none() {
            let got = from_arguments(&choice, spec, constants, "hash", op).0;
            let d = if generic.is_empty() { None } else { named(&generic) };
            row.f.digest = [d, got].into_iter().flatten().find(|f| kind(&f.algorithm) == "hash").map(|f| f.algorithm);
        }
        if k == "cipher" {
            if let Some(mode) = flags.get("mode").filter(|m| !m.is_empty()) {
                row.f.mode = Some(mode.clone());
            }
            if let Some(r) = spec.rx("mode").filter(|_| called && row.f.mode.is_none()) {
                let mode = match r.search(&flat) {
                    Some(m) => (1..m.len()).map(|n| g(&flat, &m, n)).find(|x| !x.is_empty()).unwrap_or("").to_lowercase(),
                    None => spec.rx("after").and_then(|r| r.begins(&code[after..])).map_or(String::new(), |m| g(&code[after..], &m, 1).to_lowercase()),
                };
                if !mode.is_empty() && named(&format!("aes{mode}")).is_some() {
                    row.f.mode = Some(mode);
                }
            }
        }
        if let Some(r) = spec.rx("bits").filter(|_| called && row.f.bits.is_none() && (k == "cipher" || row.f.algorithm == "SHA-2")) {
            row.f.bits = r.search(&flat).map(|m| g(&flat, &m, 1).to_string());
        }
        role(&mut row, flags.get("role"), code, &flat, line_of(said, start));
        row.own = called && defined_here(spec, &name, &from, &declared);
        hits.push(row);
    }
    let held = Held { spec, t: &table()["held"]["languages"][spec.lang], code, said, imports: &from, known: Default::default(), read: Default::default() };
    if let Some(data) = data {
        data.extend(hits.iter().flat_map(|h| held.given(h)));
    }
    for n in 0..hits.len() {
        held.describe(&mut hits, n);
    }
    let gone = ciphers(&mut hits, code, &held);
    let mut out = absorb(hits.iter().enumerate().filter(|(n, _)| !gone.contains(n)).map(|(_, h)| h.clone()).collect());
    for h in &mut out {
        if let Some(digest) = held.digest(h, &hits) {
            h.f.digest = Some(digest);
        }
    }
    out
}

impl Engine {
    /// The places of every match, without the groups.
    fn places(&self, s: &str) -> Vec<(usize, usize)> {
        match self {
            Engine::Plain(r) => r.find_iter(s).map(|m| (m.start(), m.end())).collect(),
            Engine::Fancy(r) => r.find_iter(s).filter_map(Result::ok).map(|m| (m.start(), m.end())).collect(),
        }
    }
}

/// `NewGCM(block)` is the cipher `block` was made of: the one constructed inside it, or the one its
/// argument was assigned from, above in the file. Neither: "block cipher". The key length goes from
/// the cipher to the mode, and the mode to the cipher, only where `block` is that one value. Gives
/// the rows that are said by another.
fn ciphers(hits: &mut [Row], code: &str, held: &Held) -> HashSet<usize> {
    let mut gone = HashSet::new();
    let mut given: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for n in 0..hits.len() {
        if hits[n].f.algorithm != "block cipher" {
            continue;
        }
        let (at, stop) = (hits[n].at, hits[n].stop);
        if let Some(i) = hits.iter().rposition(|x| at < x.at && x.at < stop && kind(&x.f.algorithm) == "cipher") {
            if hits[i].f.mode.is_none() {
                hits[i].f.mode = hits[n].f.mode.clone();
            }
            gone.insert(n);
            continue;
        }
        let args = &code[at..stop];
        let names: Vec<&str> = re!(r"[A-Za-z_]\w*").all(args).iter().skip(1).map(|m| g(args, m, 0)).collect();
        for x in (0..n).rev() {
            let line = &code[code[..hits[x].at].rfind('\n').map_or(0, |i| i + 1)..hits[x].at];
            let Some(to) = re!(r"([A-Za-z_]\w*)(?:\s*,\s*\w+)?\s*:?=\s*(?:new\s+)?\Z").search(line) else { continue };
            if names.contains(&g(line, &to, 1)) && kind(&hits[x].f.algorithm) == "cipher" && hits[x].f.algorithm != "block cipher" {
                hits[n].f.algorithm = hits[x].f.algorithm.clone();
                if held.values(g(line, &to, 1), hits[n].at).is_some_and(|v| v.len() == 1 && v[0].0 == hits[x].at) {
                    if hits[x].f.bits.is_some() {
                        hits[n].f.bits = hits[x].f.bits.clone();
                    }
                    given.entry(x).or_default().push(n);
                }
                break;
            }
        }
    }
    for (x, calls) in given {
        let mode = only(calls.iter().map(|&n| hits[n].f.mode.clone()).collect());
        if hits[x].f.mode.is_none() && mode.is_some() && held.only_in(&hits[x], &calls.iter().map(|&n| (hits[n].at, hits[n].stop)).collect::<Vec<_>>()) {
            hits[x].f.mode = mode;
        }
    }
    gone
}

/// For each hit inside the call of a MAC or a key derivation, the last such in `hits`. In the order
/// of the text, so that a file of 8,000 calls is not 8,000 times 8,000 questions.
fn holders(hits: &[Row]) -> std::collections::HashMap<usize, usize> {
    let mut out = std::collections::HashMap::new();
    let mut keyed: Vec<(usize, usize)> =
        hits.iter().enumerate().filter(|(_, p)| matches!(kind(&p.f.algorithm), "mac" | "kdf")).map(|(n, p)| (p.at, n)).collect();
    if keyed.is_empty() {
        return out;
    }
    keyed.sort_unstable();
    let mut order: Vec<(usize, usize)> = hits.iter().enumerate().map(|(n, h)| (h.at, n)).collect();
    order.sort_unstable();
    let (mut open, mut k) = (std::collections::BinaryHeap::new(), 0);
    for (at, n) in order {
        while k < keyed.len() && keyed[k].0 < at {
            open.push(keyed[k].1);
            k += 1;
        }
        while open.peek().is_some_and(|&p: &usize| hits[p].stop <= at) {
            open.pop();
        }
        if let Some(&p) = open.peek() {
            out.insert(n, p);
        }
    }
    out
}

/// The digest handed to a MAC or a key derivation is its parameter, not a row; a hash that is
/// itself computed there (`hmac.New(sha256.New, sha256.Sum256(k))`) stays one.
fn absorb(mut hits: Vec<Row>) -> Vec<Row> {
    let holders = holders(&hits);
    let mut gone = HashSet::new();
    for n in 0..hits.len() {
        let h = &hits[n];
        if kind(&h.f.algorithm) != "hash" || h.waits.is_some() || computed(h) {
            continue;
        }
        if let Some(&i) = holders.get(&n).filter(|i| !hits[**i].others.iter().any(|(a, b)| *a <= h.at && h.at < *b)) {
            if hits[i].f.digest.is_none() {
                hits[i].f.digest = Some(hits[n].f.algorithm.clone());
            }
            gone.insert(n);
        }
    }
    hits.into_iter().enumerate().filter(|(n, _)| !gone.contains(n)).map(|(_, h)| h).collect()
}

// --- Configuration, SQL, registered SSH names ----------------------------------------------------------------------------

/// A key that asks for an algorithm, and a value that is wholly one (or a list of them).
fn config(text: &str) -> Vec<Row> {
    let (mut rows, mut at) = (vec![], 0);
    let setting = rx(st(&table()["config"]["setting"]));
    for line in text.split('\n') {
        if let Some(m) = if line.len() <= 400 { setting.search(line) } else { None } {
            let values: Vec<&str> = g(line, &m, 2).split([',', ':']).filter(|v| !v.trim().is_empty()).map(|v| v.trim_matches([' ', '+', '^', '-'])).collect();
            let found: Vec<Option<Found>> = values.iter().map(|v| named(v)).collect();
            if found.iter().all(Option::is_some) {
                for (v, f) in values.iter().zip(found.into_iter().flatten()) {
                    let mut row = Row { at, symbol: format!("setting {}", g(line, &m, 1)), how: "configured", ..Default::default() };
                    row.take(Found { named: Some(v.to_string()), ..f });
                    rows.push(row);
                }
            }
        }
        at += line.len() + 1;
    }
    rows
}

fn sql_possible(text: &str) -> bool {
    let (low, spec) = (text.to_ascii_lowercase(), &table()["sql"]);
    st(&spec["hint"]).split_ascii_whitespace().any(|w| low.contains(w)) && rx(st(&spec["call"])).has(text)
}

/// The functions of PostgreSQL, pgcrypto and MySQL, in a .sql file or in a string that is SQL.
fn sql(said: &str, strings: Option<&[(usize, usize)]>) -> Vec<Row> {
    let (spec, mut rows) = (&table()["sql"], vec![]);
    if !sql_possible(said) {
        return rows;
    }
    for &(a, b) in strings.unwrap_or(&[(0, said.len())]) {
        let part = &said[a..b];
        if strings.is_some() && !rx(st(&spec["statement"])).has(part) {
            continue;
        }
        for m in rx(st(&spec["call"])).all(part) {
            let word = (2..5).map(|n| g(part, &m, n)).find(|w| !w.is_empty()).unwrap_or(if g(part, &m, 5).eq_ignore_ascii_case("bf") { "bcrypt" } else { "MD5" });
            let whole = g(part, &m, 1);
            let function = whole[..whole.bytes().position(|b| !(b == b'_' || b.is_ascii_alphanumeric())).unwrap_or(whole.len())].to_lowercase();
            let Some(mut f) = named(word) else { continue };
            if function == "hmac" {
                f = Found { algorithm: "HMAC".into(), digest: Some(f.algorithm), ..Default::default() };
            }
            let mut row = Row { at: a + m[1].unwrap().0, how: "call", symbol: format!("SQL {function}"), ..Default::default() };
            row.take(f);
            rows.push(row);
        }
    }
    rows
}

/// The registered SSH names of ciphers and MACs, quoted whole, where a value stands.
fn ssh_names(said: &str, code: &str) -> Vec<Row> {
    let spec = &table()["ssh"];
    let r = |k: &str| rx(st(&spec[k]));
    let mut rows = vec![];
    for m in r("name").all(said) {
        let (a, b) = m[0].unwrap();
        let (left, right) = (before(code, a, 80), &code[b..code.len().min(b + 20)]);
        if r("after").has(left) && r("before").begins(right).is_some() && !r("not_after").has(left) && r("not_before").begins(right).is_none() {
            let name = g(said, &m, 1);
            let mut row = Row { at: a, how: "configured", symbol: "registered SSH name".into(), ..Default::default() };
            row.take(Found { named: Some(name.to_string()), ..named(name).unwrap() });
            rows.push(row);
        }
    }
    rows
}

// --- The section ---------------------------------------------------------------------------------------------------------------

fn suffix(path: &str) -> String {
    crate::claim::suffix(last_part(path, '/')).to_lowercase()
}

fn language(path: &str) -> Option<&'static str> {
    static S: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    let t = table();
    let by_suffix = S.get_or_init(|| {
        let each = |v: &'static Value, lang: &'static str| st(v).split_ascii_whitespace().map(move |s| (s, lang));
        let mut out: HashMap<_, _> = t["languages"].as_object().unwrap().iter().flat_map(|(l, spec)| each(&spec["suffixes"], l)).collect();
        out.extend(each(&t["sql"]["suffixes"], "SQL"));
        out.extend(each(&t["config"]["suffixes"], "config"));
        out
    });
    let name = last_part(path, '/');
    by_suffix.get(suffix(path).as_str()).copied().or_else(|| (name.starts_with(".env") || st(&t["config"]["names"]).split_ascii_whitespace().any(|n| n == name)).then_some("config"))
}

/// The rows of one file, with their line, and the constants it gives.
fn file(path: &str, lang: &'static str, raw: &str) -> (Vec<Row>, BTreeMap<String, String>) {
    let text = ascii(raw);
    let t = table();
    let mut given = BTreeMap::new();
    let (mut rows, said);
    if lang == "config" {
        rows = if rx(st(&t["config"]["not"])).has(path) { vec![] } else { config(&text) };
        said = text.clone();
    } else if lang == "SQL" {
        let mut s = text.clone();
        for m in rx(st(&t["sql"]["blank"])).all(&text) {
            let (a, b) = m[0].unwrap();
            blank_out(&mut s, a, b);
        }
        rows = sql(&s, None);
        said = s;
    } else {
        let spec = &specs()[lang];
        if spec.rx("skip").is_some_and(|r| r.has(path)) {
            return (vec![], given); // declarations only
        }
        let hinted = spec.rx("hint").unwrap().has(&text);
        if !hinted && !sql_possible(&text) && !p("value").all(&text).iter().any(|m| named(g(&text, m, 1)).is_some()) {
            return (vec![], given); // no word of the table: nothing to read
        }
        let read = crate::literals::plain(text.clone(), &suffix(path).to_lowercase());
        let whole = if lang == "JS" { crate::declared::whole_templates(read, true) } else { read };
        let (code, s, strings) = lexed(&whole, spec);
        let (pieced, pieces) = joined(lang, &code, &s, &strings);
        given = constants(&code, &pieced, &pieces);
        rows = if hinted { source(spec, &suffix(path), &code, &pieced, &given, None) } else { vec![] };
        rows.extend(sql(&s, Some(&strings)));
        rows.extend(ssh_names(&s, &code));
        said = s;
    }
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by_key(|&i| rows[i].at);
    let (mut line, mut last) = (1, 0);
    for i in order {
        let row = &mut rows[i];
        line += text[last..row.at].bytes().filter(|b| *b == b'\n').count();
        last = row.at;
        row.line = line;
        if row.role.is_empty() {
            role(row, None, "", "", line_of(&said, row.at));
        }
    }
    (rows, given)
}

/// `data_strings`: the strings of a program that are the key, the message, the salt or the data of a call of the table's
/// `chosen`: by themselves, in a list, or in a call that only turns a text into bytes.
pub fn data_strings(path: &str, raw: &str) -> Vec<(usize, usize)> {
    let Some(spec) = language(path).and_then(|lang| specs().get(lang)) else { return vec![] };
    let text = ascii(raw);
    if spec.rx("skip").is_some_and(|r| r.has(path)) || !spec.rx("hint").unwrap().has(&text) {
        return vec![];
    }
    let text = crate::literals::plain(text, &suffix(path).to_lowercase());
    let (code, said, strings) = lexed(&if spec.lang == "JS" { crate::declared::whole_templates(text, true) } else { text }, spec);
    let mut data = vec![];
    source(spec, &suffix(path), &code, &said, &BTreeMap::new(), Some(&mut data));
    let wraps = rx(st(&table()["chosen"]["wraps"]));
    let says = rx(st(&table()["chosen"]["says"]));
    let text = ascii(raw);
    let member = |a: usize, s: usize| says.has(&text[a.max(s.saturating_sub(40))..s]);
    let turned = |at: usize| {
        let name = callee(&code, at);
        name.is_empty() || wraps.is_whole(&name)
    };
    data.into_iter().flat_map(|(a, b)| {
        strings.iter().filter(|(s, e)| a <= *s && *e <= b && !member(a, *s)).filter(|(s, _)| around(&code, *s).into_iter().all(|at| at < a || code.as_bytes()[at] != b'(' || turned(at))).copied().collect::<Vec<_>>()
    }).collect()
}

/// One place of one algorithm. What two names on the line say differently (`aes128-ctr, aes256-ctr`)
/// is said of neither; the second part has them all.
fn one(mut rows: Vec<Row>) -> (Row, BTreeSet<String>) {
    let names = rows.iter().map(|r| crate::standards::name(&r.f.algorithm, r.f.digest.as_deref(), r.f.bits.as_deref(), r.f.mode.as_deref())).collect();
    let mut several = false;
    let fields: [(fn(&mut Found) -> &mut Option<String>, bool); 4] = [(|f| &mut f.digest, true), (|f| &mut f.bits, true), (|f| &mut f.mode, true), (|f| &mut f.padding, false)];
    for (field, counts) in fields {
        let mut said: BTreeSet<String> = rows.iter_mut().filter_map(|r| field(&mut r.f).clone()).collect();
        several |= counts && said.len() > 1;
        *field(&mut rows[0].f) = if said.len() == 1 { said.pop_first() } else { None };
    }
    rows[0].own = rows.iter().all(|r| r.own);
    (rows.swap_remove(0), if several { names } else { BTreeSet::new() })
}

/// The `symmetric` section: one row per proven place (path, line, algorithm). `read` gives the text
/// of a path (the core's reader); `generators` are the core's own rows of named random generators.
pub fn section(files_read: &[String], read: impl Fn(&str) -> Option<String> + Sync, generators: &[Value]) -> Value {
    let t = table();
    let mut waiting: Vec<(&str, Row)> = vec![];
    let mut everywhere: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut not_read: BTreeMap<&str, u64> = BTreeMap::new();
    let done = crate::text::par_map(files_read, |path| match language(path) {
        None => Err(t["no_table"].get(suffix(path)).map(st)),
        Some(lang) => Ok(read(path).map(|raw| file(path, lang, &raw))),
    });
    for (path, got) in files_read.iter().zip(done) {
        match got {
            Err(Some(other)) => *not_read.entry(other).or_default() += 1,
            Ok(Some((rows, given))) => {
                for (k, v) in given {
                    everywhere.entry(k).or_default().insert(v);
                }
                waiting.extend(rows.into_iter().map(|r| (path.as_str(), r)));
            }
            _ => {}
        }
    }
    for x in generators {
        let drbg = x.get("drbg_family").and_then(Value::as_str).is_some_and(|d| !d.is_empty());
        if x["class"] == "csprng" && !drbg {
            waiting.push((x["path"].as_str().unwrap_or(""), Row {
                line: x["line"].as_u64().unwrap_or(0) as usize,
                f: Found { algorithm: "CSPRNG".into(), ..Default::default() },
                symbol: x["api"].as_str().unwrap_or("").to_string(),
                how: "call",
                role: "random numbers".into(),
                role_basis: "the function called".into(),
                ..Default::default()
            }));
        }
    }
    let mut unresolved: Vec<(&str, usize, String)> = vec![];
    let mut seen: BTreeMap<(&str, usize, String), Vec<Row>> = BTreeMap::new();
    for (path, mut row) in waiting {
        if let Some((names, wanted, general)) = row.waits.take() {
            // A constant of another file, where its name stands for one algorithm in the whole tree.
            let value = names.iter().filter(|n| n.len() > 3 && n.to_uppercase() == **n).find_map(|n| everywhere.get(n).filter(|v| v.len() == 1).and_then(|v| v.first()));
            match value.and_then(|v| named(v).map(|f| (v, f))).filter(|(_, f)| fits(&f.algorithm, wanted)) {
                Some((v, f)) => {
                    if kind(&f.algorithm) != "hash" {
                        row.role = own_role(&f.algorithm).into();
                        row.role_basis = "the function called".into();
                    }
                    row.take(Found { named: Some(v.clone()), ..f });
                }
                None => {
                    unresolved.push((path, row.line, row.symbol.clone()));
                    if general.is_empty() {
                        continue;
                    }
                }
            }
        }
        seen.entry((path, row.line, row.f.algorithm.clone())).or_default().push(row);
    }
    let places: Vec<Value> = seen.into_iter().map(|((path, line, algorithm), rows)| {
        let (r, variants) = one(rows);
        let mut m = Map::new();
        m.insert("path".into(), json!(path));
        m.insert("line".into(), json!(line));
        m.insert("kind".into(), json!(kind(&algorithm)));
        m.insert("algorithm".into(), json!(algorithm));
        for (k, v) in [("digest", r.f.digest), ("bits", r.f.bits), ("mode", r.f.mode), ("padding", r.f.padding), ("named", r.f.named)] {
            if let Some(v) = v {
                m.insert(k.into(), json!(v));
            }
        }
        if !variants.is_empty() {
            m.insert("variants".into(), json!(variants));
        }
        for (k, v) in [("symbol", r.symbol.as_str()), ("how", r.how), ("role", r.role.as_str()), ("role_basis", r.role_basis.as_str())] {
            if k == "role" && r.own {
                m.insert("defined_here".into(), json!(true));
            }
            m.insert(k.into(), json!(v));
        }
        m.insert("in_test_code".into(), json!(crate::claim::claim().in_test_code(path)));
        Value::Object(m)
    }).collect();
    unresolved.sort();
    json!({
        "meaning": t["meaning"], "count": places.len(), "places": places,
        "algorithm_not_established": unresolved.into_iter().map(|(path, line, symbol)| json!({"path": path, "line": line, "symbol": symbol})).collect::<Vec<_>>(),
        "not_read": {"languages_without_a_table": not_read, "what": t["not_read"]},
    })
}
