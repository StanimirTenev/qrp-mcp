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

/// The end of the bracket that opens at `at` (its own closing bracket, or the limit).
fn call_end(code: &str, at: usize) -> usize {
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
    })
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

fn fits(algorithm: &str, wanted: &str) -> bool {
    let k = kind(algorithm);
    wanted.is_empty() || k == wanted || matches!((k, wanted), ("kdf", "password") | ("password", "kdf"))
}

/// (the algorithm the arguments name, the identifiers that may hold it).
fn from_arguments(raw: &str, spec: &Spec, constants: &BTreeMap<String, String>, wanted: &str) -> (Option<Found>, Vec<String>) {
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
    let bare = p("word").strip(raw, " ");
    let names: Vec<String> = re!(r"[A-Za-z_]\w*").all(&bare).iter().map(|m| g(&bare, m, 0).to_string()).collect();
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

// --- One file ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Row {
    at: usize,
    stop: usize,
    line: usize,
    symbol: String,
    how: &'static str,
    f: Found,
    role: String,
    role_basis: String,
    /// A row that waits for a constant of another file: the names that may hold it, the kind it
    /// must be, and its general name ("" = no row where none is found).
    waits: Option<(Vec<String>, &'static str, &'static str)>,
}

impl Row {
    /// `row.update(found)`
    fn take(&mut self, f: Found) {
        self.f.algorithm = f.algorithm;
        for (to, from) in [(&mut self.f.digest, f.digest), (&mut self.f.mode, f.mode), (&mut self.f.bits, f.bits), (&mut self.f.named, f.named)] {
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

/// The names of the table in a using position.
fn source(spec: &Spec, suffix: &str, code: &str, said: &str, constants: &BTreeMap<String, String>) -> Vec<Row> {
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
        if called && !new && !ruby && !perl && !swift && p("declared").search(same_line).is_some_and(|d| !words.contains(g(same_line, &d, 1))) {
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
        let mut row = Row { at: start, stop: after, symbol, how: if called { "call" } else { "selected" }, ..Default::default() };
        if by_argument == "@generic" {
            match named(&generic).filter(|f| kind(&f.algorithm) == "cipher") {
                Some(f) => row.take(f),
                None => row.f.algorithm = "block cipher".into(),
            }
        } else if has("empty") && (call.is_none() || flat.trim_matches(['(', ')', ' ', '\t', '\n']).is_empty()) {
            row.f.algorithm = flags["empty"].clone(); // what the library takes where nothing is said
        } else if !by_argument.is_empty() {
            let wanted = &by_argument[1..];
            match from_arguments(&flat, spec, constants, wanted) {
                (Some(f), _) => row.take(f),
                (None, names) => {
                    if p("public_key").has(&flat) {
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
            let got = from_arguments(&flat, spec, constants, "hash").0;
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
        hits.push(row);
    }
    absorb(ciphers(hits, code))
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
/// argument was assigned from, above in the file. Neither: "block cipher".
fn ciphers(mut hits: Vec<Row>, code: &str) -> Vec<Row> {
    let mut gone = HashSet::new();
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
                if hits[x].f.bits.is_some() {
                    hits[n].f.bits = hits[x].f.bits.clone();
                }
                break;
            }
        }
    }
    hits.into_iter().enumerate().filter(|(n, _)| !gone.contains(n)).map(|(_, h)| h).collect()
}

/// The digest handed to a MAC or a key derivation is its parameter, not a row; a hash that is
/// itself computed there (`hmac.New(sha256.New, sha256.Sum256(k))`) stays one.
fn absorb(mut hits: Vec<Row>) -> Vec<Row> {
    let mut gone = HashSet::new();
    let computes = rx(st(&table()["computes"]));
    for n in 0..hits.len() {
        let h = &hits[n];
        if kind(&h.f.algorithm) != "hash" || h.waits.is_some() || (h.how == "call" && computes.is_whole(&h.symbol)) {
            continue;
        }
        let at = h.at;
        if let Some(i) = hits.iter().rposition(|x| x.at < at && at < x.stop && matches!(kind(&x.f.algorithm), "mac" | "kdf")) {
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
        let (code, s, strings) = lexed(&text, spec);
        given = constants(&code, &s, &strings);
        rows = if hinted { source(spec, &suffix(path), &code, &s, &given) } else { vec![] };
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
    let mut seen: BTreeMap<(&str, usize, String), Row> = BTreeMap::new();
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
        seen.entry((path, row.line, row.f.algorithm.clone())).or_insert(row);
    }
    let places: Vec<Value> = seen.into_iter().map(|((path, line, algorithm), r)| {
        let mut m = Map::new();
        m.insert("path".into(), json!(path));
        m.insert("line".into(), json!(line));
        m.insert("kind".into(), json!(kind(&algorithm)));
        m.insert("algorithm".into(), json!(algorithm));
        for (k, v) in [("digest", r.f.digest), ("bits", r.f.bits), ("mode", r.f.mode), ("named", r.f.named)] {
            if let Some(v) = v {
                m.insert(k.into(), json!(v));
            }
        }
        for (k, v) in [("symbol", r.symbol.as_str()), ("how", r.how), ("role", r.role.as_str()), ("role_basis", r.role_basis.as_str())] {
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
