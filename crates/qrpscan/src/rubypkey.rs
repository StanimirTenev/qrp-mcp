//! `qrp_mcp.rubypkey` (row 1018): Ruby's OpenSSL gem, read as an operation. The reading and its
//! sources are in the Python module; the regular expressions are the same, word for word.
//!
//! Both engines work on the same ASCII text (`mask`), so a byte offset here is a character offset
//! there.

use crate::detect::{FileCtx, Finding};
use crate::pyre;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use fancy_regex::Captures;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

macro_rules! re {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| pyre::compile(&$p, "").unwrap())
    }};
}

const STRING: &str = r##"(?:"[^"#\\]*"|'[^'\\]*')"##;
const NAME: &str = r"(?:@{0,2}[A-Za-z_]\w*)";
/// (method, family, operation) of the methods one key type alone has.
const UNIQUE: &[(&str, &str, &str)] = &[
    ("dsa_sign_asn1", "ECDSA", "sign"),
    ("dsa_verify_asn1", "ECDSA", "verify"),
    ("dh_compute_key", "ECDH", "derive"),
    ("syssign", "DSA", "sign"),
    ("sysverify", "DSA", "verify"),
    ("sign_pss", "RSA", "sign"),
    ("verify_pss", "RSA", "verify"),
    ("public_encrypt", "RSA", "encrypt"),
    ("private_decrypt", "RSA", "decrypt"),
    ("private_encrypt", "RSA", "sign"),
    ("public_decrypt", "RSA", "verify"),
];
const SIGNS: &[(&str, &str)] =
    &[("sign", "sign"), ("sign_raw", "sign"), ("verify", "verify"), ("verify_raw", "verify"), ("verify_recover", "verify"), ("sign_attached", "sign"), ("verify_attached", "verify")];
const OTHER: &[(&str, &str)] = &[
    ("derive", "derive"),
    ("compute_key", "derive"),
    ("encapsulate", "encapsulate"),
    ("decapsulate", "decapsulate"),
    ("encrypt", "encrypt"),
    ("decrypt", "decrypt"),
    ("generate_key!", "keygen"),
    ("generate_key", "keygen"),
    ("box", "encrypt"), // RbNaCl
    ("open", "decrypt"),
    ("mult", "derive"),
];
const SIZES: &[i64] = &[512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384];
const PQ: &[&str] = &["ML-DSA", "ML-KEM", "SLH-DSA"];

/// (family, size or parameter set, curve)
type Key = (String, Option<Value>, Option<String>);
/// A name's scope: a method's number, -1 for the file, -2 for a method's own name.
type Scope = (i64, String);

fn methods() -> String {
    let mut all: Vec<&str> = UNIQUE.iter().map(|u| u.0).chain(SIGNS.iter().map(|s| s.0)).chain(OTHER.iter().map(|o| o.0)).collect();
    all.sort_by_key(|w| (std::cmp::Reverse(w.len()), *w));
    all.join("|")
}

fn all<'r, 't>(r: &'r Regex, text: &'t str) -> impl Iterator<Item = Captures<'t, str>> + use<'r, 't> {
    r.captures_iter(text).filter_map(Result::ok)
}

fn one<'t>(r: &Regex, text: &'t str) -> Option<Captures<'t, str>> {
    r.captures(text).ok().flatten()
}

fn hit(r: &Regex, text: &str) -> bool {
    r.is_match(text).unwrap_or(false)
}

/// (start, end) of group `i`.
fn at(c: &Captures<'_, str>, i: usize) -> (usize, usize) {
    c.get(i).map(|m| (m.start(), m.end())).unwrap()
}

fn text_of<'t>(c: &Captures<'t, str>, i: usize) -> Option<&'t str> {
    c.get(i).map(|m| m.as_str())
}

/// `_unique_calls`: what the dot of a call stands after, `[\w)\]?!@]*` before `\s*&?`.
fn before_the_dot(text: &str) -> &str {
    let text = text.strip_suffix('&').unwrap_or(text).trim_end_matches(crate::text::is_py_space);
    let kept = text.trim_end_matches(|c: char| c.is_alphanumeric() || "_)]?!@".contains(c));
    &text[kept.len()..]
}

/// `re.escape` for a Ruby name.
fn esc(name: &str) -> String {
    name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c.to_string() } else { format!("\\{c}") }).collect()
}

fn unquote(s: &str) -> String {
    s[1..s.len() - 1].to_string()
}

fn unselfed(name: &str) -> &str {
    name.strip_prefix("self.").unwrap_or(name)
}

fn mask(lines: &[String]) -> (String, String) {
    let token = re!(r##""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#.*"##);
    let heredoc = re!(r#"<<[~-]?(["'`]?)([A-Z]\w*)\1"#);
    let (mut code, mut bare): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let mut until: Option<String> = None;
    let mut block = false;
    for raw in lines {
        let line: String = raw.chars().map(|c| if (' '..='~').contains(&c) || c == '\t' { c } else { '?' }).collect();
        let blank = " ".repeat(line.len());
        if block || line.starts_with("=begin") {
            block = !line.starts_with("=end");
            code.push(blank.clone());
            bare.push(blank);
            continue;
        }
        if let Some(end) = &until {
            if py_strip(&line) == end {
                until = None;
            }
            code.push(blank.clone());
            bare.push(blank);
            continue;
        }
        if crate::text::py_rstrip(&line) == "__END__" {
            break;
        }
        let shown = token
            .replace_all(&line, |m: &Captures<'_, str>| if m[0].starts_with('#') { " ".repeat(m[0].len()) } else { m[0].to_string() })
            .into_owned();
        bare.push(token.replace_all(&shown, |m: &Captures<'_, str>| format!("\"{}\"", " ".repeat(m[0].len() - 2))).into_owned());
        until = one(heredoc, &shown).map(|m| m[2].to_string());
        code.push(shown);
    }
    (code.join("\n"), bare.join("\n"))
}

/// (end after the call, spans of its arguments) for the call whose name ends at `start`.
fn arguments(bare: &str, start: usize) -> (usize, Vec<(usize, usize)>) {
    let b = bare.as_bytes();
    let mut i = start;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    let paren = i < b.len() && b[i] == b'(';
    if !paren && (i == start || i >= b.len() || b"\n;.}])&|=+*/?:,".contains(&b[i])) {
        return (start, vec![]);
    }
    i += paren as usize;
    let (mut from, mut depth, mut spans) = (i, 0, vec![]);
    let word = re!(r"^ (?:if|unless|do|rescue|and|or)\b");
    let blank = |x: usize, y: usize| py_strip(&bare[x..y]).is_empty();
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                spans.push((from, i));
                from = i + 1;
            }
            c if !paren && depth == 0 => {
                if c == b';' || (c == b'\n' && !blank(from, i)) || (c == b' ' && hit(word, &bare[i..(i + 8).min(b.len())])) {
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !blank(from, i) {
        spans.push((from, i));
    }
    ((i + paren as usize).min(b.len()), spans)
}

struct Method {
    name: String,
    params: Vec<String>,
}

struct File {
    code: String,
    bare: String,
    starts: Vec<usize>,
    defs: Vec<Method>,
    def_starts: Vec<usize>,
    /// The keys a name holds, by a number: `key` and `@key` share one where an attribute reads it.
    held: Vec<BTreeSet<String>>,
    keys: Vec<Vec<Key>>,
    names: HashMap<Scope, usize>,
    assigned_to: std::cell::RefCell<HashMap<String, Vec<(usize, usize)>>>,
}

impl File {
    fn new(lines: &[String]) -> File {
        let (code, bare) = mask(lines);
        let def = re!(r"(?m)^[ \t]*(?:private[ \t]+|public[ \t]+|protected[ \t]+)?def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!]?)[ \t]*(\([^()]*\)|[^\n(;=]*)");
        let mut starts = vec![0];
        starts.extend(code.match_indices('\n').map(|(i, _)| i + 1));
        let (mut defs, mut def_starts) = (vec![], vec![]);
        for m in all(def, &bare) {
            def_starts.push(at(&m, 0).0);
            defs.push(Method {
                name: m[1].to_string(),
                params: py_strip(&m[2]).trim_matches(['(', ')']).split(',').map(|p| py_strip(p).to_string()).collect(),
            });
        }
        File { code, bare, starts, defs, def_starts, held: vec![], keys: vec![], names: HashMap::new(), assigned_to: Default::default() }
    }

    fn line(&self, at: usize) -> usize {
        self.starts.partition_point(|s| *s <= at)
    }

    fn def_at(&self, at: usize) -> i64 {
        self.def_starts.partition_point(|s| *s <= at) as i64
    }

    fn scope(&self, name: &str, at: usize) -> Scope {
        let c = name.as_bytes()[0];
        (if c.is_ascii_lowercase() || c == b'_' { self.def_at(at) } else { -1 }, name.to_string())
    }

    // -- values

    fn values(&self, a: usize, b: usize, depth: usize) -> Vec<String> {
        let text = &self.code[a..b];
        if depth > 4 || py_strip(text).is_empty() {
            return vec![];
        }
        let chain_of = re!(format!(r"(?s)\A\s*(:?{NAME}|{STRING})((?:\s*&?\.\s*(?:to_s|to_str|upcase|downcase|freeze|dup|strip))*)\s*\Z"));
        if let Some(m) = one(chain_of, text) {
            let (head, chain) = (&m[1], &m[2]);
            let found = if head.starts_with(['"', '\'']) {
                vec![unquote(head)]
            } else if let Some(symbol) = head.strip_prefix(':') {
                if chain.contains("to_s") { vec![symbol.to_string()] } else { vec![] }
            } else {
                self.assigned(head, a, depth + 1)
            };
            return if chain.contains("upcase") { found.iter().map(|v| v.to_uppercase()).collect() } else { found };
        }
        let choice = re!(format!(r"\A(?s)[^?\n]*[^\w?]\?\s*({STRING}|{NAME})\s*:\s*({STRING}|{NAME})\s*\Z"));
        if let Some(m) = one(choice, text) {
            let mut out = self.values(a + at(&m, 1).0, a + at(&m, 1).1, depth + 1);
            out.extend(self.values(a + at(&m, 2).0, a + at(&m, 2).1, depth + 1));
            return out;
        }
        let table = re!(format!(r"\A(?s)\s*({NAME})\s*(?:\[|\.\s*(?:fetch|dig)\s*\()(.*)\Z"));
        match one(table, text) {
            Some(m) => self.table(&m[1], &m[2], a, depth + 1),
            None => vec![],
        }
    }

    fn assignments(&self, name: &str, at_: usize) -> Vec<(usize, usize)> {
        let want = self.scope(name, at_);
        let mut cache = self.assigned_to.borrow_mut();
        let places = cache.entry(name.to_string()).or_insert_with(|| {
            let r = pyre::compile(&format!(r"(?<![\w.:@$]){}[ \t]*(?:\|\|)?=(?![=~>])[ \t]*", esc(name)), "").unwrap();
            all(&r, &self.bare).map(|m| at(&m, 0)).collect()
        });
        places.iter().filter(|(s, _)| self.scope(name, *s) == want).map(|&(_, e)| (e, self.expression_end(e))).collect()
    }

    fn expression_end(&self, start: usize) -> usize {
        let mut depth = 0;
        for (i, c) in self.bare.bytes().enumerate().skip(start) {
            match c {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth < 0 {
                        return i;
                    }
                }
                b';' | b',' if depth == 0 => return i,
                b'\n' if depth == 0 && !py_strip(&self.bare[start..i]).is_empty() => return i,
                _ => {}
            }
        }
        self.bare.len()
    }

    fn table(&self, name: &str, key: &str, at_: usize, _depth: usize) -> Vec<String> {
        let picked = re!(format!(r"\A\s*(?::(\w+)|({STRING}))\s*[\])]"));
        let mut out = vec![];
        for (a, b) in self.assignments(name, at_) {
            let body = &self.code[a..b];
            if !body.starts_with(['{', '[', '%']) {
                continue;
            }
            if let Some(m) = one(picked, key) {
                let word = text_of(&m, 1).map(str::to_string).unwrap_or_else(|| unquote(&m[2]));
                let r = pyre::compile(&format!(r#"(?<!\w){}["']?\s*(?:=>|:)\s*({STRING})"#, esc(&word)), "").unwrap();
                out.extend(one(&r, body).map(|m| unquote(&m[1])));
                continue;
            }
            out.extend(strings(body));
        }
        out
    }

    fn assigned(&self, name: &str, at_: usize, depth: usize) -> Vec<String> {
        let mut out = vec![];
        for (a, b) in self.assignments(name, at_) {
            out.extend(self.values(a, b, depth));
        }
        let place = self.def_at(at_);
        if place > 0 {
            for (a, b) in self.arguments_for(place as usize - 1, name) {
                out.extend(self.values(a, b, depth));
            }
        }
        let each = re!(r"\.\s*(?:each|map|flat_map|to_h|each_with_index|each_with_object\([^()\n]*\)|to_h)\s*(?:do|\{)\s*\|\s*\(?\s*([a-z_]\w*)");
        let last_name = re!(format!(r"({NAME})\s*\Z"));
        for m in all(each, &self.bare) {
            let start = at(&m, 0).0;
            if &m[1] == name && start < at_ && self.scope(name, start) == self.scope(name, at_) {
                let first = self.code[..start].rfind('\n').map_or(0, |i| i + 1);
                let before = &self.code[first..start];
                let written = strings(before);
                if !written.is_empty() {
                    out.extend(written);
                } else if let Some(h) = one(last_name, before) {
                    out.extend(self.table(&h[1], "", at_, depth));
                }
            }
        }
        if name.as_bytes()[0].is_ascii_lowercase() {
            let r = pyre::compile(
                &format!(r"def[ \t]+(?:self\.)?{}(?:\(\))?[ \t]*(?:=|\n|;)\s*(?:return[ \t]+)?({STRING})(?:\.freeze)?\s*(?:end\b|\n)", esc(name)),
                "",
            )
            .unwrap();
            out.extend(all(&r, &self.code).map(|m| unquote(&m[1])));
        }
        unique(out)
    }

    fn arguments_for(&self, method: usize, name: &str) -> Vec<(usize, usize)> {
        let method = &self.defs[method];
        let r = pyre::compile(&format!(r"\A[*&]*{}\s*(:|=|\Z)", esc(name)), "").unwrap();
        let mut found = None;
        for (i, p) in method.params.iter().enumerate() {
            if let Some(m) = one(&r, p) {
                found = Some((i, &m[1] == ":"));
            }
        }
        let Some((position, keyword)) = found else { return vec![] };
        let called = if method.name == "initialize" { "new" } else { &method.name };
        let r = pyre::compile(&format!(r"(?<![\w:@$]){}(?![\w?!])", esc(called)), "").unwrap();
        let own = re!(r"def[ \t]+(?:self\.)?\Z");
        let k = pyre::compile(&format!(r"\A\s*{}:\s*", esc(name)), "").unwrap();
        let mut out = vec![];
        for m in all(&r, &self.bare) {
            let (s, e) = at(&m, 0);
            if hit(own, &self.bare[s.saturating_sub(20)..s]) {
                continue;
            }
            let spans = arguments(&self.bare, e).1;
            if keyword {
                for (a, b) in spans {
                    if let Some(m) = one(&k, &self.code[a..b]) {
                        out.push((a + at(&m, 0).1, b));
                    }
                }
            } else if let Some(span) = spans.get(position) {
                out.push(*span);
            }
        }
        out
    }

    fn integer(&self, a: usize, b: usize) -> Option<i64> {
        let text = &self.code[a..b];
        if let Some(m) = one(re!(r"\A\s*(\d[\d_]*)\s*\Z"), text) {
            return m[1].replace('_', "").parse().ok();
        }
        let name = one(re!(format!(r"\A\s*({NAME})\s*\Z")), text)?;
        let found: BTreeSet<String> =
            self.assignments(&name[1], a).into_iter().map(|(x, y)| py_strip(&self.code[x..y]).replace('_', "")).collect();
        let value = found.first().filter(|_| found.len() == 1)?;
        if !value.is_empty() && value.bytes().all(|c| c.is_ascii_digit()) { value.parse().ok() } else { None }
    }

    // -- keys

    fn slot(&mut self, scope: Scope) -> usize {
        let n = self.keys.len();
        let slot = *self.names.entry(scope).or_insert(n);
        if slot == n {
            self.keys.push(vec![]);
            self.held.push(BTreeSet::new());
        }
        slot
    }

    fn hold(&mut self, slot: usize, key: &Key) -> bool {
        let new = self.held[slot].insert(format!("{key:?}"));
        if new {
            self.keys[slot].push(key.clone());
        }
        new
    }

    fn bind(&mut self, name: &str, at_: usize, key: &Key) -> bool {
        let slot = self.slot(self.scope(unselfed(name), at_));
        self.hold(slot, key)
    }

    fn key(&self, name: &str, at_: usize) -> Option<Key> {
        let name = unselfed(name);
        let get = |s: Scope| self.names.get(&s).map(|&n| &self.keys[n]).filter(|k| !k.is_empty());
        let held = get(self.scope(name, at_)).or_else(|| get((-2, name.to_string())))?;
        let first = &held[0];
        if held.iter().any(|k| k.0 != first.0) {
            return None;
        }
        Some((
            first.0.clone(),
            first.1.clone().filter(|_| held.iter().all(|k| k.1 == first.1)),
            first.2.clone().filter(|_| held.iter().all(|k| k.2 == first.2)),
        ))
    }
}

fn unique(names: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for n in names {
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

fn strings(body: &str) -> Vec<String> {
    let mut out: Vec<String> = all(re!(STRING.to_string()), body).map(|m| unquote(&m[0])).collect();
    for m in all(re!(r"%[wi][\[({]([^\])}]*)[\])}]"), body) {
        out.extend(m[1].split(crate::text::is_py_space).filter(|w| !w.is_empty()).map(str::to_string));
    }
    out
}

fn families(names: Vec<String>) -> Vec<(String, Option<Value>)> {
    let pq = re!(r"(?i)\A(ML-?KEM|ML-?DSA|SLH-DSA)-?(512|768|1024|44|65|87|(?:SHA2|SHAKE)-(?:128|192|256)[sf])\Z");
    let mut out: Vec<(String, Option<Value>)> = vec![];
    for name in names {
        let name = py_strip(&name);
        let known = match name.to_lowercase().as_str() {
            "rsa" | "rsa-pss" | "rsassa-pss" | "rsaencryption" => "RSA",
            "dsa" => "DSA",
            "dh" | "dhx" => "DH",
            "ec" => "EC",
            "sm2" => "SM2",
            "x25519" => "X25519",
            "x448" => "X448",
            "ed25519" => "Ed25519",
            "ed448" => "Ed448",
            _ => "",
        };
        let item = if !known.is_empty() {
            (known.to_string(), None)
        } else if let Some(m) = one(pq, name) {
            let family = match m[1].to_uppercase().replace('-', "").as_str() {
                "MLKEM" => "ML-KEM",
                "MLDSA" => "ML-DSA",
                _ => "SLH-DSA",
            };
            let said = &m[2];
            let said = if family != "SLH-DSA" { said.to_string() } else { format!("{}{}", said[..said.len() - 1].to_uppercase(), said[said.len() - 1..].to_lowercase()) };
            (family.to_string(), Some(json!(said)))
        } else {
            continue;
        };
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn curve(names: &[String]) -> Option<String> {
    let found: BTreeSet<String> = names.iter().flat_map(|n| crate::post::curves_named(n)).collect();
    if found.len() == 1 { found.into_iter().next() } else { None }
}

fn signature_family(family: &str) -> Option<&str> {
    match family {
        "EC" => Some("ECDSA"),
        "DH" | "X25519" | "X448" | "ML-KEM" => None,
        f => Some(f),
    }
}

fn family_for<'a>(method: &str, family: &'a str) -> Option<&'a str> {
    let among = |list: &[&str]| Some(family).filter(|f| list.contains(f));
    if method == "sign_attached" || method == "verify_attached" {
        return among(&["Ed25519"]);
    }
    if SIGNS.iter().any(|s| s.0 == method) {
        return signature_family(family);
    }
    match method {
        "derive" if family == "EC" => Some("ECDH"),
        "derive" => among(&["DH", "X25519", "X448", "SM2"]),
        "compute_key" => among(&["DH"]),
        "encapsulate" | "decapsulate" => among(&["ML-KEM", "X25519", "X448", "RSA", "EC"]),
        "box" | "open" | "mult" => among(&["X25519"]),
        "encrypt" | "decrypt" => among(&["RSA", "SM2", "X25519"]), // X25519: RbNaCl's box
        _ => among(&["EC", "DH"]),
    }
}

fn undetermined(v: Option<&Value>) -> bool {
    v.is_none_or(|v| v.is_null() || v.as_str() == Some("undetermined"))
}

struct Rows<'a> {
    ctx: &'a FileCtx<'a>,
    findings: Vec<Finding>,
    added: Vec<Finding>,
    nacl: bool,
}

impl Rows<'_> {
    #[allow(clippy::too_many_arguments)]
    fn row(&mut self, f: &File, start: usize, end: usize, family: &str, said: String, extra: &[(&str, Option<Value>)], operation: Option<&str>) {
        let (first, last) = (f.line(start), f.line(start.max(end.saturating_sub(1))));
        let held = |r: &Finding| {
            r.algorithm == family
                && (first..=last).contains(&r.line)
                && !["comment", "ban"].contains(&r.evidence_kind.as_str())
        };
        // The line's call before a word read alone on it, as Python's min() picks: the first.
        let alone = |r: &Finding| ["identifier", "import", "declaration", "reference"].contains(&r.evidence_kind.as_str());
        let rows = || self.findings.iter().chain(self.added.iter());
        let use_ = rows().position(|r| held(r) && !alone(r)).or_else(|| rows().position(held));
        if family == "EC" && last > first {
            // `ec_paramgen_curve: "secp256k1"` on a line of its own: this call's argument.
            for r in self.findings.iter_mut().filter(|r| r.algorithm == "ECDSA" && (first..=last).contains(&r.line) && alone(r)) {
                r.evidence_kind = "call".into();
                r.extra.shift_remove("not_a_use_rule");
            }
        }
        let place = match use_ {
            Some(i) => {
                let n = self.findings.len();
                let r = if i < n { &mut self.findings[i] } else { &mut self.added[i - n] };
                if alone(r) {
                    r.evidence_kind = "call".into();
                    r.extra.shift_remove("not_a_use_rule");
                }
                r
            }
            None => {
                self.added.push(Finding {
                    path: self.ctx.rel_path.to_string(),
                    line: first,
                    algorithm: family.to_string(),
                    description: said,
                    excerpt: take_chars(py_strip(&self.ctx.lines[first - 1]), 200),
                    evidence_kind: "call".into(),
                    in_test_code: self.ctx.in_test_code,
                    extra: Map::new(),
                });
                self.added.last_mut().unwrap()
            }
        };
        for (name, value) in extra {
            if let Some(value) = value {
                if undetermined(place.extra.get(*name)) {
                    place.extra.insert((*name).into(), value.clone());
                }
            }
        }
        let Some(operation) = operation else { return };
        if family == "RSA" && undetermined(place.extra.get("role")) {
            let role = if ["sign", "verify"].contains(&operation) { "signature" } else { "key_establishment" };
            place.extra.insert("role".into(), json!(role));
        }
        if !place.extra.contains_key("operation") && ["sign", "verify", "encrypt", "decrypt"].contains(&operation) {
            place.extra.insert("operation".into(), json!(operation));
        }
    }

    fn used(&mut self, f: &File, start: usize, method: &str, key: Option<&Key>, on: &str) {
        let own = UNIQUE.iter().find(|u| u.0 == method);
        let Some(family) = (match own {
            Some(u) => Some(u.1),
            None => key.and_then(|k| family_for(method, &k.0)),
        }) else {
            return;
        };
        let operation = match own {
            Some(u) => u.2,
            None => SIGNS.iter().chain(OTHER).find(|s| s.0 == method).unwrap().1,
        };
        let extra = said_by(family, key);
        let operation = Some(operation).filter(|o| family != "X25519" && !["keygen", "derive", "encapsulate", "decapsulate"].contains(o));
        self.row(f, start, start + 1, family, format!("{family}: {} {method} on {on}", if self.nacl && ["X25519", "Ed25519"].contains(&family) { "RbNaCl" } else { "OpenSSL::PKey" }), &extra, operation);
    }
}

fn said_by(family: &str, key: Option<&Key>) -> Vec<(&'static str, Option<Value>)> {
    let (size, curve) = key.map_or((None, None), |k| (k.1.clone(), k.2.clone()));
    if PQ.contains(&family) { vec![("parameter_set", size)] } else { vec![("curve", curve.map(Value::from)), ("key_size", size)] }
}

struct Construct {
    start: usize,
    end: usize,
    class: Option<String>,
    group: bool,
    method: String,
    /// RbNaCl's class and method, as written.
    nacl: Option<String>,
}

fn constructs(f: &File) -> Vec<Construct> {
    let include = re!(r"(?m)^[ \t]*(?:include|extend)[ \t(]+(?:::)?OpenSSL(::PKey)?\b(?!::)");
    let alias = re!(r"(?<![\w.:@])([A-Za-z_]\w*)[ \t]*=[ \t]*(?:::)?OpenSSL(::PKey)?(?:::(RSA|DSA|DH|EC))?[ \t]*(?:\n|;|$)");
    let mut modules = vec![r"(?:::)?OpenSSL\s*::\s*PKey".to_string()];
    let mut classes: BTreeMap<String, String> = BTreeMap::new();
    for m in all(include, &f.bare) {
        if m.get(1).is_some() {
            classes.extend(["RSA", "DSA", "DH", "EC"].map(|c| (c.to_string(), c.to_string())));
        } else {
            modules.push("PKey".into());
        }
    }
    for m in all(alias, &f.bare) {
        if let Some(class) = text_of(&m, 3) {
            classes.insert(m[1].to_string(), class.to_string());
        } else if m.get(2).is_some() {
            modules.push(esc(&m[1]));
        } else {
            modules.push(format!(r"{}\s*::\s*PKey", esc(&m[1])));
        }
    }
    let made = pyre::compile(
        &format!(
            r#"(?<![\w.:@$])(?:(?:{})\s*(?:(?:::\s*(RSA|DSA|DH|EC)\b(?!\s*::\s*Point)(\s*::\s*Group)?)\s*(?:&?\.|::)\s*(new|generate)\b|(?:&?\.|::)\s*(generate_key|generate_parameters|new_raw_private_key|new_raw_public_key|read)\b|\.\s*const_get[ \t]*\(\s*(?::|(?="))\s*"?(RSA|DSA|DH|EC)?"?\s*\)\s*\.\s*(new|generate)\b))"#,
            modules.join("|")
        ),
        "",
    )
    .unwrap();
    let mut out = vec![];
    for m in all(&made, &f.code) {
        let (start, end) = at(&m, 0);
        if f.bare.as_bytes()[start] != f.code.as_bytes()[start] || (m.get(1).is_none() && m.get(4).is_none() && m.get(5).is_none()) {
            continue;
        }
        out.push(Construct {
            start,
            end,
            class: text_of(&m, 1).or(text_of(&m, 5)).map(str::to_string),
            group: m.get(2).is_some(),
            method: text_of(&m, 3).or(text_of(&m, 4)).or(text_of(&m, 6)).unwrap().to_string(),
            nacl: None,
        });
    }
    if !classes.is_empty() {
        let names: Vec<String> = classes.keys().map(|c| esc(c)).collect();
        let named = pyre::compile(&format!(r"(?<![\w.:@$])({})(\s*::\s*Group)?\s*\.\s*(new|generate)\b", names.join("|")), "").unwrap();
        for m in all(&named, &f.bare) {
            let (start, end) = at(&m, 0);
            out.push(Construct { start, end, class: Some(classes[&m[1]].clone()), group: m.get(2).is_some(), method: m[3].to_string(), nacl: None });
        }
    }
    // Row 1018: RbNaCl's classes, under the module, another name for it, or included.
    if f.bare.contains("RbNaCl") {
        let mut under = vec!["RbNaCl".to_string()];
        under.extend(all(re!(r"(?<![\w.:@])([A-Z]\w*)[ \t]*=[ \t]*(?:::)?RbNaCl[ \t]*(?:\n|;|$)"), &f.bare).map(|m| esc(&m[1])));
        let included = hit(re!(r"(?m)^[ \t]*(?:include|extend)[ \t(]+(?:::)?RbNaCl\b(?!::)"), &f.bare);
        let class = r"(?:(PrivateKey|PublicKey|Box|SealedBox|(?:SimpleBox|RandomNonceBox)(?=\s*\.\s*from_keypair)|GroupElement|GroupElements::Curve25519|Boxes::Sealed|Boxes::Curve25519XSalsa20Poly1305(?:::(?:PrivateKey|PublicKey))?)|SigningKey|VerifyKey|Signatures::Ed25519::(?:SigningKey|VerifyKey))";
        let made = pyre::compile(
            &format!(r"(?<![\w.:@$])(?:(?:::)?(?:{})::){}{class}\s*\.\s*(new|generate|from_keypair|from_private_key|from_public_key|base)(?![\w?!])", under.join("|"), if included { "?" } else { "" }),
            "",
        )
        .unwrap();
        for m in all(&made, &f.bare) {
            let (start, end) = at(&m, 0);
            let what: String = m[0].split_whitespace().collect();
            let family = if m.get(1).is_some() { "X25519" } else { "Ed25519" };
            out.push(Construct { start, end, class: Some(family.into()), group: false, method: m[2].to_string(), nacl: Some(what.trim_start_matches(':').to_string()) });
        }
    }
    out.sort_by_key(|c| (c.start, c.end));
    out
}

/// `digests` (row 1056): a row for each line that names a hash of the `digest` library or of
/// OpenSSL::Digest and has no row of it yet.
pub fn digests(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    if ![".rb", ".rake"].contains(&ctx.ext) || !ctx.lines.iter().any(|x| x.contains("Digest")) {
        return findings;
    }
    let digest = re!(r"(?<![\w:])(?:::)?(?:OpenSSL\s*::\s*)?Digest(?:\s*::\s*(MD4|MD5|SHA1|SHA224)\b(?!\s*::)|\(\s*:(MD5|SHA1)\s*\))");
    let call = re!(r"\A\s*&?\.\s*(?:new|digest|hexdigest|base64digest|bubblebabble|file)\b(?![?!=])");
    let bare = mask(ctx.lines).1;
    let mut seen: BTreeSet<(usize, String)> = findings.iter().filter(|r| r.evidence_kind != "comment").map(|r| (r.line, r.algorithm.clone())).collect();
    let before = findings.len();
    for m in all(digest, &bare) {
        let (start, end) = at(&m, 0);
        let line = bare[..start].matches('\n').count() + 1;
        let family = text_of(&m, 1).or_else(|| text_of(&m, 2)).unwrap().to_string();
        if !seen.insert((line, family.clone())) {
            continue;
        }
        let said = match family.as_str() {
            "SHA1" => "SHA-1 usage".to_string(),
            "SHA224" => "SHA-224 usage".to_string(),
            f => format!("{f} usage"),
        };
        findings.push(Finding {
            path: ctx.rel_path.to_string(),
            line,
            algorithm: family,
            description: said,
            excerpt: take_chars(py_strip(&ctx.lines[line - 1]), 200),
            evidence_kind: if hit(call, &bare[end..]) { "call" } else { "reference" }.into(),
            in_test_code: ctx.in_test_code,
            extra: Map::new(),
        });
    }
    if findings.len() > before {
        findings.sort_by_key(|f| f.line);
    }
    findings
}

pub fn calls(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    if ![".rb", ".rake"].contains(&ctx.ext) || !ctx.lines.iter().any(|x| x.contains("PKey") || x.contains("OpenSSL") || x.contains("RbNaCl") || UNIQUE.iter().any(|u| x.contains(u.0))) {
        return findings;
    }
    let mut f = File::new(ctx.lines);
    let constructs = constructs(&f);
    let mut out = Rows { ctx, findings, added: vec![], nacl: constructs.iter().any(|c| c.nacl.is_some()) };
    let word_of = |f: &File, (a, b): (usize, usize)| py_strip(&f.code[a..b]).to_string();
    let is_name = re!(format!(r"\A(?:{NAME})\Z"));
    let is_held = re!(format!(r"\A(?:(?:self\.)?{NAME})\Z"));

    let attributes: Vec<String> =
        all(re!(r"attr_(?:reader|accessor)[ \t(]+([^\n]*)"), &f.bare).flat_map(|m| all(re!(r":(\w+)"), &m[1]).map(|n| n[1].to_string()).collect::<Vec<_>>()).collect();
    for name in attributes {
        let slot = f.slot((-1, format!("@{name}")));
        f.names.entry((-2, name)).or_insert(slot);
    }

    let chained = re!(format!(r"\A\s*&?\.\s*({})(?![\w?!=:]|\s*=[^=~>])", methods()));
    let tail = re!(r"\A(?:\s*\.\s*(?:generate_key!?|freeze|tap[ \t]*(?:do|\{)|public_key)(?!\w))*");
    let assigned_to = re!(format!(r"({NAME})[ \t]*(?:\|\|)?=(?:\s*{NAME}[ \t]*=)?\s*$"));
    let also_assigned_to = re!(format!(r"({NAME})[ \t]*(?:\|\|)?=\s*({NAME})[ \t]*(?:\|\|)?=\s*$"));
    let returned = re!(r"def[ \t]+(?:self\.)?([A-Za-z_]\w*[?!]?)(?:[ \t]*\([^()]*\))?[ \t]*(?:=|\n|;)\s*(?:return[ \t]+)?(?:@{1,2}\w+[ \t]*(?:\|\|)?=[ \t]*)?$");
    let ends = re!(r"\A(?:\s*(?:;\s*)?end\b|[ \t]*\n)");
    let copy = re!(format!(r"(?m)(?<![\w.:@$]){NAME}[ \t]*(?:\|\|)?=[ \t]*(?:self\.)?{NAME}(?:\.(?:public_key|verify_key|dup|clone))?[ \t]*(?:$|;)"));
    let size_option = re!(r#"(?:rsa_keygen_bits|dsa_paramgen_bits|dh_paramgen_prime_len)["']?\s*(?:=>|:)\s*["']?(\w+)"#);
    let curve_option = re!(format!(r#"ec_paramgen_curve["']?\s*(?:=>|:)\s*({STRING}|{NAME})"#));
    let group_option = re!(r#"(?:dh_param|group)["']?\s*(?:=>|:)\s*["'](?:ffdhe|modp_)(\d{4})["']"#);
    for again in 0..4 {
        let mut changed = false;
        for c in &constructs {
            let (end, spans) = arguments(&f.bare, c.end);
            let mut size: Option<Value> = None;
            let mut on_curve: Option<String> = None;
            let found: Vec<(String, Option<Value>)>;
            if let Some(class) = &c.class {
                found = vec![(class.clone(), None)];
                if let Some(&first) = spans.first() {
                    if class != "EC" {
                        size = f.integer(first.0, first.1).map(Value::from);
                    } else {
                        on_curve = curve(&f.values(first.0, first.1, 0));
                        let word = word_of(&f, first);
                        if on_curve.is_none() && hit(is_name, &word) {
                            on_curve = f.key(&word, c.start).filter(|k| k.0 == "EC").and_then(|k| k.2);
                        }
                    }
                }
            } else if c.method == "read" || spans.is_empty() {
                found = vec![];
            } else {
                let first = spans[0];
                let mut named = families(f.values(first.0, first.1, 0));
                let word = word_of(&f, first);
                if named.is_empty() && hit(is_held, &word) {
                    if let Some(k) = f.key(&word, c.start) {
                        named = vec![(k.0, None)];
                        size = k.1;
                        on_curve = k.2;
                    }
                }
                found = named;
                let options = f.code[first.1..end].to_string();
                if let Some(m) = one(size_option, &options) {
                    let (a, b) = at(&m, 1);
                    size = f.integer(first.1 + a, first.1 + b).map(Value::from);
                }
                if let Some(m) = one(group_option, &options) {
                    size = m[1].parse::<i64>().ok().map(Value::from);
                }
                if let Some(m) = one(curve_option, &options) {
                    let (a, b) = at(&m, 1);
                    on_curve = curve(&f.values(first.1 + a, first.1 + b, 0));
                }
            }
            let pq = found.first().is_some_and(|k| PQ.contains(&k.0.as_str()));
            if !pq && !size.as_ref().and_then(Value::as_i64).is_some_and(|s| SIZES.contains(&s)) {
                size = None;
            }
            let bits = on_curve.as_deref().and_then(|c| c.get(2..)).filter(|n| ["256", "384", "521"].contains(n)).map(|n| json!(n.parse::<i64>().unwrap()));
            let keys: Vec<Key> = found
                .into_iter()
                .map(|(family, said)| {
                    let curved = on_curve.clone().filter(|_| family == "EC");
                    (family, said.or(bits.clone()).or(size.clone()), curved)
                })
                .collect();
            if again == 0 || changed || c.class.is_none() {
                for key in &keys {
                    let what = match &c.class {
                        Some(class) => format!("PKey::{class}{}.{}", if c.group { "::Group" } else { "" }, c.method),
                        None => format!("PKey.{}", c.method),
                    };
                    let said = match &c.nacl {
                        Some(nacl) => format!("{}: {nacl}", key.0),
                        None => format!("{} key: OpenSSL::{what}", key.0),
                    };
                    out.row(&f, c.start, end, &key.0, said, &said_by(&key.0, Some(key)), None);
                }
            }
            if keys.len() != 1 {
                continue;
            }
            let key = &keys[0];
            if again == 0 && !c.group {
                if let Some(m) = one(chained, &f.bare[end..]) {
                    let method = m[1].to_string();
                    out.used(&f, end + at(&m, 1).0, &method, Some(key), "the key made here");
                }
            }
            let on = end + one(tail, &f.bare[end..]).map_or(0, |m| at(&m, 0).1);
            let before = |n: usize| &f.bare[c.start.saturating_sub(n)..c.start];
            let names: Vec<String> = if let Some(m) = one(also_assigned_to, before(200)) {
                vec![m[1].to_string(), m[2].to_string()]
            } else {
                one(assigned_to, before(200)).map(|m| m[1].to_string()).into_iter().collect()
            };
            let method = one(returned, before(300)).map(|m| m[1].to_string()).filter(|_| hit(ends, &f.bare[on..]));
            for name in names {
                changed |= f.bind(&name, c.start, key);
            }
            if let Some(name) = method {
                let slot = f.slot((-2, name));
                changed |= f.hold(slot, key);
            }
        }
        let copies: Vec<(usize, String)> = all(copy, &f.bare).map(|m| (at(&m, 0).0, m[0].to_string())).collect();
        for (start, text) in copies {
            let text = text.trim_end_matches([' ', '\t', ';']);
            let Some(m) = one(re!(r"[ \t]*(?:\|\|)?=[ \t]*"), text) else { continue };
            let (a, b) = at(&m, 0);
            let (left, right) = (&text[..a], &text[b..]);
            let right = right.strip_prefix("self.").unwrap_or(right);
            let (right, part) = right.split_once('.').unwrap_or((right, ""));
            // EC's public_key is an EC::Point, not a key.
            if let Some(key) = f.key(right, start).filter(|k| left != right && !(k.0 == "EC" && part == "public_key")) {
                changed |= f.bind(left, start, &key);
            }
        }
        for place in 0..f.defs.len() {
            for p in f.defs[place].params.clone() {
                let Some(m) = one(re!(r"\A[*&]*([a-z_]\w*)"), &p) else { continue };
                let name = m[1].to_string();
                for (a, b) in f.arguments_for(place, &name) {
                    let word = word_of(&f, (a, b));
                    if !hit(is_held, &word) {
                        continue;
                    }
                    if let Some(key) = f.key(&word, a) {
                        let slot = f.slot((place as i64 + 1, name.clone()));
                        changed |= f.hold(slot, &key);
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    let is_unique = |m: &str| UNIQUE.iter().any(|u| u.0 == m);
    for m in all(re!(format!(r"(?<![\w.:@$])((?:self\.)?{NAME})\s*&?\.\s*({})(?![\w?!=:]|\s*=[^=~>])", methods())), &f.bare) {
        if is_unique(&m[2]) {
            continue;
        }
        if let Some(key) = f.key(&m[1], at(&m, 0).0) {
            out.used(&f, at(&m, 2).0, &m[2], Some(&key), &format!("the key {} holds", &m[1]));
        }
    }
    // PKCS7.sign(cert, key, data), OCSP#sign(cert, key), Timestamp::Factory#create_timestamp(key, ...).
    let with = all(re!(format!(r"\.\s*(sign|verify)[ \t]*[( ][ \t]*({NAME})[ \t]*(?=[,)\n])")), &f.bare)
        .chain(all(re!(format!(r"\.\s*(sign)[ \t]*[( ]\s*(?:[^(),\n]|\([^()\n]*\))+,\s*({NAME})\s*(?=[,)\n])")), &f.bare))
        .chain(all(re!(format!(r"\.\s*(create_timestamp)[ \t]*[( ]\s*({NAME})\s*(?=,)")), &f.bare));
    for m in with {
        let Some(key) = f.key(&m[2], at(&m, 0).0) else { continue };
        let Some(family) = signature_family(&key.0) else { continue };
        let start = at(&m, 1).0;
        out.row(&f, start, start + 1, family, format!("{family}: {} with the key {} holds", m[1].replace("create_", "sign "), &m[2]), &said_by(family, Some(&key)), Some(if &m[1] == "verify" { "verify" } else { "sign" }));
    }
    let mut wrong: BTreeSet<usize> = BTreeSet::new();
    let unique_names: Vec<&str> = UNIQUE.iter().map(|u| u.0).collect();
    let mut last = 0;
    for m in all(re!(format!(r#"\.\s*({})[ \t]*[(\w@"']"#, unique_names.join("|"))), &f.bare) {
        let (method, start) = (&m[1], at(&m, 1).0);
        let before = before_the_dot(&f.bare[last..at(&m, 0).0]);
        last = at(&m, 0).1;
        let name = one(re!(format!(r"(?:self\.)?{NAME}\Z")), before).map(|n| n[0].to_string());
        let key = name.as_ref().and_then(|n| f.key(n, start));
        if key.is_none() && f.defs.iter().any(|d| d.name == *method) {
            continue; // a method of this file's own class by the same name
        }
        let on = if key.is_some() { format!("the key {} holds", name.unwrap()) } else { "a key".to_string() };
        out.used(&f, start, method, key.as_ref().filter(|k| ["EC", "RSA", "DSA"].contains(&k.0.as_str())), &on);
        wrong.insert(f.line(start));
    }
    let Rows { findings, added, .. } = out;
    let mut kept: Vec<Finding> = findings
        .into_iter()
        .filter(|r| {
            let text = if r.line >= 1 && r.line <= ctx.lines.len() { ctx.lines[r.line - 1].as_str() } else { "" };
            if !wrong.contains(&r.line) || (r.algorithm != "DSA" && r.algorithm != "DH") {
                return true;
            }
            let rest = re!(r"dsa_(?:sign|verify)_asn1|dh_compute_key").replace_all(text, "");
            rest == text || hit(re!(r"(?i)(?<![a-z])(?:dsa|dh|diffie)(?![a-z])"), &rest)
        })
        .collect();
    kept.extend(added);
    kept.sort_by_key(|r| r.line);
    kept
}
