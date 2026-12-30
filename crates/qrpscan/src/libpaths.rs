//! `libpaths.py`: what a name of a library is, followed to the call: the reading of the `exact` entries of
//! `libcalls`. A port function by function, on the file folded to ASCII; no regular expression.

use crate::declared::File;
use crate::libcalls::Lib;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

pub(crate) const CALL: &str = "()";
const DEEP: usize = 12;
const MOST: usize = 1000;
const CONTROL: &[&str] = &["if", "while", "for", "switch", "with", "catch", "return", "match", "await", "typeof"];
const BEFORE_A_VALUE: &[&str] = &["await", "new", "mut", "try", "ref", "typeof", "async", "yield", "return"];

fn own(lang: &str) -> &'static [&'static str] {
    match lang {
        "js" => &["function", "class", "interface", "enum", "namespace"],
        "py" => &["def", "class", "for", "as", "global", "nonlocal", "del"],
        "go" => &["func", "type"],
        _ => &["fn", "struct", "enum", "trait", "mod", "union", "for"],
    }
}

fn given(lang: &str) -> &'static [&'static str] {
    match lang {
        "js" => &["const", "let", "var", "import", "type"],
        "py" => &[],
        "go" => &["var", "const"],
        _ => &["let", "const", "static", "mut", "type"],
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Value {
    /// The entry's module this comes from.
    pub(crate) module: String,
    /// From the module: names, and CALL for each call.
    pub(crate) path: Vec<String>,
    /// The `(` of the first call, whose arguments may name the curve; -1 for none.
    pub(crate) made: isize,
}

impl Value {
    fn new(module: &str, path: Vec<String>) -> Value {
        Value { module: module.into(), path, made: -1 }
    }
    fn with(&self, name: &str) -> Value {
        let mut v = self.clone();
        v.path.push(name.into());
        v
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Operation {
    pub(crate) position: isize,
    pub(crate) opener: isize,
    pub(crate) value: Value,
}

#[derive(Clone, Debug)]
struct Event {
    at: isize,
    lo: isize,
    hi: isize,
    value: isize,
    member: String,
    typed: bool,
    declares: bool,
}

pub(crate) struct Reader<'a> {
    pub(crate) f: File<'a>,
    lang: &'a str,
    modules: Vec<String>,
    /// In the order they were bound, as a Python dictionary keeps them.
    roots: Vec<(String, Value)>,
    heads: Vec<isize>,
    skip: Vec<(isize, isize)>,
    known: RefCell<HashMap<String, Rc<Vec<Event>>>>,
    fields: RefCell<HashMap<String, Option<Value>>>,
    meant: RefCell<HashMap<isize, Option<Value>>>,
}

fn wordy(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

fn spacy(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Python's str.split() of text folded to ASCII.
fn split(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_ascii_whitespace() || matches!(c, '\x0b' | '\x1c'..='\x1f')).filter(|w| !w.is_empty()).collect()
}

fn digits(text: &str) -> bool {
    text.bytes().all(|c| c.is_ascii_digit())
}

impl<'a> Reader<'a> {
    pub(crate) fn new(text: &str, ext: &'a str, lang: &'a str, modules: Vec<String>) -> Reader<'a> {
        let mut modules: Vec<String> = modules.into_iter().collect::<HashSet<_>>().into_iter().collect();
        modules.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        let mut r = Reader {
            f: File::new(text, ext),
            lang,
            modules,
            roots: vec![],
            heads: vec![],
            skip: vec![],
            known: Default::default(),
            fields: Default::default(),
            meant: Default::default(),
        };
        match lang {
            "js" => r.js(),
            "py" => r.py(),
            "go" => r.go(),
            _ => r.rs(),
        }
        r
    }

    // -- characters

    fn b(&self) -> &[u8] {
        self.f.bare.as_bytes()
    }

    fn n(&self) -> isize {
        self.f.bare.len() as isize
    }

    /// The character here; 0 outside the file.
    fn c(&self, at: isize) -> u8 {
        if at < 0 { 0 } else { self.b().get(at as usize).copied().unwrap_or(0) }
    }

    fn cut(&self, a: isize, b: isize) -> &str {
        let (a, b) = (a.max(0).min(self.n()), b.max(0).min(self.n()));
        if a < b { &self.f.bare[a as usize..b as usize] } else { "" }
    }

    fn starts(&self, at: isize, text: &str) -> bool {
        self.cut(at, at + text.len() as isize) == text
    }

    fn opener(&self, at: isize) -> isize {
        self.f.opener(at.max(0) as usize).map_or(-1, |x| x as isize)
    }

    fn closer(&self, at: isize) -> isize {
        self.f.closer(at as usize) as isize
    }

    fn line_of(&self, at: isize) -> usize {
        self.f.line_of(at.max(0) as usize)
    }

    fn span(&self, line: usize) -> (isize, isize) {
        let (a, b) = self.f.span(line);
        (a as isize, b as isize)
    }

    fn before(&self, at: isize) -> isize {
        let mut at = at - 1;
        while at >= 0 && spacy(self.c(at)) {
            at -= 1;
        }
        at
    }

    fn after(&self, mut at: isize) -> isize {
        while at < self.n() && spacy(self.c(at)) {
            at += 1;
        }
        at
    }

    fn near(&self, mut at: isize) -> isize {
        while at < self.n() && matches!(self.c(at), b' ' | b'\t') {
            at += 1;
        }
        at
    }

    fn end(&self, mut at: isize) -> isize {
        while at < self.n() && wordy(self.c(at)) {
            at += 1;
        }
        at
    }

    fn word(&self, at: isize) -> &str {
        self.cut(at, self.end(at))
    }

    fn word_before(&self, at: isize) -> (&str, isize) {
        let end = self.before(at) + 1;
        let mut start = end;
        while start > 0 && wordy(self.c(start - 1)) {
            start -= 1;
        }
        (self.cut(start, end), start)
    }

    fn is_member(&self, at: isize) -> bool {
        let p = self.before(at);
        if p < 0 {
            return false;
        }
        if self.c(p) == b'.' {
            return self.cut(p - 2, p) != "..";
        }
        self.c(p) == b':' && p > 0 && self.c(p - 1) == b':'
    }

    fn places(&self, name: &str) -> Vec<isize> {
        self.f.places(name).iter().take(MOST).map(|p| *p as isize).collect()
    }

    fn skipped(&self, at: isize) -> bool {
        self.skip.iter().any(|(a, z)| *a <= at && at < *z)
    }

    // -- imports

    fn bind(&mut self, name: &str, value: Value) {
        match self.roots.iter_mut().find(|(k, _)| k == name) {
            Some(e) => e.1 = value,
            None => self.roots.push((name.into(), value)),
        }
    }

    fn root(&self, name: &str) -> Option<&Value> {
        self.roots.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn module(&self, name: &str, sep: &str) -> Option<(String, Vec<String>)> {
        for m in &self.modules {
            if name == m {
                return Some((m.clone(), vec![]));
            }
            if self.lang != "go" {
                if let Some(rest) = name.strip_prefix(m.as_str()).and_then(|r| r.strip_prefix(sep)) {
                    let path = if self.lang == "js" { vec![] } else { rest.split(sep).filter(|p| !p.is_empty()).map(String::from).collect() };
                    return Some((m.clone(), path));
                }
            }
        }
        None
    }

    /// The module a string literal names.
    fn named(&self, a: usize, b: usize) -> Option<(String, Vec<String>)> {
        self.module(if a + 1 < b { &self.f.text[a + 1..b - 1] } else { "" }, "/")
    }

    fn js(&mut self) {
        for (a, b) in self.f.strings.clone() {
            let Some(found) = self.named(a, b) else { continue };
            let (a, b) = (a as isize, b as isize);
            let module = Value::new(&found.0, vec![]);
            let p = self.before(a);
            if p >= 0 && self.c(p) == b'(' {
                let (head, start) = self.word_before(p);
                if head == "require" || head == "import" {
                    self.heads.push(start);
                }
                continue;
            }
            let (head, start) = self.word_before(a);
            if head != "from" {
                continue;
            }
            let first = self.import_word(start);
            if first < 0 {
                continue;
            }
            self.skip.push((first, b));
            self.clause(first + 6, start, module);
        }
    }

    fn import_word(&self, at: isize) -> isize {
        let mut i = at - 1;
        while i >= 0 && (wordy(self.c(i)) || spacy(self.c(i)) || b"{},*".contains(&self.c(i))) {
            if i >= 5 && self.cut(i - 5, i + 1) == "import" && (i < 6 || !wordy(self.c(i - 6))) && !(i + 1 < self.n() && wordy(self.c(i + 1))) {
                return i - 5;
            }
            i -= 1;
        }
        -1
    }

    fn clause(&mut self, at: isize, to: isize, module: Value) {
        let (mut inside, mut words): (bool, Vec<String>) = (false, vec![]);
        let mut found: Vec<(String, Value)> = vec![];
        let mut give = |words: &mut Vec<String>, inside: bool| {
            if words.first().is_some_and(|w| w != "type") || words.len() == 1 {
                let bound = words.last().unwrap().clone();
                let value = if words[0] == "*" || !inside || words[0] == "default" { module.clone() } else { Value::new(&module.module, vec![words[0].clone()]) };
                found.push((bound, value));
            }
            words.clear();
        };
        let mut i = self.after(at);
        if self.word(i) == "type" && self.word(self.after(i + 4)) != "from" && self.c(self.after(i + 4)) != b',' {
            return;
        }
        while i < to {
            let c = self.c(i);
            if wordy(c) {
                words.push(self.word(i).to_string());
                i = self.end(i);
                continue;
            }
            if c == b'*' {
                words.push("*".into());
            } else if b"{},".contains(&c) {
                give(&mut words, inside);
                inside = c == b'{' || inside && c != b'}';
            }
            i += 1;
        }
        give(&mut words, inside);
        for (k, v) in found {
            self.bind(&k, v);
        }
    }

    fn py(&mut self) {
        let mut found: Vec<(String, Value)> = vec![];
        let mut skip = vec![];
        for first in ["import", "from"] {
            for at in self.f.places(first).iter().map(|p| *p as isize) {
                let (start, _) = self.span(self.line_of(at));
                let lead = self.cut(start, at).trim_matches(blank);
                if !lead.is_empty() && !lead.ends_with([';', ':']) {
                    continue;
                }
                if first == "from" {
                    let i = self.near(at + 4);
                    let mut j = i;
                    while j < self.n() && (wordy(self.c(j)) || self.c(j) == b'.') {
                        j += 1;
                    }
                    let k = self.near(j);
                    let Some(module) = self.module(self.cut(i, j), ".") else { continue };
                    if self.word(k) != "import" {
                        continue;
                    }
                    let k = self.near(k + 6);
                    let end = if self.c(k) == b'(' { self.closer(k) } else { self.line_end(k) };
                    skip.push((at, end));
                    for part in self.cut(k, end).trim_matches(['(', ')']).split(',') {
                        let part = part.replace('\\', " ");
                        let words = split(&part);
                        if !words.is_empty() && words[0] != "*" {
                            let mut path = module.1.clone();
                            path.push(words[0].into());
                            found.push((words[words.len() - 1].into(), Value::new(&module.0, path)));
                        }
                    }
                    continue;
                }
                let k = at + 6;
                let end = self.line_end(k);
                for part in self.cut(k, end).split(',') {
                    let words = split(part);
                    let Some(module) = words.first().and_then(|w| self.module(w, ".")) else { continue };
                    skip.push((at, end));
                    if words.len() == 3 && words[1] == "as" {
                        found.push((words[2].into(), Value::new(&module.0, module.1)));
                    } else if words.len() == 1 && !module.0.contains('.') {
                        found.push((module.0.clone(), Value::new(&module.0, vec![])));
                    }
                }
            }
        }
        self.skip.extend(skip);
        for (k, v) in found {
            self.bind(&k, v);
        }
    }

    fn line_end(&self, mut at: isize) -> isize {
        loop {
            let (_, end) = self.span(self.line_of(at));
            if let Some(i) = self.cut(at, end).find(';') {
                return at + i as isize;
            }
            if !self.cut(at, end).trim_end_matches([' ', '\t', '\r']).ends_with('\\') || end >= self.n() {
                return end;
            }
            at = end + 1;
        }
    }

    fn go(&mut self) {
        for (a, b) in self.f.strings.clone() {
            let Some(found) = self.named(a, b) else { continue };
            let (a, b) = (a as isize, b as isize);
            let (start, _) = self.span(self.line_of(a));
            let name = {
                let mut words = split(self.cut(start, a));
                if words.first() == Some(&"import") {
                    words.remove(0);
                } else {
                    let opener = self.opener(a);
                    if opener < 0 || self.c(opener) != b'(' || self.word_before(opener).0 != "import" {
                        continue;
                    }
                }
                if words.first() == Some(&"(") {
                    words.remove(0);
                }
                let parts: Vec<&str> = found.0.split('/').collect();
                let mut last = parts[parts.len() - 1];
                if parts.len() > 1 && last.strip_prefix('v').is_some_and(|d| !d.is_empty() && digits(d)) {
                    last = parts[parts.len() - 2];
                }
                words.first().map_or_else(|| last.replace('-', "_"), |w| w.to_string())
            };
            self.skip.push((start, b));
            if name != "_" {
                self.bind(&name, Value::new(&found.0, vec![]));
            }
        }
    }

    fn rs(&mut self) {
        for m in self.modules.clone() {
            if self.root(&m).is_none() {
                self.bind(&m, Value::new(&m, vec![]));
            }
        }
        for at in self.f.places("use").iter().map(|p| *p as isize).collect::<Vec<_>>() {
            let p = self.before(at);
            if p >= 0 && !b";{}])".contains(&self.c(p)) && self.word_before(at).0 != "pub" {
                continue;
            }
            let Some(end) = self.f.bare[at as usize..].find(';').map(|i| at + i as isize) else { continue };
            self.skip.push((at, end));
            self.tree(at + 3, end, &[], 0);
        }
    }

    fn tree(&mut self, at: isize, to: isize, prefix: &[String], depth: usize) {
        let mut i = at;
        while i < to {
            let (mut path, mut words, mut j): (Vec<String>, Vec<String>, isize) = (prefix.to_vec(), vec![], i);
            while j < to && self.c(j) != b',' {
                if wordy(self.c(j)) {
                    words.push(self.word(j).into());
                    j = self.end(j);
                    continue;
                }
                if self.c(j) == b'{' {
                    let close = self.closer(j).min(to);
                    if depth < DEEP {
                        self.tree(j + 1, close, &[prefix, &words].concat(), depth + 1);
                    }
                    words.clear();
                    path.clear();
                    j = close;
                } else if self.c(j) == b'*' {
                    let star = [prefix, &words].concat();
                    if star.first().is_some_and(|m| self.modules.contains(m)) {
                        let key = format!("*{}", star.join("::"));
                        if self.root(&key).is_none() {
                            self.bind(&key, Value::new(&star[0], star[1..].to_vec()));
                        }
                    }
                    words.clear();
                    path.clear();
                }
                j += 1;
            }
            if let Some(mut bound) = words.last().cloned() {
                if words.len() > 2 && words[words.len() - 2] == "as" {
                    words.truncate(words.len() - 2);
                }
                path.extend(words);
                if path.last().is_some_and(|w| w == "self") {
                    path.pop();
                    if bound == "self" {
                        if let Some(last) = path.last() {
                            bound = last.clone();
                        }
                    }
                }
                if path.first().is_some_and(|m| self.modules.contains(m)) {
                    self.bind(&bound, Value::new(&path[0], path[1..].to_vec()));
                } else {
                    self.roots.retain(|(k, _)| *k != bound);
                }
            }
            i = j + 1;
        }
    }

    // -- who a name is

    fn around(&self, at: isize) -> (isize, isize) {
        if self.lang == "py" {
            return self.function(at);
        }
        let mut o = self.opener(at);
        while o >= 0 && self.c(o) != b'{' {
            o = self.opener(o);
        }
        if o >= 0 { (o, self.closer(o)) } else { (-1, self.n()) }
    }

    fn function(&self, mut at: isize) -> (isize, isize) {
        let mut o = self.opener(at);
        while o >= 0 {
            at = o;
            o = self.opener(o);
        }
        let mut n = self.line_of(at);
        let (start, end) = self.span(n);
        let text = self.cut(start, end);
        let mut depth = text.len() - text.trim_start_matches(blank).len();
        while n > 0 && depth > 0 {
            n -= 1;
            let (start, end) = self.span(n);
            let text = self.cut(start, end);
            let body = text.trim_start_matches(blank);
            let here = text.len() - body.len();
            if body.trim_matches('\r').is_empty() || here >= depth || self.opener(start) >= 0 {
                continue;
            }
            depth = here;
            if body.starts_with("def ") || body.starts_with("async def ") {
                return (start, self.body(n));
            }
        }
        (-1, self.n())
    }

    fn body(&self, line: usize) -> isize {
        let (start, _) = self.span(line);
        let last = match self.f.bare[start as usize..].find('(') {
            Some(i) => self.line_of(self.closer(start + i as isize).min(self.n() - 1)),
            None => line,
        };
        let mut n = last + 1;
        while n < self.f.starts.len() {
            let (a, b) = self.span(n);
            if !self.cut(a, b).trim_matches([' ', '\t', '\r']).is_empty() {
                break;
            }
            n += 1;
        }
        if n >= self.f.starts.len() {
            return self.n();
        }
        let to = self.f.dedent(n);
        self.f.starts.get(to).map_or(self.n(), |s| *s as isize)
    }

    fn find(&self, c: char, a: isize, b: isize) -> isize {
        self.cut(a, b).find(c).map_or(-1, |i| a + i as isize)
    }

    fn parameter(&self, at: isize, end: isize) -> Option<(isize, isize)> {
        let nx = self.after(end);
        let q = self.before(at);
        if self.lang == "js" && self.starts(nx, "=>") {
            return Some((at, self.arrow(nx + 2)));
        }
        if self.lang == "rs" && self.c(q) == b'|' && b"|,:".contains(&self.c(nx)) {
            let (_, stop) = self.span(self.line_of(at));
            let brace = self.find('{', nx, stop);
            return Some((at, if brace >= 0 { self.closer(brace) } else { stop }));
        }
        if self.lang == "py" && b",:=".contains(&self.c(nx)) {
            let (start, stop) = self.span(self.line_of(at));
            if let Some(i) = self.cut(start, at).rfind("lambda") {
                if !self.cut(start + i as isize, at).contains(':') {
                    return Some((start + i as isize, stop));
                }
            }
        }
        let mut o = self.opener(at);
        while o >= 0 && b"{[".contains(&self.c(o)) && self.lang == "js" {
            if self.c(nx) == b':' && self.c(o) == b'{' {
                return None;
            }
            let (up, q) = (self.opener(o), self.before(o));
            if up < 0 || q < 0 || !b"({[,:".contains(&self.c(q)) {
                return None;
            }
            o = up;
        }
        if o < 0 || self.c(o) != b'(' {
            return None;
        }
        let close = self.closer(o);
        let (name, start) = self.word_before(o);
        let mut then = self.after(close + 1);
        if self.lang == "js" {
            if name == "catch" && self.c(then) == b'{' {
                return Some((o, self.closer(then)));
            }
            if CONTROL.contains(&name) || !b"(,{[.:".contains(&self.c(q)) && !["private", "public", "protected", "readonly"].contains(&self.word_before(at).0) {
                return None;
            }
            if self.c(then) == b':' {
                while then < self.n() && !b";{)}\n".contains(&self.c(then)) && !self.starts(then, "=>") {
                    then += 1;
                }
            }
            if self.starts(then, "=>") {
                return Some((o, self.arrow(then + 2)));
            }
            return (self.c(then) == b'{' && nx < self.n() && b",):=?}]".contains(&self.c(nx))).then(|| (o, self.closer(then)));
        }
        if self.lang == "py" {
            if self.word_before(start).0 != "def" || !b"(,*".contains(&self.c(q)) || !b",):=".contains(&self.c(nx)) {
                return None;
            }
            return Some((o, self.body(self.line_of(start))));
        }
        let (line, _) = self.span(self.line_of(o));
        let keyword = if self.lang == "go" { "func" } else { "fn" };
        if self.lang == "rs" && self.c(nx) != b':' || !b"(,".contains(&self.c(q)) && self.word_before(at).0 != "mut" {
            return None;
        }
        if !split(&self.cut(line, o).replace(['(', '<'], " ")).contains(&keyword) && name != keyword {
            return None;
        }
        let mut i = close + 1;
        while i < self.n() && !b";{".contains(&self.c(i)) {
            i = if b"([".contains(&self.c(i)) { self.closer(i) + 1 } else { i + 1 };
        }
        (self.c(i) == b'{').then(|| (o, self.closer(i)))
    }

    fn arrow(&self, at: isize) -> isize {
        let mut at = self.after(at);
        if self.c(at) == b'{' {
            return self.closer(at);
        }
        while at < self.n() && !b";,)]}".contains(&self.c(at)) {
            at = if b"([{".contains(&self.c(at)) { self.closer(at) + 1 } else { at + 1 };
        }
        at
    }

    fn equals(&self, at: isize) -> isize {
        let mut i = self.after(at);
        if self.lang == "go" {
            if self.starts(i, ":=") {
                return i + 2;
            }
            while i < self.n() && !b"=\n(){;:".contains(&self.c(i)) {
                i += 1;
            }
        } else if self.c(i) == b':' && self.c(i + 1) != b':' {
            let mut depth = 0;
            while i < self.n() && !b";\n{)".contains(&self.c(i)) {
                depth += b"<[".contains(&self.c(i)) as i32 - b">]".contains(&self.c(i)) as i32;
                if self.c(i) == b'=' && depth <= 0 {
                    break;
                }
                i += 1;
            }
        } else if self.lang == "rs" && self.c(i) == b'<' {
            return -1;
        }
        if self.c(i) == b'=' && !b"=>~".contains(&self.c(i + 1)) { i + 1 } else { -1 }
    }

    fn apart(&self, at: isize, end: isize) -> Option<Event> {
        let o = self.opener(at);
        if o < 0 || !(if self.lang == "js" { b"{[" as &[u8] } else { b"(" }).contains(&self.c(o)) {
            return None;
        }
        let (keyword, start) = self.word_before(o);
        if !given(self.lang).contains(&keyword) && !(self.lang == "rs" && (keyword == "Ok" || keyword == "Some")) {
            return None;
        }
        let mut value = self.equals(self.closer(o) + 1);
        if self.c(self.after(end)) == b':' && self.lang == "js" {
            return None;
        }
        let mut member = String::new();
        if self.lang == "js" {
            member = self.cut(at, end).into();
            let p = self.before(at);
            if self.c(o) == b'[' || self.c(p) == b'.' {
                member.clear();
                value = -1;
            } else if self.c(p) == b':' {
                member = self.word_before(p).0.into();
            }
        }
        let (lo, hi) = self.around(start);
        Some(Event { at, lo, hi, value, member, typed: false, declares: true })
    }

    fn tuple(&self, at: isize, end: isize) -> isize {
        let (start, stop) = self.span(self.line_of(at));
        let head = self.cut(start, at).trim_matches([' ', '\t', '(']).replace(',', " , ");
        let mut words = split(&head);
        if self.lang == "go" && words.first() == Some(&"var") {
            words.remove(0);
        }
        if self.lang == "go" && words.first().is_some_and(|w| ["if", "for", "switch"].contains(w)) {
            words.remove(0);
        }
        if words.len() % 2 != 0 || words.iter().enumerate().any(|(n, w)| (*w == ",") != (n % 2 == 1) || *w != "," && !w.bytes().all(wordy)) {
            return -1;
        }
        let mut i = end;
        while i < stop && (wordy(self.c(i)) || b" \t,)".contains(&self.c(i))) {
            i += 1;
        }
        let equals = self.c(i) == b'=' && self.c(i + 1) != b'=';
        if self.lang == "go" {
            return if self.starts(i, ":=") { i + 2 } else if equals { i + 1 } else { -1 };
        }
        if self.c(i) == b':' {
            return self.equals(end);
        }
        if equals { i + 1 } else { -1 }
    }

    fn events(&self, name: &str) -> Rc<Vec<Event>> {
        if let Some(e) = self.known.borrow().get(name) {
            return e.clone();
        }
        let mut found: Vec<Event> = self.places(name).into_iter().filter_map(|at| self.event(name, at)).collect();
        for n in 0..found.len() {
            if !found[n].declares {
                let at = found[n].at;
                // The first of the innermost, as Python's max.
                let mut held: Option<(isize, isize)> = None;
                for d in found.iter().filter(|d| d.declares && d.lo < at && at < d.hi) {
                    if held.is_none_or(|h| d.lo > h.0) {
                        held = Some((d.lo, d.hi));
                    }
                }
                if let Some((lo, hi)) = held.or_else(|| (self.lang == "js" || self.lang == "go").then(|| (-1, self.n()))) {
                    found[n].lo = lo;
                    found[n].hi = hi;
                }
            }
        }
        let found = Rc::new(found);
        self.known.borrow_mut().insert(name.into(), found.clone());
        found
    }

    fn event(&self, name: &str, at: isize) -> Option<Event> {
        if self.is_member(at) || self.skipped(at) {
            return None;
        }
        let end = at + name.len() as isize;
        let make = |(lo, hi): (isize, isize), value: isize, typed: bool, declares: bool| Some(Event { at, lo, hi, value, member: String::new(), typed, declares });
        if let Some(held) = self.parameter(at, end) {
            let nx = self.after(end);
            let typed = if self.c(nx) == b':' && self.lang != "js" {
                nx + 1
            } else if self.lang == "go" && nx < self.n() && !b",)".contains(&self.c(nx)) {
                nx
            } else {
                -1
            };
            return make(held, typed, true, true);
        }
        let (mut said, start) = self.word_before(at);
        if given(self.lang).contains(&said) {
            if self.lang == "go" && self.line_of(start) != self.line_of(at) {
                said = "";
            } else {
                if said == "mut" && self.word_before(start).0 != "let" {
                    return None;
                }
                let value = self.equals(end);
                let around = self.around(start);
                let near = self.near(end);
                if value < 0 && self.lang == "go" && near < self.n() && !b"\n\r".contains(&self.c(near)) {
                    return make(around, near, true, true);
                }
                if self.lang == "js" && ["of", "in"].contains(&self.word(self.after(end))) {
                    let o = self.opener(at);
                    let then = if o >= 0 { self.after(self.closer(o) + 1) } else { -1 };
                    let within = then >= 0 && self.c(o) == b'(' && self.c(then) == b'{';
                    return make(if within { (o, self.closer(then)) } else { around }, -1, false, true);
                }
                return make(around, if value >= 0 { value } else { -2 }, false, true);
            }
        }
        if own(self.lang).contains(&said) {
            if self.lang == "rs" && said == "for" && self.word(self.after(end)) != "in" {
                return None;
            }
            return make(self.around(start), -1, false, true);
        }
        if let Some(e) = self.apart(at, end) {
            return Some(e);
        }
        if self.lang == "py" || self.lang == "go" {
            let opener = self.opener(at);
            if opener >= 0 && self.c(opener) == b'(' && !self.word_before(opener).0.is_empty() {
                return None;
            }
            if opener >= 0 && (self.c(opener) == b'[' || self.lang == "py" && self.c(opener) == b'{') {
                return None;
            }
            let value = self.tuple(at, end);
            if value < 0 {
                return None;
            }
            return make(self.around(at), value, false, self.lang == "py" || self.cut(value - 2, value) == ":=");
        }
        let p = self.before(at);
        if p >= 0 && !b";{})".contains(&self.c(p)) && !self.cut(p + 1, at).contains('\n') {
            return None;
        }
        let nx = self.after(end);
        if self.c(nx) == b'=' && !b"=>".contains(&self.c(nx + 1)) {
            return make(self.around(at), nx + 1, false, false);
        }
        None
    }

    fn who(&self, name: &str, at: isize, deep: usize) -> Option<Value> {
        if deep > DEEP {
            return None;
        }
        let events = self.events(name);
        let mut held: Vec<&Event> = events.iter().filter(|e| e.lo < at && at < e.hi && e.at != at).collect();
        if let Some(lo) = held.iter().map(|e| e.lo).max() {
            held.retain(|e| e.lo == lo && e.value != -2);
            let first = *held.first()?;
            let e = match held.iter().rev().find(|e| e.at < at) {
                Some(e) => *e,
                None if self.lang == "py" => return if lo < 0 { self.root(name).cloned() } else { None },
                None => first,
            };
            if let Some(v) = self.meant.borrow().get(&e.at) {
                return v.clone();
            }
            self.meant.borrow_mut().insert(e.at, None);
            let mut value = if e.value >= 0 { self.value(e.value, deep + 1) } else { None };
            if !e.member.is_empty() {
                value = value.map(|v| v.with(&e.member));
            }
            if e.typed {
                value = value.map(|v| v.with(CALL));
            }
            self.meant.borrow_mut().insert(e.at, value.clone());
            return value;
        }
        if let Some(v) = self.root(name) {
            return Some(v.clone());
        }
        self.roots.iter().find(|(k, _)| k.starts_with(['*', '.'])).map(|(_, v)| v.with(name))
    }

    fn field(&self, name: &str, deep: usize) -> Option<Value> {
        if let Some(v) = self.fields.borrow().get(name) {
            return v.clone();
        }
        self.fields.borrow_mut().insert(name.into(), None);
        let mut out: Vec<Option<Value>> = vec![];
        for at in self.places(name) {
            let end = at + name.len() as isize;
            let (p, nx) = (self.before(at), self.after(end));
            if p >= 0 && self.c(p) == b'.' && ["this", "self"].contains(&self.word_before(p).0) {
                let value = self.equals(end);
                if value >= 0 {
                    out.push(self.value(value, deep + 1));
                }
            } else if self.lang == "rs" && self.c(nx) == b':' && self.c(nx + 1) != b':' && !self.is_member(at) {
                let o = self.opener(at);
                if o >= 0 && self.c(o) == b'{' && self.structure(o) {
                    out.push(self.value(nx + 1, deep + 1).map(|v| v.with(CALL)));
                }
            }
        }
        if !out.is_empty() && out.iter().all(Option::is_some) {
            self.fields.borrow_mut().insert(name.into(), out[0].clone());
        }
        self.fields.borrow()[name].clone()
    }

    fn structure(&self, opener: isize) -> bool {
        let mut head = opener;
        while head > 0 && !b";{}".contains(&self.c(head - 1)) {
            head -= 1;
        }
        split(self.cut(head, opener)).contains(&"struct")
    }

    // -- what an expression is

    fn value(&self, mut at: isize, deep: usize) -> Option<Value> {
        loop {
            at = self.after(at);
            let c = self.c(at);
            if b"(&*".contains(&c) {
                at += 1;
            } else if c == b'\'' && self.lang == "rs" {
                at = self.end(at + 1);
            } else if BEFORE_A_VALUE.contains(&self.word(at)) {
                at = self.end(at);
            } else {
                break;
            }
        }
        let (mut value, mut end) = self.chain(at, deep, None)?;
        let mut after = self.after(end);
        while self.c(after) == b')' && self.lang == "js" {
            if self.c(self.after(after + 1)) != b'.' {
                break;
            }
            (value, end) = self.members(value, after + 1, None, -1);
            after = self.after(end);
        }
        Some(value)
    }

    fn head(&self, at: isize, deep: usize) -> Option<(Value, isize)> {
        let name = self.word(at);
        if name.is_empty() {
            return None;
        }
        let end = at + name.len() as isize;
        if self.heads.contains(&at) {
            let opener = self.after(end);
            let (a, b) = (self.after(opener + 1), self.closer(opener));
            let text = if a < b { self.f.text[a as usize..b as usize].trim_matches([' ', '\t', '\r', '\n']) } else { "" };
            let found = self.module(if text.len() > 1 { &text[1..text.len() - 1] } else { "" }, "/")?;
            return Some((Value::new(&found.0, vec![]), b + 1));
        }
        if (name == "this" || name == "self") && self.c(self.after(end)) == b'.' {
            let i = self.after(self.after(end) + 1);
            let field = self.word(i);
            return if field.is_empty() { None } else { self.field(field, deep).map(|v| (v, self.end(i))) };
        }
        self.who(name, at, deep).map(|v| (v, end))
    }

    fn chain(&self, at: isize, deep: usize, calls: Option<&mut Vec<Operation>>) -> Option<(Value, isize)> {
        let (value, end) = self.head(at, deep)?;
        Some(self.members(value, end, calls, at))
    }

    fn members(&self, mut value: Value, mut end: isize, mut calls: Option<&mut Vec<Operation>>, at: isize) -> (Value, isize) {
        let mut last = if at >= 0 { at } else { end };
        while value.path.len() < 40 {
            let i = if self.lang == "py" || self.lang == "go" { self.near(end) } else { self.after(end) };
            if self.lang == "rs" && self.c(i) == b'?' {
                end = i + 1;
                continue;
            }
            if self.lang == "js" && self.starts(i, "!.") {
                end = i + 1;
                continue;
            }
            if (self.lang == "js" || self.lang == "rs") && (self.c(i) == b'<' || self.starts(i, "::<")) {
                let close = self.generic(i + if self.c(i) == b':' { 2 } else { 0 });
                if close < 0 {
                    break;
                }
                end = close;
                continue;
            }
            if self.c(i) == b'(' {
                if self.line_of(i) != self.line_of(end) && !matches!(self.lang, "rs" | "js") {
                    break;
                }
                if let Some(calls) = calls.as_deref_mut() {
                    calls.push(Operation { position: last, opener: i, value: value.clone() });
                }
                value.path.push(CALL.into());
                if value.made < 0 {
                    value.made = i;
                }
                end = self.closer(i) + 1;
                continue;
            }
            let step = if self.c(i) == b'.' { 1 } else if self.starts(i, "::") || self.starts(i, "?.") { 2 } else { break };
            let j = self.after(i + step);
            let name = self.word(j);
            if name.is_empty() {
                break;
            }
            last = j;
            end = j + name.len() as isize;
            if name != "default" && name != "await" {
                value.path.push(name.to_string());
            }
        }
        (value, end)
    }

    fn generic(&self, at: isize) -> isize {
        let mut depth = 0;
        for i in at..self.n().min(at + 400) {
            let c = self.c(i);
            if c == b'<' {
                depth += 1;
            } else if c == b'>' {
                depth -= !b"-=".contains(&self.c(i - 1)) as i32;
                if depth == 0 {
                    return i + 1;
                }
            } else if b";{}+*/%".contains(&c) {
                return -1;
            }
        }
        -1
    }

    // -- all calls

    pub(crate) fn operations(&self) -> Vec<Operation> {
        let star = |n: &str| n.starts_with(['*', '.']);
        let mut names: Vec<String> = self.roots.iter().map(|(k, _)| k.clone()).filter(|k| !star(k)).collect();
        if self.roots.iter().any(|(k, _)| star(k)) {
            let mut called: Vec<String> = self.called().into_iter().collect();
            called.sort();
            names.extend(called);
        }
        let mut seen: HashSet<String> = names.iter().cloned().collect();
        let mut starts: HashSet<isize> = HashSet::new();
        let mut out: Vec<Operation> = vec![];
        let read = |at: isize, names: &mut Vec<String>, seen: &mut HashSet<String>, starts: &mut HashSet<isize>, out: &mut Vec<Operation>| {
            if !starts.insert(at) || self.chain(at, 0, Some(out)).is_none() {
                return;
            }
            for target in self.targets(at) {
                if seen.insert(target.clone()) {
                    names.push(target);
                }
            }
        };
        for at in &self.heads {
            read(*at, &mut names, &mut seen, &mut starts, &mut out);
        }
        let mut n = 0;
        while n < names.len() && n < MOST {
            let name = names[n].clone();
            n += 1;
            let field = name.starts_with('.');
            for at in self.places(name.trim_start_matches('.')) {
                if self.skipped(at) {
                    continue;
                }
                if field {
                    let p = self.before(at);
                    if p >= 0 && self.c(p) == b'.' {
                        let (owner, start) = self.word_before(p);
                        if (owner == "this" || owner == "self") && !self.is_member(start) {
                            read(start, &mut names, &mut seen, &mut starts, &mut out);
                        }
                    }
                } else if !self.is_member(at) {
                    read(at, &mut names, &mut seen, &mut starts, &mut out);
                    if let Some(word) = self.typed(at) {
                        if seen.insert(word.clone()) {
                            names.push(word);
                        }
                    }
                }
            }
        }
        let mut done: HashSet<Operation> = HashSet::new();
        out.retain(|o| done.insert(o.clone()));
        out.sort_by_key(|o| (o.position, o.opener));
        out
    }

    fn called(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for i in 0..self.n() {
            if self.c(i) == b'(' || self.lang == "rs" && self.starts(i, "::") {
                let (word, start) = self.word_before(i);
                if !word.is_empty() && !self.is_member(start) {
                    out.insert(word.to_string());
                }
            }
        }
        out
    }

    fn targets(&self, at: isize) -> Vec<String> {
        let mut i = at;
        let mut p;
        loop {
            p = self.before(i);
            if p < 0 {
                return vec![];
            }
            if b"(&*".contains(&self.c(p)) {
                let word = self.word_before(p).0;
                if self.c(p) == b'(' && !word.is_empty() && !BEFORE_A_VALUE.contains(&word) {
                    return vec![];
                }
                i = p;
                continue;
            }
            let (word, start) = self.word_before(i);
            if BEFORE_A_VALUE.contains(&word) && word != "return" {
                i = start;
                continue;
            }
            break;
        }
        if self.c(p) != b'=' || p > 0 && b"=!<>+-|".contains(&self.c(p - 1)) {
            return vec![];
        }
        p -= (p > 0 && self.c(p - 1) == b':') as isize;
        let mut start = p;
        while start > 0 && !b";\n".contains(&self.c(start - 1)) {
            start -= 1;
        }
        let opener = self.opener(p);
        let close = self.before(p);
        if close >= 0 && b"}])".contains(&self.c(close)) {
            start = start.min(self.opener(close));
        } else if opener >= start {
            start = opener + 1;
        }
        let (mut out, mut k) = (vec![], start.max(0));
        while k < p {
            if !wordy(self.c(k)) {
                k += 1;
                continue;
            }
            let word = self.word(k);
            let q = self.before(k);
            if q >= 0 && self.c(q) == b'.' && ["this", "self"].contains(&self.word_before(q).0) {
                out.push(format!(".{word}"));
            } else if !["const", "let", "var", "mut", "static", "export", "this", "self", "type"].contains(&word) && (word != "pub" || self.lang != "rs") {
                out.push(word.into());
            }
            k += word.len() as isize;
        }
        out
    }

    /// The parameter, variable or field (`.x`) whose type is written here.
    fn typed(&self, at: isize) -> Option<String> {
        if self.lang == "js" {
            return None;
        }
        let mut i = at;
        let mut p = -1;
        while i > 0 {
            p = self.before(i);
            if p < 0 {
                return None;
            }
            if b"&*".contains(&self.c(p)) {
                i = p;
                continue;
            }
            let (word, start) = self.word_before(i);
            if word == "mut" || self.lang == "rs" && start > 0 && self.c(start - 1) == b'\'' {
                i = start - (word != "mut") as isize;
                continue;
            }
            break;
        }
        if p < 0 {
            return None;
        }
        let (word, start) = if self.c(p) == b':' && self.lang != "go" {
            self.word_before(p)
        } else if self.lang == "go" && wordy(self.c(p)) {
            self.word_before(i)
        } else {
            return None;
        };
        if word.is_empty() || self.is_member(start) {
            return None;
        }
        if self.lang == "rs" {
            let o = self.opener(start);
            if o >= 0 && self.c(o) == b'{' && self.structure(o) {
                return Some(format!(".{word}"));
            }
        }
        Some(word.into())
    }

    fn arguments(&self, opener: isize) -> &str {
        let close = self.closer(opener);
        if opener + 1 < close { &self.f.code[opener as usize + 1..close as usize] } else { "" }
    }
}

/// The words of an argument list, lower case: names, texts and numbers, `-` kept inside a word.
fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii() && wordy(c as u8) || c == '-')).filter(|w| !w.is_empty()).map(|w| w.trim_matches('-').to_ascii_lowercase()).collect()
}

/// The dotted name of what the first call of this path calls.
fn maker(value: &Value) -> Option<String> {
    value.path.iter().position(|p| p == CALL).map(|i| value.path[..i].join("."))
}

fn matches(lib: &Lib, value: &Value) -> bool {
    if !lib.modules.contains(&value.module) {
        return false;
    }
    match maker(value) {
        None => lib.functions.contains(&value.path.join(".")),
        Some(m) => {
            let first = value.path.iter().position(|p| p == CALL).unwrap();
            if lib.lang == "go" && value.path[first + 1..].windows(2).any(|w| w[0] != CALL && w[1] != CALL) {
                return false; // a field is something else: `key.D.Sign()` is big.Int's
            }
            lib.methods.contains(value.path.last().unwrap())
                && (lib.functions.contains(&m) || lib.binds.iter().any(|b| m == *b || !b.is_empty() && m.strip_prefix(b.as_str()).is_some_and(|r| r.starts_with('.'))))
        }
    }
}

/// (the curve, the size in bits) of a call that is an operation of the entry.
pub(crate) fn found(lib: &Lib, reader: &Reader, operation: &Operation) -> Option<(Option<String>, Option<i64>)> {
    let value = &operation.value;
    if !matches(lib, value) {
        return None;
    }
    let said: Vec<Vec<String>> = [operation.opener, value.made].into_iter().filter(|o| *o >= 0).map(|o| words(reader.arguments(o))).collect();
    let any = |of: &[String]| said.iter().flatten().any(|w| of.contains(w));
    if !lib.needs.is_empty() && !any(&lib.needs) || any(&lib.never) {
        return None;
    }
    if !lib.given.is_empty() {
        let key = if value.made >= 0 { reader.value(value.made + 1, 0) } else { None }?;
        if key.module != value.module || !maker(&key).is_some_and(|m| lib.given.contains(&m)) {
            return None;
        }
    }
    let curve = said.iter().flatten().find_map(|w| lib.curves.get(w).cloned()).or_else(|| lib.curve.clone());
    let size = if lib.sized {
        said.iter().flatten().filter(|w| (3..=5).contains(&w.len()) && digits(w)).filter_map(|w| w.parse::<i64>().ok()).find(|n| (512..=16384).contains(n))
    } else {
        None
    };
    Some((curve, size))
}
