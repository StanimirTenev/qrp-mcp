//! `unrun.py`: two places where a row said `use` and the file itself shows that the library is not reached there (W29, row 1165):
//! code that cannot run, and in Python a name that is bound to another function before the call. It only lowers. A port function
//! by function; the reasons are written there.

use crate::declared::File;
use crate::notuse::{hits, label_code};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

type Span = (usize, usize);

const SEMICOLONS: &[&str] = &[".java", ".cs", ".php", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"];
const MOST: usize = 20000;

macro_rules! rule {
    ($name:ident, $pattern:expr) => {
        fn $name() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            R.get_or_init(|| Regex::new($pattern).unwrap())
        }
    };
}
rule!(never_py, r"\A(?:if|elif|while)(?:[ \t]*\([ \t]*(?:False|0)[ \t]*\)|[ \t]+(?:False|0))[ \t]*:");
rule!(jump_py, r"\A(?:return|raise|break|continue)(?![A-Za-z0-9_])");
rule!(never, r"(?<![A-Za-z0-9_.$#])(if|while)(?:[ \t]*\([ \t]*(?:false|0)[ \t]*\)|[ \t]+false)[ \t\r\n]*\{");
rule!(jump, r"(?<![A-Za-z0-9_.$])(?:return|throw|break|continue)(?![A-Za-z0-9_$])");
rule!(reached, r"(?m)(?<![A-Za-z0-9_$.])(?:case|default|function|fn|class|struct|impl|interface|enum|mod)(?![A-Za-z0-9_$])|^[ \t]*#|(?:^|[;{}])[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*:(?!:)");
rule!(name_rx, r"[A-Za-z_][A-Za-z0-9_]*");
rule!(dotted, r"\A[A-Za-z_][A-Za-z0-9_.]*\z");
rule!(def, r"\A(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(");
rule!(class, r"\Aclass(?![A-Za-z0-9_])");
rule!(gives, r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=()\n]*)?=(?!=)[ \t]*");
rule!(gives_here, r"\A([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=()\n]*)?=(?!=)[ \t]*");
rule!(walrus, r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*:=");
rule!(imports, r"\A(?:from|import)(?![A-Za-z0-9_])");
rule!(binds, r"\A(?:for|with|global|nonlocal|except|del|async)(?![A-Za-z0-9_])");

fn is(r: &Regex, s: &str) -> bool {
    r.is_match(s).unwrap_or(false)
}

/// Where the match begins and ends, and its first group.
fn first<'a>(r: &Regex, s: &'a str) -> Option<(usize, usize, &'a str)> {
    let c = r.captures(s).ok()??;
    let m = c.get(0)?;
    Some((m.start(), m.end(), c.get(1).map_or("", |g| g.as_str())))
}

fn names_in(s: &str) -> Vec<&str> {
    name_rx().find_iter(s).filter_map(Result::ok).map(|m| m.as_str()).collect()
}

const BLANK: [char; 4] = [' ', '\t', '\r', '\n'];

struct Statement {
    start: usize,
    end: usize,
    column: usize,
    /// The statement of the function or the class it stands in.
    owner: Option<usize>,
}

/// Python's statements, a line or several that belong together.
fn statements(f: &File) -> Vec<Statement> {
    let (mut out, mut holds): (Vec<Statement>, Vec<usize>) = (vec![], vec![]);
    let (mut depth, mut open) = (0i64, false);
    for (n, &start) in f.starts.iter().enumerate() {
        let end = f.starts.get(n + 1).map_or(f.bare.len(), |x| x - 1);
        let line = &f.bare[start..end];
        let at = f.strings.partition_point(|s| s.0 < start);
        if !out.is_empty() && (depth > 0 || open || at > 0 && f.strings[at - 1].1 > start) {
            out.last_mut().unwrap().end = end;
        } else if !line.trim_matches([' ', '\t', '\r', '\x0c']).is_empty() {
            let rest = line.trim_start_matches([' ', '\t', '\x0c']);
            let column = line[..line.len() - rest.len()].bytes().fold(0, |c, b| if b == b'\t' { c / 8 * 8 + 8 } else { c + 1 });
            let begins = end - rest.len();
            while holds.last().is_some_and(|h| out[*h].column >= column) {
                holds.pop();
            }
            out.push(Statement { start: begins, end, column, owner: holds.last().copied() });
            if is(def(), &f.bare[begins..]) || is(class(), &f.bare[begins..]) {
                holds.push(out.len() - 1);
            }
        } else {
            continue;
        }
        let count = |of: [u8; 3]| line.bytes().filter(|b| of.contains(b)).count() as i64;
        depth = (depth + count(*b"([{") - count(*b")]}")).max(0);
        open = line.trim_end_matches('\r').ends_with('\\');
    }
    out
}

fn never_python(f: &File, all: &[Statement]) -> Vec<Span> {
    let (mut out, mut n) = (vec![], 0);
    while n < all.len() {
        let s = &all[n];
        let text = &f.bare[s.start..s.end];
        let never = first(never_py(), text);
        if let Some((_, end, _)) = never.filter(|m| !text[m.1..].trim_matches(BLANK).is_empty()) {
            out.push((s.start + end, s.end)); // if False: md5(x)
        } else if never.is_some() || is(jump_py(), text) {
            let mut last = n + 1;
            while last < all.len() && (all[last].column > s.column || never.is_none() && all[last].column == s.column) {
                last += 1;
            }
            if last > n + 1 {
                out.push((all[n + 1].start, all[last - 1].end));
                n = last - 1;
            }
        }
        n += 1;
    }
    out
}

fn never_braces(f: &File, ext: &str) -> Vec<Span> {
    let (bare, b, mut out) = (f.bare.as_str(), f.bare.as_bytes(), vec![]);
    let places = &f.brackets().0;
    let opens = |i: usize| matches!(b[i], b'(' | b'[' | b'{');
    let mut closers: HashMap<usize, usize> = HashMap::new();
    let mut stack = vec![];
    for &i in places {
        if opens(i) {
            stack.push(i);
        } else if let Some(o) = stack.pop() {
            closers.insert(o, i);
        }
    }
    for c in never().captures_iter(bare).filter_map(Result::ok) {
        let m = c.get(0).unwrap();
        let brace = m.end() - 1;
        let behind = &c[1] == "while" && bare[..m.start()].trim_end_matches(BLANK).ends_with('}');
        if let Some(&close) = closers.get(&brace).filter(|_| !behind) {
            if !reaches(bare, brace + 1, close) {
                out.push((brace + 1, close));
            }
        }
    }
    if !SEMICOLONS.contains(&ext) {
        return out;
    }
    for m in jump().find_iter(bare).filter_map(Result::ok) {
        if !bare[..m.start()].trim_end_matches(BLANK).ends_with([';', '{', '}']) {
            continue;
        }
        let (mut n, mut depth, mut end, mut i) = (places.partition_point(|p| *p < m.end()), 0i64, None, m.end());
        while i < b.len() {
            // to the `;` that ends the statement
            let stop = places.get(n).copied().unwrap_or(b.len());
            if depth == 0 {
                end = memchr::memchr(b';', &b[i..stop]).map(|x| i + x);
            }
            if end.is_some() || stop == b.len() {
                break;
            }
            depth += if opens(stop) { 1 } else { -1 };
            if depth < 0 {
                break;
            }
            (i, n) = (stop + 1, n + 1);
        }
        let Some(end) = end else { continue };
        depth = 0;
        while n < places.len() && depth >= 0 {
            // to the brace that closes the block
            depth += if opens(places[n]) { 1 } else { -1 };
            n += 1;
        }
        if depth >= 0 || b[places[n - 1]] != b'}' {
            continue;
        }
        let part = &bare[end + 1..places[n - 1]];
        let stop = reached().find(part).ok().flatten().map_or(places[n - 1], |r| end + 1 + r.start());
        if !bare[end + 1..stop].trim_matches(BLANK).is_empty() {
            out.push((end + 1, stop));
        }
    }
    out.sort_unstable();
    out
}

fn reaches(bare: &str, start: usize, end: usize) -> bool {
    is(reached(), &bare[start..end])
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Def,
    Value,
    Import,
    More,
}

/// What the names of a Python file are bound to, statement by statement.
struct Names {
    all: Vec<Statement>,
    imported: HashSet<String>,
    bound: HashMap<(Option<usize>, String), Vec<(usize, Kind)>>,
}

impl Names {
    fn new(f: &File, all: Vec<Statement>) -> Names {
        let mut names = Names { all: vec![], imported: HashSet::new(), bound: HashMap::new() };
        for (n, s) in all.iter().enumerate() {
            let text = &f.bare[s.start..s.end];
            let mut bind = |name: &str, kind| names.bound.entry((s.owner, name.to_string())).or_default().push((n, kind));
            if let Some((_, _, name)) = first(def(), text) {
                bind(name, Kind::Def);
            } else if let Some((_, end, name)) = first(gives_here(), text) {
                bind(name, Kind::Value);
                for c in gives().captures_iter(&text[end..]).filter_map(Result::ok) {
                    bind(&c[1], Kind::More); // a = b = c
                }
            } else if is(imports(), text) {
                for name in names_in(text) {
                    bind(name, Kind::Import);
                }
                names.imported.extend(names_in(text).into_iter().map(String::from));
            } else {
                // a, b = ...; for a in ...: not followed
                let head = if is(binds(), text) || is(class(), text) { text.split(':').next().unwrap() } else { text.split_once('=').map_or("", |x| x.0) };
                if !head.is_empty() && (!head.contains('(') || head.starts_with('(') || is(binds(), text)) {
                    for name in names_in(head) {
                        bind(name, Kind::More);
                    }
                }
            }
            for c in walrus().captures_iter(text).filter_map(Result::ok) {
                names.bound.entry((s.owner, c[1].to_string())).or_default().push((n, Kind::More));
            }
        }
        names.all = all;
        names
    }

    /// Whether `name`, read at `at`, is certainly another function than the library's. `called`: the call is of the name itself,
    /// not of a member.
    fn another(&self, r: &Reader, name: &str, at: usize, family: &str, called: bool) -> bool {
        let Some(here) = self.all.partition_point(|s| s.start <= at).checked_sub(1) else { return false };
        let bare = r.f.bare.as_str();
        let (begins, mut owner) = (self.all[here].start, self.all[here].owner);
        if is(def(), &bare[begins..]) && bare[begins..].find('(').is_some_and(|i| crate::symuse::call_end(bare, begins + i) <= at) {
            owner = Some(here); // def f(sha1, d): return sha1(d)
        }
        let mut later = false;
        loop {
            let function = owner.is_some_and(|o| is(def(), &bare[self.all[o].start..]));
            if owner.is_none() || function {
                let found = self.bound.get(&(owner, name.to_string()));
                if let Some(given) = owner.filter(|_| function).and_then(|o| self.parameter(bare, o, name)) {
                    return called && found.is_none() && !r.names_family(given.0, given.1, family) && !self.takes(&bare[given.0..given.1]);
                }
                if let Some(found) = found {
                    return self.given(r, found, here, owner, family, later);
                }
            }
            let Some(o) = owner else { return false };
            (later, owner) = (later || function, self.all[o].owner);
        }
    }

    /// Where the default of this parameter stands (empty where it has none), or None where the function has no such one.
    fn parameter(&self, bare: &str, owner: usize, name: &str) -> Option<Span> {
        let s = &self.all[owner];
        let mut at = s.start + bare[s.start..].find('(')? + 1;
        let (b, mut depth, mut i) = (bare.as_bytes(), 0i64, at);
        while i <= s.end && i < b.len() {
            let c = b[i];
            if depth == 0 && matches!(c, b',' | b')') {
                let part = &bare[at..i];
                if let Some(m) = name_rx().find(part).ok().flatten().filter(|m| m.as_str() == name) {
                    return Some(part[m.end()..].find('=').map_or((i, i), |e| (at + m.end() + e + 1, i)));
                }
                at = i + 1;
                if c == b')' {
                    return None;
                }
            }
            depth += i64::from(matches!(c, b'(' | b'[' | b'{')) - i64::from(matches!(c, b')' | b']' | b'}'));
            i += 1;
        }
        None
    }

    fn takes(&self, text: &str) -> bool {
        text.contains('(') || self.has_import(text)
    }

    fn has_import(&self, text: &str) -> bool {
        names_in(text).into_iter().any(|w| self.imported.contains(w))
    }

    /// Whether the last binding before the call gives the name another function. Where the call runs later than its scope
    /// (`later`), a binding behind it counts too.
    fn given(&self, r: &Reader, found: &[(usize, Kind)], here: usize, owner: Option<usize>, family: &str, later: bool) -> bool {
        let seen: Vec<_> = found.iter().filter(|x| later || x.0 < here).collect();
        let column = owner.map_or(Some(0), |o| self.all.get(o + 1).map(|s| s.column));
        let Some(last) = seen.iter().filter(|x| x.1 == Kind::Value && Some(self.all[x.0].column) == column).map(|x| x.0).max() else { return false };
        if seen.iter().any(|x| x.0 > last) {
            return false;
        }
        let s = &self.all[last];
        let start = s.start + first(gives_here(), &r.f.bare[s.start..s.end]).unwrap().1;
        let value = r.f.bare[start..s.end].trim_matches(BLANK);
        if r.names_family(start, s.end, family) {
            return false;
        }
        if value.starts_with("lambda") {
            return !self.has_import(value);
        }
        if !is(dotted(), value) || matches!(value, "None" | "True" | "False") {
            return false;
        }
        let head = value.split('.').next().unwrap();
        // a function of the file that does not name the family
        !self.imported.contains(head)
            && self.bound.iter().filter(|((_, name), _)| name == head).flat_map(|x| x.1).all(|&(n, kind)| kind == Kind::Def && !r.names_family(self.all[n].start, self.ends(n), family))
    }

    fn ends(&self, n: usize) -> usize {
        let mut last = n + 1;
        while last < self.all.len() && self.all[last].column > self.all[n].column {
            last += 1;
        }
        self.all[last - 1].end
    }
}

/// One file: where it cannot run, and which names are not the library's.
struct Reader<'a> {
    f: File<'a>,
    low: String,
    dead: Vec<Span>,
    names: Option<Names>,
}

impl<'a> Reader<'a> {
    fn new(text: &str, ext: &'a str) -> Reader<'a> {
        let f = File::new(text, ext);
        let low = f.text.to_ascii_lowercase();
        let (dead, names) = if ext == ".py" {
            let all = statements(&f);
            (never_python(&f, &all), Some(Names::new(&f, all)))
        } else {
            (never_braces(&f, ext), None)
        };
        Reader { f, low, dead, names }
    }

    fn names_family(&self, start: usize, end: usize, family: &str) -> bool {
        !hits(&self.f.text, &self.low, start, end, family).is_empty()
    }

    fn says(&self, line: usize, family: &str) -> Option<&'static str> {
        if line >= self.f.starts.len() || self.dead.is_empty() && self.names.is_none() {
            return None;
        }
        let (start, end) = self.f.span(line);
        let found: Vec<usize> = hits(&self.f.text, &self.low, start, end, family).into_iter().map(|h| if h >= 0 { h } else { -1 - h } as usize).collect();
        let dead = |h: usize| self.dead.iter().any(|(a, b)| *a <= h && h < *b);
        let text = &self.f.bare[start..end];
        if !self.dead.is_empty() && if found.is_empty() { dead(end - text.trim_start_matches([' ', '\t', '\r', '\x0c']).len()) } else { found.iter().all(|h| dead(*h)) } {
            return Some("cannot_run");
        }
        let names = self.names.as_ref().filter(|_| !found.is_empty())?;
        found.iter().all(|h| self.is_another(names, *h, family)).then_some("bound_again")
    }

    fn is_another(&self, names: &Names, at: usize, family: &str) -> bool {
        let b = self.f.bare.as_bytes();
        let part = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.');
        let start = at - b[..at].iter().rev().take_while(|c| part(**c)).count();
        let end = at + b[at..].iter().take_while(|c| part(**c)).count();
        let name = &self.f.bare[start..end];
        if !is(dotted(), name) || b.get(end) != Some(&b'(') || self.f.bare[..start].ends_with("def ") {
            return false;
        }
        let (head, member) = name.split_once('.').map_or((name, false), |x| (x.0, true));
        (!member || names.imported.contains(head)) && names.another(self, head, start, family, !member)
    }
}

pub fn label(evidence: &mut Map<String, Value>, counts: &mut Value, root: &Path) {
    let mut by_file: HashMap<&str, Vec<(&str, usize)>> = HashMap::new();
    for (category, items) in evidence.iter() {
        for (i, row) in items.as_array().into_iter().flatten().enumerate() {
            if (row["use"] == "use" || row["use"] == "not_established") && row["line"].is_i64() {
                if let Some(path) = row["path"].as_str() {
                    let ext = crate::preproc::suffix_lower(path);
                    if label_code(&ext) && !matches!(ext.as_str(), ".rb" | ".rake") {
                        by_file.entry(path).or_default().push((category, i));
                    }
                }
            }
        }
    }
    let mut paths: Vec<String> = by_file.keys().map(|p| p.to_string()).collect();
    paths.sort();
    let answers = crate::text::par_map(&paths, |path| {
        let Ok(raw) = std::fs::read(root.join(path)) else { return vec![] };
        let lines = crate::text::splitlines(&crate::text::decode_text(&raw));
        if lines.iter().any(|l| l.chars().count() > MOST) {
            return vec![];
        }
        let ext = crate::preproc::suffix_lower(path);
        let reader = Reader::new(&lines.join("\n"), &ext);
        by_file[path.as_str()]
            .iter()
            .filter_map(|(category, i)| {
                let row = &evidence[*category][*i];
                let line = usize::try_from(row["line"].as_i64().unwrap() - 1).ok()?;
                Some((category.to_string(), *i, reader.says(line, row["algorithm"].as_str().unwrap_or(""))?))
            })
            .collect::<Vec<_>>()
    });
    let answers: Vec<_> = answers.into_iter().flatten().collect();
    if answers.is_empty() {
        return;
    }
    for (category, i, reason) in answers {
        let row = evidence[&category][i].as_object_mut().unwrap();
        row.insert("use".into(), json!("mention"));
        row.insert("use_reason".into(), json!(reason));
        row.shift_remove("use_shown_by");
    }
    crate::unseen::count(evidence, counts);
}

/// The same on the rows of the hash and cipher section.
pub fn label_symmetric(section: &mut Value, root: &Path) {
    let mut rows = Map::from_iter([("symmetric".to_string(), section["places"].take())]);
    label(&mut rows, &mut section["use_counts"], root);
    section["places"] = rows.into_iter().next().unwrap().1;
}
