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

const C: &[&str] = &[".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"];
const MOST: usize = 20000;

macro_rules! rule {
    ($name:ident, $pattern:expr) => {
        fn $name() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            R.get_or_init(|| Regex::new($pattern).unwrap())
        }
    };
}
// A template of another program, a merge not finished, a script of a page in a literal: lines of more than one program.
rule!(two_programs, r"(?m)\{%|<%|\{\{#|<script|^<{7} ");
rule!(never_py, r"\A(?:if|elif|while)(?:[ \t]*\([ \t]*(?:False|0)[ \t]*\)|[ \t]+(?:False|0))[ \t]*:");
rule!(never, r"(?<![A-Za-z0-9_.$#])(if|while)(?:[ \t]*\([ \t]*(?:false|0)[ \t]*\)|[ \t]+false)[ \t\r\n]*\{");
rule!(reached_rx, r"(?m)(?<![A-Za-z0-9_$.])(?:case|default|function|fn|class|struct|impl|interface|enum|mod|trait|union|record|namespace|template)(?![A-Za-z0-9_$])|^[ \t]*#");
rule!(label_rx, r"(?m)(?:^|[;{}])[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)[ \t\r\n]*:(?!:)");
rule!(reached_rust, r"(?<![A-Za-z0-9_$.])(?:const|static|use|type|macro_rules|extern|pub)(?![A-Za-z0-9_$])|[A-Za-z0-9_][ \t]*![ \t\r\n]*[(\[{]");
rule!(reached_php, r"(?i)(?<![A-Za-z0-9_$>])(?:case|default|function|class|interface|trait|enum|else|elseif|endif|endwhile|endfor|endforeach|endswitch|enddeclare)(?![A-Za-z0-9_$])|\?>");
rule!(page, r"\?>[ \t\r\n]*[^ \t\r\n]");
// A macro of C alone may hide a label or a brace: `CASE_ALL;`. One in front of a `}` counts for the body that ends there.
rule!(may_hide, r"(?m)(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]+[ \t]*(?:\([^()\n]*\)[ \t]*)?(?:[:;]|(\})|\r?$)");
rule!(directive, r"(?m)^[ \t]*#(?:\\\r?\n|[^\n])*");
rule!(name_rx, r"[A-Za-z_][A-Za-z0-9_]*");
rule!(whole_name, r"\A[A-Za-z_][A-Za-z0-9_]*\z");
rule!(dotted, r"\A[A-Za-z_][A-Za-z0-9_.]*\z");
rule!(def, r"\A(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(");
rule!(class, r"\Aclass(?![A-Za-z0-9_])");
rule!(gives, r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=()\n]*)?=(?!=)[ \t]*");
rule!(gives_here, r"\A([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[^=()\n]*)?=(?!=)[ \t]*");
rule!(elsewhere, r"\A(?:global|nonlocal)(?![A-Za-z0-9_])");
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
        } else if never.is_some() {
            let mut last = n + 1;
            while last < all.len() && all[last].column > s.column {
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

/// The brackets of a file, and the places in it that may be reached from elsewhere.
struct Blocks {
    /// A literal read wrongly leaves a bracket without its other.
    paired: bool,
    closers: HashMap<usize, usize>,
    reached: Vec<usize>,
    /// The `}` a macro of C stands in front of.
    hidden: HashSet<usize>,
}

impl Blocks {
    fn new(bare: &str, ext: &str) -> Blocks {
        let b = bare.as_bytes();
        let (mut closers, mut stack, mut paired): (_, Vec<usize>, _) = (HashMap::new(), vec![], true);
        for i in (0..b.len()).filter(|i| matches!(b[*i], b'(' | b')' | b'[' | b']' | b'{' | b'}')) {
            if matches!(b[i], b'(' | b'[' | b'{') {
                stack.push(i);
            } else if let Some(o) = stack.pop().filter(|o| matches!((b[*o], b[i]), (b'(', b')') | (b'[', b']') | (b'{', b'}'))) {
                closers.insert(o, i);
            } else {
                paired = false;
                break;
            }
        }
        let mut reached: Vec<usize> = label_rx().captures_iter(bare).filter_map(Result::ok).map(|c| c.get(1).unwrap().start()).collect();
        let more = match ext {
            ".rs" => Some(reached_rust()),
            ".php" => Some(reached_php()),
            _ => None,
        };
        for rx in std::iter::once(reached_rx()).chain(more) {
            reached.extend(rx.find_iter(bare).filter_map(Result::ok).map(|m| m.start()));
        }
        let mut hidden = HashSet::new();
        if C.contains(&ext) {
            for m in may_hide().captures_iter(bare).filter_map(Result::ok) {
                match m.get(1) {
                    Some(close) => _ = hidden.insert(close.start()),
                    None => reached.push(m.get(0).unwrap().start()),
                }
            }
        }
        reached.sort_unstable();
        Blocks { paired: paired && stack.is_empty(), closers, reached, hidden }
    }

    /// Whether a place of this body, which closes at `end`, may be reached from elsewhere.
    fn reaches(&self, start: usize, end: usize) -> bool {
        self.reached.get(self.reached.partition_point(|p| *p < start)).is_some_and(|r| *r < end) || self.hidden.contains(&end)
    }
}

/// Whether the brackets and lines of this file may be something else than they look.
fn uncertain(text: &str, ext: &str) -> bool {
    is(two_programs(), text)
        || crate::declared::JS.contains(&ext) && (text.contains("</") || text.contains("/>")) // the text of JSX
        || ext == ".inc" && text.contains("<?")
        || crate::literals::knows(ext) && !crate::literals::certain(text, ext)
}

/// Where a file cannot run: the bodies of `if (false) {` in which nothing may be reached from elsewhere.
fn never_braces(f: &File, ext: &str) -> Vec<Span> {
    let mut bare = crate::literals::bare(&f.text, ext);
    if ext == ".php" && is(page(), &bare) {
        return vec![]; // a page of HTML between the code: its quotes and braces are text
    }
    if C.contains(&ext) || ext == ".cs" {
        let mut b = bare.clone().into_bytes();
        for m in directive().find_iter(&bare).filter_map(Result::ok) {
            for c in b[m.start() + 1..m.end()].iter_mut().filter(|c| **c != b'\n') {
                *c = b' ';
            }
            b[m.start()] = b'#';
        }
        bare = String::from_utf8(b).unwrap();
    }
    let (b, mut out) = (Blocks::new(&bare, ext), vec![]);
    if !b.paired {
        return out;
    }
    let behind = |at: usize| bare[..at].bytes().rev().find(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'));
    for c in never().captures_iter(bare.as_str()).filter_map(Result::ok) {
        let m = c.get(0).unwrap();
        let brace = m.end() - 1;
        if let Some(&close) = b.closers.get(&brace) {
            if !(c.get(1).unwrap().as_str() == "while" && behind(m.start()) == Some(b'}')) && !b.reaches(brace + 1, close) {
                out.push((brace + 1, close));
            }
        }
    }
    together(out)
}

fn together(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_unstable();
    let mut out: Vec<Span> = vec![];
    for (start, end) in spans {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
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
    /// Named by a `global` or `nonlocal`: bound from elsewhere too.
    moved: HashSet<String>,
    /// `from x import *`
    stars: bool,
    /// The names in the heads of the file's functions.
    heads: HashSet<String>,
    bound: HashMap<(Option<usize>, String), Vec<(usize, Kind)>>,
}

impl Names {
    fn new(f: &File, all: Vec<Statement>) -> Names {
        let mut names = Names { all: vec![], imported: HashSet::new(), moved: HashSet::new(), stars: false, heads: HashSet::new(), bound: HashMap::new() };
        for (n, s) in all.iter().enumerate() {
            let text = &f.bare[s.start..s.end];
            let mut bind = |name: &str, kind| names.bound.entry((s.owner, name.to_string())).or_default().push((n, kind));
            if let Some((_, _, name)) = first(def(), text) {
                bind(name, Kind::Def);
                let at = s.start + text.find('(').unwrap();
                names.heads.extend(names_in(&f.bare[at..crate::symuse::call_end(&f.bare, at)]).into_iter().map(String::from));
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
                names.stars |= text.contains('*');
            } else {
                // a, b = ...; for a in ...: not followed
                if is(elsewhere(), text) {
                    names.moved.extend(names_in(text).into_iter().map(String::from));
                }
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

    /// `bound_again` where `name`, read at `at`, is certainly another function than the library's, `open` where it is a
    /// parameter. `called`: the call is of the name itself, not of a member.
    fn another(&self, r: &Reader, name: &str, at: usize, family: &str, called: bool) -> Option<&'static str> {
        let here = self.all.partition_point(|s| s.start <= at).checked_sub(1)?;
        let bare = r.f.bare.as_str();
        let (begins, mut owner) = (self.all[here].start, self.all[here].owner);
        if is(def(), &bare[begins..]) && bare[begins..].find('(').is_some_and(|i| crate::symuse::call_end(bare, begins + i) <= at) {
            owner = Some(here); // def f(sha1, d): return sha1(d)
        }
        let mut before = here; // a binding counts only in front of the function the call is in
        loop {
            let function = owner.is_some_and(|o| is(def(), &bare[self.all[o].start..]));
            if owner.is_none() || function {
                let found = self.bound.get(&(owner, name.to_string()));
                if let Some(given) = owner.filter(|_| function).and_then(|o| self.parameter(bare, o, name)) {
                    return (called && found.is_none() && !r.names_family(given.0, given.1, family) && !self.takes(&bare[given.0..given.1])).then_some("open");
                }
                if let Some(found) = found {
                    return self.given(r, found, before, owner, family).then_some("bound_again");
                }
            }
            let o = owner?;
            (before, owner) = (o, self.all[o].owner);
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

    /// Whether the last binding of a name in this scope gives it another function, and stands in front of the call.
    fn given(&self, r: &Reader, found: &[(usize, Kind)], before: usize, owner: Option<usize>, family: &str) -> bool {
        let column = owner.map_or(Some(0), |o| self.all.get(o + 1).map(|s| s.column));
        let Some(last) = found.iter().filter(|x| x.1 == Kind::Value && x.0 < before && Some(self.all[x.0].column) == column).map(|x| x.0).max() else { return false };
        if self.stars || found.iter().any(|x| x.0 > last) {
            return false;
        }
        let s = &self.all[last];
        let (_, end, name) = first(gives_here(), &r.f.bare[s.start..s.end]).unwrap();
        let start = s.start + end;
        let value = r.f.bare[start..s.end].trim_matches(BLANK);
        if self.moved.contains(name) || r.names_family(start, s.end, family) {
            return false;
        }
        if value.starts_with("lambda") {
            return !value.contains('(') && !self.has_import(value);
        }
        if !is(whole_name(), value) || matches!(value, "None" | "True" | "False") || [&self.imported, &self.moved, &self.heads].iter().any(|x| x.contains(value)) {
            return false;
        }
        // a function of the file that does not name the family
        self.bound.iter().filter(|((_, name), _)| name == value).flat_map(|x| x.1).all(|&(n, kind)| kind == Kind::Def && !r.names_family(self.all[n].start, self.ends(n), family))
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
        let doubt = uncertain(&f.text, ext);
        let (dead, names) = if ext == ".py" {
            let all = statements(&f);
            (if doubt || !Blocks::new(&f.bare, ext).paired { vec![] } else { together(never_python(&f, &all)) }, Some(Names::new(&f, all)))
        } else {
            (if doubt { vec![] } else { never_braces(&f, ext) }, None)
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
        let dead = |h: usize| self.dead.partition_point(|x| x.0 <= h).checked_sub(1).is_some_and(|n| h < self.dead[n].1);
        let text = &self.f.bare[start..end];
        if !self.dead.is_empty() && if found.is_empty() { dead(end - text.trim_start_matches([' ', '\t', '\r', '\x0c']).len()) } else { found.iter().all(|h| dead(*h)) } {
            return Some("cannot_run");
        }
        let names = self.names.as_ref().filter(|_| !found.is_empty())?;
        let said: Option<Vec<&str>> = found.iter().map(|h| self.is_another(names, *h, family)).collect();
        said.map(|x| if x.contains(&"open") { "open" } else { "bound_again" })
    }

    fn is_another(&self, names: &Names, at: usize, family: &str) -> Option<&'static str> {
        let b = self.f.bare.as_bytes();
        let part = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.');
        let start = at - b[..at].iter().rev().take_while(|c| part(**c)).count();
        let end = at + b[at..].iter().take_while(|c| part(**c)).count();
        let name = &self.f.bare[start..end];
        if !is(dotted(), name) || b.get(end) != Some(&b'(') || self.f.bare[..start].ends_with("def ") {
            return None;
        }
        let (head, member) = name.split_once('.').map_or((name, false), |x| (x.0, true));
        if member && !names.imported.contains(head) { None } else { names.another(self, head, start, family, !member) }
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
                let said = reader.says(line, row["algorithm"].as_str().unwrap_or("")).filter(|s| *s != "open" || row["use"] == "use")?;
                Some((category.to_string(), *i, said))
            })
            .collect::<Vec<_>>()
    });
    let answers: Vec<_> = answers.into_iter().flatten().collect();
    if answers.is_empty() {
        return;
    }
    for (category, i, reason) in answers {
        let row = evidence[&category][i].as_object_mut().unwrap();
        let (said, reason) = if reason == "open" { ("not_established", "unknown_function") } else { ("mention", reason) };
        row.insert("use".into(), json!(said));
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
