//! Python `re` syntax to fancy-regex syntax, for the patterns exported from qrp-mcp.
//!
//! Only what the exported tables use is translated; anything else is left as written, and a
//! pattern that then fails to compile is reported by `compile` (and by the test that compiles
//! every exported pattern).

use fancy_regex::RegexBuilder;
use std::cell::Cell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

/// The steps back one search may take before it gives up. The count grows with the line: at the
/// 10 000 000 of 0.62.0 (1 000 000 for the patterns built elsewhere) a search of an ordinary
/// minified line ended at about 131 KB, its error was read as "no match", and the finding after
/// it was lost with nothing said (row 1036). Kept so that a search ends.
const BACKTRACK_LIMIT: usize = 1_000_000_000;

thread_local! {
    static GAVE_UP: Cell<bool> = const { Cell::new(false) };
    static LITERALS: Cell<bool> = const { Cell::new(false) };
}

/// The same for the reader of a file's literals (qrpscan's literals.rs), which fails on its own.
pub fn take_literals_gave_up() -> bool {
    LITERALS.with(|c| c.replace(false))
}

pub fn mark_literals_gave_up() {
    LITERALS.with(|c| c.set(true));
}

/// Whether a search on this thread gave up since the last call.
pub fn take_gave_up() -> bool {
    GAVE_UP.with(|c| c.replace(false))
}

fn mark_gave_up() {
    GAVE_UP.with(|c| c.set(true));
}

/// The marks of the threads one thread starts, handed back to it: `run` in each, `join` after.
#[derive(Default)]
pub struct Carry(std::sync::atomic::AtomicBool, std::sync::atomic::AtomicBool);

impl Carry {
    pub fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        let out = f();
        if take_gave_up() {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if take_literals_gave_up() {
            self.1.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        out
    }
    pub fn join(self) {
        if self.0.into_inner() {
            mark_gave_up();
        }
        if self.1.into_inner() {
            mark_literals_gave_up();
        }
    }
}

fn noted<T>(r: fancy_regex::Result<T>) -> fancy_regex::Result<T> {
    if r.is_err() {
        mark_gave_up();
    }
    r
}

/// Searches of one pattern before its quick form is built: building costs more than a few searches.
/// A long text counts for more (`QUICK_TEXT` bytes are one search).
const SEARCHES_BEFORE_QUICK: u32 = 64;
const QUICK_TEXT: usize = 256;

/// The same pattern in a form that takes more, for the `regex` crate, whose automaton is linear and
/// many times faster. A look-around, `\b` and `\B` only restrict, so where the quick form has no match
/// the pattern has none, and every match of the pattern starts where one of the quick form does.
///
/// Two forms. The automaton cannot read a Unicode `\b` past the first character that is not ASCII:
/// the crate then goes over the whole text by an engine about 200 times slower, and one such character
/// in a minified file of one line was enough. So `bare`, without `\b` too, is for those texts.
#[derive(Debug)]
struct Quick {
    pattern: String,
    looks: bool,
    searches: AtomicU32,
    form: OnceLock<Option<regex::Regex>>,
    bare: OnceLock<Option<regex::Regex>>,
}

/// `fancy_regex::Regex`, with every search that gives up marked (`take_gave_up`): its callers
/// read an error as no match, and the file is then one read in part.
#[derive(Clone, Debug)]
pub struct Regex(fancy_regex::Regex, Option<Arc<Quick>>);

/// Where a search may be answered from.
enum Start {
    /// No match.
    None,
    /// A match starts here and nowhere before.
    At(usize),
    /// Not settled: the whole pattern is searched for from here.
    From(usize),
}

impl Regex {
    pub fn new(pattern: &str) -> fancy_regex::Result<Regex> {
        let looks = ["(?=", "(?!", "(?<=", "(?<!"].iter().any(|l| pattern.contains(l));
        let quick = (looks || pattern.contains("\\b") || pattern.contains("\\B")).then(|| {
            Arc::new(Quick { pattern: pattern.to_string(), looks, searches: AtomicU32::new(0), form: OnceLock::new(), bare: OnceLock::new() })
        });
        RegexBuilder::new(pattern).backtrack_limit(BACKTRACK_LIMIT).build().map(|r| Regex(r, quick))
    }
    /// The quick form for this text, None where there is none, it is not worth building yet, or the
    /// pattern itself is as fast.
    fn quick(&self, s: &str) -> Option<&regex::Regex> {
        let quick = self.1.as_ref()?;
        let ascii = s.is_ascii();
        if ascii && !quick.looks {
            return None;
        }
        let (form, words) = if ascii { (&quick.form, false) } else { (&quick.bare, true) };
        if form.get().is_none() {
            let more = 1 + (s.len() / QUICK_TEXT).min(SEARCHES_BEFORE_QUICK as usize) as u32;
            if quick.searches.fetch_add(more, Ordering::Relaxed) + more <= SEARCHES_BEFORE_QUICK {
                return None;
            }
        }
        // A form that matches the empty text says nothing about where to look.
        form.get_or_init(|| without_looks(&quick.pattern, words).filter(|r| !r.is_match(""))).as_ref()
    }
    /// The pattern is tried only where the quick form starts, so the text between is read once by the
    /// automaton. The tries end when they have read a few times the text (`From`): a search never
    /// costs more than that above the plain one.
    fn start(&self, s: &str, pos: usize) -> Start {
        let Some(form) = self.quick(s) else { return Start::From(pos) };
        let mut budget = 4 * s.len().saturating_sub(pos) + 4096;
        let mut at = pos;
        while at <= s.len() {
            let Some(m) = form.find_at(s, at) else { return Start::None };
            let here = fancy_regex::RegexInput::new(s).from_pos(m.start()).anchored(true);
            match self.0.find_input(here) {
                Ok(Some(_)) => return Start::At(m.start()),
                Ok(None) => {}
                Err(_) => return Start::From(m.start()),
            }
            at = m.start() + s[m.start()..].chars().next().map_or(1, char::len_utf8);
            let read = 64 + m.len();
            if read > budget {
                return Start::From(at);
            }
            budget -= read;
        }
        Start::None
    }
    pub fn is_match(&self, s: &str) -> fancy_regex::Result<bool> {
        self.find(s).map(|m| m.is_some())
    }
    pub fn find<'t>(&self, s: &'t str) -> fancy_regex::Result<Option<fancy_regex::Match<'t>>> {
        self.find_from_pos(s, 0)
    }
    pub fn find_from_pos<'t>(&self, s: &'t str, pos: usize) -> fancy_regex::Result<Option<fancy_regex::Match<'t>>> {
        match self.start(s, pos) {
            Start::None => Ok(None),
            Start::At(at) => noted(self.0.find_input(fancy_regex::RegexInput::new(s).from_pos(at).anchored(true))),
            Start::From(at) => noted(self.0.find_from_pos(s, at)),
        }
    }
    pub fn captures<'t>(&self, s: &'t str) -> fancy_regex::Result<Option<fancy_regex::Captures<'t, str>>> {
        self.captures_from_pos(s, 0)
    }
    pub fn captures_from_pos<'t>(&self, s: &'t str, pos: usize) -> fancy_regex::Result<Option<fancy_regex::Captures<'t, str>>> {
        match self.start(s, pos) {
            Start::None => Ok(None),
            Start::At(at) => noted(self.0.captures_input(fancy_regex::RegexInput::new(s).from_pos(at).anchored(true))),
            Start::From(at) => noted(self.0.captures_from_pos(s, at)),
        }
    }
    pub fn find_iter<'r, 't>(&'r self, s: &'t str) -> impl Iterator<Item = fancy_regex::Result<fancy_regex::Match<'t>>> + use<'r, 't> {
        self.each(s, |pos| self.find_from_pos(s, pos), |m| (m.start(), m.end()))
    }
    pub fn captures_iter<'r, 't>(&'r self, s: &'t str) -> impl Iterator<Item = fancy_regex::Result<fancy_regex::Captures<'t, str>>> + use<'r, 't> {
        self.each(s, |pos| self.captures_from_pos(s, pos), |c| c.get(0).map_or((0, 0), |m| (m.start(), m.end())))
    }
    /// Every match in turn, as `fancy_regex` walks them: an empty match right after a match is
    /// passed over, and the first error ends the walk.
    fn each<'t, T>(
        &self,
        s: &'t str,
        next: impl Fn(usize) -> fancy_regex::Result<Option<T>>,
        span: impl Fn(&T) -> (usize, usize),
    ) -> impl Iterator<Item = fancy_regex::Result<T>> {
        let (mut pos, mut last, mut done) = (0, None, false);
        std::iter::from_fn(move || {
            while !done && pos <= s.len() {
                let found = match next(pos) {
                    Ok(Some(found)) => found,
                    Ok(None) => break,
                    Err(e) => {
                        done = true;
                        return Some(Err(e));
                    }
                };
                let (start, end) = span(&found);
                pos = if start == end { end + s[end..].chars().next().map_or(1, char::len_utf8) } else { end };
                if start == end && last == Some(end) {
                    continue;
                }
                last = Some(end);
                return Some(Ok(found));
            }
            done = true;
            None
        })
    }
    pub fn capture_names(&self) -> fancy_regex::CaptureNames<'_> {
        self.0.capture_names()
    }
    /// The text as it is where the search gives up (fancy-regex's own `replace_all` panics).
    pub fn replace_all<'t, R: fancy_regex::Replacer>(&self, s: &'t str, rep: R) -> std::borrow::Cow<'t, str> {
        if matches!(self.start(s, 0), Start::None) {
            return std::borrow::Cow::Borrowed(s);
        }
        noted(self.0.try_replacen(s, 0, rep)).unwrap_or(std::borrow::Cow::Borrowed(s))
    }
}

/// Translate a Python pattern: `\Z` -> `\z`, `{,n}` -> `{0,n}`, a literal `[` or a doubled
/// `&&`/`~~`/`--` inside a class escaped, and the flags as a leading inline group.
pub fn translate(pattern: &str, flags: &str) -> String {
    let body = translate_body(pattern, flags);
    if flags.is_empty() { body } else { format!("(?{flags}){body}") }
}

/// `translate` without the leading group, for a caller that writes something before the pattern.
pub fn translate_body(pattern: &str, flags: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    // whether case counts here, and in the groups around: `(?-i:[a-z])`, `(?i:...)`
    let (mut any_case, mut around) = (flags.contains('i'), vec![]);
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut in_class = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            if n == 'Z' && !in_class {
                out.push_str("\\z");
            } else {
                out.push(c);
                out.push(n);
            }
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            } else if any_case && matches!(c, 'a' | 'A') && chars.get(i + 1) == Some(&'-') && matches!(chars.get(i + 2), Some('z' | 'Z')) {
                // Python finds these two in `[a-z]` where case does not count: they are an `i` to it.
                out.push_str("\u{130}\u{131}");
            } else if c == '[' {
                // A literal `[` inside a class: regex-syntax would read it as a nested class.
                out.push_str("\\[");
                i += 1;
                continue;
            } else if (c == '&' || c == '~' || c == '-') && i + 1 < chars.len() && chars[i + 1] == c {
                // Python reads `&&`, `~~`, `--` in a class literally; regex-syntax as set operations.
                out.push('\\');
                out.push(c);
                i += 1;
                continue;
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            out.push(c);
            i += 1;
            // `[]...]` and `[^]...]`: a leading `]` is a literal in Python.
            if i < chars.len() && chars[i] == '^' {
                out.push('^');
                i += 1;
            }
            if i < chars.len() && chars[i] == ']' {
                out.push_str("\\]");
                i += 1;
            }
            continue;
        }
        if c == '(' {
            around.push(any_case);
            let said: String = chars[i + 1..].iter().take(8).take_while(|c| !matches!(c, ':' | ')')).collect();
            if let Some((on, off)) = said.strip_prefix('?').map(|f| f.split_once('-').unwrap_or((f, ""))).filter(|(on, off)| on.chars().chain(off.chars()).all(|c| c.is_ascii_alphabetic())) {
                any_case = (any_case || on.contains('i')) && !off.contains('i');
                if chars.get(i + 1 + said.chars().count()) == Some(&')') {
                    around.pop(); // `(?i)` holds for what comes behind it
                    around.push(any_case);
                }
            }
        } else if c == ')' {
            any_case = around.pop().unwrap_or(any_case);
        }
        if c == '{' && i + 1 < chars.len() && chars[i + 1] == ',' {
            out.push_str("{0");
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Compile a Python pattern with its flags (`i`, `m`, `s`).
pub fn compile(pattern: &str, flags: &str) -> Result<Regex, String> {
    let translated = translate(pattern, flags);
    Regex::new(&translated)
        .map_err(|e| format!("{e}"))
}

/// The pattern with every look-around group removed: it matches wherever the original does
/// (a look-around only restricts), so a line it does not match cannot match the original.
/// Used as a fast pre-check with the `regex` crate; None where that crate cannot compile it.
pub fn relaxed(pattern: &str, flags: &str) -> Option<regex::Regex> {
    without_looks(&translate(pattern, flags), false)
}

/// `words`: `\b` and `\B` are taken out as well.
fn without_looks(t: &str, words: bool) -> Option<regex::Regex> {
    let b: Vec<char> = t.chars().collect();
    let mut out = String::with_capacity(t.len());
    let mut i = 0;
    let mut in_class = false;
    let mut changed = false;
    while i < b.len() {
        let c = b[i];
        if words && !in_class && c == '\\' && matches!(b.get(i + 1), Some('b' | 'B')) {
            i += 2;
            changed = true;
            if matches!(b.get(i), Some('?' | '*' | '+' | '{')) {
                return None;
            }
            continue;
        }
        if c == '\\' && i + 1 < b.len() {
            out.push(c);
            out.push(b[i + 1]);
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            out.push(c);
            i += 1;
            if i < b.len() && b[i] == '^' {
                out.push('^');
                i += 1;
            }
            if i < b.len() && b[i] == ']' {
                out.push(']');
                i += 1;
            }
            continue;
        }
        let look = c == '('
            && i + 2 < b.len()
            && b[i + 1] == '?'
            && (b[i + 2] == '=' || b[i + 2] == '!' || (b[i + 2] == '<' && i + 3 < b.len() && (b[i + 3] == '=' || b[i + 3] == '!')));
        if look {
            // Skip to the matching close paren.
            let mut depth = 0;
            let mut j = i;
            let mut cls = false;
            while j < b.len() {
                let d = b[j];
                if d == '\\' {
                    j += 2;
                    continue;
                }
                if cls {
                    if d == ']' {
                        cls = false;
                    }
                } else if d == '[' {
                    cls = true;
                    if j + 1 < b.len() && b[j + 1] == '^' {
                        j += 1;
                    }
                    if j + 1 < b.len() && b[j + 1] == ']' {
                        j += 1;
                    }
                } else if d == '(' {
                    depth += 1;
                } else if d == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            i = j + 1;
            changed = true;
            // A quantifier on the removed group would now apply to what precedes it.
            if i < b.len() && matches!(b[i], '?' | '*' | '+' | '{') {
                return None;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    if !changed {
        return None;
    }
    regex::Regex::new(&out).ok()
}

/// A Python pattern with both of its uses: `search` (anywhere) and `match` (at the start).
pub struct PyRe {
    pub search: Regex,
    pub at_start: Regex,
}

impl PyRe {
    pub fn new(pattern: &str, flags: &str) -> Result<PyRe, String> {
        let search = compile(pattern, flags)?;
        let body = translate_body(pattern, flags);
        let prefix = if flags.is_empty() { String::new() } else { format!("(?{flags})") };
        let at_start = Regex::new(&format!("{prefix}\\A(?:{body})"))
            .map_err(|e| format!("{e}"))?;
        Ok(PyRe { search, at_start })
    }
    /// `re.search`
    pub fn is_search(&self, s: &str) -> bool {
        self.search.is_match(s).unwrap_or(false)
    }
    /// `re.match`
    pub fn is_match(&self, s: &str) -> bool {
        self.at_start.is_match(s).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn translates_python_only_syntax() {
        assert_eq!(translate(r"a\Z", ""), r"a\z");
        assert_eq!(translate(r"x{,3}", "i"), r"(?i)x{0,3}");
        assert_eq!(translate(r"[[a]", ""), r"[\[a]");
        // `İ` and `ı` are in Python's `[a-z]` where case does not count
        for (pattern, flags, text, found) in [
            (r"(?<![a-z])rsa", "i", "\u{130}RSA", false), (r"(?<![a-z])rsa", "i", "\u{131}rsa", false), (r"(?<![a-z])rsa", "", "\u{130}rsa", true),
            (r"des(?!(?-i:[a-z]))", "i", "des\u{130}", true), (r"(?-i:x)(?![A-Z])", "i", "x\u{130}", false), (r"(?i:des(?![a-z]))", "", "DES\u{131}", false),
            (r"(?i)des(?![a-z])", "", "DES\u{131}", false), (r"(?<![a-z])rsa", "i", "\u{436}rsa", true),
        ] {
            assert_eq!(compile(pattern, flags).unwrap().is_match(text).unwrap(), found, "{pattern} {flags} {text}");
            let whole = PyRe::new(&format!(".*{pattern}"), flags).unwrap();
            assert_eq!(flags.is_empty() || whole.is_match(text) == found, true, "{pattern} {flags} {text}");
        }
        assert_eq!(translate(r"[]a]", ""), r"[\]a]");
    }

    /// The quick form changes no answer: before it is built and after, a pattern finds the same.
    /// One character that is not ASCII made every search with a `\\b` leave the automaton: the same
    /// matches, in texts longer than the crate's own quick engines take, and with words around them.
    #[test]
    fn a_word_boundary_is_searched_for_in_any_text() {
        let long = "var a=1;".repeat(4_000);
        let texts = [
            format!("{long}rsa.sign(\u{e9});{long}xrsa.sign(1);rsa.sign(2) \u{e9}rsa.sign(3)"),
            format!("\u{e9}{long}rsa.sign(dsa.sign(rsa.signer(rsa.sign(dsa"),
            format!("{long}\u{2028}rsa . sign withRSA xwithRSA \u{3b1}withRSA withRSA\u{3b1}"),
            "rsa.sign(".into(),
            "\u{e9}".into(),
        ];
        for pattern in [r"\brsa\.sign\b\(?", r"\w*withRSA\b", r"(?i)\brsa\s*\.\s*sign(?!er)\b|\bdsa\B.", r"\b", r"\Brsa", r"\b(?:rsa|dsa)\b[^\n]*\bnothing\b"] {
            let (re, plain) = (Regex::new(pattern).unwrap(), fancy_regex::Regex::new(pattern).unwrap());
            for _ in 0..3 {
                for text in &texts {
                    if pattern == r"\b" && text.len() > 100 {
                        continue;
                    }
                    let spans = |found: Vec<fancy_regex::Match>| found.iter().map(|m| (m.start(), m.end())).collect::<Vec<_>>();
                    assert_eq!(spans(re.find_iter(text).map(Result::unwrap).collect()), spans(plain.find_iter(text).map(Result::unwrap).collect()), "{pattern}");
                }
            }
        }
    }

    /// Time grows with the text, not a hundred times over at the first character that is not ASCII.
    #[test]
    fn a_character_that_is_not_ascii_does_not_slow_a_search_down() {
        let re = Regex::new(r"(?i)\brsa\.(?:sign|verify)\b|\bopenssl\s+dgst\b|\w*withRSA\b").unwrap();
        let text = format!("\u{e9}{}", "function(a,b){return a.b(c)};".repeat(40_000));
        re.is_match(&text).unwrap();
        let start = std::time::Instant::now();
        assert!(!re.is_match(&text).unwrap());
        let new = start.elapsed();
        let start = std::time::Instant::now();
        assert!(!re.0.is_match(&text).unwrap());
        assert!(new * 5 < start.elapsed(), "{new:?}");
    }

    #[test]
    fn the_quick_form_finds_what_the_pattern_finds() {
        let texts = ["", "a.log(x)", "log(y) log(z)", "xlog(y) log (z", "\u{e9}log(q) log(q)", "log(", "log(a) log(b) log(c)"];
        for pattern in [r"(?<![\w.])log\s*\((\w)", r"(?<=\))\s*log|q(?!\))", r"(?m)^log(?=\()", r"(\w)log(?!x)\1?"] {
            let (re, plain) = (Regex::new(pattern).unwrap(), fancy_regex::Regex::new(pattern).unwrap());
            for _ in 0..40 {
                for text in texts {
                    let spans = |found: Vec<fancy_regex::Match>| found.iter().map(|m| (m.start(), m.end())).collect::<Vec<_>>();
                    assert_eq!(spans(re.find_iter(text).map(Result::unwrap).collect()), spans(plain.find_iter(text).map(Result::unwrap).collect()), "{pattern} {text}");
                    let first = |c: Option<fancy_regex::Captures<str>>| c.map(|c| (0..c.len()).map(|i| c.get(i).map(|m| (m.start(), m.end()))).collect::<Vec<_>>());
                    for at in (0..=text.len()).filter(|i| text.is_char_boundary(*i)) {
                        assert_eq!(first(re.captures_from_pos(text, at).unwrap()), first(plain.captures_from_pos(text, at).unwrap()), "{pattern} {text} {at}");
                    }
                    assert_eq!(re.replace_all(text, "-"), plain.replace_all(text, "-"));
                }
            }
        }
    }
}

/// A fancy pattern with its relaxed pre-check (see `relaxed`): `is_possible` answers in the
/// `regex` crate whether the pattern can match at all, before the backtracking search runs.
pub struct Fancy {
    pub re: Regex,
    pub pre: Option<regex::Regex>,
}

impl Fancy {
    pub fn new(pattern: &str, flags: &str) -> Fancy {
        Fancy { re: compile(pattern, flags).expect("pattern"), pre: relaxed(pattern, flags) }
    }
    pub fn is_possible(&self, s: &str) -> bool {
        self.pre.as_ref().is_none_or(|p| p.is_match(s))
    }
    /// (start, end) of every match.
    pub fn spans(&self, s: &str) -> Vec<(usize, usize)> {
        if !self.is_possible(s) {
            return vec![];
        }
        self.re.find_iter(s).filter_map(Result::ok).map(|m| (m.start(), m.end())).collect()
    }
    /// Every match's groups, as (start, end) per group (None where a group did not take part).
    pub fn groups(&self, s: &str) -> Vec<Vec<Option<(usize, usize)>>> {
        if !self.is_possible(s) {
            return vec![];
        }
        self.re
            .captures_iter(s)
            .filter_map(Result::ok)
            .map(|c| (0..c.len()).map(|i| c.get(i).map(|m| (m.start(), m.end()))).collect())
            .collect()
    }
}
