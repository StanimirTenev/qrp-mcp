//! `literals.py`: where a source file's strings, regular expressions and comments stand, read over the whole file, and the
//! lines with what could open a comment blanked inside the literals. A port function by function; the reasons are written there.

use std::borrow::Cow;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Span {
    pub start: usize,
    pub end: usize,
    /// `c` a comment, `s` a string, `r` a regular expression, `u` a quote that does not close, to the end of its line.
    pub kind: u8,
    /// Not a plain "..." or '...' on one line.
    pub special: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Lang {
    Js,
    Go,
    Rs,
    Cs,
    Java,
    Kt,
    Scala,
    Swift,
    Php,
    Dart,
    Groovy,
    Fs,
    Py,
    C,
}
use Lang::*;

fn lang_of(ext: &str) -> Option<Lang> {
    Some(match ext {
        ".js" | ".mjs" | ".cjs" | ".jsx" | ".ts" | ".tsx" | ".mts" | ".cts" => Js,
        ".go" => Go,
        ".rs" => Rs,
        ".cs" => Cs,
        ".java" => Java,
        ".kt" | ".kts" => Kt,
        ".scala" | ".sc" => Scala,
        ".swift" => Swift,
        ".php" => Php,
        ".dart" => Dart,
        ".groovy" => Groovy,
        ".fs" | ".fsx" => Fs,
        ".py" | ".pyi" | ".vy" => Py,
        ".m" | ".mm" | ".c" | ".h" | ".cc" | ".cpp" | ".cxx" | ".hpp" | ".hh" | ".inc" => C,
        _ => return None,
    })
}

const BEFORE_A_VALUE: &[&[u8]] = &[
    b"return", b"typeof", b"case", b"in", b"of", b"delete", b"void", b"throw", b"new", b"instanceof", b"else", b"do", b"yield", b"await",
];
const DEEPEST: usize = 200;
const FAILS: usize = 50;
const CODE: usize = 1000;

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || c > 0x7f
}

struct Walk<'a> {
    b: &'a [u8],
    lang: Lang,
    out: Vec<Span>,
    /// A closer, and from where on there is none.
    unclosed: HashMap<Vec<u8>, usize>,
    nests: bool,
    /// The end of a line, and how many expressions ran into it.
    failed: (usize, usize),
    /// The same for code inside a string that does not close.
    lost: std::cell::Cell<(usize, usize)>,
    /// The end of a run of quotes that opens no literal.
    quotes: usize,
}

fn find(b: &[u8], what: &[u8], at: usize) -> Option<usize> {
    memchr::memmem::find(b.get(at..)?, what).map(|x| at + x)
}

impl Walk<'_> {
    fn at(&self, i: usize) -> u8 {
        self.b.get(i).copied().unwrap_or(0)
    }

    fn has(&self, i: usize, what: &[u8]) -> bool {
        self.b.get(i..).is_some_and(|x| x.starts_with(what))
    }

    fn find(&mut self, closer: &[u8], at: usize) -> Option<usize> {
        if self.unclosed.get(closer).is_some_and(|x| at >= *x) {
            return None;
        }
        let found = find(self.b, closer, at);
        if found.is_none() {
            self.unclosed.insert(closer.to_vec(), at);
        }
        found
    }

    fn put(&mut self, start: usize, end: usize, kind: u8, special: bool) -> usize {
        self.out.push(Span { start, end, kind, special });
        end
    }

    fn line_end(&self, at: usize) -> usize {
        memchr::memchr(b'\n', &self.b[at..]).map_or(self.b.len(), |x| at + x)
    }

    /// Over a literal of several lines whose text ends at `stop`. The text of a page is a literal; its scripts run in the browser
    /// and are code.
    fn page(&mut self, mut at: usize, end: usize, stop: usize) -> usize {
        let (text, heredoc) = (&self.b[..stop], self.b[at] == b'<');
        let mut script = find(text, b"<script", at);
        while let Some(code) = script.and_then(|x| find(text, b">", x)) {
            let shut = find(text, b"</script", code);
            if shut.is_none() && !heredoc {
                break;
            }
            self.put(at, code + 1, b's', true);
            let Some(shut) = shut else { return stop }; // the next heredoc may go on with the script
            (at, script) = (shut, find(text, b"<script", shut));
        }
        self.put(at, end, b's', true)
    }

    fn comment(&mut self, at: usize) -> usize {
        if self.b[at] == b'#' || self.b[at + 1] == b'/' {
            let mut end = self.line_end(at);
            if self.lang == Php {
                end = memchr::memmem::find(&self.b[at..end], b"?>").map_or(end, |x| at + x);
            }
            return self.put(at, end, b'c', false);
        }
        if self.nests {
            let (mut i, mut deep) = (at + 2, 1);
            while deep > 0 {
                let Some(close) = find(self.b, b"*/", i) else { break };
                match memchr::memmem::find(&self.b[i..close], b"/*").or_else(|| (self.b[close - 1] == b'/' && close > i).then(|| close - 1 - i)) {
                    Some(x) => (i, deep) = (i + x + 2, deep + 1),
                    None => (i, deep) = (close + 2, deep - 1),
                }
            }
            if deep == 0 {
                return self.put(at, i, b'c', false);
            }
            self.nests = false;
        }
        let end = self.find(b"*/", at + 2).map_or(self.b.len(), |x| x + 2);
        self.put(at, end, b'c', false)
    }

    /// What opens code in the string whose quote is at `at`. Scala has it only behind a prefix, `s"${x}"`.
    fn inside(&self, at: usize) -> &'static [&'static [u8]] {
        if self.b[at] != b'"' || self.lang == Scala && !(at > 0 && word(self.b[at - 1])) {
            return &[];
        }
        match self.lang {
            Kt | Scala | Groovy | Dart => &[b"${"],
            Swift => &[b"\\("],
            Php => &[b"{$", b"${"],
            _ => &[],
        }
    }

    fn over(&self, at: usize, quote: u8, lines: bool, inside: &[&[u8]], deep: usize) -> Option<usize> {
        let (b, mut i) = (self.b, at + 1);
        while i < b.len() {
            let c = b[i];
            let (eol, lost) = self.lost.get();
            if deep < 3 && inside.iter().any(|x| self.has(i, x)) && !(i < eol && lost >= FAILS) {
                let end = self.code(i + 2, if b[i + 1] == b'(' { b')' } else { b'}' }, deep);
                if end.is_none() {
                    let (eol, lost) = self.lost.get();
                    let far = if self.lang == Php { (0..CODE).fold(i, |k, _| k + self.char_len(k)) } else { self.line_end(i) }; // as far as `code` looks
                    self.lost.set(if i >= eol { (far, 1) } else { (eol, lost + 1) });
                }
                i = end.unwrap_or(i + 2);
            } else if c == b'\\' {
                i += if self.has(i + 1, b"\r\n") { 3 } else { 1 + self.char_len(i + 1) };
            } else if c == quote {
                return Some(i + 1);
            } else if c == b'\n' && !lines {
                return None;
            } else {
                i += 1;
            }
        }
        None
    }

    fn char_len(&self, i: usize) -> usize {
        match self.at(i) {
            0..=0x7f => 1,
            0x80..=0xdf => 2,
            0xe0..=0xef => 3,
            _ => 4,
        }
    }

    fn code(&self, at: usize, close: u8, deep: usize) -> Option<usize> {
        let (b, mut i, mut depth, open) = (self.b, at, 0, if close == b')' { b'(' } else { b'{' });
        let mut left = CODE as isize;
        while i < b.len() && left > 0 && (b[i] != b'\n' || self.lang == Php) {
            let c = b[i];
            if c == close {
                if depth == 0 {
                    return Some(i + 1);
                }
                depth -= 1;
            } else if c == open {
                depth += 1;
            } else if c == b'"' || c == b'\'' && self.lang == Php {
                let end = self.over(i, c, false, self.inside(i), deep + 1)?;
                left -= self.chars(i, end);
                i = end;
                continue;
            }
            left -= 1;
            i += self.char_len(i);
        }
        None
    }

    fn chars(&self, a: usize, z: usize) -> isize {
        self.b[a..z].iter().filter(|c| **c & 0xc0 != 0x80).count() as isize
    }

    fn raw(&mut self, at: usize) -> Option<usize> {
        let (b, lang) = (self.b, self.lang);
        let before = |n: usize| if at >= n { b[at - n] } else { 0 };
        match lang {
            Rs => {
                let mut i = at;
                while i > 0 && b[i - 1] == b'#' {
                    i -= 1;
                }
                if i > 0 && b[i - 1] == b'r' && !(i > 1 && word(b[i - 2]) && !(matches!(b[i - 2], b'b' | b'c') && !(i > 2 && word(b[i - 3])))) {
                    let closer = [b"\"".to_vec(), vec![b'#'; at - i]].concat();
                    return Some(self.find(&closer, at + 1)? + 1 + at - i);
                }
                return None;
            }
            C => {
                if before(1) == b'R' && (at < 2 || !word(before(2)) || matches!(before(2), b'u' | b'U' | b'L' | b'8')) {
                    let open = at + memchr::memchr(b'(', &b[at..b.len().min(at + 18)])?;
                    if !b[at + 1..open].iter().any(|c| b"\"\\) \t\n".contains(c) || *c > 0x7f) {
                        let closer = [b")", &b[at + 1..open], b"\""].concat();
                        return Some(self.find(&closer, open)? + closer.len());
                    }
                }
                return None;
            }
            Swift if before(1) == b'#' => {
                let mut i = at;
                while i > 0 && b[i - 1] == b'#' {
                    i -= 1;
                }
                let line = memchr::memchr(b'\n', &b[at..]).map_or(b.len(), |x| at + x);
                // #"""#: closed on its own line, a string that holds a quote
                let single = || memchr::memmem::find(&b[at + 2..line], &[vec![b'"'], vec![b'#'; at - i]].concat()).is_some();
                let three: &[u8] = if self.has(at, b"\"\"\"") && !single() { b"\"\"\"" } else { b"\"" };
                let closer = [three.to_vec(), vec![b'#'; at - i]].concat();
                let end = self.find(&closer, at + three.len())?;
                return (three.len() == 3 || !b[at..end].contains(&b'\n')).then_some(end + closer.len());
            }
            Cs | Fs if verbatim(b, at, lang) => {
                let mut i = at + 1;
                loop {
                    i = self.find(b"\"", i)?;
                    if self.at(i + 1) != b'"' {
                        return Some(i + 1);
                    }
                    i += 2;
                }
            }
            _ => {}
        }
        let quote = b[at];
        if matches!(lang, Cs | Java | Kt | Scala | Swift | Dart | Groovy | Fs | Py) && self.has(at, &[quote; 3]) && (quote == b'"' || matches!(lang, Dart | Groovy | Py)) {
            let mut size = 3;
            if at < self.quotes {
                return None;
            }
            while lang == Cs && self.at(at + size) == quote {
                size += 1;
            }
            let (closer, mut i) = (vec![quote; size], at + size);
            loop {
                let Some(found) = self.find(&closer, i) else {
                    self.quotes = at + size;
                    return None;
                };
                i = found;
                let mut back = i;
                while back > at + size && b[back - 1] == b'\\' {
                    back -= 1;
                }
                if (i - back) % 2 == 1 && matches!(lang, Java | Swift | Dart | Groovy | Fs | Py) {
                    i += 1;
                    continue;
                }
                i += size;
                while matches!(lang, Kt | Scala) && self.at(i) == quote {
                    i += 1;
                }
                return Some(i);
            }
        }
        None
    }

    fn character(&self, at: usize) -> Option<usize> {
        let b = self.b;
        if self.at(at + 1) == b'\\' {
            if matches!(self.at(at + 2), b'\n' | 0) && self.b.get(at + 2).is_none_or(|c| *c == b'\n') {
                return None;
            }
            let mut i = at + 2 + self.char_len(at + 2);
            for _ in 0..9 {
                if i >= b.len() || matches!(b[i], b'\'' | b'\n') {
                    break;
                }
                i += self.char_len(i);
            }
            return (self.at(i) == b'\'').then_some(i + 1);
        }
        if at + 1 >= b.len() || matches!(b[at + 1], b'\'' | b'\n') {
            return None;
        }
        let i = at + 1 + self.char_len(at + 1);
        (self.at(i) == b'\'').then_some(i + 1)
    }

    fn string(&mut self, at: usize) -> usize {
        let (b, lang, c) = (self.b, self.lang, self.b[at]);
        if c == b'"' || matches!(lang, Dart | Groovy | Py) {
            if let Some(end) = self.raw(at) {
                if matches!(lang, Php | C | Cs) && b[at..end].contains(&b'\n') {
                    return self.page(at, end, end - 1);
                }
                return self.put(at, end, b's', true);
            }
        }
        if c == b'\'' && matches!(lang, C | Go | Rs | Cs | Java | Kt | Scala | Swift | Fs) {
            return match self.character(at) {
                Some(end) if at == 0 || !word(b[at - 1]) || b"uUL8b".contains(&b[at - 1]) => self.put(at, end, b's', false),
                _ => at + 1,
            };
        }
        let key = [b'"', c];
        let over = matches!(lang, Rs | Php) && !self.unclosed.contains_key(&key[..]);
        let mut end = self.over(at, c, over, self.inside(at), 0);
        if end.is_none() && over {
            self.unclosed.insert(key.to_vec(), at);
            end = self.over(at, c, false, &[], 0);
        }
        if c == b'`' && end.is_none() {
            return at + 1;
        }
        if let Some(end) = end {
            if lang == Php && b[at..end].contains(&b'\n') {
                return self.page(at, end, end - 1);
            }
            return self.put(at, end, b's', b[at..end].contains(&b'\n') || b[at + 1..end - 1].contains(&b'"'));
        }
        let end = self.line_end(at);
        self.put(at, end, b'u', false)
    }

    fn back(&self, at: usize) -> (Option<usize>, bool) {
        let (mut i, mut k) = (at, self.out.len());
        while i > 0 {
            if matches!(self.b[i - 1], b' ' | b'\t' | b'\r' | b'\n') {
                i -= 1;
            } else if k > 0 && self.out[k - 1].end == i && self.out[k - 1].kind == b'c' {
                i = self.out[k - 1].start;
                k -= 1;
            } else {
                break;
            }
        }
        (i.checked_sub(1), k > 0 && self.out[k - 1].end == i)
    }

    /// Whether the word that ends at `end` stands before a value, `return` and the like.
    fn expects(&self, end: usize) -> bool {
        let start = self.word_from(end);
        BEFORE_A_VALUE.contains(&&self.b[start..end]) && !(start > 0 && self.b[start - 1] == b'.')
    }

    fn expression(&mut self, at: usize, head: bool) -> Option<usize> {
        let b = self.b;
        let (before, literal) = self.back(at);
        let mut doubt = false;
        if let Some(i) = before {
            let c = b[i];
            if literal
                || c == b']'
                || c == b')' && !head
                || matches!(c, b'+' | b'-') && i > 0 && b[i - 1] == c
                || c == b'<' && i + 1 == at
                || c == b'}' && self.at(at + 1) == b'>'
            {
                return None;
            }
            if word(c) && !self.expects(i + 1) {
                return None;
            }
            doubt = c == b'}' || c == b'!' && i > 0 && (word(b[i - 1]) && !self.expects(i) || matches!(b[i - 1], b')' | b']'));
        }
        if at < self.failed.0 && self.failed.1 >= FAILS {
            return None;
        }
        let (mut i, mut inside) = (at + 1, false);
        while i < b.len() && b[i] != b'\n' {
            match b[i] {
                b'\\' => i += self.char_len(i + 1),
                b'[' => inside = true,
                b']' => inside = false,
                b'/' if !inside => {
                    let body = &b[at + 1..=i];
                    let quoted = || body.iter().any(|c| matches!(c, b'"' | b'\'' | b'`')) || body.windows(2).any(|w| matches!(w, b"//" | b"/*"));
                    return (!holds_a_call(body, !doubt) && (!doubt || quoted())).then_some(i + 1);
                }
                _ => {}
            }
            i += 1;
        }
        self.failed = (i, if i == self.failed.0 { self.failed.1 + 1 } else { 1 });
        None
    }

    fn word_from(&self, end: usize) -> usize {
        end - self.b[..end].iter().rev().take_while(|c| word(**c)).count()
    }

    fn heredoc(&mut self, at: usize) -> usize {
        let b = self.b;
        let mut i = at + 3;
        if !self.has(at, b"<<<") {
            return at + 1;
        }
        while matches!(self.at(i), b' ' | b'\t') {
            i += 1;
        }
        let quote = Some(self.at(i)).filter(|c| matches!(c, b'"' | b'\''));
        i += quote.is_some() as usize;
        let start = i;
        while self.at(i).is_ascii_alphanumeric() || self.at(i) == b'_' {
            i += 1;
        }
        let name = &b[start..i];
        if name.is_empty() || name[0].is_ascii_digit() || quote.is_some_and(|q| self.at(i) != q) {
            return at + 1;
        }
        i += quote.is_some() as usize;
        i += (self.at(i) == b'\r') as usize;
        let label = [b"<<<", name].concat();
        if self.at(i) != b'\n' || self.unclosed.contains_key(&label) {
            return at + 1;
        }
        loop {
            let mut j = i + 1;
            while matches!(self.at(j), b' ' | b'\t') {
                j += 1;
            }
            if self.has(j, name) && !word(self.at(j + name.len())) {
                return self.page(at, j + name.len(), j);
            }
            match memchr::memchr(b'\n', b.get(j..).unwrap_or(b"")) {
                Some(x) => i = j + x,
                None => {
                    self.unclosed.insert(label, at);
                    return at + 1;
                }
            }
        }
    }

    /// Over the text of a template: behind its `${` (true) or its backtick.
    fn template(&mut self, start: usize, at: usize) -> Option<(usize, bool)> {
        let mut i = at;
        while i < self.b.len() {
            match self.b[i] {
                b'\\' => i += 2,
                b'`' => return Some((self.put(start, i + 1, b's', true), false)),
                b'$' if self.at(i + 1) == b'{' => return Some((self.put(start, i + 2, b's', true), true)),
                _ => i += 1,
            }
        }
        None
    }
}

/// `@"..."` of C# and F#, whatever stands behind its first quote.
fn verbatim(b: &[u8], at: usize, lang: Lang) -> bool {
    matches!(lang, Cs | Fs) && b[..at].ends_with(b"@") || lang == Cs && b[..at].ends_with(b"@$")
}

/// Whether `f(` or `f (` stands in it, and with `in_braces` behind a `{` that has no backslash and is still open. The letter of
/// `\s(` is no name.
fn holds_a_call(body: &[u8], in_braces: bool) -> bool {
    let mut open = false;
    for (i, c) in body.iter().enumerate() {
        match c {
            b'{' => open |= i == 0 || body[i - 1] != b'\\',
            b'}' => open = false,
            b'(' if open || !in_braces => {
                let last = body[..i].iter().rposition(|c| !matches!(c, b' ' | b'\t' | 0x80..=0xbf)); // of a letter its first byte
                if last.is_some_and(|k| word(body[k]) && (k == 0 || body[k - 1] != b'\\')) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn stops(lang: Lang, c: u8) -> bool {
    match c {
        b'"' | b'\'' => true,
        b'/' => lang != Py,
        b'`' => matches!(lang, Js | Go | Kt | Scala | Swift | Php),
        b'(' | b')' | b'{' | b'}' => lang == Js,
        b'#' => matches!(lang, Php | Py),
        b'<' | b'?' => lang == Php,
        _ => false,
    }
}

fn read(text: &str, lang: Lang, templates_to: usize) -> (Vec<Span>, Option<usize>) {
    #[cfg(test)]
    assert!(!text.contains("THE READER FAILS HERE"));
    let b = text.as_bytes();
    let mut w = Walk { b, lang, out: vec![], unclosed: HashMap::new(), nests: matches!(lang, Rs | Swift | Kt | Scala | Dart), failed: (usize::MAX, 0), lost: Default::default(), quotes: 0 };
    let (mut rounds, mut head, mut braces, mut opened): (Vec<bool>, bool, Vec<usize>, Vec<usize>) = (vec![], false, vec![], vec![]);
    let (mut html, mut i) = (lang == Php, 0);
    while i < b.len() {
        if html {
            let Some(x) = find(b, b"<?", i) else { break };
            (i, html) = (x + 2, false);
        }
        let Some(x) = b.get(i..).and_then(|r| r.iter().position(|c| stops(lang, *c))) else { break };
        i += x;
        let (c, next) = (b[i], w.at(i + 1));
        match c {
            b'/' if matches!(next, b'/' | b'*') => i = w.comment(i),
            b'`' if lang == Js => {
                if i >= templates_to || opened.len() >= DEEPEST {
                    i += 1;
                    continue;
                }
                opened.push(i);
                let Some((end, more)) = w.template(i, i + 1) else { return (w.out, Some(opened[0])) };
                i = end;
                if more {
                    braces.push(0);
                } else {
                    opened.pop();
                }
            }
            b'`' if lang == Go => i = w.find(b"`", i + 1).map_or(i + 1, |end| w.put(i, end + 1, b's', true)),
            b'`' if lang == Php => i = w.string(i), // a command of the shell
            b'`' => i = memchr::memchr2(b'`', b'\n', &b[i + 1..]).map(|x| i + 1 + x).filter(|x| b[*x] == b'`').map_or(i + 1, |end| w.put(i, end + 1, b's', true)),
            b'"' | b'\'' => i = w.string(i),
            b'/' => i = if matches!(lang, Js | Groovy) { w.expression(i, head) } else { None }.map_or(i + 1, |end| w.put(i, end, b'r', true)),
            b'#' => i = if lang == Php && next == b'[' { i + 1 } else { w.comment(i) },
            b'<' => i = w.heredoc(i),
            b'?' => {
                html = next == b'>';
                i += 1 + html as usize;
            }
            b'(' => {
                let (at, literal) = w.back(i);
                let end = at.map_or(0, |x| x + 1);
                let start = w.word_from(end);
                rounds.push(!literal && matches!(&b[start..end], b"if" | b"while" | b"for" | b"with") && !(start > 0 && b[start - 1] == b'.'));
                i += 1;
            }
            b')' => {
                head = rounds.pop().unwrap_or(false);
                i += 1;
            }
            b'{' => {
                if let Some(n) = braces.last_mut() {
                    *n += 1;
                }
                i += 1;
            }
            _ => match braces.last_mut() {
                Some(0) => {
                    let Some((end, more)) = w.template(i, i + 1) else { return (w.out, Some(opened[0])) };
                    i = end;
                    if !more {
                        braces.pop();
                        opened.pop();
                    }
                }
                Some(n) => {
                    *n -= 1;
                    i += 1;
                }
                None => i += 1,
            },
        }
    }
    (w.out, opened.first().copied())
}

pub(crate) const GAVE_UP: &str = "A pass over the files already read could not tell the strings and comments of a file from its code, and read it as it stands.";

/// What `read` gives, or where it fails `instead`: no input stops a scan. It is marked, and the document says so.
fn never_stops<T>(read: impl FnOnce() -> T, instead: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).unwrap_or_else(|_| {
        crate::pyre::mark_literals_gave_up();
        instead()
    })
}

/// Whether every quote of the file closes.
pub(crate) fn certain(text: &str, ext: &str) -> bool {
    never_stops(|| spans(text, ext).iter().all(|s| s.kind != b'u'), || false)
}

/// The comments, strings and regular expressions of a file, in order.
pub(crate) fn spans(text: &str, ext: &str) -> Vec<Span> {
    let Some(lang) = lang_of(ext) else { return vec![] };
    let (out, bad) = read(text, lang, text.len());
    bad.map_or(out, |to| read(text, lang, to).0)
}

fn js(ext: &str) -> bool {
    lang_of(ext) == Some(Js)
}

/// Blanks every byte of `out[a..z]` for which `is` holds; all of them are ASCII.
fn blank(out: &mut [u8], a: usize, z: usize, is: impl Fn(&[u8], usize) -> bool) {
    let was = out[a..z].to_vec();
    for i in 0..was.len() {
        if is(&was, i) {
            out[a + i] = b' ';
        }
    }
}

fn hazard(b: &[u8], i: usize) -> bool {
    match b[i] {
        b'"' | b'\'' | b'`' | b'\\' | b'#' => true,
        b'/' => matches!(b.get(i + 1), Some(b'/' | b'*')),
        b'*' => b.get(i + 1) == Some(&b'/'),
        _ => false,
    }
}

fn quote(b: &[u8], i: usize) -> bool {
    matches!(b[i], b'"' | b'\'' | b'`' | b'\\')
}

/// `_blanked`
fn blanked(text: &str, ext: &str, whole: bool) -> Option<String> {
    let mut out: Option<Vec<u8>> = None;
    for s in spans(text, ext) {
        let (b, a, z) = (text.as_bytes(), s.start, s.end);
        if s.kind == b'c' || !(s.special || !whole && b[a..z].windows(2).any(|w| matches!(w, b"//" | b"/*"))) {
            continue;
        }
        let q = b[a];
        // r#"..."# stays one: what is made here is read again
        let z = if whole && s.kind != b'r' { a + text[a..z].trim_end_matches('#').len() } else { z };
        if s.kind != b'r' && whole && (matches!(q, b'`' | b'}') || q != b'<' && b[z - 1] != b'>' && !(1..z - a - 1).any(|i| quote(&b[a..z], i))) {
            continue;
        }
        let o = out.get_or_insert_with(|| b.to_vec());
        if s.kind == b'r' {
            blank(o, a + 1, z - 1, |b, i| b"\"'`/*\\#()[]{};".contains(&b[i]));
        } else if whole {
            // a string of JavaScript goes on behind a `\` at the end of its line
            let goes_on = |b: &[u8], i: usize| b[i] == b'\\' && (b[i + 1..].starts_with(b"\n") || b[i + 1..].starts_with(b"\r\n"));
            let js = lang_of(ext) == lang_of(".js");
            blank(o, a + 1, z - 1, |b, i| quote(b, i) && !(js && goes_on(b, i)));
            let triple = b[a..].starts_with(&[q; 3]) && text[a..z].trim_end_matches('#').as_bytes().ends_with(&[q; 3]);
            if q != b'<' && triple && z - a > 5 && !lang_of(ext).is_some_and(|l| verbatim(b, a, l)) {
                if ext == ".cs" {
                    o[a..a + 3].copy_from_slice(b" @\"");
                    o[z - 3..z].copy_from_slice(b"  \"");
                } else {
                    o[a..a + 3].fill(q);
                    o[z - 3..z].fill(q);
                }
            } else {
                o[a] = b'"';
                o[z - 1] = b'"';
            }
        } else if let Some(last) = memchr::memrchr(b'\n', &b[a..z]) {
            if b[a..a + last].starts_with(&[q; 3]) && matches!(q, b'"' | b'\'') {
                o[a..a + 2].fill(b' ');
            }
            let mut at = a;
            while let Some(x) = memchr::memmem::find(&b[at..a + last], b"/*") {
                o[at + x..at + x + 2].fill(b' ');
                at += x + 2;
            }
            blank(o, a + last + 1, z, |b, i| b"\"'`/*\\#;".contains(&b[i]));
        } else if s.kind == b'u' {
            blank(o, a + 1, z, hazard);
        } else {
            blank(o, a + 1, z - 1, hazard);
            if matches!(q, b'"' | b'\'') {
                o[z - 1] = q; // `r#"a"#` is "a  " here
            } else if q == b'<' {
                o[z - 1] = b' ';
            }
        }
    }
    out.map(|o| String::from_utf8(o).unwrap())
}

/// The lines with what could open a comment or a string blanked inside the literals.
pub(crate) fn quiet<'a>(lines: &'a [String], ext: &str) -> Cow<'a, [String]> {
    if lang_of(ext).is_none() {
        return Cow::Borrowed(lines);
    }
    never_stops(|| blanked(&lines.join("\n"), ext, false), || None).map_or(Cow::Borrowed(lines), |s| Cow::Owned(s.split('\n').map(String::from).collect()))
}

/// The same for a reader of the whole text that knows "...", '...' and `...`, over lines too.
pub(crate) fn plain(text: String, ext: &str) -> String {
    if matches!(lang_of(ext), None | Some(Py)) {
        return text;
    }
    never_stops(|| blanked(&text, ext, true), || None).unwrap_or(text)
}

/// Where the strings and comments stand that `pattern` finds, and the literals over several lines or with no escapes, which it
/// does not know.
pub(crate) fn tokens(text: &str, ext: &str, pattern: impl Fn(&str, usize, usize) -> Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    never_stops(|| tokens_of(text, ext, &pattern), || pattern(text, 0, text.len()))
}

fn tokens_of(text: &str, ext: &str, pattern: &impl Fn(&str, usize, usize) -> Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    let (mut out, mut at) = (vec![], 0);
    if !js(ext) && ext != ".go" && ext != ".py" {
        let b = text.as_bytes();
        for s in spans(text, ext).into_iter().filter(|s| s.kind == b's' && s.special) {
            let (mut start, mut end) = (s.start, s.end);
            if start > 0 && b[start - 1] == b'#' {
                if ext == ".rs" {
                    let hashes = b[..start].iter().rev().take_while(|c| **c == b'#').count();
                    if b[..start - hashes].ends_with(b"r") {
                        start -= hashes + 1; // `#"` of a macro is no raw string
                    }
                } else if ext == ".swift" && b[start] == b'"' {
                    end = start + text[start..end].rfind('"').unwrap() + 1;
                }
            }
            out.extend(pattern(text, at, start));
            out.push((start, end));
            at = end;
        }
    }
    out.extend(pattern(text, at, text.len()));
    out
}

pub(crate) fn without_comments(text: &str, ext: &str) -> String {
    never_stops(|| without_comments_of(text, ext), || text.to_string())
}

fn without_comments_of(text: &str, ext: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for s in spans(text, ext).into_iter().filter(|s| s.kind == b'c') {
        out.push_str(&text[at..s.start]);
        out.extend(text[s.start..s.end].chars().map(|c| if c == '\n' { '\n' } else { ' ' }));
        at = s.end;
    }
    out.push_str(&text[at..]);
    out
}

pub(crate) fn knows(ext: &str) -> bool {
    lang_of(ext).is_some()
}

/// `views`: the text, which is ASCII, without its comments and without what its literals hold, and without its comments alone.
pub(crate) fn views(text: &str, ext: &str) -> (String, String) {
    never_stops(|| views_of(text, ext), || (text.to_string(), text.to_string()))
}

fn views_of(text: &str, ext: &str) -> (String, String) {
    let mut code = text.as_bytes().to_vec();
    for s in spans(text, ext) {
        let first = if s.kind == b'c' { s.start } else { s.start + 1 };
        let last = if matches!(s.kind, b'c' | b'u') || text.as_bytes()[s.start] == b'<' { s.end } else { s.end - 1 };
        blank(&mut code, first, last, |b, i| b[i] != b'\n');
    }
    (String::from_utf8(code).unwrap(), without_comments(text, ext))
}

/// The text, which is ASCII, with its comments and the contents of its literals blanked.
pub(crate) fn bare(text: &str, ext: &str) -> String {
    never_stops(|| bare_of(text, ext), || text.to_string())
}

fn bare_of(text: &str, ext: &str) -> String {
    let mut out = text.as_bytes().to_vec();
    for s in spans(text, ext).into_iter().filter(|s| s.kind != b'u') {
        blank(&mut out, s.start, s.end, |b, i| b[i] != b'\n');
        if s.kind != b'c' {
            out[s.start] = b'"';
            out[s.end - 1] = b'"';
        }
    }
    String::from_utf8(out).unwrap()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    /// `LITERALS=file`: the spans Python read in a list of [suffix, text, spans, lines, plain, without comments, code] (tests/_cases_w31.py).
    fn compare(all: &Value) {
        let mut wrong = vec![];
        for (n, case) in all.as_array().unwrap().iter().enumerate() {
            let (ext, text) = (case[0].as_str().unwrap(), case[1].as_str().unwrap());
            let ascii = |t: &str| -> String { t.chars().map(|c| if c.is_ascii() { c } else { '?' }).collect() };
            let chars = |x: usize| text[..x].chars().count();
            let got: Value = super::spans(text, ext).iter().map(|s| json!([chars(s.start), chars(s.end), (s.kind as char).to_string(), s.special])).collect();
            let lines: Vec<String> = text.split('\n').map(String::from).collect();
            if got != case[2] || json!(super::quiet(&lines, ext)) != case[3] || super::plain(text.into(), ext) != case[4] || super::without_comments(text, ext) != case[5] || super::views(&ascii(text), ext).0 != case[6] {
                wrong.push(format!("{n} {ext} {text:?}\n  rust   {got}\n  python {}", case[2]));
            }
        }
        assert!(!qrpcore::pyre::take_literals_gave_up(), "the reader failed on one of them");
        assert!(wrong.is_empty(), "{} of {}\n{}", wrong.len(), all.as_array().unwrap().len(), wrong[..wrong.len().min(5)].join("\n"));
    }

    #[test]
    fn the_same_spans_as_python() {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w31.json")).unwrap();
        compare(&all["literals"]);
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/w32.json")).unwrap();
        compare(&all["literals"]);
        if let Ok(path) = std::env::var("LITERALS") {
            compare(&serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap());
        }
    }
}
