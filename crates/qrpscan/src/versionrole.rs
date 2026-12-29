//! `versionrole.py` (row 1074): whether a protocol version named in code sets anything. A
//! comparison, a label, a table of names, a log or a comment does not; what each rule rests on is
//! written there. The two are compared position by position, on the text folded to ASCII.
use crate::declared::{C_LIKE, File, JS, LONGEST_LINE};
use std::sync::OnceLock;

const COMPARES: &[&str] = &[
    "strcmp", "strncmp", "strcasecmp", "strncasecmp", "stricmp", "strcmpi", "equals", "equalsignorecase", "contentequals", "equal", "notequal",
    "equalfold", "eql", "compare", "compareto", "comparetoignorecase", "contains", "containskey", "includes", "include", "member", "indexof",
    "has", "hasprefix", "hassuffix", "startswith", "endswith", "ismember", "inarray", "assertin", "assertnotin", "assertthat", "expect", "tobe",
    "toequal", "tostrictequal", "tocontain", "strictequal", "notstrictequal", "deepequal", "deepstrictequal", "matches",
];
const ASSERTS: [&str; 4] = ["assert", "expect", "test", "debugassert"];
const ASSERTED: [&str; 9] = ["eq", "ne", "lt", "le", "gt", "ge", "equal", "equals", "same"];
const LOGS: &[&str] = &[
    "print", "println", "eprint", "eprintln", "fprint", "fprintln", "puts", "perror", "syslog", "nslog", "printk", "log", "debug", "info", "warn",
    "warning", "error", "fatal", "trace", "notice", "critical", "errorf", "infof", "warnf", "debugf", "fatalf", "tracef", "logf", "panic", "panicf",
    "die", "fail", "skip",
];
const TITLES: [&str; 5] = ["it", "test", "describe", "context", "scenario"];
const HOLDERS: [&str; 12] = ["of", "aslist", "listof", "setof", "arrayof", "set", "list", "tuple", "frozenset", "vec", "array", "hashset"];
const CONTROL: [&str; 20] = [
    "if", "while", "for", "foreach", "switch", "match", "when", "unless", "until", "elif", "elsif", "catch", "return", "and", "or", "not", "in",
    "else", "case", "",
];
const SAYS: [&str; 5] = ["raise", "throw", "puts", "echo", "print"];
const HASHES: [&str; 3] = [".rb", ".rake", ".php"];

fn is_name(text: &str) -> bool {
    static R: OnceLock<crate::calltext::Patterns> = OnceLock::new();
    R.get_or_init(|| crate::calltext::Patterns::of("versionrole")).get("_NAME").is_match(text).unwrap_or(false)
}

pub fn reads(ext: &str) -> bool {
    [".py", ".rb", ".rake", ".php", ".go"].contains(&ext) || JS.contains(&ext) || C_LIKE.contains(&ext)
}

/// The line (0-based) with each version name that sets nothing left blank; None where all of them do.
pub(crate) fn set_here(f: &File, number: usize, line: &str) -> Option<String> {
    let (start, end) = f.span(number);
    if end - start > LONGEST_LINE {
        return None;
    }
    let mut out: Option<Vec<char>> = None;
    for (a, b) in crate::assets::version_spans(&f.text[start..end]) {
        if (Reader { f, bare: &f.bare }).sets_nothing(start + a, start + b) {
            out.get_or_insert_with(|| line.chars().collect())[a..b].fill(' ');
        }
    }
    out.map(|c| c.into_iter().collect())
}

fn wordy(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

fn space(c: u8) -> bool {
    b" \t\r\n".contains(&c)
}

fn quote(c: u8) -> bool {
    b"\"'`".contains(&c) && c != 0
}

fn flat(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "")
}

fn split(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii() && wordy(c as u8))).filter(|w| !w.is_empty()).collect()
}

struct Reader<'a> {
    f: &'a File<'a>,
    bare: &'a str,
}

/// Positions are signed: -1 is none, and outside the text a character is 0.
impl<'a> Reader<'a> {
    fn len(&self) -> i64 {
        self.bare.len() as i64
    }

    fn c(&self, at: i64) -> u8 {
        if at >= 0 && at < self.len() { self.bare.as_bytes()[at as usize] } else { 0 }
    }

    fn cut(&self, a: i64, b: i64) -> &'a str {
        let (a, b) = (a.clamp(0, self.len()) as usize, b.clamp(0, self.len()) as usize);
        if a < b { &self.bare[a..b] } else { "" }
    }

    fn ext(&self) -> &str {
        self.f.suffix
    }

    fn ruby(&self) -> bool {
        [".rb", ".rake"].contains(&self.ext())
    }

    fn opener(&self, at: i64) -> i64 {
        self.f.opener(at as usize).map_or(-1, |o| o as i64)
    }

    fn closer(&self, opener: i64) -> i64 {
        self.f.closer(opener as usize) as i64
    }

    fn before(&self, at: i64) -> i64 {
        let mut at = at - 1;
        while at >= 0 && space(self.c(at)) {
            at -= 1;
        }
        at
    }

    fn after(&self, mut at: i64) -> i64 {
        while at < self.len() && space(self.c(at)) {
            at += 1;
        }
        at
    }

    fn chain(&self, mut a: i64, mut b: i64) -> (i64, i64) {
        while a > 0 {
            if wordy(self.c(a - 1)) || self.c(a - 1) == b'.' {
                a -= 1;
            } else if ["::", "->"].contains(&self.cut(a - 2, a)) {
                a -= 2;
            } else {
                break;
            }
        }
        while b < self.len() {
            if wordy(self.c(b)) || self.c(b) == b'.' && self.c(b + 1).is_ascii_alphabetic() && !self.called(b + 1) {
                b += 1;
            } else if ["::", "->"].contains(&self.cut(b, b + 2)) && self.c(b + 2).is_ascii_alphabetic() {
                b += 2;
            } else {
                break;
            }
        }
        (a, b)
    }

    fn word_end(&self, mut at: i64) -> i64 {
        while wordy(self.c(at)) {
            at += 1;
        }
        at
    }

    fn called(&self, at: i64) -> bool {
        b"(?".contains(&self.c(self.word_end(at)))
    }

    fn word_start(&self, mut at: i64) -> i64 {
        while at > 0 && wordy(self.c(at - 1)) {
            at -= 1;
        }
        at
    }

    fn word_before(&self, at: i64) -> (&'a str, i64) {
        let end = self.before(at) + 1;
        let start = self.word_start(end);
        (self.cut(start, end), start)
    }

    fn callee(&self, opener: i64) -> (&'a str, i64) {
        let mut end = self.before(opener) + 1;
        if end > 0 && b"!?".contains(&self.c(end - 1)) {
            end -= 1;
        }
        let start = self.word_start(end);
        (self.cut(start, end), if start < end { self.chain(start, start).0 } else { end })
    }

    fn head(&self, at: i64) -> &'a str {
        let mut start = at;
        while start > 0 && !b";{}".contains(&self.c(start - 1)) {
            start -= 1;
        }
        self.cut(start, at)
    }

    fn label(&self, a: i64) -> bool {
        let head = self.head(a);
        let word = if self.ruby() { "when" } else { "case" };
        let bytes = head.as_bytes();
        let mut at = head.rfind(word);
        while let Some(i) = at {
            if !(i > 0 && wordy(bytes[i - 1]) || bytes.get(i + 4).is_some_and(|c| wordy(*c))) {
                break;
            }
            at = head[..i].rfind(word);
        }
        let Some(at) = at else { return false };
        let said = &head[at + 4..];
        let above = said.rfind('\n').map(|i| said[..i].trim_end_matches([' ', '\t', '\r', '\n']));
        above.is_none_or(|t| t.is_empty() || t.ends_with([',', '|']))
            && !(said.replace("::", "").contains(':') || said.contains("=>") || said.contains("->") || split(said).contains(&"then"))
    }

    fn arm(&self, mut n: i64) -> bool {
        let fat = [".rs", ".scala", ".cs"].contains(&self.ext());
        if !fat && ![".kt", ".kts", ".java"].contains(&self.ext()) {
            return false;
        }
        let closers = |mut n: i64| {
            while [".rs", ".scala"].contains(&self.ext()) && self.c(n) == b')' {
                n = self.after(n + 1);
            }
            n
        };
        n = closers(n);
        let sep = if fat { b'|' } else { b',' };
        while self.c(n) == sep && self.c(n + 1) != sep {
            n = self.after(n + 1);
            let to = self.chain(n, n).1;
            if to == n {
                return false;
            }
            n = closers(self.after(if self.c(to) == b'(' { (self.closer(to) + 1).min(self.len()) } else { to }));
        }
        self.cut(n, n + 2) == if fat { "=>" } else { "->" }
    }

    fn compared(&self, a: i64, b: i64, whole: bool) -> bool {
        let (p, n) = (self.before(a), self.after(b));
        let (left, right) = (self.cut(p - 1, p + 1), self.cut(n, n + 2));
        let (left_end, right_start) = (self.c(p), self.c(n));
        let (word, at) = self.word_before(a);
        if word == "in" {
            let line = self.cut(0, at).rfind('\n').map_or(0, |i| i as i64 + 1);
            if !split(self.cut(line, at)).contains(&"for") {
                return true;
            }
        }
        if right_start == b'.' {
            let to = self.word_end(n + 1);
            if b"(?".contains(&self.c(to)) && COMPARES.contains(&flat(self.cut(n + 1, to)).as_str()) {
                return true;
            }
        }
        if !whole {
            return false;
        }
        const OPERATORS: [&str; 5] = ["==", "!=", "=~", "<=", ">="];
        if OPERATORS.contains(&left) || OPERATORS.contains(&right) || word == "is" || word == "instanceof" {
            return true;
        }
        if wordy(right_start) && split(self.cut(n, n + 11)).first().is_some_and(|w| ["in", "is", "instanceof"].contains(w)) || self.cut(n, n + 7) == "not in " {
            return true;
        }
        if left_end == b'<' && left != "<<" && !b">,".contains(&right_start) {
            return true;
        }
        if left_end == b'>' && !(left.len() == 2 && b"-=>?".contains(&left.as_bytes()[0])) {
            let mut i = p - 1;
            while i >= 0 && !b";{}()<".contains(&self.c(i)) {
                i -= 1;
            }
            if i < 0 || self.c(i) != b'<' {
                return true;
            }
        }
        if b"<>".contains(&right_start) && right != "<<" && right != ">>" && !b"<,".contains(&left_end) {
            return true;
        }
        let before = self.before(p);
        if left_end == b'&' && left != "&&" && before >= 0 && (wordy(self.c(before)) || b")]".contains(&self.c(before))) {
            return !["return", "in", "mut"].contains(&self.word_before(p).0);
        }
        right_start == b'&' && right != "&&" && right != "&="
    }

    fn named(&self, a: i64, b: i64) -> bool {
        let (a, b) = (self.after(a), self.before(b) + 1);
        if a >= b {
            return false;
        }
        let text = &self.f.text[a as usize..b as usize];
        if quote(self.c(a)) {
            return self.c(b - 1) == self.c(a) && b - a > 2 && is_name(&text[1..text.len() - 1]);
        }
        let bare = self.cut(a, b);
        bare.bytes().all(|c| wordy(c) || b".:>-".contains(&c)) && !bare.contains("_method") && (!crate::assets::version_spans(text).is_empty() || is_name(text))
    }

    fn of_a_table(&self, a: i64, b: i64, opener: i64) -> bool {
        let string = quote(self.c(a));
        let (p, n) = (self.before(a), self.after(b));
        let kind = self.c(opener);
        let close = if opener >= 0 { self.closer(opener) } else { self.len() };
        if kind == b'[' && p == opener && n == close {
            let to = self.after(close + 1);
            return self.c(to) == b'=' && quote(self.c(self.after(to + 1))) && !string;
        }
        if string && self.c(p) == b'=' {
            let to = self.before(p);
            if self.c(to) == b']' && self.named(self.cut(0, to).rfind('[').map_or(0, |i| i as i64 + 1), to) {
                return true;
            }
        }
        if kind == 0 {
            return false;
        }
        let mut piece = p;
        while piece > opener && !b",;{}([?".contains(&self.c(piece)) {
            piece -= 1;
        }
        let hash = HASHES.contains(&self.ext());
        if self.c(n) == b':' && self.c(n + 1) != b':' && self.c(piece) != b'?' || self.cut(n, n + 2) == "=>" && hash {
            return quote(self.c(self.after(n + if self.c(n) == b':' { 1 } else { 2 })));
        }
        if self.c(p) == b':' && self.c((p - 1).max(0)) != b':' && self.c(piece) != b'?' {
            return self.named(piece + 1, p);
        }
        if self.cut(p - 1, p + 1) == "=>" && hash {
            return self.named(piece + 1, p - 1);
        }
        if self.cut(a, b).contains("_method")
            || kind == b'['
            || kind == b'(' && !self.callee(opener).0.is_empty()
            || !b"{(,".contains(&self.c(p))
            || !(b",})".contains(&self.c(n)))
        {
            return false;
        }
        let mut at = opener + 1;
        for i in opener + 1..=close {
            if i < close && !(self.c(i) == b',' && self.opener(i) == opener) {
                continue;
            }
            let first = self.after(at);
            if !(at <= a && a < i) && self.named(at, i) && quote(self.c(first)) != string {
                return true;
            }
            at = i + 1;
        }
        false
    }

    fn sets_nothing(&self, a: usize, b: usize) -> bool {
        let literal = self.f.string_at(a);
        if literal.is_none() && space(self.f.code.as_bytes()[a]) {
            return true; // a comment after the code
        }
        let (mut a, mut b) = literal.map_or_else(|| self.chain(a as i64, b as i64), |s| (s.0 as i64, s.1 as i64));
        if self.ruby() && self.c(a - 1) == b':' {
            a -= 1;
        }
        if literal.is_none() && self.c(b) == b'(' {
            let close = self.closer(b);
            if self.cut(b + 1, close).trim_matches([' ', '\t', '\r', '\n']) == "void" {
                return true;
            }
            b = (close + 1).min(self.len());
        }
        if self.label(a) || self.arm(self.after(b)) || self.of_a_table(a, b, self.opener(a)) {
            return true;
        }
        let mut whole = true;
        for _ in 0..8 {
            if self.compared(a, b, whole) {
                return true;
            }
            let mut opener = self.opener(a);
            if opener < 0 {
                break;
            }
            let close = self.closer(opener);
            let mut alone = self.before(a) == opener && self.after(b) == close;
            match self.c(opener) {
                b'(' => {
                    let (name, at) = self.callee(opener);
                    let low = flat(name);
                    let low = low.as_str();
                    if !CONTROL.contains(&name) {
                        if COMPARES.contains(&low) || LOGS.contains(&low) || low.ends_with("printf") && !low.contains("sprintf") && !low.contains("nprintf") {
                            return true;
                        }
                        if ASSERTS.iter().any(|w| low.starts_with(w)) && ASSERTED.iter().any(|w| low.ends_with(w)) {
                            return true;
                        }
                        if TITLES.contains(&low) && literal.is_some_and(|s| self.f.text[s.0..s.1].contains(' ')) {
                            return true;
                        }
                        let (word, start) = self.word_before(at);
                        if word == "raise" || word == "throw" || word == "new" && self.word_before(start).0 == "throw" {
                            return true;
                        }
                        if !HOLDERS.contains(&low) {
                            return false;
                        }
                        (opener, alone) = (at, false);
                    } else if !["", "return", "and", "or", "not", "in"].contains(&name) {
                        return false; // the condition itself: nothing is compared with the name
                    }
                }
                b'{' => {
                    let p = self.before(opener);
                    if !(p >= 0 && b"=(,[{]".contains(&self.c(p))) && self.word_before(opener).0 != "in" {
                        break; // the braces of a block
                    }
                    alone = false;
                }
                _ => alone = false,
            }
            whole = whole && alone;
            (a, b) = (opener, (close + 1).min(self.len()));
        }
        let head = self.head(a);
        split(&head[head.rfind('\n').map_or(0, |i| i + 1)..]).first().is_some_and(|w| SAYS.contains(w))
    }
}
