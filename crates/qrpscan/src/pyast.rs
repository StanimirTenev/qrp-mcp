//! Row 690 (`scan._python_named_only`): for a Python file, the lines of type annotations and
//! of import statements none of whose bound names is called in the file (`names`), and the
//! lines covered by a call (`calls`). qrp-mcp takes them from `ast.parse`; this is a tokenizer
//! with the same spans for the forms `ast` gives them: `Call` from the start of its function
//! expression to its closing parenthesis (calls inside f-string replacement fields included),
//! `arg.annotation`, `FunctionDef.returns`, `AnnAssign.annotation`, `Import` / `ImportFrom`.
//! A file this cannot tokenize (unterminated string, unbalanced brackets, invalid UTF-8, NUL)
//! answers None, as a file `ast.parse` rejects does. It accepts some files CPython rejects
//! (it is not a grammar); `tools/oracle_pyspans.py` compares it with `ast` file by file.
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq)]
enum K {
    Name,
    Op,
    Str,
    Num,
    Newline,
}

#[derive(Debug, Clone)]
struct Tok {
    k: K,
    s: String,
    line: usize,
    end: usize,
}

const KEYWORDS: [&str; 35] = [
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue", "def", "del", "elif",
    "else", "except", "finally", "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or",
    "pass", "raise", "return", "try", "while", "with", "yield",
];

fn is_kw(s: &str) -> bool {
    KEYWORDS.contains(&s) && !matches!(s, "True" | "False" | "None")
}

struct Lexer<'a> {
    c: Vec<char>,
    i: usize,
    line: usize,
    depth: Vec<char>,
    out: Vec<Tok>,
    /// Token lists of f-string replacement fields (calls only).
    inner: &'a mut Vec<Vec<Tok>>,
}

fn ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}
fn ident_cont(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

impl Lexer<'_> {
    fn peek(&self, k: usize) -> Option<char> {
        self.c.get(self.i + k).copied()
    }
    fn push(&mut self, k: K, s: String, line: usize) {
        let end = self.line;
        self.out.push(Tok { k, s, line, end });
    }
    fn run(&mut self, nested: bool) -> Option<()> {
        while self.i < self.c.len() {
            let ch = self.c[self.i];
            match ch {
                '\n' => {
                    if self.depth.is_empty() && !nested {
                        if self.out.last().is_some_and(|t| t.k != K::Newline) {
                            self.push(K::Newline, String::new(), self.line);
                        }
                    }
                    self.line += 1;
                    self.i += 1;
                }
                '\r' => {
                    // CRLF and lone CR are both line ends for the tokenizer.
                    if self.peek(1) == Some('\n') {
                        self.i += 1;
                    } else {
                        self.c[self.i] = '\n';
                    }
                }
                ' ' | '\t' | '\x0c' => self.i += 1,
                '#' => {
                    while self.i < self.c.len() && self.c[self.i] != '\n' && self.c[self.i] != '\r' {
                        self.i += 1;
                    }
                }
                '\\' => {
                    // Line continuation.
                    let mut j = self.i + 1;
                    if self.c.get(j) == Some(&'\r') {
                        j += 1;
                    }
                    if self.c.get(j) != Some(&'\n') {
                        return None;
                    }
                    self.i = j + 1;
                    self.line += 1;
                }
                '\'' | '"' => self.string(String::new())?,
                c if ident_start(c) => {
                    let st = self.i;
                    while self.i < self.c.len() && ident_cont(self.c[self.i]) {
                        self.i += 1;
                    }
                    let word: String = self.c[st..self.i].iter().collect();
                    if matches!(self.peek(0), Some('\'' | '"')) && word.len() <= 2 && word.chars().all(|c| "rRbBuUfFtT".contains(c)) {
                        self.string(word.to_lowercase())?;
                    } else {
                        let l = self.line;
                        self.push(K::Name, word, l);
                    }
                }
                c if c.is_ascii_digit() || (c == '.' && self.peek(1).is_some_and(|d| d.is_ascii_digit())) => {
                    let l = self.line;
                    while self.i < self.c.len() {
                        let d = self.c[self.i];
                        if d.is_alphanumeric() || d == '_' || d == '.' {
                            self.i += 1;
                        } else if (d == '+' || d == '-') && matches!(self.c[self.i - 1], 'e' | 'E') && !self.c[..self.i].ends_with(&['0', 'x']) {
                            self.i += 1;
                        } else {
                            break;
                        }
                    }
                    self.push(K::Num, String::new(), l);
                }
                '(' | '[' | '{' => {
                    self.depth.push(ch);
                    let l = self.line;
                    self.push(K::Op, ch.to_string(), l);
                    self.i += 1;
                }
                ')' | ']' | '}' => {
                    let want = match ch {
                        ')' => '(',
                        ']' => '[',
                        _ => '{',
                    };
                    if self.depth.pop() != Some(want) {
                        return None;
                    }
                    let l = self.line;
                    self.push(K::Op, ch.to_string(), l);
                    self.i += 1;
                }
                _ => {
                    let three: String = self.c[self.i..(self.i + 3).min(self.c.len())].iter().collect();
                    let two: String = self.c[self.i..(self.i + 2).min(self.c.len())].iter().collect();
                    let op = if three == "..." || three == "**=" || three == "//=" || three == ">>=" || three == "<<=" {
                        three
                    } else if ["->", ":=", "==", "!=", "<=", ">=", "**", "//", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@="]
                        .contains(&two.as_str())
                    {
                        two
                    } else if "+-*/%@&|^~<>=.,:;!".contains(ch) {
                        ch.to_string()
                    } else {
                        return None;
                    };
                    self.i += op.chars().count();
                    let l = self.line;
                    self.push(K::Op, op, l);
                }
            }
        }
        if !self.depth.is_empty() {
            return None;
        }
        Some(())
    }

    /// A string literal at `self.i` (the quote); `prefix` lower-cased.
    fn string(&mut self, prefix: String) -> Option<()> {
        let start = self.line;
        let q = self.c[self.i];
        let triple = self.peek(1) == Some(q) && self.peek(2) == Some(q);
        let raw = prefix.contains('r');
        let fmt = prefix.contains('f') || prefix.contains('t');
        self.i += if triple { 3 } else { 1 };
        let mut fields: Vec<(usize, usize, usize)> = Vec::new(); // (start index, end index, line)
        let mut brace = 0usize;
        let mut field_start = 0usize;
        let mut field_line = 0usize;
        let mut fdepth: Vec<char> = Vec::new();
        let mut in_spec = false;
        loop {
            let ch = *self.c.get(self.i)?;
            if fmt && brace > 0 {
                // Inside a replacement field: brackets, nested strings, the end at `}`.
                match ch {
                    '\n' => {
                        if !triple && brace == 0 {
                            return None;
                        }
                        self.line += 1;
                        self.i += 1;
                        continue;
                    }
                    '\'' | '"' if !in_spec => {
                        // A nested literal (3.12+ allows the same quote).
                        let iq = ch;
                        let itriple = self.peek(1) == Some(iq) && self.peek(2) == Some(iq);
                        self.i += if itriple { 3 } else { 1 };
                        loop {
                            let c2 = *self.c.get(self.i)?;
                            if c2 == '\\' {
                                self.i += 2;
                                continue;
                            }
                            if c2 == '\n' {
                                self.line += 1;
                            }
                            if c2 == iq && (!itriple || (self.peek(1) == Some(iq) && self.peek(2) == Some(iq))) {
                                self.i += if itriple { 3 } else { 1 };
                                break;
                            }
                            self.i += 1;
                        }
                        continue;
                    }
                    '(' | '[' | '{' if !in_spec || ch == '{' => {
                        if in_spec && ch == '{' {
                            // A nested field in the format spec.
                            brace += 1;
                            fields.push((usize::MAX, 0, 0)); // placeholder marker, filled below
                            fields.pop();
                            in_spec = false;
                            field_start = self.i + 1;
                            field_line = self.line;
                            fdepth.clear();
                            self.i += 1;
                            continue;
                        }
                        fdepth.push(ch);
                        self.i += 1;
                        continue;
                    }
                    ')' | ']' if !in_spec => {
                        fdepth.pop()?;
                        self.i += 1;
                        continue;
                    }
                    '}' if !fdepth.is_empty() && !in_spec => {
                        fdepth.pop()?;
                        self.i += 1;
                        continue;
                    }
                    '}' => {
                        if !in_spec {
                            fields.push((field_start, self.i, field_line));
                        }
                        brace -= 1;
                        in_spec = brace > 0;
                        self.i += 1;
                        continue;
                    }
                    '!' if fdepth.is_empty() && !in_spec && self.peek(1) != Some('=') => {
                        fields.push((field_start, self.i, field_line));
                        in_spec = true;
                        self.i += 1;
                        continue;
                    }
                    ':' if fdepth.is_empty() && !in_spec => {
                        fields.push((field_start, self.i, field_line));
                        in_spec = true;
                        self.i += 1;
                        continue;
                    }
                    _ => {
                        self.i += 1;
                        continue;
                    }
                }
            }
            if ch == '\\' && !raw {
                if self.c.get(self.i + 1) == Some(&'\n') {
                    self.line += 1;
                }
                self.i += 2;
                continue;
            }
            if ch == '\\' && raw {
                // A raw string still cannot end on an escaped quote.
                if self.c.get(self.i + 1) == Some(&'\n') {
                    self.line += 1;
                }
                self.i += 2;
                continue;
            }
            if ch == '\n' {
                if !triple {
                    return None;
                }
                self.line += 1;
                self.i += 1;
                continue;
            }
            if fmt && ch == '{' {
                if self.peek(1) == Some('{') {
                    self.i += 2;
                    continue;
                }
                brace = 1;
                in_spec = false;
                field_start = self.i + 1;
                field_line = self.line;
                fdepth.clear();
                self.i += 1;
                continue;
            }
            if fmt && ch == '}' && self.peek(1) == Some('}') {
                self.i += 2;
                continue;
            }
            if ch == q && (!triple || (self.peek(1) == Some(q) && self.peek(2) == Some(q))) {
                self.i += if triple { 3 } else { 1 };
                break;
            }
            self.i += 1;
        }
        // Lines inside the literal were counted on self.line; the token spans start..line.
        let end = self.line;
        self.out.push(Tok { k: K::Str, s: String::new(), line: start, end });
        for (a, b, l) in fields {
            if a == usize::MAX || b < a {
                continue;
            }
            let text: Vec<char> = self.c[a..b].to_vec();
            let mut sub = Vec::new();
            let mut lx = Lexer { c: text, i: 0, line: l, depth: Vec::new(), out: Vec::new(), inner: &mut sub };
            lx.run(true)?;
            let toks = std::mem::take(&mut lx.out);
            self.inner.push(toks);
            self.inner.extend(sub);
        }
        Some(())
    }
}

fn atom_end(t: &Tok) -> bool {
    match t.k {
        K::Name => !is_kw(&t.s),
        K::Str | K::Num => true,
        K::Op => matches!(t.s.as_str(), ")" | "]" | "}"),
        K::Newline => false,
    }
}

fn matching_open(toks: &[Tok], close: usize) -> Option<usize> {
    let mut d = 0i32;
    let mut j = close;
    loop {
        match toks[j].s.as_str() {
            ")" | "]" | "}" if toks[j].k == K::Op => d += 1,
            "(" | "[" | "{" if toks[j].k == K::Op => d -= 1,
            _ => {}
        }
        if d == 0 {
            return Some(j);
        }
        if j == 0 {
            return None;
        }
        j -= 1;
    }
}

fn matching_close(toks: &[Tok], open: usize) -> Option<usize> {
    let mut d = 0i32;
    for (j, t) in toks.iter().enumerate().skip(open) {
        if t.k == K::Op {
            match t.s.as_str() {
                "(" | "[" | "{" => d += 1,
                ")" | "]" | "}" => d -= 1,
                _ => {}
            }
        }
        if d == 0 {
            return Some(j);
        }
    }
    None
}

/// The calls of one token list: lines covered, names called.
fn calls(toks: &[Tok], lines: &mut BTreeSet<usize>, called: &mut BTreeSet<String>) {
    // `case Point(x=0):` is a class pattern (ast.MatchClass), not a call: the tokens of a case
    // pattern, from `case` to its guard's `if` or the header's `:`, are left out.
    let mut pattern = vec![false; toks.len()];
    for s in 0..toks.len() {
        let starts = s == 0 || toks[s - 1].k == K::Newline;
        if !(starts && toks[s].k == K::Name && toks[s].s == "case") {
            continue;
        }
        if toks.get(s + 1).is_none_or(|x| x.k == K::Newline || (x.k == K::Op && matches!(x.s.as_str(), ":" | "=" | "." | "("))) {
            continue;
        }
        let mut d = 0i32;
        let mut e = s + 1;
        let mut header = false;
        while e < toks.len() && toks[e].k != K::Newline {
            let x = &toks[e];
            if x.k == K::Op {
                match x.s.as_str() {
                    "(" | "[" | "{" => d += 1,
                    ")" | "]" | "}" => d -= 1,
                    ":" if d == 0 => {
                        header = true;
                        break;
                    }
                    _ => {}
                }
            } else if d == 0 && x.k == K::Name && x.s == "if" {
                header = true;
                break;
            }
            e += 1;
        }
        if header {
            for p in pattern.iter_mut().take(e).skip(s) {
                *p = true;
            }
        }
    }
    for i in 0..toks.len() {
        if !(toks[i].k == K::Op && toks[i].s == "(") || i == 0 || pattern[i] {
            continue;
        }
        let p = &toks[i - 1];
        if !atom_end(p) {
            continue;
        }
        if p.k == K::Name && i >= 2 && toks[i - 2].k == K::Name && (toks[i - 2].s == "def" || toks[i - 2].s == "class") {
            continue;
        }
        // The start of the primary: back over trailers and attribute dots.
        let mut pos = i - 1;
        loop {
            if toks[pos].k == K::Op && matches!(toks[pos].s.as_str(), ")" | "]" | "}") {
                match matching_open(toks, pos) {
                    Some(o) => pos = o,
                    None => break,
                }
                if toks[pos].s != "{" && pos > 0 && atom_end(&toks[pos - 1]) {
                    pos -= 1;
                    continue;
                }
            }
            if pos >= 2 && toks[pos - 1].k == K::Op && toks[pos - 1].s == "." && atom_end(&toks[pos - 2]) {
                pos -= 2;
                continue;
            }
            if toks[pos].k == K::Str && pos >= 1 && toks[pos - 1].k == K::Str {
                pos -= 1;
                continue;
            }
            break;
        }
        let close = match matching_close(toks, i) {
            Some(c) => c,
            None => continue,
        };
        for l in toks[pos].line..=toks[close].end {
            lines.insert(l);
        }
        // Names: the attribute chain down to a Name.
        if p.k == K::Name {
            called.insert(p.s.clone());
            let mut j = i - 1;
            while j >= 2 && toks[j - 1].k == K::Op && toks[j - 1].s == "." {
                if toks[j - 2].k == K::Name && !is_kw(&toks[j - 2].s) {
                    called.insert(toks[j - 2].s.clone());
                    j -= 2;
                } else {
                    break;
                }
            }
        }
    }
}

fn span(toks: &[Tok], a: usize, b: usize, out: &mut BTreeSet<usize>) {
    if a < b {
        for l in toks[a].line..=toks[b - 1].end {
            out.insert(l);
        }
    }
}

/// (names, calls) as `_python_named_only` builds them, or None where the file does not parse.
pub fn spans(raw: &[u8]) -> Option<(BTreeSet<usize>, BTreeSet<usize>)> {
    let mut text = std::str::from_utf8(raw).ok()?;
    if text.contains('\0') {
        return None;
    }
    text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut inner = Vec::new();
    let mut lx = Lexer { c: text.chars().collect(), i: 0, line: 1, depth: Vec::new(), out: Vec::new(), inner: &mut inner };
    lx.run(false)?;
    let mut toks = std::mem::take(&mut lx.out);
    toks.push(Tok { k: K::Newline, s: String::new(), line: usize::MAX, end: usize::MAX });
    let mut call_lines = BTreeSet::new();
    let mut called = BTreeSet::new();
    calls(&toks, &mut call_lines, &mut called);
    for t in &inner {
        calls(t, &mut call_lines, &mut called);
    }
    let mut names = BTreeSet::new();
    let mut imports: Vec<(usize, usize, Vec<String>)> = Vec::new();
    // Statements.
    let mut i = 0;
    let n = toks.len();
    let mut at_start = true;
    while i < n {
        if !at_start {
            // Advance to the next statement start: Newline, `;`, or a compound header's `:`.
            let mut d = 0i32;
            let first = i;
            let compound = toks[first].k == K::Name
                && matches!(toks[first].s.as_str(), "if" | "elif" | "else" | "while" | "for" | "try" | "except" | "finally" | "with" | "def" | "class" | "async");
            while i < n && toks[i].k != K::Newline {
                let t = &toks[i];
                if t.k == K::Op {
                    match t.s.as_str() {
                        "(" | "[" | "{" => d += 1,
                        ")" | "]" | "}" => d -= 1,
                        ";" if d == 0 => break,
                        ":" if d == 0 && compound => break,
                        _ => {}
                    }
                }
                i += 1;
            }
            if i < n {
                i += 1;
            }
            at_start = true;
            continue;
        }
        if toks[i].k == K::Newline {
            i += 1;
            continue;
        }
        at_start = false;
        let t = &toks[i];
        // Statement end (depth 0 Newline or `;`).
        let mut d = 0i32;
        let mut e = i;
        while e < n && toks[e].k != K::Newline {
            if toks[e].k == K::Op {
                match toks[e].s.as_str() {
                    "(" | "[" | "{" => d += 1,
                    ")" | "]" | "}" => d -= 1,
                    ";" if d == 0 => break,
                    _ => {}
                }
            }
            e += 1;
        }
        if t.k == K::Name && (t.s == "import" || t.s == "from") {
            let mut bound = Vec::new();
            let mut j = i + 1;
            if t.s == "from" {
                while j < e && !(toks[j].k == K::Name && toks[j].s == "import") {
                    j += 1;
                }
                j += 1;
            }
            // Aliases: dotted [as name], comma separated, maybe in parentheses.
            let mut cur: Vec<String> = Vec::new();
            let mut asname: Option<String> = None;
            let mut flush = |cur: &mut Vec<String>, asname: &mut Option<String>, bound: &mut Vec<String>| {
                if let Some(a) = asname.take() {
                    bound.push(a);
                } else if let Some(f) = cur.first() {
                    bound.push(f.clone());
                }
                cur.clear();
            };
            while j < e {
                let tk = &toks[j];
                if tk.k == K::Op && tk.s == "," {
                    flush(&mut cur, &mut asname, &mut bound);
                } else if tk.k == K::Op && tk.s == "*" {
                    cur.push("*".into());
                } else if tk.k == K::Name && tk.s == "as" {
                    if let Some(nx) = toks.get(j + 1) {
                        asname = Some(nx.s.clone());
                        j += 1;
                    }
                } else if tk.k == K::Name {
                    if cur.is_empty() || (j > 0 && toks[j - 1].s == ".") {
                        cur.push(tk.s.clone());
                    }
                }
                j += 1;
            }
            flush(&mut cur, &mut asname, &mut bound);
            imports.push((toks[i].line, toks[e - 1].end, bound));
        } else if t.k == K::Name && (t.s == "def" || (t.s == "async" && toks.get(i + 1).is_some_and(|x| x.s == "def"))) {
            let mut j = if t.s == "async" { i + 2 } else { i + 1 };
            j += 1; // name
            // Type parameters (3.12): `def f[T](...)`.
            if toks.get(j).is_some_and(|x| x.k == K::Op && x.s == "[") {
                j = matching_close(&toks, j)? + 1;
            }
            if toks.get(j).is_some_and(|x| x.k == K::Op && x.s == "(") {
                let close = matching_close(&toks, j)?;
                let mut k = j + 1;
                let mut param_start = true;
                while k < close {
                    let tk = &toks[k];
                    if tk.k == K::Op && matches!(tk.s.as_str(), "(" | "[" | "{") {
                        k = matching_close(&toks, k)? + 1;
                        param_start = false;
                        continue;
                    }
                    if tk.k == K::Op && tk.s == "," {
                        param_start = true;
                        k += 1;
                        continue;
                    }
                    if param_start && tk.k == K::Op && (tk.s == "*" || tk.s == "**") {
                        k += 1;
                        continue;
                    }
                    if param_start && tk.k == K::Name && toks[k + 1].k == K::Op && toks[k + 1].s == ":" {
                        let a = k + 2;
                        let mut b = a;
                        while b < close {
                            let x = &toks[b];
                            if x.k == K::Op && matches!(x.s.as_str(), "(" | "[" | "{") {
                                b = matching_close(&toks, b)? + 1;
                                continue;
                            }
                            if x.k == K::Op && (x.s == "," || x.s == "=") {
                                break;
                            }
                            b += 1;
                        }
                        span(&toks, a, b, &mut names);
                        k = b;
                        param_start = false;
                        continue;
                    }
                    param_start = false;
                    k += 1;
                }
                if toks.get(close + 1).is_some_and(|x| x.k == K::Op && x.s == "->") {
                    let a = close + 2;
                    let mut b = a;
                    while b < e {
                        let x = &toks[b];
                        if x.k == K::Op && matches!(x.s.as_str(), "(" | "[" | "{") {
                            b = matching_close(&toks, b)? + 1;
                            continue;
                        }
                        if x.k == K::Op && x.s == ":" {
                            break;
                        }
                        b += 1;
                    }
                    span(&toks, a, b, &mut names);
                }
            }
        } else if !(t.k == K::Name && is_kw(&t.s)) && !(t.k == K::Op && t.s == "@") {
            // AnnAssign: a depth-0 `:` before any depth-0 `=`.
            let soft = t.k == K::Name && matches!(t.s.as_str(), "match" | "case" | "type")
                && toks.get(i + 1).is_some_and(|x| !(x.k == K::Op && matches!(x.s.as_str(), ":" | "." | "[" | "=" | "(")));
            if !soft {
                let mut d = 0i32;
                let mut j = i;
                while j < e {
                    let x = &toks[j];
                    if x.k == K::Op {
                        match x.s.as_str() {
                            "(" | "[" | "{" => d += 1,
                            ")" | "]" | "}" => d -= 1,
                            "=" if d == 0 => break,
                            ":" if d == 0 => {
                                let a = j + 1;
                                let mut b = a;
                                let mut d2 = 0i32;
                                while b < e {
                                    let y = &toks[b];
                                    if y.k == K::Op {
                                        match y.s.as_str() {
                                            "(" | "[" | "{" => d2 += 1,
                                            ")" | "]" | "}" => d2 -= 1,
                                            "=" if d2 == 0 => break,
                                            _ => {}
                                        }
                                    }
                                    b += 1;
                                }
                                span(&toks, a, b, &mut names);
                                break;
                            }
                            _ => {}
                        }
                    }
                    j += 1;
                }
            }
        }
        // Compound statements on one line (`class A: x: int`): the header's `:` starts the next
        // statement; leave at_start false so the scan above finds it.
    }
    for (a, b, bound) in imports {
        if !bound.iter().any(|x| x == "*") && !bound.iter().any(|x| called.contains(x)) {
            for l in a..=b {
                names.insert(l);
            }
        }
    }
    Some((names, call_lines))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sp(s: &str) -> (Vec<usize>, Vec<usize>) {
        let (a, b) = spans(s.as_bytes()).unwrap();
        (a.into_iter().collect(), b.into_iter().collect())
    }
    #[test]
    fn imports_annotations_calls() {
        let src = "from x import (A,\n  B)\nimport y\ndef f(a: A,\n      b=1) -> B:\n    y.go(\n  1)\nz: B = 3\nf\"{g(1)}\"\n";
        let (names, calls) = sp(src);
        // `import y` is called (`y.go`); the from-import is not.
        assert_eq!(names, vec![1, 2, 4, 5, 8]);
        assert_eq!(calls, vec![6, 7, 9]);
    }
    #[test]
    fn unparsable() {
        assert!(spans(b"x = (1,\n").is_none());
        assert!(spans(b"s = 'abc\n").is_none());
    }
}
