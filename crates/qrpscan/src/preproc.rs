//! The C preprocessor state of a row, and Kconfig/CMake build state (qrp-mcp batch-0.59.0
//! `preproc.py`, rows 910, 913, 835, 851, 852, 892, 902): `build_state` active | conditional | off
//! with `build_gate`, and `offered` on a row that only offers a post-quantum algorithm.
//!
//! A port of the Python module function by function, its regular expressions kept as written
//! (through `pyre` where Python's syntax differs). Line numbers of C directives are counted by
//! `\n` over the file decoded with replacement, Kconfig and CMake lines by `str.splitlines`,
//! as Python does.

use crate::detect::Finding;
use crate::pyre;
use fancy_regex::Regex as FRegex;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::OnceLock;

pub const ACTIVE: &str = "active";
pub const CONDITIONAL: &str = "conditional";
pub const OFF: &str = "off";

const C_FAMILY: [&str; 8] = [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"];

fn is_c_suffix(s: &str) -> bool {
    C_FAMILY.contains(&s)
}

/// `Path(path).suffix.lower()`
pub(crate) fn suffix_lower(path: &str) -> String {
    crate::claim::suffix(path.rsplit('/').next().unwrap_or("")).to_lowercase()
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn digit_char(c: char) -> bool {
    c.is_ascii_digit() || (!c.is_ascii() && c.is_numeric())
}

fn py_split(s: &str) -> Vec<&str> {
    s.split(crate::text::is_py_space).filter(|w| !w.is_empty()).collect()
}

fn py_strip(s: &str) -> &str {
    crate::text::py_strip(s)
}

fn take(s: &str, n: usize) -> String {
    crate::text::take_chars(s, n)
}

struct Rx {
    comment: Regex,
    strings: Regex,
    zero: FRegex,
    kconfig_value: FRegex,
    make_file: FRegex,
    make_cond: FRegex,
    make_gate: FRegex,
    word: Regex,
    definer_hint: FRegex,
    off_value: FRegex,
    no_switch: Regex,
    kconfig_menu: FRegex,
    kconfig_default_y: FRegex,
    kconfig_block: FRegex,
    kconfig_end: FRegex,
    kconfig_type: FRegex,
    kconfig_default: FRegex,
    def_value: FRegex,
    symbol_word: FRegex,
    depends: FRegex,
    cmake_if: FRegex,
    cmake_true: FRegex,
    cmake_false: FRegex,
    cmake_word: FRegex,
    cmake_name: FRegex,
    ident: FRegex,
    define_value: FRegex,
    switch_value: FRegex,
    func_head: Regex,
    data_head: Regex,
    scope_head: Regex,
    call_statement: FRegex,
    param_set: FRegex,
    const_def: FRegex,
    header_brace: Regex,
    directive_word: FRegex,
}

fn rx() -> &'static Rx {
    static S: OnceLock<Rx> = OnceLock::new();
    S.get_or_init(|| {
        let f = |p: &str, fl: &str| pyre::compile(p, fl).unwrap();
        Rx {
            comment: Regex::new(r"(?s)//[^\n]*|/\*.*?\*/").unwrap(),
            strings: Regex::new(r#""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])'"#).unwrap(),
            zero: f(r"^\(*\s*0+[uUlL]*\s*\)*$", ""),
            kconfig_value: f(r"^\s*(CONFIG_\w+)\s*=\s*(\S.*?)\s*$", ""),
            make_file: f(r"^(?:GNUmakefile|[Mm]akefile(?:\.\w+)?|.*\.mk)$", ""),
            make_cond: f(r"^\s*(ifdef|ifndef|ifeq|ifneq|else|endif)\b(.*)$", ""),
            make_gate: f(
                r"^\s*(?:ifdef\s+(\w+)|ifeq\s*\(\s*\$\((\w+)\)\s*,\s*y\s*\)|ifeq\s*\(\s*y\s*,\s*\$\((\w+)\)\s*\)|ifneq\s*\(\s*\$\((\w+)\)\s*,\s*\))\s*$",
                "",
            ),
            word: Regex::new(r"[A-Za-z_]\w*").unwrap(),
            definer_hint: f(r"-D|AC_DEFINE|cmakedefine|_definitions|option\s*\(|set\s*\(", "i"),
            off_value: f(r"^(?:0+|OFF|FALSE|NO|N)$", "i"),
            no_switch: Regex::new(r"(?:^|_)NO_").unwrap(),
            kconfig_menu: f(r"^\s*(?:menu)?config\s+(\w+)\s*$", ""),
            kconfig_default_y: f(r"^\s*default\s+y\s*$", ""),
            kconfig_block: f(r"^\s*(?:menu)?config\s+(\w+)\s*$", ""),
            kconfig_end: f(
                r"^\s*(?:config|menuconfig|menu|endmenu|choice|endchoice|if|endif|source|rsource|osource|orsource|comment|mainmenu)\b",
                "",
            ),
            kconfig_type: f(r"^\s*(bool|tristate|int|hex|string|def_bool|def_tristate)\b\s*(.*)$", ""),
            kconfig_default: f(r#"^\s*default\s+("[^"]*"|\S+)(?:\s+if\s+(.+?))?\s*$"#, ""),
            def_value: f(r"^(\S+)(?:\s+if\s+(.+?))?\s*$", ""),
            symbol_word: f(r"^(?:!?\s*\w+)$", ""),
            depends: f(r"^\s*(?:depends\s+on|visible\s+if)\b", ""),
            cmake_if: f(r"^\s*(if|elseif|else|endif)\s*\((.*)$", "i"),
            cmake_true: f(r"^(?:ON|YES|TRUE|Y|[1-9]\d*)$", "i"),
            cmake_false: f(r"^(?:OFF|NO|FALSE|N|0|IGNORE|NOTFOUND|\w*-NOTFOUND)?$", "i"),
            cmake_word: f(r"^(?:\$\{(\w+)\}|(\w+))$", ""),
            cmake_name: f(r"\$\{(\w+)\}|\b([A-Za-z_]\w*)\b", ""),
            ident: f(r"^[A-Za-z_]\w*$", ""),
            define_value: f(r"^\s*#\s*define\s+([A-Za-z_]\w*)(\(?)(?:[ \t]+(.*?))?\s*$", ""),
            switch_value: f(r"^\(*\s*1[uUlL]*\s*\)*$", ""),
            func_head: Regex::new(r"\)\s*(?:const|noexcept|override|final|volatile|throw\s*\(\s*\)|&&?|\s)*(?:->\s*[\w:<>*&\s]+)?$").unwrap(),
            data_head: Regex::new(r"(?:=|\benum\b[^;{}]*|\[\s*\])\s*$").unwrap(),
            scope_head: Regex::new(r#"(?:\bextern\s*"C"|\bnamespace\b[^;{}]*|\b(?:class|struct|union)\b[^;{}=()]*)$"#).unwrap(),
            call_statement: f(r"^\s*(?:[\w.\->\[\]*]+\s*=\s*)?(?:return\s+)?[A-Za-z_][\w.\->]*\s*\(", ""),
            param_set: f(r"(?i)\bML-?(KEM|DSA)[-_]?(\d{2,})\b", ""),
            const_def: f(
                concat!(
                    r"^\s*(?:(?:public|private|protected|internal|static|final|const|readonly|export|override|",
                    r"sealed|let|val)\s+)+(?:[\w<>\[\],.?]+\s+)?([A-Z][A-Z0-9_]*)\s*[:=]\s*(?!=)",
                    r#"|^([A-Z][A-Z0-9_]*)\s*=\s*["'A-Za-z_]"#
                ),
                "",
            ),
            header_brace: Regex::new(r"\)\s*\{|\)\s*\n\s*\{").unwrap(),
            directive_word: f(r"^\s*#\s*(\w+)", ""),
        }
    })
}

fn is(re: &FRegex, s: &str) -> bool {
    re.is_match(s).unwrap_or(false)
}

fn caps<'t>(re: &FRegex, s: &'t str) -> Option<fancy_regex::Captures<'t, str>> {
    re.captures(s).ok().flatten()
}

// -- the file ----------------------------------------------------------------------------------

/// `_code`: the file with its comments blanked, newlines kept.
fn code_of(text: &str) -> String {
    rx().comment
        .replace_all(text, |c: &regex::Captures| {
            let m = c.get(0).unwrap().as_str();
            if m.as_bytes().get(1) == Some(&b'*') { "\n".repeat(m.matches('\n').count()) } else { String::new() }
        })
        .into_owned()
}

struct Directive {
    first: usize,
    last: usize,
    word: String,
    rest: String,
    shown: String,
}

/// `_directives`: (first line, last line, word, rest, text) of each directive, continuations
/// joined; 1-based lines.
fn directives(text: &str) -> Vec<Directive> {
    let code = code_of(text);
    let b: Vec<char> = code.chars().collect();
    let mut out = vec![];
    let mut i = 0usize;
    let mut line = 1usize;
    while i <= b.len() {
        // `i` is a line start.
        let start = i;
        let mut j = i;
        while j < b.len() && (b[j] == ' ' || b[j] == '\t') {
            j += 1;
        }
        let mut matched = None;
        if j < b.len() && b[j] == '#' {
            j += 1;
            while j < b.len() && (b[j] == ' ' || b[j] == '\t') {
                j += 1;
            }
            let ws = j;
            while j < b.len() && b[j].is_ascii_lowercase() {
                j += 1;
            }
            if j > ws && !(j < b.len() && word_char(b[j])) {
                let word: String = b[ws..j].iter().collect();
                let rs = j;
                loop {
                    if j >= b.len() || b[j] == '\n' {
                        break;
                    }
                    if b[j] == '\\' {
                        if j + 1 < b.len() {
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    j += 1;
                }
                matched = Some((word, rs, j));
            }
        }
        if let Some((word, rs, end)) = matched {
            let body: String = b[start..end].iter().collect();
            let rest: String = b[rs..end].iter().collect::<String>().replace("\\\n", " ");
            let nl = body.matches('\n').count();
            let shown = py_split(&body.replace("\\\n", " ")).join(" ");
            out.push(Directive { first: line, last: line + nl, word, rest, shown });
            line += nl;
            i = end;
        }
        // To the next line start.
        while i < b.len() && b[i] != '\n' {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        i += 1;
        line += 1;
    }
    out
}

// -- conditions --------------------------------------------------------------------------------

#[derive(Clone, PartialEq, Debug)]
enum Node {
    Num(bool),
    Def(String),
    /// A bare name, `#if USE_LEGACY` (row 959, qrp-mcp 0.59.1): its value is the one the same file
    /// gives it (`file_values`), undecided otherwise.
    Macro(String),
    Unk,
    Not(Box<Node>),
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
}

/// `c_int` (row 974, qrp-mcp 0.59.2): a C integer literal as the compiler reads it -- `0x`/`0X`
/// hex, `0b` binary, a leading `0` octal (`0644`, `00`), decimal, any u/l suffix, in parentheses.
/// Anything else (`08`, `0x`, an expression, another macro, a run of thousands of digits) is
/// None: the value is not determined.
pub(crate) fn c_int(text: &str) -> Option<num_bigint::BigUint> {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    let r = R.get_or_init(|| regex::Regex::new(r"^\(*\s*(?:0[xX]([0-9A-Fa-f]+)|0[bB]([01]+)|(0[0-7]*)|([1-9][0-9]*))[uUlL]*\s*\)*$").unwrap());
    let text = py_strip(text);
    if text.chars().count() > 80 {
        return None;
    }
    let c = r.captures(text)?;
    let (digits, radix) = match (c.get(1), c.get(2), c.get(3), c.get(4)) {
        (Some(h), ..) => (h.as_str(), 16),
        (_, Some(b), ..) => (b.as_str(), 2),
        (_, _, Some(o), _) => (o.as_str(), 8),
        (_, _, _, Some(d)) => (d.as_str(), 10),
        _ => return None,
    };
    num_bigint::BigUint::parse_bytes(digits.as_bytes(), radix)
}

fn tokens(expr: &str) -> Option<Vec<String>> {
    let c: Vec<char> = expr.chars().collect();
    let mut out = vec![];
    let mut pos = 0;
    const TWO: [&str; 8] = ["&&", "||", "==", "!=", "<=", ">=", "<<", ">>"];
    while pos < c.len() {
        let mut p = pos;
        while p < c.len() && crate::text::is_py_space(c[p]) {
            p += 1;
        }
        if p >= c.len() {
            break;
        }
        let ch = c[p];
        if digit_char(ch) || ch.is_ascii_alphabetic() || ch == '_' {
            let mut q = p + 1;
            while q < c.len() && word_char(c[q]) {
                q += 1;
            }
            out.push(c[p..q].iter().collect());
            pos = q;
            continue;
        }
        if p + 1 < c.len() {
            let two: String = c[p..p + 2].iter().collect();
            if TWO.contains(&two.as_str()) {
                out.push(two);
                pos = p + 2;
                continue;
            }
        }
        if "!()<>+-*/%&|^~?:,".contains(ch) {
            out.push(ch.to_string());
            pos = p + 1;
            continue;
        }
        return None;
    }
    Some(out)
}

struct Parser {
    t: Vec<String>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&str> {
        self.t.get(self.at).map(String::as_str)
    }
    fn take(&mut self) -> Option<String> {
        let t = self.t.get(self.at).cloned();
        self.at += 1;
        t
    }
    fn stop(&self) -> bool {
        matches!(self.peek(), None | Some("&&" | "||" | ")"))
    }
    fn skip_rest(&mut self) {
        let mut depth: i64 = 0;
        while let Some(t) = self.peek() {
            if depth == 0 && matches!(t, "&&" | "||" | ")") {
                return;
            }
            depth += (t == "(") as i64;
            depth -= (t == ")") as i64;
            self.at += 1;
        }
    }
    fn primary(&mut self) -> Result<Node, ()> {
        self.depth += 1;
        if self.depth > 300 {
            return Err(());
        }
        let r = self.primary_inner();
        self.depth -= 1;
        r
    }
    fn primary_inner(&mut self) -> Result<Node, ()> {
        let t = self.take().ok_or(())?;
        let mut node;
        if t == "!" {
            return Ok(Node::Not(Box::new(self.primary()?)));
        }
        if t == "(" {
            node = self.or_expr()?;
            if self.take().as_deref() != Some(")") {
                return Err(());
            }
        } else if t == "defined" {
            let name = if self.peek() == Some("(") {
                self.take();
                let name = self.take();
                if self.take().as_deref() != Some(")") {
                    return Err(());
                }
                name
            } else {
                self.take()
            };
            let name = name.ok_or(())?;
            if name.is_empty() || !is(&rx().ident, &name) {
                return Err(());
            }
            node = Node::Def(name);
        } else if t.chars().next().is_some_and(|c| c.is_numeric()) {
            node = match c_int(&t) {
                Some(v) => Node::Num(!num_traits::Zero::is_zero(&v)),
                None => Node::Unk,
            };
        } else if is(&rx().ident, &t) {
            node = Node::Macro(t);
        } else {
            node = Node::Unk;
        }
        if !self.stop() {
            self.skip_rest();
            node = Node::Unk;
        }
        Ok(node)
    }
    fn and_expr(&mut self) -> Result<Node, ()> {
        let mut node = self.primary()?;
        while self.peek() == Some("&&") {
            self.take();
            node = Node::And(Box::new(node), Box::new(self.primary()?));
        }
        Ok(node)
    }
    fn or_expr(&mut self) -> Result<Node, ()> {
        let mut node = self.and_expr()?;
        while self.peek() == Some("||") {
            self.take();
            node = Node::Or(Box::new(node), Box::new(self.and_expr()?));
        }
        Ok(node)
    }
}

fn parse(expr: &str) -> Node {
    let Some(t) = tokens(expr) else { return Node::Unk };
    let mut p = Parser { t, at: 0, depth: 0 };
    match p.or_expr() {
        Ok(n) if p.peek().is_none() => n,
        _ => Node::Unk,
    }
}

fn names(node: &Node, into: &mut HashSet<String>) {
    match node {
        Node::Def(n) => {
            into.insert(n.clone());
        }
        Node::Not(a) => names(a, into),
        Node::And(a, b) | Node::Or(a, b) => {
            names(a, into);
            names(b, into);
        }
        _ => {}
    }
}

fn and3(v: &[Option<bool>]) -> Option<bool> {
    if v.contains(&Some(false)) {
        Some(false)
    } else if v.contains(&None) {
        None
    } else {
        Some(true)
    }
}

fn or3(v: &[Option<bool>]) -> Option<bool> {
    if v.contains(&Some(true)) {
        Some(true)
    } else if v.contains(&None) {
        None
    } else {
        Some(false)
    }
}

/// (set anywhere, set outside its own `#ifndef X`, `*_NO_*` switches this file defines, and the
/// values this file fixes (row 959): name -> (not zero, line of its first `#define`)).
struct Sets<'a> {
    anywhere: &'a HashSet<String>,
    outside: &'a HashSet<String>,
    definite: &'a HashSet<String>,
    values: Option<&'a HashMap<String, (bool, usize)>>,
}

/// `_eval`. A bare name is its value where the file fixes one before line `at` (row 959),
/// undecided otherwise.
fn eval(node: &Node, s: &Sets, negated: bool, at: usize) -> Option<bool> {
    match node {
        Node::Num(nz) => Some(if negated { !nz } else { *nz }),
        Node::Macro(n) => {
            let &(nz, line) = s.values.and_then(|v| v.get(n))?;
            if line >= at {
                return None;
            }
            Some(if negated { !nz } else { nz })
        }
        Node::Def(n) => {
            if negated {
                if s.definite.contains(n) {
                    return Some(false);
                }
                if s.outside.contains(n) { None } else { Some(true) }
            } else if s.anywhere.contains(n) {
                Some(true)
            } else {
                None
            }
        }
        Node::Not(a) => eval(a, s, !negated, at),
        Node::And(a, b) | Node::Or(a, b) => {
            let v = [eval(a, s, negated, at), eval(b, s, negated, at)];
            if matches!(node, Node::And(..)) != negated { and3(&v) } else { or3(&v) }
        }
        Node::Unk => None,
    }
}

struct Frame {
    line: usize,
    shown: String,
    earlier: Vec<Node>,
    current: Option<Node>,
}

fn branch(f: &Frame, s: &Sets) -> Option<bool> {
    let mut v: Vec<Option<bool>> = f.earlier.iter().map(|c| eval(c, s, true, f.line)).collect();
    if let Some(c) = &f.current {
        v.push(eval(c, s, false, f.line));
    }
    and3(&v)
}

fn condition(word: &str, rest: &str) -> Node {
    let rest = py_strip(rest);
    let first = py_split(rest).first().copied().unwrap_or("").to_string();
    match word {
        "ifdef" | "elifdef" => {
            if is(&rx().ident, &first) { Node::Def(first) } else { Node::Unk }
        }
        "ifndef" | "elifndef" => {
            if is(&rx().ident, &first) { Node::Not(Box::new(Node::Def(first))) } else { Node::Unk }
        }
        _ => parse(rest),
    }
}

type Stack = Vec<Rc<Frame>>;

/// `_walk`: calls `f(first, last, word, rest, stack)` for each directive (the stack after it) and
/// for each line in `wanted` outside a directive (the stack that applies to it).
fn walk(text: &str, wanted: &[usize], mut f: impl FnMut(usize, usize, &str, &str, &Stack)) {
    let mut stack: Stack = vec![];
    let mut cache: HashMap<(String, String), Node> = HashMap::new();
    let mut cond = |w: &str, r: &str| cache.entry((w.to_string(), r.to_string())).or_insert_with(|| condition(w, r)).clone();
    let mut i = 0;
    for d in directives(text) {
        while i < wanted.len() && wanted[i] < d.first {
            f(wanted[i], wanted[i], "", "", &stack);
            i += 1;
        }
        while i < wanted.len() && wanted[i] <= d.last {
            i += 1;
        }
        match d.word.as_str() {
            "if" | "ifdef" | "ifndef" => stack.push(Rc::new(Frame { line: d.first, shown: d.shown.clone(), earlier: vec![], current: Some(cond(&d.word, &d.rest)) })),
            "elif" | "elifdef" | "elifndef" if !stack.is_empty() => {
                let top = stack.pop().unwrap();
                let mut earlier = top.earlier.clone();
                if let Some(c) = &top.current {
                    earlier.push(c.clone());
                }
                stack.push(Rc::new(Frame { line: d.first, shown: d.shown.clone(), earlier, current: Some(cond(&d.word, &d.rest)) }));
            }
            "else" if !stack.is_empty() => {
                let top = stack.pop().unwrap();
                let mut earlier = top.earlier.clone();
                if let Some(c) = &top.current {
                    earlier.push(c.clone());
                }
                stack.push(Rc::new(Frame { line: d.first, shown: d.shown.clone(), earlier, current: None }));
            }
            "endif" if !stack.is_empty() => {
                stack.pop();
            }
            _ => {}
        }
        f(d.first, d.last, &d.word, &d.rest, &stack);
    }
    for &n in &wanted[i..] {
        f(n, n, "", "", &stack);
    }
}

fn gate_text(f: &Frame) -> String {
    format!("{}: {}", f.line, take(&f.shown, 160))
}

fn state<'a>(stack: impl Iterator<Item = &'a Rc<Frame>>, s: &Sets) -> (&'static str, Option<String>) {
    let mut unknown = None;
    for f in stack {
        match branch(f, s) {
            Some(false) => return (OFF, Some(gate_text(f))),
            None if unknown.is_none() => unknown = Some(gate_text(f)),
            _ => {}
        }
    }
    match unknown {
        Some(u) => (CONDITIONAL, Some(u)),
        None => (ACTIVE, None),
    }
}

fn self_off(word: &str, rest: &str) -> bool {
    if word == "undef" {
        return true;
    }
    if word == "define" {
        let r = py_strip(rest);
        let Some(i) = r.find(crate::text::is_py_space) else { return false };
        let (name, value) = (&r[..i], py_strip(&r[i..]));
        return !value.is_empty() && !name.contains('(') && is(&rx().zero, value);
    }
    false
}

// Row 959 (qrp-mcp 0.59.1, with the follow-up b107b0d): `#define USE_LEGACY 0` then `#if USE_LEGACY`
// -- the same file fixes the value, and the line under it is off (a `1` makes it active). The value
// counts where every `#define` of the name in the file is a number, the numbers agree, none is under
// a condition other than the name's own `#ifndef` and the file never `#undef`s it. Kept with the
// first such line: a `#if` above the `#define` is not decided by it. A default under its own
// `#ifndef` decides only where nothing else in the tree sets the name (`mark`).
/// `_file_values`: {name: (value is not zero, line of its first `#define`, whether a `#define` of
/// it sits under its own `#ifndef`)} from the file's `#define`/`#undef` directives, given as
/// (line, word, rest, stack).
fn file_values(defines: &[(usize, String, String, Stack)]) -> HashMap<String, (bool, usize, bool)> {
    use num_traits::Zero;
    let empty = HashSet::new();
    let none = Sets { anywhere: &empty, outside: &empty, definite: &empty, values: None };
    let mut seen: HashMap<String, Option<(num_bigint::BigUint, usize, bool)>> = HashMap::new();
    for (line, word, rest, stack) in defines {
        let r = py_strip(rest);
        if r.is_empty() {
            continue;
        }
        let (name, tail) = match r.find(crate::text::is_py_space) {
            Some(i) => (&r[..i], Some(py_strip(&r[i..]))),
            None => (r, None),
        };
        if name.contains('(') {
            continue;
        }
        if word == "undef" {
            seen.insert(name.to_string(), None);
            continue;
        }
        let number = tail.and_then(c_int);
        let guard = Node::Not(Box::new(Node::Def(name.to_string())));
        let own: Vec<&Rc<Frame>> = stack.iter().filter(|f| f.current.as_ref() != Some(&guard)).collect();
        let Some(number) = number.filter(|_| state(own.iter().copied(), &none).0 == ACTIVE) else {
            seen.insert(name.to_string(), None);
            continue;
        };
        let guarded = own.len() != stack.len();
        match seen.get_mut(name) {
            Some(slot) => match slot {
                Some((v, _, g)) if *v == number => {
                    if guarded {
                        *g = true;
                    }
                }
                _ => *slot = None,
            },
            None => {
                seen.insert(name.to_string(), Some((number, *line, guarded)));
            }
        }
    }
    seen.into_iter().filter_map(|(n, v)| v.map(|(v, line, g)| (n, (!v.is_zero(), line, g)))).collect()
}

// -- what the tree sets --------------------------------------------------------------------------

fn read_text(root: &Path, rel: &str) -> Option<String> {
    std::fs::read(root.join(rel)).ok().map(|b| crate::text::decode_text_replace(&b))
}

fn kconfig_sets(root: &Path, files: &[String]) -> HashSet<String> {
    let r = rx();
    let mut out = HashSet::new();
    for rel in files {
        let name = rel.rsplit('/').next().unwrap_or("");
        let kconfig = name.starts_with("Kconfig");
        if !(kconfig || name == ".config" || name.ends_with("defconfig") || name.ends_with(".config") || name.ends_with(".conf") || name.starts_with("sdkconfig")) {
            continue;
        }
        let Ok(data) = std::fs::read(root.join(rel)) else { continue };
        if !kconfig && memchr::memmem::find(&data, b"CONFIG_").is_none() {
            continue;
        }
        let text = crate::text::decode_text_replace(&data);
        let mut current: Option<String> = None;
        for line in crate::text::splitlines(&text) {
            if kconfig {
                if let Some(m) = caps(&r.kconfig_menu, &line) {
                    current = Some(m.get(1).unwrap().as_str().to_string());
                } else if let Some(c) = &current {
                    if is(&r.kconfig_default_y, &line) {
                        out.insert(format!("CONFIG_{c}"));
                    }
                }
                continue;
            }
            if let Some(m) = caps(&r.kconfig_value, &line) {
                let v = m.get(2).unwrap().as_str();
                if !v.trim_matches('"').is_empty() && v != "n" && v != "0" {
                    out.insert(m.get(1).unwrap().as_str().to_string());
                }
            }
        }
    }
    out
}

struct TreeSets {
    anywhere: HashSet<String>,
    outside: HashSet<String>,
    definite: HashMap<String, HashSet<String>>,
}

fn find_all_defined(data: &[u8]) -> HashSet<&[u8]> {
    // rb"#[ \t]*(?:define|cmakedefine01|cmakedefine)[ \t]+([A-Za-z_]\w*)"
    let mut out = HashSet::new();
    let mut i = 0;
    while let Some(k) = memchr::memchr(b'#', &data[i..]) {
        let mut j = i + k + 1;
        while j < data.len() && (data[j] == b' ' || data[j] == b'\t') {
            j += 1;
        }
        let rest = &data[j..];
        let skip = if rest.starts_with(b"define") {
            Some(6)
        } else if rest.starts_with(b"cmakedefine01") {
            Some(13)
        } else if rest.starts_with(b"cmakedefine") {
            Some(11)
        } else {
            None
        };
        let mut next = i + k + 1;
        if let Some(n) = skip {
            let mut p = j + n;
            let ws = p;
            while p < data.len() && (data[p] == b' ' || data[p] == b'\t') {
                p += 1;
            }
            // cmakedefine01 is tried before cmakedefine only after define fails: "cmakedefine01 X"
            // with no blank after "cmakedefine" also matches as cmakedefine01.
            if p > ws && p < data.len() && (data[p].is_ascii_alphabetic() || data[p] == b'_') {
                let s = p;
                while p < data.len() && (data[p].is_ascii_alphanumeric() || data[p] == b'_') {
                    p += 1;
                }
                out.insert(&data[s..p]);
                next = p;
            }
        }
        i = next;
        if i >= data.len() {
            break;
        }
    }
    out
}

fn ascii_words(data: &[u8]) -> HashSet<&[u8]> {
    let mut out = HashSet::new();
    let mut i = 0;
    while i < data.len() {
        let c = data[i];
        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < data.len() && (data[i].is_ascii_alphanumeric() || data[i] == b'_') {
                i += 1;
            }
            out.insert(&data[s..i]);
        } else {
            i += 1;
        }
    }
    out
}

fn definer_hint_bytes(data: &[u8]) -> bool {
    // rb"-D|AC_DEFINE|cmakedefine|_definitions|option\s*\(|set\s*\(" with re.IGNORECASE (ASCII).
    let low: Vec<u8> = data.to_ascii_lowercase();
    if memchr::memmem::find(&low, b"-d").is_some()
        || memchr::memmem::find(&low, b"ac_define").is_some()
        || memchr::memmem::find(&low, b"cmakedefine").is_some()
        || memchr::memmem::find(&low, b"_definitions").is_some()
    {
        return true;
    }
    for w in [&b"option"[..], &b"set"[..]] {
        let mut from = 0;
        while let Some(k) = memchr::memmem::find(&low[from..], w) {
            let mut p = from + k + w.len();
            while p < low.len() && matches!(low[p], b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                p += 1;
            }
            if p < low.len() && low[p] == b'(' {
                return true;
            }
            from = from + k + 1;
        }
    }
    false
}

fn tree_sets(root: &Path, files: &[String], wanted: &HashSet<String>, kconfig: &HashSet<String>) -> TreeSets {
    let r = rx();
    let mut anywhere: HashSet<String> = wanted.iter().filter(|n| kconfig.contains(*n)).cloned().collect();
    let mut outside = anywhere.clone();
    let mut definite: HashMap<String, HashSet<String>> = HashMap::new();
    let left: HashSet<String> = wanted.difference(&anywhere).cloned().collect();
    if left.is_empty() {
        return TreeSets { anywhere, outside, definite };
    }
    let empty = HashSet::new();
    let none = Sets { anywhere: &empty, outside: &empty, definite: &empty, values: None };
    let mut per_macro: HashMap<String, Vec<FRegex>> = HashMap::new();
    for rel in files {
        let Ok(data) = std::fs::read(root.join(rel)) else { continue };
        let name = rel.rsplit('/').next().unwrap_or("");
        let suffix = match name.rfind('.') {
            Some(i) => name[i..].to_lowercase(),
            None => String::new(),
        };
        let c_file = is_c_suffix(&suffix) || name.ends_with(".h.in");
        if c_file {
            if !find_all_defined(&data).iter().any(|w| std::str::from_utf8(w).is_ok_and(|w| left.contains(w))) {
                continue;
            }
        } else if !definer_hint_bytes(&data) || !ascii_words(&data).iter().any(|w| std::str::from_utf8(w).is_ok_and(|w| left.contains(w))) {
            continue;
        }
        let text = crate::text::decode_text_replace(&data);
        if c_file {
            walk(&text, &[], |_f, _l, word, rest, stack| {
                if !matches!(word, "define" | "cmakedefine" | "cmakedefine01") {
                    return;
                }
                let r0 = py_strip(rest);
                let first = py_split(r0).first().copied().unwrap_or("");
                let macro_ = first.split('(').next().unwrap_or("");
                if !wanted.contains(macro_) {
                    return;
                }
                if word == "define" && self_off(word, rest) {
                    return;
                }
                if state(stack.iter(), &none).0 == OFF {
                    return;
                }
                anywhere.insert(macro_.to_string());
                let guard = Node::Not(Box::new(Node::Def(macro_.to_string())));
                if !stack.iter().any(|f| f.current.as_ref() == Some(&guard)) {
                    outside.insert(macro_.to_string());
                }
                if r.no_switch.is_match(macro_) && state(stack.iter().filter(|f| f.current.as_ref() != Some(&guard)), &none).0 == ACTIVE {
                    definite.entry(macro_.to_string()).or_default().insert(rel.clone());
                }
            });
            continue;
        }
        let make = is(&r.make_file, name);
        let mut gates: Vec<Option<String>> = vec![];
        for line in crate::text::splitlines(&text) {
            let stripped = py_strip(&line);
            if make {
                if let Some(c) = caps(&r.make_cond, &line) {
                    match c.get(1).unwrap().as_str() {
                        "endif" => {
                            gates.pop();
                        }
                        "else" => {
                            if let Some(g) = gates.last_mut() {
                                *g = None;
                            }
                        }
                        _ => {
                            let g = caps(&r.make_gate, &line).and_then(|g| (1..5).find_map(|i| g.get(i).map(|x| x.as_str().to_string())).filter(|s| !s.is_empty()));
                            gates.push(g);
                        }
                    }
                    continue;
                }
            }
            if stripped.starts_with('#') && !stripped[1..].trim_start_matches(crate::text::is_py_space).starts_with("cmakedefine") {
                continue;
            }
            if !is(&r.definer_hint, &line) {
                continue;
            }
            let here: Vec<String> = {
                let mut seen = HashSet::new();
                r.word.find_iter(&line).map(|m| m.as_str()).filter(|w| left.contains(*w) && seen.insert(*w)).map(str::to_string).collect()
            };
            if here.is_empty() {
                continue;
            }
            if make && gates.iter().any(|g| g.as_ref().is_some_and(|g| !kconfig.contains(g))) {
                continue;
            }
            for macro_ in here {
                let res = per_macro.entry(macro_.clone()).or_insert_with(|| {
                    let m = fancy_regex::escape(&macro_);
                    [
                        format!(r"-D\s*{m}\b(?:=(\S+))?"),
                        format!(r"AC_DEFINE(?:_UNQUOTED)?\(\s*\[?{m}\b"),
                        format!(r"#\s*cmakedefine(?:01)?\s+{m}\b"),
                        format!(r"(?:add_compile_definitions|target_compile_definitions)\s*\(.*\b{m}\b"),
                        format!(r"(?:cmake_dependent_option|option)\s*\(\s*{m}\b.*\bON\b"),
                        format!(r"(?i)\bset\s*\(\s*{m}\s+(?:ON|1|TRUE|YES)\b"),
                    ]
                    .iter()
                    .map(|p| pyre::compile(p, "").unwrap())
                    .collect()
                });
                let d = caps(&res[0], &line);
                let by_flag = d.as_ref().is_some_and(|d| !d.get(1).is_some_and(|v| is(&r.off_value, v.as_str().trim_matches(['"', '\'', ')', ',', ';']))));
                if !(by_flag || res[1..].iter().any(|re| is(re, &line))) {
                    continue;
                }
                anywhere.insert(macro_.clone());
                outside.insert(macro_);
            }
        }
    }
    TreeSets { anywhere, outside, definite }
}

// -- Kconfig and CMake ---------------------------------------------------------------------------

pub fn is_kconfig(path: &str) -> bool {
    path.rsplit('/').next().unwrap_or("").starts_with("Kconfig")
}

pub fn is_cmake(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    name == "CMakeLists.txt" || name.to_lowercase().ends_with(".cmake")
}

fn kconfig_value(value: &str, condition: Option<&str>, kconfig: &HashSet<String>) -> Option<bool> {
    let symbol = |word: &str| -> Option<bool> {
        let word = py_strip(word);
        if word == "y" || word == "m" {
            return Some(true);
        }
        if word == "n" {
            return Some(false);
        }
        if is(&rx().symbol_word, word) {
            let name = py_strip(word.trim_start_matches('!'));
            let on = if kconfig.contains(&format!("CONFIG_{name}")) { Some(true) } else { None };
            return if word.starts_with('!') { if on.is_some() { None } else { Some(true) } } else { on };
        }
        None
    };
    let value_on = symbol(value);
    let Some(condition) = condition.filter(|c| !c.is_empty()) else { return value_on };
    let cond = symbol(condition);
    if value_on == Some(false) {
        return Some(false);
    }
    if cond == Some(true) {
        return value_on;
    }
    None
}

fn kconfig_states(text: &str, wanted: &HashSet<usize>, kconfig: &HashSet<String>) -> HashMap<usize, (&'static str, Option<String>)> {
    let r = rx();
    let lines = crate::text::splitlines(text);
    let mut blocks: Vec<(usize, usize, String)> = vec![];
    let mut current: Option<(usize, String)> = None;
    for (k, line) in lines.iter().enumerate() {
        let n = k + 1;
        let m = caps(&r.kconfig_block, line);
        if m.is_some() || (current.is_some() && is(&r.kconfig_end, line)) {
            if let Some((first, name)) = current.take() {
                blocks.push((first, n - 1, name));
            }
            current = m.map(|m| (n, m.get(1).unwrap().as_str().to_string()));
        }
    }
    if let Some((first, name)) = current {
        blocks.push((first, lines.len(), name));
    }
    let line_at = |n: usize| -> &str { lines[n - 1].as_str() };
    let mut out = HashMap::new();
    for (first, last, name) in blocks {
        let here: Vec<usize> = wanted.iter().copied().filter(|n| first <= *n && *n <= last).collect();
        if here.is_empty() {
            continue;
        }
        let mut kind: Option<String> = None;
        let mut values: Vec<(usize, Option<bool>)> = vec![];
        for n in first..=last {
            let line = line_at(n);
            if let Some(t) = caps(&r.kconfig_type, line) {
                let k = t.get(1).unwrap().as_str().to_string();
                if k.starts_with("def_") {
                    if let Some(d) = caps(&r.def_value, t.get(2).unwrap().as_str()) {
                        values.push((n, kconfig_value(d.get(1).unwrap().as_str(), d.get(2).map(|x| x.as_str()), kconfig)));
                    }
                }
                kind = Some(k);
                continue;
            }
            if let Some(d) = caps(&r.kconfig_default, line) {
                values.push((n, kconfig_value(d.get(1).unwrap().as_str(), d.get(2).map(|x| x.as_str()), kconfig)));
            }
        }
        let gate_at = |n: usize| format!("{n}: {}", take(py_strip(line_at(n)), 160));
        let (st, gate): (&'static str, Option<String>) = if !matches!(kind.as_deref(), None | Some("bool" | "tristate" | "def_bool" | "def_tristate")) {
            (ACTIVE, None)
        } else if values.iter().any(|(_, v)| *v == Some(true)) || kconfig.contains(&format!("CONFIG_{name}")) {
            (ACTIVE, None)
        } else if let Some((n, _)) = values.iter().find(|(_, v)| v.is_none()) {
            (CONDITIONAL, Some(gate_at(*n)))
        } else if let Some((n, _)) = values.first() {
            (OFF, Some(gate_at(*n)))
        } else {
            (CONDITIONAL, Some(format!("{first}: config {name} (no default: n unless set)")))
        };
        let mut dependency: HashSet<usize> = HashSet::new();
        let mut dep_gate = String::new();
        let mut k = first;
        while k <= last {
            if is(&r.depends, line_at(k)) {
                let start = k;
                while crate::text::py_rstrip(line_at(k)).ends_with('\\') && k < last {
                    k += 1;
                }
                dependency.extend(start..=k);
                dep_gate = format!("{start}: {} (a dependency, not built by it)", take(py_strip(line_at(start)), 150));
            }
            k += 1;
        }
        for n in here {
            out.insert(n, if dependency.contains(&n) { (CONDITIONAL, Some(dep_gate.clone())) } else { (st, gate.clone()) });
        }
    }
    out
}

fn cmake_condition(cond: &str, sets: &HashSet<String>) -> Option<bool> {
    let r = rx();
    let mut words = py_split(cond);
    let negate = words.first().is_some_and(|w| w.to_uppercase() == "NOT");
    if negate {
        words.remove(0);
    }
    if words.len() != 1 {
        return None;
    }
    let word = words[0];
    let m = caps(&r.cmake_word, word);
    let value = if is(&r.cmake_true, word) {
        Some(true)
    } else if let Some(m) = m {
        if is(&r.cmake_false, word) && m.get(2).is_some() {
            Some(false)
        } else {
            let name = m.get(1).or(m.get(2)).unwrap().as_str();
            if sets.contains(name) { Some(true) } else { None }
        }
    } else {
        return None;
    };
    value.map(|v| if negate { !v } else { v })
}

struct CFrame {
    line: usize,
    shown: String,
    earlier: Vec<Option<bool>>,
    current: Option<bool>,
}

fn cmake_state(stack: &[CFrame]) -> (&'static str, Option<String>) {
    let mut unknown = None;
    for f in stack {
        let mut v: Vec<Option<bool>> = f.earlier.iter().map(|x| x.map(|b| !b)).collect();
        v.push(f.current);
        match and3(&v) {
            Some(false) => return (OFF, Some(format!("{}: {}", f.line, f.shown))),
            None if unknown.is_none() => unknown = Some(format!("{}: {}", f.line, f.shown)),
            _ => {}
        }
    }
    match unknown {
        Some(u) => (CONDITIONAL, Some(u)),
        None => (ACTIVE, None),
    }
}

fn cmake_states(text: &str, wanted: &HashSet<usize>, sets: &HashSet<String>) -> HashMap<usize, (&'static str, Option<String>)> {
    let r = rx();
    let lines = crate::text::splitlines(text);
    let mut stack: Vec<CFrame> = vec![];
    let mut out = HashMap::new();
    let mut n = 0;
    while n < lines.len() {
        if let Some(m) = caps(&r.cmake_if, &lines[n]) {
            let word = m.get(1).unwrap().as_str().to_lowercase();
            let mut rest = m.get(2).unwrap().as_str().to_string();
            let start = n;
            while rest.matches('(').count() + 1 > rest.matches(')').count() && n + 1 < lines.len() {
                n += 1;
                rest.push(' ');
                rest.push_str(&lines[n]);
            }
            let cond = match rest.rfind(')') {
                Some(i) => rest[..i].to_string(),
                None => rest.clone(),
            };
            let shown = take(&py_split(&lines[start..=n].join(" ")).join(" "), 160);
            match word.as_str() {
                "if" => stack.push(CFrame { line: start + 1, shown, earlier: vec![], current: cmake_condition(&cond, sets) }),
                "elseif" if !stack.is_empty() => {
                    let top = stack.pop().unwrap();
                    let mut earlier = top.earlier;
                    earlier.push(top.current);
                    stack.push(CFrame { line: start + 1, shown, earlier, current: cmake_condition(&cond, sets) });
                }
                "else" if !stack.is_empty() => {
                    let top = stack.pop().unwrap();
                    let mut earlier = top.earlier;
                    earlier.push(top.current);
                    stack.push(CFrame { line: start + 1, shown, earlier, current: Some(true) });
                }
                "endif" if !stack.is_empty() => {
                    stack.pop();
                }
                _ => {}
            }
            for k in start + 1..n + 2 {
                if wanted.contains(&k) {
                    out.insert(k, cmake_state(&stack));
                }
            }
            n += 1;
            continue;
        }
        if wanted.contains(&(n + 1)) {
            out.insert(n + 1, cmake_state(&stack));
        }
        n += 1;
    }
    out
}

// -- the pass ------------------------------------------------------------------------------------

/// `mark`: `build_state` (and `build_gate` where not active) on every row in a C or C++ file, a
/// Kconfig file or a CMake file that is neither a comment nor a ban; a ban that switches its own
/// macro off (`#undef X`, `#define X 0`) is marked `off` too.
pub fn mark(findings: &mut [Finding], files_read: &[String], files_skipped: &[String], root: &Path) {
    // Files in the order their first row comes, as Python's dicts are built.
    let mut by_file: Vec<(String, Vec<usize>)> = vec![];
    let mut other: Vec<(String, Vec<usize>)> = vec![];
    let mut at_c: HashMap<String, usize> = HashMap::new();
    let mut at_o: HashMap<String, usize> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        if f.evidence_kind == "comment" {
            continue;
        }
        if is_c_suffix(&suffix_lower(&f.path)) {
            let k = *at_c.entry(f.path.clone()).or_insert_with(|| {
                by_file.push((f.path.clone(), vec![]));
                by_file.len() - 1
            });
            by_file[k].1.push(i);
        } else if f.evidence_kind != "ban" && (is_kconfig(&f.path) || is_cmake(&f.path)) {
            let k = *at_o.entry(f.path.clone()).or_insert_with(|| {
                other.push((f.path.clone(), vec![]));
                other.len() - 1
            });
            other[k].1.push(i);
        }
    }
    if by_file.is_empty() && other.is_empty() {
        return;
    }
    let mut texts: HashMap<String, String> = HashMap::new();
    for (path, _) in by_file.iter().chain(other.iter()) {
        if let Some(t) = read_text(root, path) {
            texts.insert(path.clone(), t);
        }
    }
    // (stack of the line, the self-off gate) by file and line.
    let mut seen: HashMap<String, HashMap<usize, (Stack, Option<String>)>> = HashMap::new();
    let mut values: HashMap<String, HashMap<String, (bool, usize, bool)>> = HashMap::new();
    let mut wanted: HashSet<String> = HashSet::new();
    for (path, items) in &by_file {
        let Some(text) = texts.get(path) else { continue };
        let lines: HashSet<usize> = items.iter().map(|&i| findings[i].line).collect();
        let mut sorted: Vec<usize> = lines.iter().copied().collect();
        sorted.sort();
        let mut at: HashMap<usize, (Stack, Option<String>)> = HashMap::new();
        let mut defines: Vec<(usize, String, String, Stack)> = vec![];
        walk(text, &sorted, |first, last, word, rest, stack| {
            if word == "define" || word == "undef" {
                defines.push((first, word.to_string(), rest.to_string(), stack.clone()));
            }
            for n in first..=last {
                if lines.contains(&n) {
                    let gate = self_off(word, rest).then(|| take(&format!("{first}: #{word} {}", py_strip(rest)), 170));
                    at.insert(n, (stack.clone(), gate));
                    for frame in stack {
                        for c in frame.earlier.iter().chain(frame.current.iter()) {
                            names(c, &mut wanted);
                        }
                    }
                }
            }
        });
        seen.insert(path.clone(), at);
        let fixed = file_values(&defines);
        wanted.extend(fixed.iter().filter(|(_, v)| v.2).map(|(n, _)| n.clone()));
        values.insert(path.clone(), fixed);
    }
    let mut cmake_words: HashSet<String> = HashSet::new();
    for (path, _) in &other {
        if !is_cmake(path) {
            continue;
        }
        let Some(text) = texts.get(path) else { continue };
        for line in crate::text::splitlines(text) {
            if let Some(m) = caps(&rx().cmake_if, &line) {
                let rest = m.get(2).unwrap().as_str();
                for c in rx().cmake_name.captures_iter(rest).flatten() {
                    cmake_words.insert(c.get(1).or(c.get(2)).unwrap().as_str().to_string());
                }
            }
        }
    }
    let mut files: Vec<String> = files_read.iter().chain(files_skipped.iter()).cloned().collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    files.sort();
    let want: HashSet<String> = wanted.union(&cmake_words).cloned().collect();
    let needs_kconfig = !want.is_empty() || !other.is_empty();
    let kconfig = if needs_kconfig { kconfig_sets(root, &files) } else { HashSet::new() };
    let sets = if want.is_empty() {
        TreeSets { anywhere: HashSet::new(), outside: HashSet::new(), definite: HashMap::new() }
    } else {
        tree_sets(root, &files, &want, &kconfig)
    };
    for (path, items) in &by_file {
        let Some(at) = seen.get(path) else { continue };
        let definite: HashSet<String> = sets.definite.iter().filter(|(_, w)| w.contains(path)).map(|(n, _)| n.clone()).collect();
        // Row 959 (b107b0d): a default under its own `#ifndef` decides only where nothing else in
        // the tree sets the name.
        let fixed: HashMap<String, (bool, usize)> = values
            .get(path)
            .map(|v| v.iter().filter(|(n, f)| !(f.2 && sets.outside.contains(*n))).map(|(n, f)| (n.clone(), (f.0, f.1))).collect())
            .unwrap_or_default();
        let here = Sets { anywhere: &sets.anywhere, outside: &sets.outside, definite: &definite, values: Some(&fixed) };
        for &i in items {
            let Some((stack, gate)) = at.get(&findings[i].line) else { continue };
            if findings[i].evidence_kind == "ban" && gate.is_none() {
                continue;
            }
            let (st, g) = match gate {
                Some(g) => (OFF, Some(g.clone())),
                None => state(stack.iter(), &here),
            };
            findings[i].extra.insert("build_state".into(), json!(st));
            if let Some(g) = g {
                findings[i].extra.insert("build_gate".into(), json!(g));
            }
        }
    }
    if other.is_empty() {
        return;
    }
    let cm: HashSet<String> = sets.anywhere.union(&kconfig).cloned().collect();
    for (path, items) in &other {
        let Some(text) = texts.get(path) else { continue };
        let lines: HashSet<usize> = items.iter().map(|&i| findings[i].line).collect();
        let states = if is_kconfig(path) { kconfig_states(text, &lines, &kconfig) } else { cmake_states(text, &lines, &cm) };
        for &i in items {
            if let Some((st, g)) = states.get(&findings[i].line) {
                findings[i].extra.insert("build_state".into(), json!(st));
                if let Some(g) = g {
                    findings[i].extra.insert("build_gate".into(), json!(g));
                }
            }
        }
    }
}

// -- offered, not used ---------------------------------------------------------------------------

/// Besides JavaScript's (`declared::JS`).
const CONST_LANGUAGES: [&str; 12] = [".java", ".kt", ".kts", ".scala", ".cs", ".go", ".py", ".swift", ".rs", ".php", ".rb", ".rake"];
const HEADERS: [&str; 4] = [".h", ".hpp", ".hh", ".hxx"];

/// `_c_body_lines`: the lines that start inside a C function body or open one with code after
/// the `{`. Braces are counted on the first branch of each `#if` only, with comments and string
/// literals blanked.
fn c_body_lines(text: &str) -> HashSet<usize> {
    let r = rx();
    let blanked = code_of(text);
    let code = r.strings.replace_all(&blanked, |c: &regex::Captures| " ".repeat(c.get(0).unwrap().as_str().chars().count())).into_owned();
    let mut body = HashSet::new();
    let mut stack: Vec<&'static str> = vec![];
    let mut skip: Vec<bool> = vec![];
    let mut head = String::new();
    let mut head_len = 0usize;
    for (k, line) in code.split('\n').enumerate() {
        let n = k + 1;
        let in_func = stack.contains(&"func");
        if in_func {
            body.insert(n);
        }
        if let Some(d) = caps(&r.directive_word, line) {
            match d.get(1).unwrap().as_str() {
                "if" | "ifdef" | "ifndef" => skip.push(false),
                "elif" | "else" | "elifdef" | "elifndef" if !skip.is_empty() => *skip.last_mut().unwrap() = true,
                "endif" if !skip.is_empty() => {
                    skip.pop();
                }
                _ => {}
            }
            continue;
        }
        if skip.iter().any(|s| *s) {
            continue;
        }
        for (bi, ch) in line.char_indices() {
            match ch {
                '{' => {
                    let h = py_strip(&head);
                    let kind = if stack.contains(&"func") {
                        "func"
                    } else if stack.last() == Some(&"data") {
                        "data"
                    } else if r.scope_head.is_match(h) {
                        "scope"
                    } else if r.data_head.is_match(h) {
                        "data"
                    } else if r.func_head.is_match(h) {
                        "func"
                    } else {
                        "data"
                    };
                    stack.push(kind);
                    head.clear();
                    head_len = 0;
                    if kind == "func" && !in_func {
                        let after = py_strip(&line[bi + 1..]);
                        if !py_strip(after.trim_matches('}')).is_empty() {
                            body.insert(n);
                        }
                    }
                }
                '}' => {
                    stack.pop();
                    head.clear();
                    head_len = 0;
                }
                ';' => {
                    head.clear();
                    head_len = 0;
                }
                _ => {
                    head.push(ch);
                    head_len += 1;
                }
            }
        }
        head.push(' ');
        head_len += 1;
        if head_len > 2000 {
            let cut = head.char_indices().nth(head_len - 2000).map(|(b, _)| b).unwrap_or(0);
            head = head[cut..].to_string();
            head_len = 2000;
        }
    }
    body
}

/// `mark_offered`: `offered` on the active rows of these detector names whose line only offers the
/// algorithm (a constant, a C declaration at file scope or a function's header line, a parameter
/// set the standard does not define).
pub fn mark_offered(findings: &mut [Finding], names: &HashSet<String>, files_read: &[String], files_skipped: &[String], root: &Path) {
    let r = rx();
    let mut by_file: Vec<(String, Vec<usize>)> = vec![];
    let mut at: HashMap<String, usize> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        let active = f.extra.get("build_state").and_then(Value::as_str).unwrap_or(ACTIVE) == ACTIVE;
        if names.contains(&f.algorithm) && f.evidence_kind != "comment" && f.evidence_kind != "ban" && active {
            let k = *at.entry(f.path.clone()).or_insert_with(|| {
                by_file.push((f.path.clone(), vec![]));
                by_file.len() - 1
            });
            by_file[k].1.push(i);
        }
    }
    // What declared.rs reads: file, its text, its rows.
    let mut undecided: Vec<(String, String, Vec<usize>)> = vec![];
    let mut constants: Vec<crate::declared::Constant> = vec![];
    for (path, items) in by_file {
        let Some(text) = read_text(root, &path) else { continue };
        let lines: Vec<&str> = text.split('\n').collect();
        let suffix = suffix_lower(&path);
        let c_file = is_c_suffix(&suffix);
        let const_language = CONST_LANGUAGES.contains(&suffix.as_str()) || crate::declared::JS.contains(&suffix.as_str());
        let mut body: Option<HashSet<usize>> = None;
        let mut rest: Vec<usize> = vec![];
        for i in items {
            let n = findings[i].line;
            if !(0 < n && n <= lines.len()) {
                continue;
            }
            let line = lines[n - 1];
            let mut shape: Option<&str> = None;
            let mut named: Option<(String, bool)> = None;
            let sets: Vec<(String, String)> = r
                .param_set
                .captures_iter(line)
                .flatten()
                .map(|c| (c.get(1).unwrap().as_str().to_uppercase(), c.get(2).unwrap().as_str().to_string()))
                .collect();
            let standard = |kind: &str, num: &str| match kind {
                "KEM" => ["512", "768", "1024"].contains(&num),
                _ => ["44", "65", "87"].contains(&num),
            };
            if !sets.is_empty() && sets.iter().all(|(k, num)| !standard(k, num)) {
                shape = Some("parameter_set_not_in_standard");
            } else if c_file {
                let uncommented = r.comment.replace_all(line, "");
                if let Some(d) = caps(&r.define_value, &uncommented) {
                    let value = py_strip(d.get(3).map(|x| x.as_str()).unwrap_or(""));
                    if !d.get(2).unwrap().as_str().is_empty() {
                        shape = Some("file_scope");
                    } else if !value.is_empty() && !is(&r.switch_value, value) {
                        shape = Some("constant");
                        // A number is an identifier of the API; a string is what is chosen by name.
                        if value.starts_with('"') {
                            named = Some((d.get(1).unwrap().as_str().to_string(), true));
                        }
                    }
                } else if !crate::text::py_lstrip(line).starts_with('#') {
                    let b = body.get_or_insert_with(|| c_body_lines(&text));
                    if !b.contains(&n) && (HEADERS.contains(&suffix.as_str()) || !is(&r.call_statement, line)) {
                        shape = Some("file_scope");
                        let nxt = lines[n - 1..(n + 2).min(lines.len())].join("\n");
                        if r.header_brace.is_match(&nxt) && !crate::text::py_rstrip(line).ends_with(';') {
                            shape = Some("function_header");
                        }
                    }
                }
            } else if const_language {
                let mut m = caps(&r.const_def, line);
                if m.as_ref().is_some_and(|m| m.get(2).is_some()) && suffix != ".py" {
                    m = None;
                }
                if let Some(m) = m {
                    let name = m.get(1).or(m.get(2)).unwrap().as_str();
                    let word = Regex::new(&format!(r"\b{}\b", regex::escape(name))).unwrap();
                    if word.find_iter(&text).count() == 1 {
                        shape = Some("constant");
                        named = Some((name.to_string(), false));
                    }
                }
            }
            let open = !crate::post::truthy(findings[i].extra.get("offered"));
            if let (true, Some((name, own))) = (open, named) {
                constants.push(crate::declared::Constant { row: i, path: path.clone(), name, own });
            } else if let Some(s) = shape {
                // qrp-mcp 0.59.1: `setdefault` -- a PKCS#11 constant (row 960) keeps its `constant`.
                findings[i].extra.entry("offered").or_insert_with(|| json!(s));
            } else if open && (c_file || suffix == ".json" || const_language) {
                rest.push(i);
            }
        }
        drop(lines);
        if !rest.is_empty() {
            undecided.push((path, text, rest));
        }
    }
    if !undecided.is_empty() || !constants.is_empty() {
        crate::declared::mark(findings, &undecided, &constants, files_read, files_skipped, root);
    }
}

/// Row 960 (qrp-mcp 0.59.1): a PKCS#11 constant's definition -- `#define CKM_RSA_PKCS 0x00000001UL`,
/// `CKK_EC = 3,`, `public static final long CKM_ECDSA = 0x1041L;`, `pub const CKM_RSA_PKCS:
/// CK_MECHANISM_TYPE = 1;` -- names a mechanism, key type, attribute or parameter set the API
/// offers; it uses none. Every family, not only a post-quantum one; what passes the constant to a
/// `C_*` call stays a use.
fn pkcs11_const_def() -> &'static FRegex {
    static R: OnceLock<FRegex> = OnceLock::new();
    R.get_or_init(|| {
        pyre::compile(
            r"^\s*(?:#\s*define\s+CK[A-Z]_\w+[ \t]+\S|(?:(?:public|private|protected|internal|static|final|const|readonly|export|pub|let|var|val)\s+)*(?:[\w<>\[\].]+\s+)?CK[A-Z]_\w+\s*(?::\s*[\w:<>]+\s*)?=(?!=)\s*\S)",
            "",
        )
        .unwrap()
    })
}

/// `mark_pkcs11_constants`: `offered: constant` on the active rows whose line defines a PKCS#11
/// constant.
pub fn mark_pkcs11_constants(findings: &mut [Finding], root: &Path) {
    let mut by_file: Vec<(String, Vec<usize>)> = vec![];
    let mut at: HashMap<String, usize> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        let active = f.extra.get("build_state").and_then(Value::as_str).unwrap_or(ACTIVE) == ACTIVE;
        if f.evidence_kind != "comment" && f.evidence_kind != "ban" && !crate::post::truthy(f.extra.get("offered")) && active && f.excerpt.contains("CK") {
            let k = *at.entry(f.path.clone()).or_insert_with(|| {
                by_file.push((f.path.clone(), vec![]));
                by_file.len() - 1
            });
            by_file[k].1.push(i);
        }
    }
    for (path, items) in by_file {
        let Some(text) = read_text(root, &path) else { continue };
        let lines: Vec<&str> = text.split('\n').collect();
        for i in items {
            let n = findings[i].line;
            if 0 < n && n <= lines.len() && pkcs11_const_def().is_match(lines[n - 1]).unwrap_or(false) {
                findings[i].extra.insert("offered".into(), json!("constant"));
            }
        }
    }
}

/// The counts of each state, by detector name, of the rows `_in_use` reads.
pub fn state_counts<'a>(rows: impl Iterator<Item = &'a Finding>) -> BTreeMap<String, [usize; 3]> {
    let mut out: BTreeMap<String, [usize; 3]> = BTreeMap::new();
    for f in rows {
        if f.evidence_kind == "comment" || f.evidence_kind == "ban" || f.algorithm.is_empty() {
            continue;
        }
        let i = match f.extra.get("build_state").and_then(Value::as_str) {
            Some("conditional") => 1,
            Some("off") => 2,
            _ => 0,
        };
        out.entry(f.algorithm.clone()).or_default()[i] += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions_as_python_reads_them() {
        let e = HashSet::new();
        let s = Sets { anywhere: &e, outside: &e, definite: &e, values: None };
        assert_eq!(eval(&parse("0"), &s, false, 0), Some(false));
        assert_eq!(eval(&parse("1"), &s, false, 0), Some(true));
        assert_eq!(eval(&parse("defined(X) && 0"), &s, false, 0), Some(false));
        assert_eq!(eval(&parse("defined X"), &s, false, 0), None);
        assert_eq!(eval(&parse("X == 1"), &s, false, 0), None);
        assert_eq!(eval(&parse("!defined(X)"), &s, false, 0), Some(true));
        assert_eq!(parse("0x10UL"), Node::Num(true));
        // Row 974 (qrp-mcp 0.59.2): `010` is C's octal 8 (`_parse` gives ('num', 8)); it was Unk here.
        assert_eq!(parse("010"), Node::Num(true));
        assert_eq!(parse("08"), Node::Unk);
        assert_eq!(condition("ifndef", " OPENSSL_NO_RSA "), Node::Not(Box::new(Node::Def("OPENSSL_NO_RSA".into()))));
    }

    #[test]
    fn directives_join_continuations_and_skip_comments() {
        let d = directives("/* #if 0 */\n#if 1 \\\n && defined(A)\nx\n#endif\n");
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].first, d[0].last, d[0].word.as_str()), (2, 3, "if"));
        assert_eq!(d[1].first, 5);
    }

    #[test]
    fn a_function_body_and_a_prototype() {
        let text = "int f(void);\nint g(void)\n{\n  return mlkem_keypair(a, b);\n}\n";
        let body = c_body_lines(text);
        assert!(!body.contains(&1));
        assert!(body.contains(&4));
    }
}
