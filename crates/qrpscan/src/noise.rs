//! `qrp_mcp.noise` (W25): a Noise protocol name handed to a call is a key establishment with X25519 or X448. The
//! specification and what is left out are in noise.py.

use crate::detect::{FileCtx, Finding};
use std::collections::HashSet;

/// What notuse.rs knows such a row by.
pub const CALLED: &str = " (a Noise protocol name handed to a call)";
const BACK: usize = 2000;
const TELLS: &[&str] = &[
    "print", "println", "eprintln", "eprint", "printf", "fprintf", "sprintf", "snprintf", "format", "fmt", "puts", "echo", "write", "writeln", "log", "logf",
    "logger", "warn", "warning", "error", "errorf", "err", "info", "debug", "debugf", "trace", "fatal", "fatalf", "panic", "raise", "throw", "exception", "bail",
    "expect", "assert", "equal", "equals", "eq", "is", "ne", "compare", "strcmp", "strncmp", "strcasecmp", "memcmp", "cmp", "starts", "startswith", "ends",
    "endswith", "contains", "includes", "index", "indexof", "match", "matches", "test", "describe", "it", "bench", "should", "to", "be", "console", "message",
    "msg", "text", "label", "title", "help", "describes",
];
const NO_CALL: &[&str] = &["if", "while", "for", "switch", "match", "return", "catch", "case", "when", "and", "or", "not", "in", "sizeof", "typeof"];

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// X25519 or X448 where the text is a whole protocol name with that one DH function.
pub fn family(name: &str) -> Option<&'static str> {
    let parts: Vec<&str> = name.split('_').collect();
    if name.len() > 255 || parts.len() != 5 || parts[0] != "Noise" {
        return None;
    }
    let dh = match parts[2] {
        "25519" => "X25519",
        "448" => "X448",
        _ => return None,
    };
    let modifiers = parts[1].trim_start_matches(|c: char| c.is_ascii_uppercase() || c.is_ascii_digit());
    let modifier = |m: &str| m.starts_with(|c: char| c.is_ascii_lowercase()) && m.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let pattern = parts[1].starts_with(|c: char| c.is_ascii_uppercase()) && (modifiers.is_empty() || modifiers.split('+').all(modifier));
    let named = |p: &&str| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'/' || c == b'+');
    (pattern && parts[3..].iter().all(|p| named(p))).then_some(dh)
}

fn tells(name: &str) -> bool {
    crate::offers::parts(name).iter().any(|p| TELLS.contains(&p.as_str()))
}

/// The name before a bracket and where it starts.
fn callee(code: &str, opener: usize) -> (&str, usize) {
    let b = code.as_bytes();
    let mut i = opener;
    while i > 0 && b" \t!".contains(&b[i - 1]) {
        i -= 1;
    }
    if i > 0 && b[i - 1] == b'>' {
        let mut depth = 0;
        while i > 0 && opener - i < 200 {
            i -= 1;
            depth += (b[i] == b'>') as i32 - (b[i] == b'<') as i32;
            if depth == 0 {
                break;
            }
        }
        while i > 0 && b" \t:".contains(&b[i - 1]) {
            i -= 1;
        }
    }
    let end = i;
    while i > 0 && word(b[i - 1]) {
        i -= 1;
    }
    (&code[i..end], i)
}

/// Whether what stands from `start` to `end` is handed to a call that could make a handshake.
fn handed(code: &str, start: usize, end: usize, ext: &str) -> bool {
    let b = code.as_bytes();
    let asked = code.get(end..).and_then(|r| r.strip_prefix(".parse")).is_some_and(|r| r.starts_with(['(', ':']));
    let (mut depth, mut i) = (0, start);
    while i > 0 && start - i < BACK {
        i -= 1;
        match b[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'[' => {}
            b'{' => break,
            b'(' => {
                let (name, at) = callee(code, i);
                if name.is_empty() {
                    continue; // brackets around a value
                }
                if NO_CALL.contains(&name) {
                    break;
                }
                if tells(name) || crate::keyuse::defines(code, at, crate::keyuse::closer(code, i), ext) {
                    return false;
                }
                let owner = if at > 0 && b[at - 1] == b'.' { callee(code, at - 1).0 } else { "" };
                return !tells(owner);
            }
            b';' if depth == 0 => break,
            _ => {}
        }
    }
    asked
}

/// The name a statement binds to what starts here.
fn bound(code: &str, start: usize) -> Option<&str> {
    let from = memchr::memrchr(b'\n', &code.as_bytes()[..start]).map_or(0, |k| k + 1);
    let head = code[from..start].trim_end_matches([' ', '\t', '&', '*']);
    let left = head.trim_start_matches([' ', '\t']);
    if left.starts_with("#define") || left.starts_with("# define") {
        let words: Vec<&str> = head.split_whitespace().collect();
        return words.last().filter(|w| words.len() > 1 && w.bytes().all(word)).copied();
    }
    let left = head.strip_suffix('=')?;
    if left.ends_with(['=', '!', '<', '>', '+']) {
        return None;
    }
    let left = left.trim_end_matches([' ', '\t', ':']);
    let left = left.split(':').next().unwrap().split('=').next().unwrap().trim_end();
    let i = left.bytes().rposition(|c| !word(c)).map_or(0, |k| k + 1);
    let name = &left[i..];
    (!name.is_empty() && !left[..i].contains('(') && !name.as_bytes()[0].is_ascii_digit()).then_some(name)
}

/// Whether a word of the code that is this name, after its binding, is handed to a call.
fn handed_on(code: &str, name: &str, after: usize, ext: &str) -> bool {
    let b = code.as_bytes();
    let mut from = after;
    while let Some(k) = code.get(from..).and_then(|r| r.find(name)) {
        let (i, j) = (from + k, from + k + name.len());
        if (i == 0 || !word(b[i - 1])) && b.get(j).is_none_or(|c| !word(*c)) && handed(code, i, j, ext) {
            return true;
        }
        from = j;
    }
    false
}

/// `calls`: a row for each line whose protocol name is handed to a call; `rows` are the rows already made.
pub fn calls<'a>(rows: impl Iterator<Item = &'a Finding>, ctx: &FileCtx, ext: &str) -> Vec<Finding> {
    if !ctx.lines.iter().any(|l| l.contains("Noise_")) {
        return vec![];
    }
    let Some((code, words)) = crate::keyuse::blanked_of(ctx, ext) else { return vec![] };
    let mut held: HashSet<(usize, String)> =
        rows.filter(|f| !matches!(f.evidence_kind.as_str(), "comment" | "ban" | "identifier")).map(|f| (f.line, f.algorithm.clone())).collect();
    let (b, c) = (words.as_bytes(), code.as_bytes());
    let mut out = vec![];
    let mut next = words.find("Noise_");
    while let Some(at) = next {
        let mut end = at;
        while end < b.len() && (word(b[end]) || b[end] == b'+' || b[end] == b'/') {
            end += 1;
        }
        let quoted = at > 0 && b"\"'`".contains(&b[at - 1]) && b.get(end) == Some(&b[at - 1]);
        if let Some(found) = quoted.then(|| family(&words[at..end])).flatten() {
            let mut start = at - 1;
            while start > 1 && b"bBr#".contains(&c[start - 1]) && !word(c[start - 2]) {
                start -= 1;
            }
            let given = handed(&code, start, end + 1, ext) || bound(&code, start).is_some_and(|name| handed_on(&code, name, end, ext));
            let line = memchr::memchr_iter(b'\n', &b[..at]).count();
            if given && held.insert((line + 1, found.to_string())) {
                out.push(crate::keyuse::row(ctx, line, found.into(), format!("{found} is the key agreement of {}{CALLED}", &words[at..end]), "call"));
            }
        }
        let from = end.max(at + 1);
        next = words.get(from..).and_then(|r| r.find("Noise_")).map(|k| from + k);
    }
    out
}
