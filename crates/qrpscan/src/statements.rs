//! `qrp_mcp.statements` (row 1016): a call written over several lines says what it says on one.
//! See the Python module for the reading; the regular expressions are the same, word for word.

use crate::detect::Finding;
use crate::pyre;
use crate::text::py_strip;
use crate::pyre::Regex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::OnceLock;

macro_rules! re {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| pyre::compile($p, "").unwrap())
    }};
}

const PARENS: &[&str] = &[
    ".py", ".go", ".js", ".ts", ".java", ".rb", ".rake", ".php", ".c", ".cpp", ".cs", ".h", ".hpp", ".hh", ".cc", ".cxx", ".ps1", ".psm1", ".sol", ".rs",
    ".vy", ".circom", ".kt", ".mjs", ".cjs", ".mts", ".cts", ".tsx", ".jsx", ".swift", ".scala", ".vb", ".kts",
];
const DOTS: &[&str] = &[
    ".java", ".kt", ".kts", ".scala", ".cs", ".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".tsx", ".jsx", ".rs", ".rb", ".rake", ".php", ".swift", ".go",
];
const HASH: &[&str] = &[".py", ".rb", ".rake", ".vy", ".ps1", ".psm1"];
const LONGEST: usize = 12;
const KEPT: &[&str] = &["call", "registry_name"];
const WEAK: &[&str] = &["declaration", "reference", "identifier", "import"];
const NOTE: &str = " (the call is written over several lines)";

fn continues(line: &str) -> bool {
    line.trim_start_matches(crate::text::is_py_space).starts_with(['?', '&', '.', '-'])
        && re!(r"^\s*(?:\?\.|&?\.|->)\s*[A-Za-z_]").is_match(line).unwrap_or(false)
}

/// The line without its comment.
pub fn shown(line: &str, ext: &str) -> String {
    shown_as(line, ext, None)
}

/// The same. `told`: the line as `literals::quiet` gives it with the others of its file.
fn shown_as(line: &str, ext: &str, told: Option<&str>) -> String {
    let hash = HASH.contains(&ext);
    if ext == ".vb" || !line.contains(if hash { '#' } else { '/' }) {
        return line.to_string();
    }
    let r = if hash {
        re!(r##""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`|#.*"##)
    } else {
        re!(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`|//.*|/\*.*?(?:\*/|$)"#)
    };
    let one = [line.to_string()];
    let alone = if told.is_none() { crate::literals::quiet(&one, ext) } else { one[..].into() };
    let (mut out, mut at) = (String::with_capacity(line.len()), 0);
    for m in r.find_iter(told.unwrap_or(&alone[0])).filter_map(Result::ok).filter(|m| m.as_str().starts_with(['#', '/'])) {
        out.push_str(&line[at..m.start()]);
        at = m.end();
    }
    out + &line[at..]
}

/// (first, last), 0-based, of each statement written over several lines.
pub fn groups(lines: &[String], ext: &str) -> Vec<(usize, usize)> {
    let mut out = vec![];
    if !PARENS.contains(&ext) {
        return out;
    }
    let lines = &*crate::detect::opened(lines, ext); // rows 1136, 1137
    let told = crate::literals::quiet(lines, ext); // what a literal holds opens no comment and no parenthesis
    let quotes = re!(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`"#);
    let go_block = re!(r"^\s*(?:import|const|var|type)\s*\(");
    // A function's definition or prototype: its parameters are names, and no call.
    let defines = re!(r"\A(?:\s*(?:(?:pub|export|default|async|private|public|protected|static|internal|override|suspend|unsafe)(?:\([^()]*\))?\s+)*(?:def|func|function|fn|fun|class|struct|interface|trait|enum|sub)\b|\s*(?!(?:return|else|new|throw|await|yield|case|raise|in|not|and|or|go|defer|print|puts|assert|delete|echo|from|import|Dim|co_await)\b)(?:[A-Za-z_][\w:<>,.\[\]]*[\s*&]+)+[A-Za-z_~][\w:~]*\s*\()");
    let dots = DOTS.contains(&ext);
    let n = lines.len();
    let (mut depth, mut empty, mut joins) = (vec![0i64; n], vec![false; n], vec![false; n]);
    for (i, line) in lines.iter().enumerate() {
        if line.contains(['(', ')']) && !(ext == ".go" && go_block.is_match(line).unwrap_or(false)) {
            let code = shown_as(&told[i], ext, Some(&told[i]));
            let bare = if code.contains(['"', '\'', '`']) { quotes.replace_all(&code, "") } else { code.as_str().into() };
            depth[i] = bare.matches('(').count() as i64 - bare.matches(')').count() as i64;
        }
        let s = py_strip(line);
        empty[i] = s.is_empty() || s.starts_with(['*', '#']) || s.starts_with("//");
        if dots && i > 0 && !s.is_empty() {
            joins[i] = if ext != ".go" { continues(line) } else { crate::text::py_rstrip(&lines[i - 1]).ends_with('.') };
        }
    }
    let mut i = 0;
    while i < n {
        if empty[i] || !(depth[i] > 0 || (i + 1 < n && joins[i + 1])) {
            i += 1;
            continue;
        }
        let (mut open, mut j, mut done) = (0i64, i, None);
        while j < n && j < i + LONGEST {
            open += depth[j];
            if open <= 0 && !(j + 1 < n && joins[j + 1]) {
                done = Some(j);
                break;
            }
            j += 1;
        }
        match done {
            None => i += 1,
            Some(last) => {
                // `func f() { g(` and `def f(): g(`: the open call is in the body.
                let body = lines[i].contains('{') || lines[i].contains("):");
                if last > i && (body || !defines.is_match(&lines[i]).unwrap_or(false)) {
                    out.push((i, last));
                }
                i = last + 1;
            }
        }
    }
    out
}

pub(crate) fn joined(lines: &[String], span: (usize, usize), ext: &str) -> String {
    let mut text = crate::text::py_rstrip(&shown(&lines[span.0], ext)).to_string();
    for line in &lines[span.0 + 1..=span.1] {
        let code = shown(line, ext);
        let part = py_strip(&code);
        if part.is_empty() {
            continue;
        }
        if !(text.ends_with(['(', '.', '[']) || part.starts_with([')', '.', ']', ',', ';']) || continues(part)) {
            text.push(' ');
        }
        text.push_str(part);
    }
    text
}

/// The file with each statement of several lines on its first line, and where they were.
pub fn whole_lines(lines: &[String], ext: &str) -> (Vec<String>, Vec<(usize, usize)>) {
    let spans = groups(lines, ext);
    let mut out = lines.to_vec();
    for &(first, last) in &spans {
        out[first] = joined(lines, (first, last), ext);
        for l in &mut out[first + 1..=last] {
            l.clear();
        }
    }
    (out, spans)
}

/// `findings` with what the statements of several lines add. `scan(lines)` reads the file with
/// each of them on its first line.
pub fn read(findings: Vec<Finding>, lines: &[String], ext: &str, scan: impl Fn(&[String]) -> Vec<Finding>) -> Vec<Finding> {
    if !PARENS.contains(&ext) {
        return findings;
    }
    let (rewritten, spans) = whole_lines(lines, ext);
    if spans.is_empty() {
        return findings;
    }
    let at: HashMap<usize, (usize, usize)> = spans.iter().map(|&(a, b)| (a + 1, (a, b))).collect();
    let mut by_line: HashMap<usize, Vec<usize>> = HashMap::new();
    for (n, f) in findings.iter().enumerate() {
        by_line.entry(f.line).or_default().push(n);
    }
    let mut out = findings.clone();
    let mut added: Vec<Finding> = vec![];
    for mut item in scan(&rewritten) {
        // What a cipher string strikes out is said too, where no line of the call says it (row 1015).
        let struck = item.evidence_kind == "ban" && at.contains_key(&item.line) && crate::suites::cipher_setting(&rewritten[item.line - 1]);
        if !KEPT.contains(&item.evidence_kind.as_str()) && !struck {
            continue;
        }
        let span = at.get(&item.line).copied().unwrap_or((item.line.saturating_sub(1), item.line.saturating_sub(1)));
        let note = if span.1 > span.0 { NOTE } else { "" };
        let held: Vec<usize> = (span.0 + 1..=span.1 + 1)
            .flat_map(|l| by_line.get(&l).cloned().unwrap_or_default())
            .filter(|&n| findings[n].algorithm == item.algorithm)
            .collect();
        item.description.push_str(note);
        if held.is_empty() {
            added.push(item);
            continue;
        }
        if struck {
            continue;
        }
        let kind = |n: &usize| findings[*n].evidence_kind.as_str();
        let rows: Vec<usize> = held.iter().copied().filter(|n| KEPT.contains(&kind(n)) || WEAK.contains(&kind(n))).collect();
        let uses: Vec<usize> = rows.iter().copied().filter(|n| KEPT.contains(&kind(n))).collect();
        if rows.is_empty() || (note.is_empty() && (held.len() > 1 || uses.is_empty())) {
            continue;
        }
        // A named argument says what it is for; a condition compares names, which is no call.
        let own_line = findings[*uses.first().unwrap_or(&rows[0])].line;
        let own = &lines[own_line - 1];
        let named_argument = re!(r#"\A\s*["']?\w+["']?\s*(?:=>|=(?!=)|:(?!:))\s*["']"#);
        let condition = re!(r"\A\s*(?:\}\s*)?(?:else\s+)?(?:if|elif|elsif|unless|while|for|foreach|switch)\b");
        if uses.is_empty()
            && !note.is_empty()
            && ((own_line > span.0 + 1 && named_argument.is_match(own).unwrap_or(false))
                || (condition.is_match(&lines[span.0]).unwrap_or(false) && (own.contains("==") || own.contains("!="))))
        {
            continue;
        }
        if !uses.is_empty() && !note.is_empty() && continues(own) && own.matches('(').count() == own.matches(')').count() && own_line >= 2 && lines[own_line - 2].contains('(') {
            continue; // a later link of a chain: a call of its own
        }
        // What the whole call says is read from its text without the note, as in Python.
        let plain = Finding { description: item.description[..item.description.len() - note.len()].to_string(), ..item.clone() };
        let now = crate::post::says(&plain);
        let n = *uses.first().unwrap_or(&rows[0]);
        let less = rows.iter().any(|&r| crate::post::says(&findings[r]).iter().any(|(k, v)| now.get(k) != Some(v)));
        if less {
            if uses.is_empty() {
                out[n] = findings[n].clone();
                out[n].evidence_kind = item.evidence_kind.clone();
                if out[n].extra.contains_key("evidence_kind") {
                    out[n].extra.insert("evidence_kind".into(), json!(item.evidence_kind));
                }
            }
        } else if uses.is_empty() || now.len() > crate::post::says(&findings[n]).len() {
            item.line = findings[n].line;
            if item.extra.contains_key("line") {
                item.extra.insert("line".into(), Value::Null);
            }
            out[n] = item;
        }
    }
    if added.is_empty() {
        return out;
    }
    out.extend(added);
    out.sort_by_key(|f| f.line);
    out
}
