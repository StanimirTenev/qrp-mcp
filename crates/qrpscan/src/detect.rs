//! `detectors.scan_source_file`, phase 1: the rule table (353 patterns exported from
//! qrp-mcp 0.57.0) with the per-line machinery that decides whether a match is a row --
//! blobs, comments, docstrings, cipher-list exclusions, one row per family per line -- and
//! the evidence kind. What is not ported yet is listed in OTCHET-M1R.md.
//!
//! Offsets are byte offsets into the line; Python's are characters. Every span used here is
//! computed in the same unit as the matches it is compared with.

use crate::components;
use crate::pyre;
use crate::rules::tables;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// A row key marking where `detectors._attach_owners` ran (after `_link_signing_keys`, before the
/// row-521 `in_test_code` fill and every later pass): Python dicts keep insertion order, so
/// the owners stand there in qrp-mcp's rows. Replaced (or dropped) by `tail::attach_owners`.
pub const OWNER_MARK: &str = "\u{0}owners";
/// On a reader's row that had no `in_test_code`: qrp-mcp fills it after the owners (row 521).
pub const LATE_TEST: &str = "\u{0}late_in_test_code";

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub algorithm: String,
    pub description: String,
    pub excerpt: String,
    pub evidence_kind: String,
    pub in_test_code: bool,
    pub extra: Map<String, Value>,
}

impl Finding {
    /// A kind given late: a row in its own key order (an IaC row has none) gets the key as well.
    pub fn set_kind(&mut self, kind: &str) {
        self.evidence_kind = kind.into();
        if self.extra.contains_key("path") {
            self.extra.insert("evidence_kind".into(), json!(kind));
        }
    }

    pub fn to_json(&self) -> Value {
        // A row whose extra holds its own `path` (a reader's dict, or one built in qrp-mcp's
        // order) comes out in that order, with the fixed fields' current values; any other has
        // the fixed fields first. `in_test_code` stands where the row has it, or after
        // `evidence_kind`, or (LATE_TEST) where the row-521 fill put it.
        let mut m = Map::new();
        if !self.extra.contains_key("path") {
            m.insert("path".into(), json!(self.path));
            m.insert("line".into(), json!(self.line));
            m.insert("algorithm".into(), json!(self.algorithm));
            m.insert("description".into(), json!(self.description));
            m.insert("excerpt".into(), json!(self.excerpt));
            m.insert("evidence_kind".into(), json!(self.evidence_kind));
            if !self.extra.contains_key("in_test_code") && !self.extra.contains_key(LATE_TEST) {
                m.insert("in_test_code".into(), json!(self.in_test_code));
            }
        }
        for (k, v) in &self.extra {
            let v = match k.as_str() {
                LATE_TEST => continue,
                "path" => json!(self.path),
                "line" => json!(self.line),
                "algorithm" => json!(self.algorithm),
                "description" => json!(self.description),
                "excerpt" => json!(self.excerpt),
                "evidence_kind" => json!(self.evidence_kind),
                "in_test_code" => json!(self.in_test_code),
                _ => v.clone(),
            };
            m.insert(k.clone(), v);
        }
        if !m.contains_key("in_test_code") {
            m.insert("in_test_code".into(), json!(self.in_test_code));
        }
        Value::Object(m)
    }
}

pub struct FileCtx<'a> {
    pub rel_path: &'a str,
    pub ext: &'a str,
    pub in_test_code: bool,
    pub lines: &'a [String],
    pub raw: &'a [u8],
}

pub struct Rule {
    pub algorithm: String,
    pub description: String,
    pub pattern: String,
    pub flags: String,
    /// Compiled on first use: a tree that never names a rule's literals never builds it.
    compiled: OnceLock<(Regex, Option<regex::Regex>)>,
    pub literals: Vec<String>,
}

impl Rule {
    /// The pattern and its relaxed pre-check (pyre::relaxed), compiled once.
    pub fn compiled(&self) -> (&Regex, Option<&regex::Regex>) {
        let (re, pre) = self.compiled.get_or_init(|| {
            (pyre::compile(&self.pattern, &self.flags).unwrap(), pyre::relaxed(&self.pattern, &self.flags))
        });
        (re, pre.as_ref())
    }
}

struct Engine {
    rules: Vec<Rule>,
    /// Every rule's literals in one automaton, and the rules each literal belongs to.
    literals: aho_corasick::AhoCorasick,
    literal_rules: Vec<Vec<usize>>,
    /// `_NAMES_A_PIECE`: the rules after the last one whose description gives the MAC or KDF
    /// note (rows 136-143 and the list's tail) -- index > this.
    piece_after: usize,
    blob: regex::Regex,
    c_directive: regex::Regex,
    comment_line: Regex,
    import_line: regex::Regex,
    call_shape: regex::Regex,
    legacy_list: regex::Regex,
    go_signature: regex::Regex,
    go_body_code: regex::Regex,
    batch_label_comment: regex::Regex,
}

const SLASH: &[&str] = &[".fsx", ".cpp", ".java", ".kts", ".dtso", ".ts", ".hpp", ".cxx", ".dtsi", ".c", ".js", ".circom",
    ".swift", ".cjs", ".json5", ".hh", ".fs", ".its", ".sol", ".rs", ".dart", ".go", ".h", ".jsx", ".tsx", ".mjs", ".cs",
    ".php", ".m", ".mm", ".cc", ".proto", ".scala", ".dts", ".sc", ".kt", ".groovy"];
const HASH: &[&str] = &[".cnf", ".psm1", ".ps1", ".t", ".properties", ".sh", ".toml", ".yml", ".vy", ".tfvars", ".tf",
    ".cmake", ".gitignore", ".cfg", ".mk", ".ini", ".bash", ".zsh", ".conf", ".rb", ".rake", ".r", ".pm", ".py", ".yaml", ".env", ".pl"];
const DASH: &[&str] = &[".sql", ".ads", ".hs", ".adb", ".lua"];
const DOCSTRING_EXT: &[&str] = &[".vy", ".pyi", ".py"];
const RUST_ONLY: &[&str] = &["RSA named by a Rust name, module or feature (rsa_to_pkcs8, mod rsa)",
    "DSA named by a Rust name, module or feature (decode_dsa, mod dsa)"];
const CONFIG_ONLY: &[&str] = &["RSA named by an SSH key file name (ssh_host_rsa_key, id_rsa)",
    "DSA named by an SSH key file name (ssh_host_dsa_key, id_dsa)"];
const KYBER_BY_NAME_ONLY: &str = "Kyber named without an identifier (round-3 Kyber, or an old name for ML-KEM)";
const EXPERIMENTAL_SSH_MLDSA: &str = "OpenSSH 10.4 experimental ML-DSA-44-Ed25519 key type (@openssh.com), not the one 10.6 enabled";
const PRE_STANDARD_DILITHIUM: &str = "round-3 CRYSTALS-Dilithium by a Bouncy Castle class or package (crystals.dilithium), not FIPS 204 ML-DSA";
const NODE_EXT: &[&str] = &[".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"];
const PRE_STANDARD_SPHINCS: &str = "round-3 SPHINCS+ by a liboqs or Bouncy Castle name, not FIPS 205 SLH-DSA";

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| {
        let rules: Vec<Rule> = tables()["patterns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| Rule {
                algorithm: p["algorithm"].as_str().unwrap().into(),
                description: p["description"].as_str().unwrap().into(),
                pattern: p["pattern"].as_str().unwrap().into(),
                flags: p["flags"].as_str().unwrap().into(),
                compiled: OnceLock::new(),
                literals: p["literals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect(),
            })
            .collect();
        let r = |s: &str| regex::Regex::new(s).unwrap();
        let mut words: Vec<String> = vec![];
        let mut literal_rules: Vec<Vec<usize>> = vec![];
        for (i, rule) in rules.iter().enumerate() {
            for lit in &rule.literals {
                match words.iter().position(|w| w == lit) {
                    Some(k) => literal_rules[k].push(i),
                    None => {
                        words.push(lit.clone());
                        literal_rules.push(vec![i]);
                    }
                }
            }
        }
        let literals = aho_corasick::AhoCorasick::new(&words).unwrap();
        // Every rule compiled now, spread over the cores: before any file is read, so no reader
        // waits on another's compile.
        let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
        let chunk = rules.len().div_ceil(jobs).max(1);
        std::thread::scope(|scope| {
            for part in rules.chunks(chunk) {
                scope.spawn(move || {
                    for rule in part {
                        rule.compiled();
                    }
                });
            }
        });
        let piece_after = rules.iter().rposition(|r| r.description.contains(components::MAC_OR_KDF_NOTE)).unwrap_or(usize::MAX);
        Engine {
            literals,
            literal_rules,
            piece_after,
            rules,
            blob: r(r"(?:[0-9a-fA-F]{32,}|[A-Za-z0-9+/]{40,}={0,2})"),
            c_directive: r(r"^\s*#\s*(?:define|include|if|ifdef|ifndef|elif|else|endif|pragma|undef|error|line)\b"),
            comment_line: pyre::compile(r"^\s*(?:#|//|--(?!\s*\w+\s*=)|;|/\*|\*(?!/)|<!--|\.\.\s|%|\bREM\b)", "i").unwrap(),
            import_line: r(r#"^\s*(?:import\b|from\s+\S+\s+import\b|#\s*include\b|use\s+\S+;|require\s*\(|using\s+\S+;|package\s+\S+;|\s*"[\w./-]+"\s*$)"#),
            call_shape: r(r"\w\s*\("),
            legacy_list: r(r"^\s*[\w.]*(?i:legacy)\w*\s*[:=]\s*[\[({]"),
            go_signature: r(r"^\s*func\s*(?:\([^)]*\)\s*)?\w+\s*(?:\[[^\]]*\]\s*)?\("),
            go_body_code: r(r"\{\s*\S"),
            batch_label_comment: r(r"^\s*:"),
        }
    })
}

/// Whether a pattern of this algorithm matches the text (`declared.py`: `_patterns`).
pub(crate) fn names_algorithm(algorithm: &str, text: &str) -> bool {
    engine().rules.iter().any(|r| r.algorithm == algorithm && r.compiled().0.is_match(text).unwrap_or(false))
}

pub(crate) type Spans = Vec<(usize, usize)>;

pub(crate) fn in_spans(pos: usize, spans: &Spans) -> bool {
    spans.iter().any(|&(s, e)| s <= pos && pos < e)
}

/// `_vb_comment_spans`
fn vb_comment_spans(line: &str) -> Spans {
    let mut in_string = false;
    for (i, c) in line.char_indices() {
        if c == '"' {
            in_string = !in_string;
        } else if c == '\'' && !in_string {
            return vec![(i, line.len())];
        }
    }
    vec![]
}

/// `_comment_spans`
pub(crate) fn comment_spans(line: &str, ext: &str, inside_block: bool) -> (Spans, bool) {
    let e = engine();
    if ext == ".vb" {
        return (vb_comment_spans(line), false);
    }
    if ext == ".cmd" || ext == ".bat" {
        return (if e.batch_label_comment.is_match(line) { vec![(0, line.len())] } else { vec![] }, false);
    }
    let slash = SLASH.contains(&ext);
    let hash = HASH.contains(&ext);
    let dash = DASH.contains(&ext);
    let b = line.as_bytes();
    let n = b.len();
    let mut spans = vec![];
    let mut i = 0;
    let mut quote = 0u8;
    if inside_block {
        match line.find("*/") {
            None => return (vec![(0, n)], true),
            Some(end) => {
                spans.push((0, end + 2));
                i = end + 2;
            }
        }
    }
    if !((slash && line.contains('/')) || (hash && line.contains('#')) || (dash && line.contains('-'))) {
        return (spans, false);
    }
    while i < n {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' {
            quote = c;
            i += 1;
            continue;
        }
        if slash && b[i..].starts_with(b"//") {
            spans.push((i, n));
            return (spans, false);
        }
        if slash && b[i..].starts_with(b"/*") {
            match line[i + 2..].find("*/") {
                None => {
                    spans.push((i, n));
                    return (spans, true);
                }
                Some(rel) => {
                    let end = i + 2 + rel;
                    spans.push((i, end + 2));
                    i = end + 2;
                    continue;
                }
            }
        }
        if hash && c == b'#' {
            spans.push((i, n));
            return (spans, false);
        }
        if dash && b[i..].starts_with(b"--") {
            spans.push((i, n));
            return (spans, false);
        }
        i += 1;
    }
    (spans, false)
}

/// `_lines_in_prose` (qrp-mcp 0.61.0): the 1-based numbers of the lines that begin inside a
/// docstring or a block comment. The per-line setting rules refuse them, as a comment line.
pub(crate) fn lines_in_prose(lines: &[String], ext: &str) -> HashSet<usize> {
    let (doc, slash) = (DOCSTRING_EXT.contains(&ext), SLASH.contains(&ext));
    let mut out = HashSet::new();
    if !(doc || slash) {
        return out;
    }
    let (mut inside_block, mut inside_doc) = (false, String::new());
    let told = if slash { crate::literals::quiet(lines, ext) } else { lines.into() };
    for (i, line) in lines.iter().enumerate() {
        let mut spans: Spans = vec![];
        if slash && (inside_block || told[i].contains("/*")) {
            let (found, still) = comment_spans(&told[i], ext, inside_block);
            spans.extend(found);
            inside_block = still;
        }
        if doc && (!inside_doc.is_empty() || line.contains("\"\"\"") || line.contains("'''")) {
            let (found, still) = docstring_spans(line, &inside_doc);
            spans.extend(found);
            inside_doc = still;
        }
        if !spans.is_empty() && !py_strip(line).is_empty() && in_spans(line.len() - crate::text::py_lstrip(line).len(), &spans) {
            out.insert(i + 1);
        }
    }
    out
}

const POINTER_EXT: &[&str] = &[".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm", ".cs", ".go", ".rs"];
const NESTED_COMMENT_EXT: &[&str] = &[".rs", ".swift", ".kt", ".kts", ".scala", ".sc", ".dart"];

fn through_a_pointer(line: &str) -> bool {
    static RX: OnceLock<regex::Regex> = OnceLock::new();
    RX.get_or_init(|| regex::Regex::new(r#"^\s*\*+(?:[A-Za-z_]|\(\s*[*A-Za-z_(])(?:[^=;"'!<>]|[!<>]+[^=!<>;"'])*(?:<<|>>)?=(?:[^=]|$)"#).unwrap()).is_match(line)
}

fn without_stars(line: &str) -> String {
    let at = line.len() - crate::text::py_lstrip(line).len();
    let end = line.len() - line[at..].trim_start_matches('*').len();
    format!("{}{}{}", &line[..at], " ".repeat(end - at), &line[end..])
}

/// `_opened` (rows 1136, 1137): the lines as the rules that look at a line's first characters may read them: a block
/// comment that closes before code on its line is blanked, and so is the star of an assignment through a pointer.
pub(crate) fn opened<'a>(lines: &'a [String], ext: &str) -> std::borrow::Cow<'a, [String]> {
    static QUOTED: OnceLock<regex::Regex> = OnceLock::new();
    // The default branch of a shell `case`, `*) command ;;`, and that of any absolute path, `/*)`.
    static SHELL_CASE: OnceLock<regex::Regex> = OnceLock::new();
    let mut out = std::borrow::Cow::Borrowed(lines);
    if [".sh", ".bash", ".zsh"].contains(&ext) {
        for (i, line) in lines.iter().enumerate().filter(|(_, l)| l.contains("*)")) {
            if let Some(m) = SHELL_CASE.get_or_init(|| regex::Regex::new(r"^\s*(/?\*+)\)").unwrap()).captures(line) {
                let end = m.get(1).unwrap().end();
                out.to_mut()[i] = " ".repeat(end) + &line[end..];
            }
        }
        return out;
    }
    let told = crate::literals::quiet(lines, ext);
    if let std::borrow::Cow::Owned(told) = &told {
        // a literal of several lines that closes here and began with a marker: `#"""; f()`
        for (i, (line, of)) in lines.iter().zip(told).enumerate().filter(|(_, (a, b))| a != b) {
            let (was, code) = (crate::text::py_lstrip(line), crate::text::py_lstrip(of));
            let same = was.chars().next() == of.chars().nth(line[..line.len() - was.len()].chars().count());
            if !code.is_empty() && !same && ["#", ";", "//", "--", "/*", "*"].iter().any(|m| was.starts_with(m)) && !was.starts_with("-----END ") {
                out.to_mut()[i] = " ".repeat(of[..of.len() - code.len()].chars().count() - 1) + "0" + code;
            }
        }
    }
    if !SLASH.contains(&ext) {
        return out;
    }
    let (pointers, nests) = (POINTER_EXT.contains(&ext), NESTED_COMMENT_EXT.contains(&ext));
    let (mut inside, mut deep, mut opens) = (false, 0usize, (0usize, 0usize));
    for (i, line) in lines.iter().enumerate() {
        let told = told[i].as_str();
        if !inside && !told.contains("/*") {
            if nests && deep > 0 && told.contains("*/") {
                deep = deep.saturating_sub(told.matches("*/").count());
            } else if deep == 0 && pointers && line.contains('=') && crate::text::py_lstrip(line).starts_with('*') && through_a_pointer(line) {
                out.to_mut()[i] = without_stars(line);
            }
            continue;
        }
        if inside && !told.contains("*/") && !(nests && told.contains("/*")) {
            continue;
        }
        let was = inside;
        let (spans, now) = comment_spans(told, ext, inside);
        inside = now;
        let code = code_only(told, &spans);
        if nests {
            deep += spans.iter().filter(|s| !told[s.0..].starts_with("//")).map(|&(s, e)| told[s..e].matches("/*").count()).sum::<usize>();
            deep -= spans.iter().skip(was as usize).filter(|s| told[s.0..].starts_with("/*")).count();
        }
        let mut at = 0;
        for &(start, end) in &spans {
            if !py_strip(&line[at..start]).is_empty() {
                break;
            }
            at = end;
        }
        let quoted = QUOTED.get_or_init(|| regex::Regex::new(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"#).unwrap());
        if deep == 0 && !py_strip(&code).is_empty() && (at > 0 || pointers) && !quoted.replace_all(&code, "").contains("*/") {
            let mut new = " ".repeat(at) + &line[at..];
            if pointers && through_a_pointer(&new) {
                new = without_stars(&new);
            }
            if new != *line {
                let own = out.to_mut();
                if was && at > 0 {
                    let (first, pos) = opens;
                    own[first] = format!("{}{}", &own[first][..pos], " ".repeat(own[first].len() - pos));
                    for l in &mut own[first + 1..i] {
                        l.clear();
                    }
                }
                own[i] = new;
            }
        }
        if nests && deep > 0 {
            deep = deep.saturating_sub(code.matches("*/").count());
        }
        if inside && !(was && spans.len() == 1 && spans[0] == (0, line.len())) {
            opens = (i, spans[spans.len() - 1].0);
        }
    }
    out
}

/// `_excerpt_is_comment`: whether a row's line opens with a comment marker and is one. Of a line whose comment
/// opened above it, `*/ code` and ` * why */ code`, the part behind is code.
pub(crate) fn excerpt_is_comment(path: &str, excerpt: &str) -> bool {
    let closes = excerpt.starts_with('*') && excerpt.find("*/").is_some_and(|end| !excerpt[..end].contains("/*"));
    let one = [if closes { format!("/*{excerpt}") } else { excerpt.to_string() }];
    crate::assets::starts_comment(&opened(&one, &crate::preproc::suffix_lower(path))[0])
}

/// `_with_opened`: what `read` finds on the line as written, and then what it finds only on the line as opened.
fn with_opened<T: PartialEq>(read: impl Fn(&str) -> Vec<T>, line: &str, opened: &str) -> Vec<T> {
    let mut found = read(line);
    if line != opened {
        for x in read(opened) {
            if !found.contains(&x) {
                found.push(x);
            }
        }
    }
    found
}

/// `_own_excerpts`: the line as the file has it, for a row read from the opened lines; None where it stands.
fn own_excerpt(line: usize, excerpt: &str, opened: &[String], lines: &[String]) -> Option<String> {
    let of = |l: &[String]| take_chars(py_strip(&l[line - 1]), 200);
    (0 < line && line <= lines.len() && lines[line - 1] != opened[line - 1] && excerpt == of(opened)).then(|| of(lines))
}

/// `_own_excerpts` for rows that are maps.
pub(crate) fn own_excerpts(rows: &mut [Map<String, Value>], opened: &[String], lines: &[String]) {
    for r in rows {
        let line = r.get("line").and_then(Value::as_u64).unwrap_or(0) as usize;
        if let Some(own) = r.get("excerpt").and_then(Value::as_str).and_then(|e| own_excerpt(line, e, opened, lines)) {
            r.insert("excerpt".into(), json!(own));
        }
    }
}

/// `_docstring_spans`; `inside` is "", a delimiter, or "v" + a delimiter (a value's string).
pub(crate) fn docstring_spans(line: &str, inside: &str) -> (Spans, String) {
    if inside.is_empty() && !line.contains("\"\"\"") && !line.contains("'''") {
        return (vec![], String::new());
    }
    let n = line.len();
    let mut spans = vec![];
    let mut i = 0;
    if let Some(delim) = inside.strip_prefix('v') {
        match line.find(delim) {
            None => return (vec![], inside.to_string()),
            Some(end) => i = end + 3,
        }
    } else if !inside.is_empty() {
        match line.find(inside) {
            None => return (vec![(0, n)], inside.to_string()),
            Some(end) => {
                spans.push((0, end + 3));
                i = end + 3;
            }
        }
    }
    while i < n {
        let opener = ["\"\"\"", "'''"].into_iter().find(|q| line[i..].starts_with(q));
        let Some(opener) = opener else {
            i += line[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            continue;
        };
        let before_blank = py_strip(&line[..i]).is_empty();
        let end = line[i + 3..].find(opener).map(|r| i + 3 + r);
        if !before_blank {
            match end {
                None => return (spans, format!("v{opener}")),
                Some(end) => {
                    i = end + 3;
                    continue;
                }
            }
        }
        match end {
            None => {
                spans.push((i, n));
                return (spans, opener.to_string());
            }
            Some(end) => {
                spans.push((i, end + 3));
                i = end + 3;
            }
        }
    }
    (spans, String::new())
}

/// `_code_only`: comments blanked (byte for byte, so offsets keep their meaning).
pub(crate) fn code_only(line: &str, spans: &Spans) -> String {
    if spans.is_empty() {
        return line.to_string();
    }
    let mut b = line.as_bytes().to_vec();
    for &(s, e) in spans {
        for x in b.iter_mut().take(e.min(line.len())).skip(s) {
            *x = b' ';
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn masked(line: &str, blobs: &Spans) -> String {
    if blobs.is_empty() {
        return line.to_string();
    }
    let mut b = line.as_bytes().to_vec();
    for &(s, e) in blobs {
        for x in b.iter_mut().take(e.saturating_sub(1)).skip(s + 1) {
            *x = b' ';
        }
    }
    String::from_utf8(b).unwrap_or_else(|_| line.to_string())
}

/// `_is_excluded`: the match is a `!` exclusion in a cipher list.
fn is_excluded(line: &str, start: usize) -> bool {
    let mut it = line[..start].chars().rev().skip_while(|c| c.is_numeric());
    it.next() == Some('!')
}

/// `_struck_out` (row 961, qrp-mcp 0.59.1): the cipher-string entry at `start` is struck out --
/// `!MD5`, or `-3DES` opening an entry (`ALL:-RSA`). A shell default, `${T:-ed25519}`, is the
/// value, not a removal.
fn struck_out(line: &str, start: usize) -> bool {
    static SHELL_DEFAULT: OnceLock<regex::Regex> = OnceLock::new();
    let mut before = line[..start].char_indices().rev().skip_while(|(_, c)| c.is_ascii_digit());
    let Some((i, c)) = before.next() else { return false };
    if c == '!' {
        return true;
    }
    let prev = line[..i].chars().next_back();
    c == '-'
        && prev.is_none_or(|p| ":,; \t\"'".contains(p))
        && !SHELL_DEFAULT.get_or_init(|| regex::Regex::new(r"\$\{\w*:$").unwrap()).is_match(&line[..i])
}

/// `_evidence_kind`
pub(crate) fn evidence_kind(line: &str, was_inside: bool, code: &str) -> &'static str {
    let e = engine();
    let stripped = py_strip(code);
    if e.c_directive.is_match(line) {
        return "declaration";
    }
    if was_inside || e.comment_line.is_match(line).unwrap_or(false) {
        return "comment";
    }
    if stripped.is_empty() {
        return "comment";
    }
    if e.import_line.is_match(line) {
        return "import";
    }
    // Row 782 (qrp-mcp 0.60.0): a JavaScript/TypeScript function's definition or declaration is
    // not a call.
    static JS_FUNCTION_DEFINITION: OnceLock<regex::Regex> = OnceLock::new();
    if JS_FUNCTION_DEFINITION
        .get_or_init(|| regex::Regex::new(r"^(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:async\s+)?function\s*\*?\s*[\w$]+\s*[<(]").unwrap())
        .is_match(stripped)
    {
        return "declaration";
    }
    if e.call_shape.is_match(stripped) {
        return "call";
    }
    if stripped.contains('=') || stripped.contains(':') {
        return "declaration";
    }
    "reference"
}

/// The base64 run test of the Pairing rule (`_in_base64_run`).
fn in_base64_run(text: &str, s: usize, e: usize) -> bool {
    let ok = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_');
    let b = text.as_bytes();
    let (mut a, mut z) = (s, e);
    while a > 0 && ok(b[a - 1]) {
        a -= 1;
    }
    while z < b.len() && ok(b[z]) {
        z += 1;
    }
    let run = &b[a..z];
    run.len() >= 20 && run.iter().any(u8::is_ascii_digit) && run.iter().any(u8::is_ascii_uppercase)
        && run.iter().any(u8::is_ascii_lowercase)
}

/// `_STRING_LITERAL`, matched at a position (the Go raw-string walk skips over one).
fn string_literal_at(line: &str, i: usize) -> Option<usize> {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    let r = R.get_or_init(|| regex::Regex::new(r#"^(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')"#).unwrap());
    r.find(&line[i..]).map(|m| i + m.end())
}

/// `_STRING_LITERAL.sub(blank)`: every string literal blanked, byte for byte.
fn blank_strings(code: &str) -> String {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    let r = R.get_or_init(|| regex::Regex::new(r#""(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'"#).unwrap());
    let mut b = code.as_bytes().to_vec();
    for m in r.find_iter(code) {
        for x in &mut b[m.start()..m.end()] {
            *x = b' ';
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

/// `_STRING_LITERAL.finditer`: the spans of the string literals on the line.
pub(crate) fn string_literal_spans(code: &str) -> Spans {
    string_literal_re().find_iter(code).map(|m| (m.start(), m.end())).collect()
}

/// The compiled rules of the exported table whose (algorithm, description) the test accepts, in
/// table order (`[p for fam, desc, p in ALGORITHM_PATTERNS if ...]`).
pub(crate) fn rule_regex(want: impl Fn(&str, &str) -> bool) -> Vec<&'static Regex> {
    engine().rules.iter().filter(|r| want(&r.algorithm, &r.description)).map(|r| r.compiled().0).collect()
}

fn string_literal_re() -> &'static regex::Regex {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r#""(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'"#).unwrap())
}

pub(crate) const PROSE_WORDS: &[&str] = &["on", "were", "is", "it", "not", "to", "for", "the", "a", "use", "with", "supports",
    "this", "vs", "uses", "from", "are", "using", "an", "by", "was", "that", "in", "or", "be", "support", "of", "and"];

/// `_prose_spans`: string literals whose text is a sentence.
pub(crate) fn prose_spans(code: &str) -> Spans {
    let mut spans = vec![];
    for m in string_literal_re().find_iter(code) {
        let s = m.as_str();
        let inner = &s[1..s.len() - 1];
        let words: Vec<&str> = inner.split(|c: char| crate::text::is_py_space(c)).filter(|w| !w.is_empty()).collect();
        let lower: Vec<&str> = words
            .iter()
            .copied()
            .filter(|w| w.chars().all(char::is_alphabetic) && w.chars().any(char::is_lowercase) && !w.chars().any(char::is_uppercase))
            .collect();
        if words.len() >= 3 && lower.len() >= 2 && lower.iter().any(|w| PROSE_WORDS.contains(w)) {
            spans.push((m.start(), m.end()));
        }
    }
    spans
}

/// `_message_spans` (Python files): `error=`, `match=`, `msg=` ... and the literal after it.
pub(crate) fn message_spans(code: &str) -> Spans {
    static R: OnceLock<crate::pyre::Regex> = OnceLock::new();
    let r = R.get_or_init(|| {
        pyre::compile(r#"(?<![\w.])(?:error|match|msg|message|expected_error|expected_message)\s*=\s*[rRbBuU]{0,2}(?=[\"'])"#, "").unwrap()
    });
    let mut spans = vec![];
    for m in r.find_iter(code).filter_map(Result::ok) {
        if let Some(end) = string_literal_at(code, m.end()) {
            spans.push((m.start(), end));
        }
    }
    spans
}

/// `_logged_spans`: the literals that are a log or print call's own arguments. Row 962 (qrp-mcp
/// 0.59.1): also C's and the embedded SDKs' loggers (wpa_printf, ESP_LOGE, LOG_ERR, pr_err,
/// WOLFSSL_MSG, DBG1 ...) and an error's message (`raise X(...)`, `throw new X(...)`, errors.New, panic).
pub(crate) fn logged_spans(code: &str) -> Spans {
    static R: OnceLock<crate::pyre::Regex> = OnceLock::new();
    let r = R.get_or_init(|| {
        pyre::compile(
            r"(?<![\w.$])(?:log|logger|logging|LOG|LOGGER|Log|Logger|console|tracing|slog|klog|glog|self\.log(?:ger)?|this\.log(?:ger)?)\s*(?:\.|::|->)\s*\w+\s*!?\s*\(|\$\w*[Ll]og\w*\s*->\s*\w+\s*\(|(?<![\w.])(?:println|eprintln|print|eprint|info|warn|error|debug|trace|panic)!\s*\(|(?<![\w.])fmt\.(?:Print|Println|Printf|Fprint|Fprintln|Fprintf|Errorf)\s*\(|(?<![\w.])System\.(?:out|err)\.print\w*\s*\(|(?<![\w.])print\s*\(|(?<![\w.>$])(?:printf|fprintf|vprintf|vfprintf|dprintf|printk|puts|fputs|perror|syslog|wpa_printf|wpa_msg\w*|wpa_dbg|ESP_(?:EARLY_|DRAM_)?LOG[EWIDV]|LOG_(?:ERR|WRN|INF|DBG)|pr_(?:emerg|alert|crit|err|warn|warning|notice|info|debug|devel|cont)|dev_(?:emerg|alert|crit|err|warn|notice|info|dbg)|WOLFSSL_MSG|WOLFSSL_ERROR_MSG|DBG[0-4]|errors\.New|panic)\s*\(|(?<![\w.])(?:raise|throw(?:\s+new)?)\s+[\w.]+\s*\(",
            "",
        )
        .unwrap()
    });
    let Ok(Some(call)) = r.find(code) else { return vec![] };
    static T: OnceLock<regex::Regex> = OnceLock::new();
    let template = T.get_or_init(|| regex::Regex::new(r"`[^`]*`").unwrap());
    let tail = &code[call.end()..];
    let mut literals: Spans = string_literal_re()
        .find_iter(tail)
        .chain(template.find_iter(tail))
        .map(|m| (call.end() + m.start(), call.end() + m.end()))
        .collect();
    literals.sort();
    let mut out = vec![];
    let (mut depth, mut at) = (0i64, call.end());
    for (start, end) in literals {
        if start < at {
            continue;
        }
        let between = &code[at..start];
        depth += between.matches('(').count() as i64 - between.matches(')').count() as i64;
        if depth < 0 {
            break;
        }
        if depth == 0 {
            out.push((start, end));
        }
        at = end;
    }
    out
}

/// `_go_raw_spans`: the parts of a Go line inside a raw string, and whether one stays open.
fn go_raw_spans(line: &str, inside: bool, in_block: bool) -> (Spans, bool) {
    let b = line.as_bytes();
    let n = b.len();
    let mut spans = vec![];
    let mut i = 0;
    if inside {
        match line.find('`') {
            None => return (vec![(0, n)], true),
            Some(j) => {
                spans.push((0, j + 1));
                i = j + 1;
            }
        }
    } else if in_block {
        match line.find("*/") {
            None => return (vec![], false),
            Some(j) => i = j + 2,
        }
    }
    while i < n {
        let c = b[i];
        if c == b'`' {
            match line[i + 1..].find('`') {
                None => {
                    spans.push((i, n));
                    return (spans, true);
                }
                Some(r) => {
                    let j = i + 1 + r;
                    spans.push((i, j + 1));
                    i = j + 1;
                }
            }
        } else if c == b'"' || c == b'\'' {
            i = string_literal_at(line, i).unwrap_or(i + 1);
        } else if b[i..].starts_with(b"//") {
            break;
        } else if b[i..].starts_with(b"/*") {
            match line[i + 2..].find("*/") {
                None => break,
                Some(r) => i = i + 2 + r + 2,
            }
        } else {
            i += 1;
        }
    }
    (spans, false)
}

const CURVE_SIDE: &[&str] = &["ECDHE", "EC", "X25519", "CURVE25519", "X448", "ECDH"];

/// A family name as a `&'static str` (the seen-on-line set holds static names).
fn intern(name: &str) -> &'static str {
    static P: OnceLock<std::sync::Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut set = P.get_or_init(|| std::sync::Mutex::new(HashSet::new())).lock().unwrap();
    if let Some(s) = set.get(name) {
        return s;
    }
    let s: &'static str = Box::leak(name.to_string().into_boxed_str());
    set.insert(s);
    s
}

/// `_names_the_curve`
fn names_the_curve(bare: &str) -> bool {
    components::members(bare)
        .iter()
        .any(|name| components::components(name).iter().any(|p| CURVE_SIDE.contains(&p.as_str())))
}

fn row(ctx: &FileCtx, line_no: usize, line: &str, alg: &str, desc: String, kind: &str) -> Finding {
    Finding {
        path: ctx.rel_path.to_string(),
        line: line_no,
        algorithm: alg.to_string(),
        description: desc,
        excerpt: take_chars(py_strip(line), 200),
        evidence_kind: kind.to_string(),
        in_test_code: ctx.in_test_code,
        extra: Map::new(),
    }
}

/// One file's rows (scan_source_file, phase 1: the rule table, library-name components and
/// identifiers; see the module comment for what is not ported).
/// `ike.fortios_addke`: the families a FortiOS `set addkeN <ids>` line names (7.6.6 CLI
/// reference), with their positions.
pub fn fortios_addke(line: &str) -> Vec<(&'static str, usize)> {
    static SET: OnceLock<regex::Regex> = OnceLock::new();
    static NUM: OnceLock<regex::Regex> = OnceLock::new();
    let set = SET.get_or_init(|| regex::Regex::new(r"(?i)^\s*set\s+addke[1-7]\s+(.+)$").unwrap());
    let num = NUM.get_or_init(|| regex::Regex::new(r"\d+").unwrap());
    let Some(m) = set.captures(line) else { return vec![] };
    let ids = m.get(1).unwrap();
    num.find_iter(ids.as_str())
        .filter_map(|d| {
            let family = match d.as_str() {
                "35" | "36" | "37" => "ML-KEM",
                "1080" | "1081" | "1082" => "Kyber",
                "1083" | "1084" | "1085" => "FrodoKEM",
                "1089" | "1090" | "1091" => "BIKE",
                "1092" | "1093" | "1094" => "HQC",
                _ => return None,
            };
            Some((family, ids.start() + d.start()))
        })
        .collect()
}

pub fn scan_source_file(ctx: &FileCtx, cipher_exclusions: bool) -> Vec<Finding> {
    let mut quiet = vec![];
    let findings = scan_lines(ctx, cipher_exclusions, Some(&mut quiet), None);
    if ctx.lines.len() < 2 {
        return crate::srcpasses::kzg_word_one_per_file(findings);
    }
    // Row 1016: the statements of several lines, each on its first one.
    let lines = ctx.lines;
    let findings = crate::statements::read(findings, ctx.lines, ctx.ext, |whole| {
        let ctx = FileCtx { rel_path: ctx.rel_path, ext: ctx.ext, in_test_code: ctx.in_test_code, lines: whole, raw: ctx.raw };
        crate::srcpasses::kzg_word_one_per_file(scan_lines(&ctx, cipher_exclusions, None, Some((lines, &quiet))))
    });
    crate::srcpasses::kzg_word_one_per_file(findings) // row 597: last
}

/// A line no rule matched: the block comment, docstring and raw string open before it, those open
/// after it, its code, its kind and whether it is a Go signature.
type Open = (bool, String, bool);
struct Quiet {
    before: Open,
    after: Open,
    code: String,
    kind: &'static str,
    signature: bool,
}

/// `quiet` gets, for each line, how it was read if no rule matched it; `known` gives that of an
/// earlier scan with the lines it read. A line of the same text with the same things open before it
/// reads the same, so it is not read again.
fn scan_lines(ctx: &FileCtx, cipher_exclusions: bool, mut quiet: Option<&mut Vec<Option<Quiet>>>, known: Option<(&[String], &[Option<Quiet>])>) -> Vec<Finding> {
    let e = engine();
    let ext = ctx.ext;
    let mut findings: Vec<Finding> = vec![];
    let mut by_identifier: Vec<Finding> = vec![];
    let mut inside_block = false;
    let mut inside_doc = String::new();
    let mut inside_raw = false;
    let docstring = DOCSTRING_EXT.contains(&ext);
    let mut defined: Option<std::collections::HashSet<String>> = None;
    // The denial block, rejection tests and their helpers (_is_banned_here's state).
    let mut denial = crate::ban::Denial::new(ctx.lines, docstring);
    // Row 473: the lines a denial block or rejection test governs, for `_ban_rule`.
    let mut denial_lines: HashSet<usize> = HashSet::new();
    // Go function signatures read as a reference (`_drop_signatures_covered_by_a_call`).
    let mut signature_lines: HashSet<usize> = HashSet::new();
    // Row 985 (qrp-mcp 0.60.0): the YAML lines whose value is prose.
    let yaml_prose = if ext == ".yaml" || ext == ".yml" { crate::rows060::yaml_prose(ctx.lines) } else { Default::default() };
    let source_file = crate::claim::claim().source_ext.contains(ext);
    let opened = opened(ctx.lines, ext); // rows 1136, 1137
    let told = crate::literals::quiet(ctx.lines, ext); // the comments are looked for here: what a literal holds opens none
    let was_told = known.map(|(lines, _)| crate::literals::quiet(lines, ext));
    for (index, line) in ctx.lines.iter().enumerate() {
        let line_no = index + 1;
        let before: Open = (inside_block, inside_doc.clone(), inside_raw);
        if let Some((lines, was)) = known {
            if let Some(q) = was[index].as_ref().filter(|q| q.before == before && lines[index] == *line && was_told.as_ref().unwrap()[index] == told[index]) {
                (inside_block, inside_doc, inside_raw) = q.after.clone();
                if q.signature {
                    signature_lines.insert(line_no);
                }
                if denial.step(index, line, &q.code, q.kind) {
                    denial_lines.insert(line_no);
                }
                continue;
            }
        }
        let was_inside = inside_block || (!inside_doc.is_empty() && !inside_doc.starts_with('v'));
        let mut raw: Spans = vec![];
        if ext == ".go" && (inside_raw || line.contains('`')) {
            let (r, now) = go_raw_spans(line, inside_raw, inside_block);
            raw = r;
            inside_raw = now;
        }
        let (mut spans, now_inside) = comment_spans(&told[index], ext, inside_block);
        inside_block = now_inside;
        if docstring {
            let (doc, d) = docstring_spans(line, &inside_doc);
            inside_doc = d;
            spans.extend(doc);
        }
        let code = code_only(line, &spans);
        let mut kind = evidence_kind(&opened[index], was_inside && opened[index] == *line, &code);
        if kind == "declaration" && e.legacy_list.is_match(&code) {
            kind = "identifier";
        }
        if kind == "call" && ext == ".go" && e.go_signature.is_match(&code) && !e.go_body_code.is_match(&code) {
            kind = "reference";
            signature_lines.insert(line_no);
        }
        let in_denial = denial.step(index, line, &code, kind);
        if in_denial {
            denial_lines.insert(line_no);
        }
        let mut matched = false;
        let mut prose: Spans = if code.contains('"') || code.contains('\'') || code.contains('`') {
            let mut p = prose_spans(&code);
            if docstring {
                p.extend(message_spans(&code));
            }
            p.extend(logged_spans(&code));
            p
        } else {
            vec![]
        };
        if let Some(&span) = yaml_prose.get(&index) {
            prose.push(span);
        }
        // Row 978 (qrp-mcp 0.60.0): string literals that are only a key or certificate file's path.
        let key_paths: Spans = if source_file && (code.contains('"') || code.contains('\'')) { crate::rows060::key_file_path_spans(&code) } else { vec![] };
        let blobs: Spans = e.blob.find_iter(line).map(|m| (m.start(), m.end())).collect();
        let searched = masked(line, &blobs);
        // The literals are ASCII, and U+017F and U+212A are the only other characters that are an
        // ASCII letter (s, k) in another case: without them this is so for a non-ASCII line too.
        let ascii = searched.is_ascii();
        let lowered = (ascii || crate::text::lowers_plainly(&searched)).then(|| searched.to_ascii_lowercase());
        let mut seen: HashSet<&'static str> = HashSet::new();
        // S2 (0.63.0): the families only a comment, a sentence in a string or a file's name says, with
        // the index of their row; a word in the code found by a later rule takes the row's place.
        let mut only_said: HashMap<&'static str, usize> = HashMap::new();
        let in_words = |pos: usize| in_spans(pos, &spans) || in_spans(pos, &prose) || in_spans(pos, &key_paths);
        let first_on_line = findings.len();
        let mut experimental: Spans = vec![];
        let mut ec_rule_spans: Spans = vec![];
        // `by_pattern`: a row of a rule that names a piece (family -> row index, match spans).
        let mut by_pattern: HashMap<&'static str, (usize, Spans)> = HashMap::new();
        // The rules worth trying: those one of whose literals the line holds (_candidate_patterns);
        // every rule where that cannot be told.
        let t0 = std::time::Instant::now();
        let candidates: Vec<usize> = match &lowered {
            Some(low) => {
                let mut hit = vec![false; e.rules.len()];
                for m in e.literals.find_overlapping_iter(low.as_str()) {
                    for &i in &e.literal_rules[m.pattern().as_usize()] {
                        hit[i] = true;
                    }
                }
                (0..e.rules.len()).filter(|&i| hit[i]).collect()
            }
            None => (0..e.rules.len()).collect(),
        };
        for (rule_index, rule) in candidates.iter().map(|&i| (i, &e.rules[i])) {
            let alg: &'static str = rule.algorithm.as_str();
            let desc = rule.description.as_str();
            if (seen.contains(alg) && !only_said.contains_key(alg))
                || (RUST_ONLY.contains(&desc) && ext != ".rs")
                || (CONFIG_ONLY.contains(&desc) && !cipher_exclusions)
            {
                continue;
            }
            if desc == KYBER_BY_NAME_ONLY && seen.contains("ML-KEM") {
                continue;
            }
            if alg == "XMSS" && seen.contains("Generalized XMSS") {
                continue;
            }
            let (re, pre) = rule.compiled();
            // The pre-check is quick for ASCII alone; `pyre::Regex` has its own for any text.
            if let Some(pre) = pre.filter(|_| ascii) {
                if !pre.is_match(&searched) {
                    continue;
                }
            }
            let mut matches: Spans = re
                .find_iter(&searched)
                .filter_map(Result::ok)
                .map(|m| (m.start(), m.end()))
                .filter(|&(s, _)| !in_spans(s, &blobs))
                .collect();
            if desc == EXPERIMENTAL_SSH_MLDSA || desc == PRE_STANDARD_DILITHIUM || desc == PRE_STANDARD_SPHINCS {
                experimental.extend(matches.iter().copied());
            } else if alg == "ML-DSA" || alg == "SLH-DSA" {
                matches.retain(|&(s, _)| !experimental.iter().any(|&(a, b)| a <= s && s < b));
            }
            if alg == "Pairing" {
                matches.retain(|&(s, en)| !in_base64_run(&searched, s, en));
            }
            if !matches.is_empty() {
                matches.retain(|&(s, en)| !crate::rows063b::names_an_owner(&searched, s, en)); // row 1048
            }
            if only_said.contains_key(alg) {
                matches.retain(|&(s, _)| !in_words(s));
            }
            if matches.is_empty() {
                continue;
            }
            matched = true;
            if alg == "ECDSA" || alg == "ECDH" {
                ec_rule_spans.extend(matches.iter().copied());
            }
            let in_comment = matches.iter().all(|&(s, _)| in_spans(s, &spans) || in_spans(s, &prose));
            let source_ext = crate::claim::claim().source_ext.contains(ext);
            // Per match, not per line: a ban only where every match is forbidden.
            // Row 961 (qrp-mcp 0.59.1): in a configuration, `!MD5` in a cipher list bans MD5.
            let banned = matches.iter().all(|&(s, _)| (cipher_exclusions && is_excluded(line, s)) || crate::ban::is_banned_here(line, s, in_denial, Some(&code)));
            let in_a_path = !key_paths.is_empty()
                && !in_comment
                && matches.iter().all(|&(s, _)| in_spans(s, &spans) || in_spans(s, &prose) || in_spans(s, &key_paths));
            let evidence = if banned {
                "ban"
            } else if in_comment || in_a_path {
                "comment"
            } else if desc == crate::names::sha1_compound_name() && matches.iter().all(|&(s, e)| crate::names::names_an_assigned_variable(&searched, s, e)) {
                // Row 368: the name the result is stored under, not what the call does.
                "identifier"
            } else if (kind == "declaration" || kind == "reference") && source_ext && crate::names::only_names_the_assigned_variable(&searched, &matches) {
                // Row 421: the family is a piece of the name being assigned.
                "identifier"
            } else {
                kind
            };
            // Row 463: provisionally an identifier; settled per family after the walk.
            let named_here_only = !matches!(evidence, "ban" | "comment" | "identifier")
                && crate::names::is_pqc_name(alg)
                && source_ext
                && crate::names::only_names_defined_here(&searched, &matches, &code, defined.get_or_insert_with(|| crate::names::names_defined_in(ctx.lines)));
            let mut item = row(ctx, line_no, line, alg, desc.to_string(), if named_here_only { "identifier" } else { evidence });
            if named_here_only {
                item.extra.insert("_kind_if_used".into(), serde_json::json!(evidence));
            }
            if in_a_path && !banned {
                item.extra.insert("not_a_use_rule".into(), json!(crate::rows060::FILE_NAME_IN_A_STRING));
            }
            // The size the line names, and the curve a DNSSEC or pairing rule names.
            if matches!(alg, "RSA" | "DSA" | "DH") {
                if let Some(size) = crate::sizes::key_size_on_line(line, alg) {
                    item.extra.insert("key_size".into(), serde_json::json!(size));
                }
            }
            if let Some((curve, size)) = crate::sizes::dnssec_curve(desc) {
                item.extra.insert("curve".into(), serde_json::json!(curve));
                item.extra.insert("key_size".into(), serde_json::json!(size));
            }
            if let Some(curve) = crate::sizes::pairing_curve(desc) {
                item.extra.insert("curve".into(), serde_json::json!(curve));
            }
            // A whole line that is a comment has no code another rule could find its word in.
            let said_only = evidence == "comment" && kind != "comment";
            let at = put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, item);
            if let Some(at) = at {
                if said_only {
                    only_said.insert(alg, at);
                }
                if e.piece_after != usize::MAX && rule_index > e.piece_after {
                    by_pattern.insert(alg, (at, matches.clone()));
                }
            }
        }
        tick(0, t0); let t0 = std::time::Instant::now();
        // A family named as a string to an OpenSSL 3 fetch or keygen call (scan_openssl3_names);
        // built without `in_test_code` in qrp-mcp, as the suites below.
        for (family, pos) in crate::passes060::scan_openssl3_names(line) {
            matched = true;
            if taken(&seen, &only_said, family, in_words(pos)) || in_spans(pos, &blobs) {
                continue;
            }
            let evidence = if crate::ban::is_banned_here(line, pos, in_denial, None) { "ban" } else { kind };
            let mut r = row(ctx, line_no, line, family, format!("{family} named in an OpenSSL 3 fetch or keygen call"), evidence);
            r.extra.insert(LATE_TEST.into(), Value::Bool(true));
            // Row 394: `EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072)`.
            if matches!(family, "RSA" | "DSA" | "DH") {
                if let Some(size) = crate::sizes::key_size_on_line(line, family) {
                    r.extra.insert("key_size".into(), json!(size));
                }
            }
            put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, r);
        }
        // COSE algorithm identifiers on a COSE / WebAuthn line (scan_cose_algorithms).
        for (family, pos, name) in crate::srcpasses::scan_cose_algorithms(line) {
            matched = true;
            if taken(&seen, &only_said, family, in_words(pos)) || in_spans(pos, &blobs) {
                continue;
            }
            put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, row(ctx, line_no, line, family, format!("{family} named by the COSE algorithm identifier {name}"), if in_spans(pos, &spans) { "comment" } else { kind }));
        }
        // JCA getInstance names (scan_jca_names).
        for (family, pos, name) in crate::suites::scan_jca_names(line) {
            matched = true;
            let family = intern(&family);
            if taken(&seen, &only_said, family, in_words(pos)) || in_spans(pos, &blobs) || in_spans(pos, &spans) {
                continue;
            }
            let said = if name.eq_ignore_ascii_case("XDH") {
                " (XDH, which generates X25519 unless initialised for X448)".to_string()
            } else {
                format!(" ({name})")
            };
            let evidence = if crate::ban::is_banned_here(line, pos, in_denial, Some(&code)) { "ban" } else { kind };
            put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, row(ctx, line_no, line, family, format!("{family} named in a JCA getInstance call{said}"), evidence));
        }
        // Names that stand for a configuration of several algorithms: an AWS load-balancer TLS
        // policy (aws_tls), each policy's families from its own table.
        let mut named_by_policy: Vec<(&'static str, usize, String)> = vec![];
        for (policy, pos) in crate::opcua::scan(line) {
            matched = true;
            let (families, _, said) = crate::opcua::describe(&policy);
            named_by_policy.extend(families.into_iter().map(|f| (f, pos, said.clone())));
        }
        for (policy, pos) in crate::aws_tls::scan(line) {
            matched = true;
            named_by_policy.extend(crate::aws_tls::families(&policy).into_iter().map(|f| (f, pos, crate::aws_tls::describe(&policy, false))));
        }
        // FortiOS names additional key exchanges by number; configuration only.
        if cipher_exclusions {
            named_by_policy.extend(fortios_addke(line).into_iter().map(|(f, pos)| (f, pos, format!("{f} named by FortiOS additional key exchange id"))));
        }
        for (family, pos, said) in named_by_policy {
            matched = true;
            if seen.contains(family) || in_spans(pos, &blobs) {
                continue;
            }
            seen.insert(family);
            findings.push(row(ctx, line_no, line, family, said, if in_spans(pos, &spans) { "comment" } else { kind }));
        }
        // A classical group offered in a TLS group setting is a use of its family, as
        // evidence.tls_groups says; not a second family where the line named the curve.
        for group in crate::assets::scan_tls_groups(&opened[index]) {
            matched = true;
            let family = intern(group["family"].as_str().unwrap_or(""));
            if seen.contains(family) || (family == "ECDH" && seen.contains("EC")) {
                continue;
            }
            seen.insert(family);
            findings.push(row(ctx, line_no, line, family, format!("{family} offered as the TLS group {}", group["group"].as_str().unwrap_or("")), kind));
        }
        // A family given as a key-type value (_key_type_values), then cipher-suite names.
        for (family, pos) in crate::suites::key_type_values(&searched) {
            matched = true;
            if taken(&seen, &only_said, family, in_words(pos)) || in_spans(pos, &blobs) {
                continue;
            }
            let evidence = if crate::ban::is_banned_here(line, pos, in_denial, Some(&code)) { "ban" } else if in_spans(pos, &spans) || in_spans(pos, &prose) { "comment" } else { kind };
            put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, row(ctx, line_no, line, family, format!("{family} named as a key-type value"), evidence));
        }
        // `_property_settings`: a .properties value that is an algorithm, under a key that says so.
        if ext == ".properties" {
            for (family, pos, key) in crate::srcpasses::property_settings(line) {
                matched = true;
                if seen.contains(family) {
                    continue;
                }
                seen.insert(family);
                let evidence = if crate::ban::is_banned_here(line, pos, in_denial, Some(&code)) { "ban" } else { kind };
                findings.push(row(ctx, line_no, line, family, format!("{family} set as the value of the property {key}"), evidence));
            }
        }
        // DNSSEC algorithm numbers, in the shape of a DNSKEY, DS or RRSIG record (dnssec.scan_records).
        for (family, pos, said, curve) in crate::configrows::dnssec_scan_records(line) {
            matched = true;
            if seen.contains(family) || in_spans(pos, &blobs) {
                continue;
            }
            seen.insert(family);
            let mut r = row(ctx, line_no, line, family, said, if in_spans(pos, &spans) { "comment" } else { kind });
            if let Some(c) = curve.filter(|c| *c == "P-256" || *c == "P-384") {
                r.extra.insert("curve".into(), json!(c));
                r.extra.insert("key_size".into(), json!(c[2..].parse::<i64>().unwrap()));
            }
            findings.push(r);
        }
        // Row 961 (qrp-mcp 0.59.1): an entry struck out with `!` or `-` bans its families; the
        // uses on the line are taken first (a stable sort), so `!aRSA:ECDHE-RSA-...` keeps its RSA use.
        let mut suites: Vec<(&'static str, usize, bool)> = with_opened(crate::suites::scan_cipher_suites, line, &opened[index])
            .into_iter()
            .map(|(family, pos)| (family, pos, struck_out(line, pos) || crate::ban::is_banned_here(line, pos, in_denial, None)))
            .collect();
        suites.sort_by_key(|s| s.2);
        for (family, pos, struck) in suites {
            matched = true;
            if seen.contains(family) || in_spans(pos, &blobs) {
                continue;
            }
            seen.insert(family);
            let evidence = if struck { "ban" } else if in_spans(pos, &spans) || in_spans(pos, &prose) { "comment" } else { kind };
            // Built without `in_test_code` in qrp-mcp (detectors.py 4741): the row-521 fill adds it.
            let mut r = row(ctx, line_no, line, family, format!("{family} named in a cipher suite"), evidence);
            r.extra.insert(LATE_TEST.into(), Value::Bool(true));
            findings.push(r);
        }
        // A suite whose OpenSSL name carries no key-exchange word is RSA key exchange
        // (AES256-SHA is TLS_RSA_WITH_AES_256_CBC_SHA).
        for (suite, pos) in with_opened(crate::assets::static_rsa_positions, line, &opened[index]) {
            matched = true;
            if seen.contains("RSA") || in_spans(pos, &blobs) || in_spans(pos, &spans) {
                continue;
            }
            seen.insert("RSA");
            let evidence = if crate::ban::is_banned_here(line, pos, in_denial, None) { "ban" } else { kind };
            findings.push(row(ctx, line_no, line, "RSA", format!("RSA key exchange named by the cipher suite {suite}"), evidence));
        }
        tick(1, t0); let t0 = std::time::Instant::now();
        // Library names with an algorithm component (components.scan).
        for (family, pos, said) in components::scan(&searched) {
            matched = true;
            if in_spans(pos, &blobs) || crate::rows063b::names_an_owner(&searched, pos, pos + 1) {
                continue;
            }
            if taken(&seen, &only_said, family, in_words(pos)) && by_pattern_swap(&mut by_pattern, &mut findings, &searched, family, pos, &said) {
                continue;
            }
            if taken(&seen, &only_said, family, in_words(pos)) {
                continue;
            }
            let evidence = if crate::ban::is_banned_here(line, pos, in_denial, Some(&code)) { "ban" } else if in_spans(pos, &spans) || in_spans(pos, &prose) { "comment" } else { kind };
            put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, row(ctx, line_no, line, family, said, evidence));
        }
        // The algorithm's OID as a number (oids.scan, rows 132-135, 477), after the library
        // names as in qrp-mcp's one loop over both. The description swap where a pattern row
        // holds the identifier (`by_pattern`) is not ported, as for components above.
        for (family, pos, said) in crate::oids::scan(&searched) {
            matched = true;
            if in_spans(pos, &blobs) || crate::rows063b::names_an_owner(&searched, pos, pos + 1) {
                continue;
            }
            let family = intern(&family);
            if taken(&seen, &only_said, family, in_words(pos)) && by_pattern_swap(&mut by_pattern, &mut findings, &searched, family, pos, &said) {
                continue;
            }
            if taken(&seen, &only_said, family, in_words(pos)) {
                // Row 477: the OID names the algorithm, so a name beside it held as "if used" is used.
                if !in_spans(pos, &spans) {
                    for held in findings[first_on_line..].iter_mut() {
                        if held.algorithm == family {
                            if let Some(k) = held.extra.shift_remove("_kind_if_used") {
                                held.evidence_kind = k.as_str().unwrap_or_default().to_string();
                            }
                        }
                    }
                }
                continue;
            }
            let evidence = if crate::ban::is_banned_here(line, pos, in_denial, Some(&code)) { "ban" } else if in_spans(pos, &spans) || in_spans(pos, &prose) { "comment" } else { kind };
            put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, row(ctx, line_no, line, family, said, evidence));
        }
        // Registry names, command lines and PEM labels (registry.scan). Where an earlier rule
        // already named the family, the size or curve the name implies goes to that row.
        let mut hits = crate::registry::scan(&searched);
        hits.extend(crate::suites::pem_labels(&searched).into_iter().map(|(f, p, s)| (f, p, s, Map::new())));
        for (family, pos, said, params) in hits {
            matched = true;
            let family = intern(&family);
            if in_spans(pos, &blobs) || crate::rows063b::names_an_owner(&searched, pos, pos + 1) {
                continue;
            }
            let on_line = |fam: &str, findings: &Vec<Finding>| findings[first_on_line..].iter().rposition(|f| f.algorithm == fam).map(|i| i + first_on_line);
            if family == "ECDSA" && create_ecdh(chars_before(&searched, pos, 16)) {
                if let Some(i) = on_line("ECDH", &findings) {
                    if !params.is_empty() && !findings[i].extra.contains_key("key_size") {
                        for (k, v) in &params {
                            findings[i].extra.insert(k.clone(), v.clone());
                        }
                    }
                }
                continue;
            }
            if taken(&seen, &only_said, family, in_words(pos)) {
                if let Some(i) = on_line(family, &findings) {
                    let held = &mut findings[i];
                    if !params.is_empty() && !held.extra.contains_key("key_size") && !held.extra.contains_key("curve") {
                        for (k, v) in &params {
                            held.extra.insert(k.clone(), v.clone());
                        }
                    }
                }
                continue;
            }
            let evidence = if crate::ban::is_banned_here(line, pos, in_denial, Some(&code)) { "ban" } else if in_spans(pos, &spans) || in_spans(pos, &prose) { "comment" } else { "registry_name" };
            let mut item = row(ctx, line_no, line, family, said, evidence);
            for (k, v) in params {
                item.extra.insert(k, v);
            }
            put(&mut seen, &mut only_said, &mut by_pattern, &mut findings, item);
        }
        tick(2, t0); let t0 = std::time::Instant::now();
        // Identifiers carrying a family: code only, strings blanked (Go raw strings too).
        let bare = if components::might_carry_a_family(&code) {
            blank_strings(&code_only(&masked(&code, &blobs), &raw))
        } else {
            String::new()
        };
        let mut carried = components::identifiers(&bare, !cipher_exclusions);
        if carried.iter().any(|h| h.0 == "DH") && names_the_curve(&bare) {
            carried.retain(|h| h.0 != "DH" || !components::components(&h.3).iter().any(|p| p == "DH"));
        }
        for (family, pos, said, _) in carried {
            matched = true;
            if family == "EC" && ec_rule_spans.iter().any(|&(s, e)| s <= pos && pos < e) {
                continue;
            }
            if seen.contains(family) {
                continue;
            }
            seen.insert(family);
            let mut item = row(ctx, line_no, line, family, said, if crate::ban::is_banned_here(line, pos, in_denial, Some(&code)) { "ban" } else { "identifier" });
            // Row 205: `CONFIG_BOOT_SIGNATURE_TYPE_RSA_LEN=2048` names the size with the name.
            if matches!(family, "RSA" | "DSA" | "DH") {
                if let Some(size) = crate::sizes::key_size_on_line(line, family) {
                    item.extra.insert("key_size".into(), json!(size));
                }
            }
            by_identifier.push(item);
        }
        tick(3, t0);
        // RFC 8784 PPK set in a configuration (`ppk = yes`): a row built with no evidence_kind
        // (its confidence basis says how it was found is not recorded, qrp-mcp 0.61.0) and
        // in_test_code filled late.
        if cipher_exclusions && !seen.contains("PPK") && crate::srcpasses::ppk_config_assign(line) {
            matched = true;
            seen.insert("PPK");
            let mut extra = Map::new();
            for k in ["path", "line", "algorithm", "description", "excerpt"] {
                extra.insert(k.into(), Value::Null);
            }
            extra.insert(LATE_TEST.into(), Value::Bool(true));
            findings.push(Finding {
                path: ctx.rel_path.to_string(),
                line: line_no,
                algorithm: "PPK".into(),
                description: "RFC 8784 postquantum preshared key".into(),
                excerpt: crate::text::take_chars(crate::text::py_strip(line), 200),
                evidence_kind: String::new(),
                in_test_code: ctx.in_test_code,
                extra,
            });
        }
        if let Some(quiet) = quiet.as_deref_mut() {
            quiet.push((!matched).then(|| Quiet {
                before,
                after: (inside_block, inside_doc.clone(), inside_raw),
                code,
                kind,
                signature: signature_lines.contains(&line_no),
            }));
        }
    }
    // Whatever else the file holds: a list of names at its end decides nothing about a call above it (row 1163).
    if !by_identifier.is_empty() {
        findings.extend(by_identifier);
        findings.sort_by_key(|f| f.line); // stable, as Python's sorted
    }
    crate::names::settle_names_defined_here(&mut findings);
    crate::ban::kconfig_help_text(&mut findings, ctx.lines, ctx.rel_path); // batch 0.59.0 K1
    // `_name_not_a_use_rules` (row 473): the rule that closed a row as not a use, kept on it.
    for f in findings.iter_mut() {
        match f.evidence_kind.as_str() {
            "comment" | "identifier" => {
                // qrp-mcp 0.60.0: a rule set by its own pass (rows 978, 985/778, 781) stays.
                let own = f.extra.get("not_a_use_rule").and_then(Value::as_str).is_some_and(|r| {
                    [crate::rows060::FILE_NAME_IN_A_STRING, crate::rows060::DETECTION_RULE, crate::rows060::OWN_PACKAGE_NAME, crate::rows060::FAMILY_NOT_PROVEN].contains(&r)
                });
                if !own {
                    let k = f.evidence_kind.clone();
                    f.extra.insert("not_a_use_rule".into(), json!(k));
                }
            }
            "ban" if f.line >= 1 && f.line <= ctx.lines.len() => {
                let rule = crate::ban::ban_rule(&ctx.lines[f.line - 1], denial_lines.contains(&f.line));
                f.extra.insert("not_a_use_rule".into(), json!(rule));
            }
            _ => {}
        }
    }
    use crate::srcpasses as sp;
    sp::contract_function_names(&mut findings, ctx.lines, ext); // row 580
    let open_ctx = &FileCtx { rel_path: ctx.rel_path, ext: ctx.ext, in_test_code: ctx.in_test_code, lines: &opened, raw: ctx.raw };
    let findings = sp::sodium_signatures(findings, open_ctx);
    // qrp-mcp 0.60.0: rows 982, 987, 983, 980, 985/778, 781, 782, 984, in detectors' order.
    let findings = crate::rows060::file_passes(findings, ctx.lines, ctx.rel_path, ext);
    let findings = crate::passes060::pq_operations(findings, open_ctx); // row 494
    let findings = sp::vrf_calls(findings, open_ctx); // row 535
    let t0 = std::time::Instant::now();
    let findings = crate::libcalls::calls(findings, &opened, ctx.rel_path, ext, ctx.in_test_code);
    let findings = crate::filecalls::calls(findings, &opened, ctx.rel_path, ext, ctx.in_test_code); // S4 (0.63.0)
    let findings = crate::plain::templates(findings, ctx.lines, ctx.rel_path, ext, ctx.in_test_code); // W14
    tick(4, t0);
    let findings = crate::rows063b::pairing_curve_or_signature(findings); // row 1044
    let findings = crate::rubypkey::digests(findings, ctx); // row 1056
    let findings = crate::rubypkey::calls(findings, ctx); // row 1018
    let findings = crate::keycalls::read(findings, ctx, |text| {
        let one = vec![text];
        scan_source_file(&FileCtx { rel_path: ctx.rel_path, ext: ctx.ext, in_test_code: ctx.in_test_code, lines: &one, raw: one[0].as_bytes() }, cipher_exclusions)
    });
    let findings = if NODE_EXT.contains(&ext) {
        crate::jskeys::read(findings, ctx, |text| {
            let one = vec![text]; // row 1015
            scan_source_file(&FileCtx { rel_path: ctx.rel_path, ext: ctx.ext, in_test_code: ctx.in_test_code, lines: &one, raw: one[0].as_bytes() }, cipher_exclusions)
        })
    } else {
        findings
    };
    let findings = sp::schnorr_not_ecdsa(findings, ctx.lines, ctx.rel_path);
    let findings = if ext == ".go" { sp::secp256k1_agreement_in_go(findings, ctx.lines) } else { findings }; // row 1114
    let mut findings = if NODE_EXT.contains(&ext) { sp::node_ec_keys(findings, ctx.lines) } else { findings };
    sp::pyspx_alias(&mut findings, ctx.lines);
    let findings = if ext == ".sol" { sp::solidity_signatures(sp::evm_precompiles(findings, ctx), ctx) } else { findings };
    let findings = if ext == ".vy" { sp::vyper_curve_builtins(findings, ctx) } else { findings };
    let mut findings = if ext == ".circom" { sp::circom_templates(findings, ctx) } else { findings };
    sp::android_keystore_spec(&mut findings, ctx.lines);
    sp::dotnet_key_size_property(&mut findings, ctx.lines);
    sp::cng_key_pair_size(&mut findings, ctx.lines);
    sp::powershell_statement_size(&mut findings, ctx.lines, ctx.rel_path);
    crate::passes060::size_through_a_name(&mut findings, ctx.lines);
    crate::passes060::jca_initialised_later(&mut findings, ctx.lines);
    let findings = sp::psa_key_bits(findings, ctx);
    let mut findings = sp::ossl_param_size(findings, ctx);
    sp::wolfcrypt_ecc_bytes(&mut findings, ctx.lines);
    let findings = sp::dotnet_signing_receivers(findings, ctx);
    let findings = sp::dotnet_aes_ecb(findings, ctx);
    let findings = sp::rfc2898_default_sha1(findings, ctx);
    let findings = sp::powershell_continued_hash(findings, ctx);
    let findings = sp::certreq_request_hash(findings, ctx);
    let findings = crate::keygen::python_key_generation(findings, ctx);
    let findings = sp::gpg_key_generation(findings, ctx); // row 557
    let findings = sp::tool_key_generation(findings, ctx); // row 675
    let _t0 = std::time::Instant::now();
    let findings = crate::jose::jose_unverified(findings, open_ctx);
    tick_extra(2, _t0);
    let mut findings = sp::schannel_min_key_length(findings, ctx);
    crate::passes060::wrapped_key(&mut findings, ctx.lines); // row 495
    attach_providers(&mut findings, ctx.lines);
    let mut findings = crate::passes060::go_ecdh_point_validation(findings, ctx.lines, ctx.rel_path); // row 703
    crate::passes060::mark_non_security_use(&mut findings, ctx.lines);
    let findings = crate::passes060::drop_ecdh_named_only_by_the_setting(findings);
    let findings = crate::passes060::drop_signatures_covered_by_a_call(drop_imports_covered_by_a_call(findings), &signature_lines);
    let mut findings = findings;
    for f in &mut findings {
        if let Some(own) = own_excerpt(f.line, &f.excerpt, &opened, ctx.lines) {
            f.excerpt = own;
        }
    }
    let findings = if ctx.lines.len() > 1 { split_call_names(ctx, findings, cipher_exclusions) } else { findings };
    findings
}

/// Row 424 (`_split_call_names`): `getInstance(\n  "RSA");` -- a line holding nothing but a
/// short string right under a line that ends in an open parenthesis is read as the two lines
/// joined, and only the calls the join adds are kept, at the string's line.
fn split_call_names(ctx: &FileCtx, mut findings: Vec<Finding>, cipher_exclusions: bool) -> Vec<Finding> {
    static BARE: OnceLock<Regex> = OnceLock::new();
    let bare = BARE.get_or_init(|| pyre::compile(r#"^\s*(["'])[A-Za-z0-9_.-]{2,32}\1\s*(?:,|\)+\s*;?)\s*$"#, "").unwrap());
    // W14: the same where the line above ends in the function's name and this one opens the bracket.
    static CALL: OnceLock<Regex> = OnceLock::new();
    let call = CALL.get_or_init(|| pyre::compile(r#"^\s*\(\s*(["'])[A-Za-z0-9_.-]{2,32}\1\s*[,)]"#, "").unwrap());
    let ext = crate::preproc::suffix_lower(ctx.rel_path);
    let over = crate::declared::C_LIKE.contains(&ext.as_str()) || crate::declared::JS.contains(&ext.as_str()) || ext == ".php";
    let lines = ctx.lines;
    let mut added: Vec<Finding> = vec![];
    for index in 1..lines.len() {
        let (line, above) = (&lines[index], &lines[index - 1]);
        let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if !(above.trim_end().ends_with('(') && bare.is_match(line).unwrap_or(false)
            || over && above.trim_end().ends_with(named) && call.is_match(line).unwrap_or(false))
        {
            continue;
        }
        let mut here: HashSet<String> = findings.iter().filter(|f| f.line == index || f.line == index + 1).map(|f| f.algorithm.clone()).collect();
        let one = vec![format!("{}{}", above.trim_end(), crate::text::py_strip(line))];
        let sub = FileCtx { rel_path: ctx.rel_path, ext: ctx.ext, in_test_code: ctx.in_test_code, lines: &one, raw: one[0].as_bytes() };
        for item in scan_source_file(&sub, cipher_exclusions) {
            if here.contains(&item.algorithm) || item.evidence_kind != "call" {
                continue;
            }
            here.insert(item.algorithm.clone());
            let mut item = item;
            item.line = index + 1;
            item.excerpt = crate::text::take_chars(crate::text::py_strip(line), 200);
            item.description = format!("{} (the call opens on the line above)", item.description);
            added.push(item);
        }
    }
    if added.is_empty() {
        return findings;
    }
    findings.extend(added);
    findings.sort_by_key(|f| f.line);
    findings
}

/// Rows 131-143 merge (`by_pattern`): where a piece rule's row holds the family and every match
/// of that rule lies inside the identifier the library-name or OID hit starts at
/// (`_IDENTIFIER_END`, `\w*`), the row takes the hit's description (it names the identifier and
/// the MAC or KDF use); either way the hit adds no row. True when the family was held.
/// Whether a family already has a row on the line that a word at this place does not replace.
fn taken(seen: &HashSet<&'static str>, only_said: &HashMap<&'static str, usize>, family: &str, in_words: bool) -> bool {
    seen.contains(family) && (in_words || !only_said.contains_key(family))
}

/// The row added, or put in the place of one that only a comment made; its index, where it stands.
fn put(seen: &mut HashSet<&'static str>, only_said: &mut HashMap<&'static str, usize>, by_pattern: &mut HashMap<&'static str, (usize, Spans)>, findings: &mut Vec<Finding>, item: Finding) -> Option<usize> {
    let family = intern(&item.algorithm);
    seen.insert(family);
    if let Some(&at) = only_said.get(family) {
        if matches!(item.evidence_kind.as_str(), "comment" | "ban" | "identifier") {
            return None;
        }
        by_pattern.remove(family);
        only_said.remove(family);
        findings[at] = item;
        return Some(at);
    }
    findings.push(item);
    Some(findings.len() - 1)
}

fn by_pattern_swap(by_pattern: &mut HashMap<&'static str, (usize, Spans)>, findings: &mut [Finding], searched: &str, family: &str, pos: usize, said: &str) -> bool {
    let Some((index, spans)) = by_pattern.get(family) else { return false };
    let end = pos + searched[pos..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').map(char::len_utf8).sum::<usize>();
    if spans.iter().all(|&(a, b)| pos <= a && b <= end) {
        findings[*index].description = said.to_string();
        by_pattern.remove(family);
    }
    true
}

/// `_attach_providers`: the module a line (or else, alone, the file) names for a family's rows.
fn attach_providers(findings: &mut [Finding], lines: &[String]) {
    static P: OnceLock<(Vec<(String, Regex)>, std::collections::HashMap<String, String>)> = OnceLock::new();
    let (patterns, groups) = P.get_or_init(|| {
        let t = &crate::certificates::pki_tables()["providers"];
        let patterns = t["patterns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_str().unwrap().to_string(), pyre::compile(e[1]["pattern"].as_str().unwrap(), e[1]["flags"].as_str().unwrap()).unwrap()))
            .collect();
        let groups = t["group"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
        (patterns, groups)
    });
    let group = |family: &str| groups.get(family).cloned().unwrap_or_else(|| family.to_string());
    let mut named_on: std::collections::HashMap<usize, Vec<String>> = std::collections::HashMap::new();
    let mut on = |n: usize| -> Vec<String> {
        named_on
            .entry(n)
            .or_insert_with(|| {
                let text = if n > 0 && n <= lines.len() { lines[n - 1].as_str() } else { "" };
                patterns.iter().filter(|(_, re)| re.is_match(text).unwrap_or(false)).map(|(name, _)| name.clone()).collect()
            })
            .clone()
    };
    let used = |f: &Finding| f.evidence_kind != "comment" && f.evidence_kind != "ban";
    let mut in_file: std::collections::HashMap<String, std::collections::BTreeSet<String>> = std::collections::HashMap::new();
    for f in findings.iter().filter(|f| used(f)) {
        let names = on(f.line);
        in_file.entry(group(&f.algorithm)).or_default().extend(names);
    }
    for f in findings.iter_mut().filter(|f| used(f)) {
        let own = on(f.line);
        let names: Vec<String> = if !own.is_empty() { own } else { in_file.get(&group(&f.algorithm)).map(|s| s.iter().cloned().collect()).unwrap_or_default() };
        if names.len() == 1 {
            f.extra.insert("provider".into(), serde_json::json!(names[0]));
        }
    }
}

/// `_drop_imports_covered_by_a_call`: an import is not a second row beside a call of its family.
fn drop_imports_covered_by_a_call(findings: Vec<Finding>) -> Vec<Finding> {
    let called: HashSet<String> =
        findings.iter().filter(|f| f.evidence_kind == "call").map(|f| f.algorithm.clone()).collect();
    // Row 1044: a pairing curve imported and not called keeps its import row beside another's call.
    let curves: HashSet<Option<Value>> =
        findings.iter().filter(|f| f.evidence_kind == "call" && f.algorithm == "Pairing").map(|f| f.extra.get("curve").cloned()).collect();
    findings
        .into_iter()
        .filter(|f| {
            !(f.evidence_kind == "import" && called.contains(&f.algorithm))
                || (f.algorithm == "Pairing" && f.extra.contains_key("curve") && !curves.contains(&f.extra.get("curve").cloned()))
        })
        .collect()
}


static PHASE_NS: [std::sync::atomic::AtomicU64; 5] = [const { std::sync::atomic::AtomicU64::new(0) }; 5];
fn tick(i: usize, t0: std::time::Instant) {
    PHASE_NS[i].fetch_add(t0.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
}
/// Time spent per phase across threads (QRPSCAN_TIMING=1): rules, jca/suites, components+pem, identifiers, libcalls.
pub fn phase_ms() -> Vec<u64> {
    PHASE_NS.iter().map(|a| a.load(std::sync::atomic::Ordering::Relaxed) / 1_000_000).collect()
}
/// Build the rule engine now (it is otherwise built on first use).
pub fn warm() {
    let _ = engine();
}

/// `_CREATE_ECDH`: `createECDH(` and a quote just before the name.
/// `text[max(0, pos - n):pos]` in Python's terms: the last `n` characters before the byte
/// offset `pos`, not `n` bytes (a byte window could start inside a character and panic).
pub(crate) fn chars_before(text: &str, pos: usize, n: usize) -> &str {
    let before = &text[..pos];
    &before[before.char_indices().rev().nth(n - 1).map_or(0, |(i, _)| i)..]
}

fn create_ecdh(before: &str) -> bool {
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r#"\bcreateECDH\(\s*["'`]$"#).unwrap()).is_match(before)
}

static EXTRA_NS: [std::sync::atomic::AtomicU64; 4] = [const { std::sync::atomic::AtomicU64::new(0) }; 4];
/// Time of the phase-2c readers across threads (QRPSCAN_TIMING=1): outside::places, the hybrid/suite/OID loop, jose.
pub fn tick_extra(i: usize, t0: std::time::Instant) {
    EXTRA_NS[i].fetch_add(t0.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
}
pub fn extra_ms() -> Vec<u64> {
    EXTRA_NS.iter().map(|a| a.load(std::sync::atomic::Ordering::Relaxed) / 1_000_000).collect()
}

static SUB_NS: [std::sync::atomic::AtomicU64; 4] = [const { std::sync::atomic::AtomicU64::new(0) }; 4];
pub fn tick_sub(i: usize, t0: std::time::Instant) {
    SUB_NS[i].fetch_add(t0.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
}
pub fn sub_ms() -> Vec<u64> {
    SUB_NS.iter().map(|a| a.load(std::sync::atomic::Ordering::Relaxed) / 1_000_000).collect()
}
