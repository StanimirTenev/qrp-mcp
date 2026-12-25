//! A post-quantum name that is only declared or shown (qrp-mcp `declared.py`, rows 1017 and 892):
//! `offered` = `declared_only` (a variable set to one string literal that no file read refers to,
//! or only a print or log call), `display_text` (the value of a display key), `word_list` (an
//! element of a list whose name selects no algorithm). What the text cannot decide stays a use.
//!
//! A port function by function; the regular expressions are the Python ones, which use no
//! look-around. Everything is read on the file folded to ASCII, one character for one, so byte
//! positions here are Python's character positions.

use crate::detect::Finding;
use regex::Regex;
use serde_json::json;
use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::OnceLock;

const DISPLAY_KEYS: [&str; 12] = ["label", "title", "caption", "description", "tooltip", "placeholder", "help", "helptext", "message", "text", "displayname", "displaylabel"];
const C_LIKE: [&str; 15] = [".java", ".kt", ".kts", ".scala", ".cs", ".swift", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"];
const FIELDS: [&str; 6] = [".java", ".cs", ".kt", ".kts", ".scala", ".swift"];
const COLON_LANGUAGES: [&str; 9] = [".js", ".mjs", ".ts", ".rb", ".swift", ".rs", ".go", ".php", ".cs"];
const EQUALS_LANGUAGES: [&str; 5] = [".py", ".kt", ".kts", ".scala", ".cs"];
const BLOCK_WORD: [&str; 4] = ["else", "try", "finally", "except"];
const PROSE: [&str; 3] = [".md", ".rst", ".adoc"];
/// A longer line (minified code) is not read: what it names stays a use.
const LONGEST_LINE: usize = 20_000;

struct Rx {
    selects: Regex,
    words: Regex,
    not_a_type: Regex,
    go_declares: Regex,
    static_: Regex,
    class: Regex,
    string_prefix: Regex,
    list_prefix: Regex,
    key_colon: Regex,
    key_equals: Regex,
    key_symbol: Regex,
    key_separator: Regex,
    callee: Regex,
    defines_function: Regex,
    bracket: Regex,
    py_block: Regex,
    prints: Regex,
    call_in_a_template: Regex,
    tokens_py: Regex,
    tokens_rb: Regex,
    tokens_php: Regex,
    tokens_js: Regex,
    tokens_go: Regex,
    tokens_c: Regex,
    tokens_json: Regex,
    declares_py: Regex,
    declares_rb: Regex,
    declares_php: Regex,
    declares_js: Regex,
    declares_go: Regex,
    declares_val: Regex,
    declares_rs: Regex,
    declares_typed: Regex,
}

fn rx() -> &'static Rx {
    static S: OnceLock<Rx> = OnceLock::new();
    S.get_or_init(|| {
        let f = |p: &str| Regex::new(p).unwrap();
        Rx {
            selects: f(r#"(?i)alg|kem|kex|group|curve|cipher|suite|sig|scheme|mechanism|key|crypt|pq|tls|ssl|ssh|hash|hybrid|support|enabl|allow|accept|prefer|default|profile|provider|offer|proposal|param|method|exchange|encaps|select|choice|option|config|setting|polic"#),
            words: f(r#"(?i)(?:words?|vocab|vocabulary|labels|titles|captions|descriptions|messages)\z"#),
            not_a_type: f(r#"^[ \t]*(?:return|else|case|throw|goto|new|delete|using)\b"#),
            go_declares: f(r#"^[ \t]*(?:var|const)[ \t]|:=\z"#),
            static_: f(r#"\b(?:static|const|constexpr)\b"#),
            class: f(r#"\b(?:class|interface|struct|record|enum|object|trait|extension|actor|protocol)[ \t\r\n]+[A-Za-z_]|\bobject[ \t\r\n]*\z"#),
            string_prefix: f(r#"^(?:[ \t]*&?(?:[rRbBuU]{0,2}|@|L|u8)\z)"#),
            list_prefix: f(r#"^(?:[ \t]*(?:&|vec!|array|\[\][ \t]*string|new[ \t]*[A-Za-z]*[ \t]*\[\][ \t]*|(?:List|Set|Arrays|Seq|Array)(?:\.(?:of|asList))?|(?:list|set|array)Of|)[ \t]*\z)"#),
            key_colon: f(r#"(?:^|[({,\[\n])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t\r\n]*\z"#),
            key_equals: f(r#"(?:^|[({,\n])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*\z"#),
            key_symbol: f(r#"(?:^|[({,\[\n])[ \t]*:([A-Za-z_][A-Za-z0-9_]*)[ \t]*=>[ \t\r\n]*\z"#),
            key_separator: f(r#"^(?:[ \t\r\n]*(?::|=>)[ \t\r\n]*\z)"#),
            callee: f(r#"([A-Za-z0-9_.:$]+)[ \t]*\z"#),
            defines_function: f(r#"\b(?:def|fun|fn|func|function|class)[ \t]+[A-Za-z0-9_.]+[ \t]*\z"#),
            bracket: f(r#"[()\[\]{}]"#),
            py_block: f(r#"^(?:[ \t]*(?:async[ \t]+)?(class|def)\b)"#),
            prints: f(r#"^[ \t]*(?:(?:(?:(?:self|this)(?:\.|->))?_?(?:log|logger|logging|LOG|LOGGER|Log|Logger|console|tracing|slog|klog|glog)[ \t]*(?:\.|::|->)[ \t]*(?:(?:trace|debug|info|notice|warn|warning|error|critical|fatal|exception|log|print)(?:f|ln)?|(?:Log)?(?:Trace|Debug|Info|Information|Warn|Warning|Error|Critical|Fatal|Print)(?:f|ln)?|[vdiwe])!?|(?:print|println|eprint|eprintln|info|warn|error|debug|trace)!|print|println|printf|puts|echo|NSLog|printk|syslog|fmt\.(?:Print|Println|Printf)|System\.(?:out|err)\.print(?:ln|f)?|Console\.Write(?:Line)?)[ \t]*\([ \t]*(?:[A-Za-z_]+=)?(?:[fFrRbBuU$@]{0,2}(?:"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`[^`\n]*`)|[$&*]?[A-Za-z0-9_]+(?:(?:\.|->|::)[A-Za-z0-9_]+)*)(?:[ \t]*(?:,|\+|\.|%|<<)[ \t]*(?:[A-Za-z_]+=)?(?:[fFrRbBuU$@]{0,2}(?:"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`[^`\n]*`)|[$&*]?[A-Za-z0-9_]+(?:(?:\.|->|::)[A-Za-z0-9_]+)*))*[ \t]*\)|(?:fprintf|fmt\.Fprint(?:f|ln)?)[ \t]*\([ \t]*(?:stderr|stdout|os\.Stderr|os\.Stdout)[ \t]*,[ \t]*(?:[A-Za-z_]+=)?(?:[fFrRbBuU$@]{0,2}(?:"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`[^`\n]*`)|[$&*]?[A-Za-z0-9_]+(?:(?:\.|->|::)[A-Za-z0-9_]+)*)(?:[ \t]*(?:,|\+|\.|%|<<)[ \t]*(?:[A-Za-z_]+=)?(?:[fFrRbBuU$@]{0,2}(?:"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`[^`\n]*`)|[$&*]?[A-Za-z0-9_]+(?:(?:\.|->|::)[A-Za-z0-9_]+)*))*[ \t]*\)|(?:puts|print|echo)[ \t]+[ \t]*(?:[A-Za-z_]+=)?(?:[fFrRbBuU$@]{0,2}(?:"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`[^`\n]*`)|[$&*]?[A-Za-z0-9_]+(?:(?:\.|->|::)[A-Za-z0-9_]+)*)(?:[ \t]*(?:,|\+|\.|%|<<)[ \t]*(?:[A-Za-z_]+=)?(?:[fFrRbBuU$@]{0,2}(?:"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`[^`\n]*`)|[$&*]?[A-Za-z0-9_]+(?:(?:\.|->|::)[A-Za-z0-9_]+)*))*[ \t]*)[ \t]*;?[ \t\r]*\z"#),
            call_in_a_template: f(r#"\{[^}\n]*\(|\\\([^)\n]*\("#),
            tokens_py: f(r#""""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|#[^\n]*"#),
            tokens_rb: f(r#""(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|#[^\n]*"#),
            tokens_php: f(r#""(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|//[^\n]*|#[^\n]*|/\*[\s\S]*?\*/"#),
            tokens_js: f(r#""(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/"#),
            tokens_go: f(r#""(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[^\n][^'\n]{0,8}|[^'\\\n])'|`[^`]*`|//[^\n]*|/\*[\s\S]*?\*/"#),
            tokens_c: f(r##"r#+"[\s\S]*?"#+|"""[\s\S]*?"""|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[^\n][^'\n]{0,8}|[^'\\\n])'|//[^\n]*|/\*[\s\S]*?\*/"##),
            tokens_json: f(r#""(?:\\[\s\S]|[^"\\\n])*""#),
            declares_py: f(r#"^[ \t]*([A-Za-z_][A-Za-z0-9_]*)(?:[ \t]*:[ \t]*[^=\n]*?)?[ \t]*="#),
            declares_rb: f(r#"^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*="#),
            declares_php: f(r#"^[ \t]*(?:<\?php[ \t]+)?(?:(?:(?:public|private|protected|final)[ \t]+)*const[ \t]+(?:string[ \t]+)?|\$)([A-Za-z_][A-Za-z0-9_]*)[ \t]*="#),
            declares_js: f(r#"^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_][A-Za-z0-9_]*)(?:[ \t]*:[ \t]*[^=\n]*?)?[ \t]*="#),
            declares_go: f(r#"^[ \t]*(?:var[ \t]+|const[ \t]+|)([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:[ \t](?:\[\])?string[ \t]*)?:?="#),
            declares_val: f(r#"^[ \t]*(?:[a-z]+[ \t]+)*(?:val|var|let)[ \t]+([A-Za-z_][A-Za-z0-9_]*)(?:[ \t]*:[ \t]*[^=\n]*?)?[ \t]*="#),
            declares_rs: f(r#"^[ \t]*(?:pub(?:\([a-z]+\))?[ \t]+)?(?:let[ \t]+mut|let|const|static)[ \t]+([A-Za-z_][A-Za-z0-9_]*)(?:[ \t]*:[ \t]*[^=\n]*?)?[ \t]*="#),
            declares_typed: f(r#"^[ \t]*(?:[A-Za-z_][A-Za-z0-9_.:<>,?]*(?:\[\])?[ \t*&]+)+([A-Za-z_][A-Za-z0-9_]*)(?:\[[0-9]*\])?[ \t]*="#),
        }
    })
}

/// Whether `c` is one of the characters of `set`; false for None (Python's empty string).
fn one_of(c: Option<u8>, set: &[u8]) -> bool {
    c.is_some_and(|c| set.contains(&c))
}

fn blank(token: &str) -> String {
    token.bytes().map(|b| if b == b'\n' { '\n' } else { ' ' }).collect()
}

fn blanks(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// A file folded to ASCII, with its strings and comments, its brackets and its lines.
struct File<'a> {
    suffix: &'a str,
    text: String,
    /// The strings, with their quotes.
    strings: Vec<(usize, usize)>,
    /// The text with its comments blanked; `bare`: its strings too.
    code: String,
    bare: String,
    starts: Vec<usize>,
    brackets: OnceCell<(Vec<usize>, Vec<Option<usize>>)>,
}

impl<'a> File<'a> {
    fn new(text: &str, suffix: &'a str) -> File<'a> {
        let text: String = text.chars().map(|c| if c.is_ascii() { c } else { '_' }).collect();
        let r = rx();
        let tokens = match suffix {
            ".py" => Some(&r.tokens_py),
            ".rb" => Some(&r.tokens_rb),
            ".php" => Some(&r.tokens_php),
            ".js" | ".mjs" | ".ts" => Some(&r.tokens_js),
            ".go" => Some(&r.tokens_go),
            ".json" => Some(&r.tokens_json),
            s if C_LIKE.contains(&s) => Some(&r.tokens_c),
            _ => None,
        };
        let (mut strings, mut code, mut bare, mut at) = (vec![], String::with_capacity(text.len()), String::with_capacity(text.len()), 0);
        for m in tokens.into_iter().flat_map(|t| t.find_iter(&text)) {
            let token = m.as_str();
            let between = &text[at..m.start()];
            let blanked = blank(token);
            code.push_str(between);
            bare.push_str(between);
            if matches!(token.as_bytes()[0], b'"' | b'\'' | b'`' | b'r') {
                strings.push((m.start(), m.end()));
                code.push_str(token);
                bare.push_str(&token[..1]);
                bare.push_str(&blanked[1..blanked.len() - 1]);
                bare.push_str(&token[token.len() - 1..]);
            } else {
                code.push_str(&blanked);
                bare.push_str(&blanked);
            }
            at = m.end();
        }
        code.push_str(&text[at..]);
        bare.push_str(&text[at..]);
        let starts = std::iter::once(0).chain(text.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i + 1)).collect();
        File { suffix, text, strings, code, bare, starts, brackets: OnceCell::new() }
    }

    fn line_of(&self, position: usize) -> usize {
        self.starts.partition_point(|s| *s <= position) - 1
    }

    fn span(&self, line: usize) -> (usize, usize) {
        (self.starts[line], self.starts.get(line + 1).map_or(self.text.len(), |s| s - 1))
    }

    /// The position of the bracket open around this one.
    fn opener(&self, position: usize) -> Option<usize> {
        let (places, tops) = self.brackets.get_or_init(|| {
            let (mut places, mut tops, mut stack) = (vec![], vec![], vec![]);
            for m in rx().bracket.find_iter(&self.bare) {
                if matches!(m.as_str(), "(" | "[" | "{") {
                    stack.push(m.start());
                } else {
                    stack.pop();
                }
                places.push(m.start());
                tops.push(stack.last().copied());
            }
            (places, tops)
        });
        let i = places.partition_point(|p| *p < position);
        if i == 0 { None } else { tops[i - 1] }
    }

    fn byte(&self, position: usize) -> u8 {
        self.bare.as_bytes()[position]
    }

    fn next_char(&self, position: usize) -> Option<u8> {
        self.bare.as_bytes()[position..].iter().copied().find(|b| !b" \t\r\n".contains(b))
    }

    fn previous_char(&self, position: usize) -> Option<u8> {
        self.bare.as_bytes()[..position].iter().rev().copied().find(|b| !b" \t\r\n".contains(b))
    }

    /// (name, its position, the position after the `=`) where the line declares a name.
    fn declares(&self, line: usize) -> Option<(&str, usize, usize)> {
        let r = rx();
        let (start, end) = self.span(line);
        let text = &self.bare[start..end];
        let re = match self.suffix {
            ".py" => &r.declares_py,
            ".rb" => &r.declares_rb,
            ".php" => &r.declares_php,
            ".js" | ".mjs" | ".ts" => &r.declares_js,
            ".go" => &r.declares_go,
            ".kt" | ".kts" | ".scala" | ".swift" => &r.declares_val,
            ".rs" => &r.declares_rs,
            s if C_LIKE.contains(&s) => &r.declares_typed,
            _ => return None,
        };
        let m = re.captures(text)?;
        let (all, name) = (m.get(0).unwrap(), m.get(1).unwrap());
        if one_of(text.as_bytes().get(all.end()).copied(), b"=~>") {
            return None;
        }
        let typed = std::ptr::eq(re, &r.declares_typed);
        if self.suffix == ".py" && BLOCK_WORD.contains(&name.as_str()) || typed && r.not_a_type.is_match(text) || self.suffix == ".go" && !r.go_declares.is_match(all.as_str()) {
            return None;
        }
        Some((name.as_str(), start + name.start(), start + all.end()))
    }

    /// Whether a statement here is an instance or class attribute, not a variable.
    fn in_a_class(&self, position: usize) -> bool {
        let r = rx();
        let mut line = self.line_of(position);
        if self.suffix == ".py" {
            let of = |line: usize| {
                let (start, end) = self.span(line);
                let text = &self.bare[start..end];
                (text, text.trim_start_matches(blanks))
            };
            let (text, body) = of(line);
            let mut indent = text.len() - body.len();
            while indent > 0 && line > 0 {
                line -= 1;
                let (text, body) = of(line);
                if body.trim_matches([' ', '\t', '\r']).is_empty() || text.len() - body.len() >= indent {
                    continue;
                }
                if let Some(m) = r.py_block.captures(text) {
                    return &m[1] == "class";
                }
                indent = text.len() - body.len();
            }
            return false;
        }
        let Some(opener) = self.opener(position) else { return false };
        if !FIELDS.contains(&self.suffix) || self.byte(opener) != b'{' {
            return false;
        }
        let head = self.bare[..opener].rfind([';', '{', '}']).map_or(0, |i| i + 1);
        r.class.is_match(&self.bare[head..opener]) && !r.static_.is_match(&self.bare[self.starts[line]..position])
    }

    /// Whether the line starts a statement: not inside a call's or a list's brackets.
    fn at_statement(&self, line: usize) -> bool {
        self.opener(self.starts[line]).is_none_or(|o| self.byte(o) == b'{')
    }

    /// Whether string number `k` is the whole value of a display key.
    fn display_value(&self, k: usize) -> bool {
        let r = rx();
        let (start, end) = self.strings[k];
        if !one_of(self.next_char(end), b",)}]") {
            return false;
        }
        let opener = self.opener(start);
        let bracket = opener.map(|o| self.byte(o));
        if k > 0 {
            let (a, b) = self.strings[k - 1];
            if r.key_separator.is_match(&self.bare[b..start]) && display_key(self.text[a..b].trim_matches(['"', '\'', '`'])) && one_of(self.previous_char(a), b"{,[(") {
                return bracket == Some(b'{') || [".rb", ".php", ".swift"].contains(&self.suffix);
            }
        }
        let before = &self.bare[start.saturating_sub(200)..start];
        let equals = EQUALS_LANGUAGES.contains(&self.suffix);
        let mut m = if COLON_LANGUAGES.contains(&self.suffix) { r.key_colon.captures(before) } else { None };
        if m.is_none() && equals {
            m = r.key_equals.captures(before);
        }
        if m.is_none() && self.suffix == ".rb" {
            m = r.key_symbol.captures(before);
        }
        let (Some(m), Some(opener)) = (m, opener) else { return false };
        if !display_key(&m[1]) {
            return false;
        }
        if bracket == Some(b'(') {
            let head = &self.bare[opener.saturating_sub(200)..opener];
            // A key's label handed to a function that makes the key, and a parameter's default.
            return r.callee.captures(head).is_some_and(|c| !r.selects.is_match(&c[1])) && !r.defines_function.is_match(head);
        }
        bracket == Some(b'{') && !(equals && self.suffix != ".cs")
    }

    /// The name of the plain list string number `k` is an element of, where that name selects no
    /// algorithm.
    fn list_name(&self, k: usize) -> Option<&str> {
        let r = rx();
        let (start, end) = self.strings[k];
        let opener = self.opener(start)?;
        if !one_of(self.next_char(end), b",)}]") || !one_of(self.previous_char(start), b"([{,") {
            return None;
        }
        let line = self.line_of(opener);
        let (name, at, after) = self.declares(line)?;
        if after > opener || !r.list_prefix.is_match(&self.bare[after..opener]) || !self.at_statement(line) || self.in_a_class(at) {
            return None;
        }
        (r.words.is_match(name) || !r.selects.is_match(name)).then_some(name)
    }

    /// The variable the line declares, where its whole right-hand side is one string literal.
    fn declared_name(&self, line: usize, inside: &[usize]) -> Option<&str> {
        let (name, at, after) = self.declares(line)?;
        let [k] = inside else { return None };
        let (start, end) = self.strings[*k];
        if start < after || !rx().string_prefix.is_match(&self.bare[after..start]) {
            return None;
        }
        let rest = self.bare[end..self.span(line).1].trim_matches([' ', '\t', '\r']);
        if !["", ";"].contains(&rest) {
            return None;
        }
        let ends_itself = [".kt", ".kts", ".scala", ".swift"].contains(&self.suffix);
        if rest.is_empty() && (C_LIKE.contains(&self.suffix) && !ends_itself || self.suffix == ".php" || one_of(self.next_char(end), b".,+?:%&|*/<>=)]")) {
            return None;
        }
        (self.at_statement(line) && !self.in_a_class(at)).then_some(name)
    }

    /// Whether the file reads this name: anywhere but in a comment, where it is declared, or on a
    /// line that only prints or logs it. A string that holds it counts.
    fn refers(&self, name: &str) -> bool {
        let r = rx();
        let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        for (at, _) in self.code.match_indices(name) {
            let bytes = self.code.as_bytes();
            if word(at.checked_sub(1).and_then(|i| bytes.get(i))) || word(bytes.get(at + name.len())) {
                continue;
            }
            let line = self.line_of(at);
            let (start, end) = self.span(line);
            if end - start > LONGEST_LINE {
                return true;
            }
            if self.declares(line).is_some_and(|d| d.1 == at) {
                continue;
            }
            let text = &self.code[start..end];
            if r.prints.is_match(text) && !r.call_in_a_template.is_match(text) && self.at_statement(line) {
                continue;
            }
            return true;
        }
        false
    }
}

fn display_key(name: &str) -> bool {
    DISPLAY_KEYS.contains(&name.replace(['_', '-'], "").to_ascii_lowercase().as_str())
}

/// The rows (by file, with the file's text) whose line only declares or shows the algorithm get
/// `offered`.
pub fn mark(findings: &mut [Finding], by_file: &[(String, String, Vec<usize>)], files_read: &[String], root: &Path) {
    let suffixes: Vec<String> = by_file.iter().map(|(path, _, _)| crate::preproc::suffix_lower(path)).collect();
    let files: Vec<File> = by_file.iter().zip(&suffixes).map(|((_, text, _), s)| File::new(text, s)).collect();
    // row, file, shape, names
    let mut wait: Vec<(usize, usize, &str, BTreeSet<String>)> = vec![];
    for (fi, (_, _, items)) in by_file.iter().enumerate() {
        let f = &files[fi];
        for &i in items {
            let Some(line) = findings[i].line.checked_sub(1).filter(|l| *l < f.starts.len()) else { continue };
            let (start, end) = f.span(line);
            if end - start > LONGEST_LINE {
                continue;
            }
            let inside: Vec<usize> = (f.strings.partition_point(|s| s.0 < start)..f.strings.partition_point(|s| s.0 < end)).filter(|k| f.strings[*k].1 <= end).collect();
            if inside.is_empty() {
                continue;
            }
            if let Some(name) = f.declared_name(line, &inside) {
                wait.push((i, fi, "declared_only", [name.to_string()].into()));
                continue;
            }
            let (mut shown, mut names) = (false, BTreeSet::new());
            let whole = &f.code[start..end];
            let mut left = whole.to_string();
            for &k in &inside {
                if f.display_value(k) {
                    shown = true;
                } else if let Some(of) = f.list_name(k) {
                    names.insert(of.to_string());
                } else {
                    continue;
                }
                let (a, b) = f.strings[k];
                left.replace_range(a - start..b - start, &" ".repeat(b - a));
            }
            if left == whole {
                continue;
            }
            // What is left of the line must not name the algorithm (`"value": "ML-KEM-768"`).
            let algorithm = &findings[i].algorithm;
            if crate::detect::names_algorithm(algorithm, &left) || !crate::detect::names_algorithm(algorithm, whole) {
                continue;
            }
            names.retain(|n| !rx().words.is_match(n));
            wait.push((i, fi, if shown { "display_text" } else { "word_list" }, names));
        }
    }
    let wanted: BTreeSet<(usize, &str)> = wait.iter().flat_map(|(_, fi, _, names)| names.iter().map(|n| (*fi, n.as_str()))).collect();
    let read: BTreeSet<(usize, &str)> = wanted.iter().copied().filter(|(fi, n)| files[*fi].refers(n)).collect();
    let open: BTreeSet<&str> = wanted.difference(&read).map(|(_, n)| *n).collect();
    let mut elsewhere: BTreeSet<&str> = BTreeSet::new();
    if !open.is_empty() {
        let at: HashMap<&str, usize> = by_file.iter().enumerate().map(|(i, (path, _, _))| (path.as_str(), i)).collect();
        let found = crate::text::par_map(files_read, |path| {
            let suffix = crate::preproc::suffix_lower(path);
            if PROSE.contains(&suffix.as_str()) {
                return vec![];
            }
            let refers = |f: &File| open.iter().copied().filter(|n| f.refers(n)).collect::<Vec<&str>>();
            if at.contains_key(path.as_str()) {
                return vec![];
            }
            let Ok(mut raw) = std::fs::read(root.join(path)) else { return vec![] };
            raw.retain(|b| *b != 0); // UTF-16
            if !open.iter().any(|n| memchr::memmem::find(&raw, n.as_bytes()).is_some()) {
                return vec![];
            }
            refers(&File::new(&crate::text::decode_text_replace(&raw), &suffix))
        });
        elsewhere.extend(found.into_iter().flatten());
        for f in &files {
            elsewhere.extend(open.iter().copied().filter(|n| f.refers(n)));
        }
    }
    let offered: Vec<(usize, &str)> =
        wait.iter().filter(|(_, fi, _, names)| !names.iter().any(|n| read.contains(&(*fi, n.as_str())) || elsewhere.contains(n.as_str()))).map(|(i, _, shape, _)| (*i, *shape)).collect();
    for (i, shape) in offered {
        findings[i].extra.entry("offered").or_insert_with(|| json!(shape));
    }
}
