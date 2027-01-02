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
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::OnceLock;

const DISPLAY_KEYS: [&str; 12] = ["label", "title", "caption", "description", "tooltip", "placeholder", "help", "helptext", "message", "text", "displayname", "displaylabel"];
pub(crate) const C_LIKE: [&str; 15] = [".java", ".kt", ".kts", ".scala", ".cs", ".swift", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"];
const FIELDS: [&str; 6] = [".java", ".cs", ".kt", ".kts", ".scala", ".swift"];
pub const JS: [&str; 8] = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"];
/// Component files the scan does not read: a name in one is a reference.
pub(crate) const UNREAD_COMPONENTS: [&str; 3] = [".vue", ".svelte", ".astro"];
const CONSOLE: [&str; 7] = ["sys.stdout", "sys.stderr", "sys.__stdout__", "sys.__stderr__", "stdout", "stderr", "None"];
/// The languages besides JavaScript's.
const RUBY: [&str; 2] = [".rb", ".rake"];
const COLON_LANGUAGES: [&str; 7] = [".rb", ".rake", ".swift", ".rs", ".go", ".php", ".cs"];
const EQUALS_LANGUAGES: [&str; 5] = [".py", ".kt", ".kts", ".scala", ".cs"];
const BLOCK_WORD: [&str; 4] = ["else", "try", "finally", "except"];
pub(crate) const PROSE: [&str; 3] = [".md", ".rst", ".adoc"];
/// A longer line (minified code) is not read: what it names stays a use.
pub(crate) const LONGEST_LINE: usize = 20_000;

pub(crate) struct Rx {
    pub(crate) selects: Regex,
    pub(crate) words: Regex,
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
    pub(crate) defines_function: Regex,
    bracket: Regex,
    py_block: Regex,
    prints: Regex,
    call_in_a_template: Regex,
    file_argument: Regex,
    redirects: Regex,
    in_: Regex,
    for_word: Regex,
    in_word: Regex,
    member_call: Regex,
    member_of: Regex,
    loop_: Regex,
    loop_after: Regex,
    loop_php: Regex,
    loop_php_after: Regex,
    gets: Regex,
    ruby_call: Regex,
    define: Regex,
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

pub(crate) fn rx() -> &'static Rx {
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
            file_argument: f(r#"\bfile[ \t]*=[ \t]*([A-Za-z0-9_.]*)"#),
            redirects: f(r#"\bredirect_std(?:out|err)\b|\bsys\.std(?:out|err)[ \t]*=[^=]|\$std(?:out|err)[ \t]*=[^=]|(?:\$stdout|\$stderr|STDOUT|STDERR)\.reopen|\bSystem\.set(?:Out|Err)\b|\bConsole\.(?:SetOut|SetError|withOut|withErr)\b|\bfreopen[ \t]*\(|\bdup2[ \t]*\(|\bob_start[ \t]*\(|\bprintWriter[ \t]*\(|\bos\.Std(?:out|err)[ \t]*=[^=]|\blog\.SetOutput\b|\bconsole(?:\.log)?[ \t]*=[^=]"#),
            in_: f(r#"\bin[ \t]+\z"#),
            for_word: f(r#"\bfor\b"#),
            in_word: f(r#"\bin\b"#),
            member_call: f(r#"^(?:\.(?:includes|contains|Contains|include\?|member\?|indexOf|IndexOf)[ \t]*\()"#),
            member_of: f(r#"(?:\bslices\.Contains[ \t]*\([ \t]*|\bin_array[ \t]*\([^()\n]*,[ \t]*\$)\z"#),
            loop_: f(r#"^(?:[ \t]*for(?:each)?[ \t]*\(?[A-Za-z0-9_$,&*<>:=.\[\] \t]*(?:\b(?:in|of|range)[ \t]|:|<-)[ \t]*&?\z)"#),
            loop_after: f(r#"^(?:(?:\.iter\(\))?[ \t]*\)?[ \t]*([{:]))"#),
            loop_php: f(r#"^(?:[ \t]*foreach[ \t]*\([ \t]*\$\z)"#),
            loop_php_after: f(r#"^(?:[ \t]+as[ \t]+[A-Za-z0-9_$&=> \t]+\)[ \t]*(\{))"#),
            gets: f(r#"(?i)(?:get[a-z_]*|opt[a-z]*|fetch|dig|value|path|at)[ \t]*\z"#),
            ruby_call: f(r#"^(?:[ \t]*(?:@?[a-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)?([A-Za-z0-9_.:]+)[ \t]+[^ \t=({])"#),
            define: f(r#"^(?:[ \t]*#[ \t]*(?:define|undef|ifdef|ifndef)[ \t]+([A-Za-z_][A-Za-z0-9_]*))"#),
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
pub(crate) struct File<'a> {
    pub(crate) suffix: &'a str,
    pub(crate) text: String,
    /// The strings, with their quotes.
    pub(crate) strings: Vec<(usize, usize)>,
    /// The text with its comments blanked; `bare`: its strings too.
    pub(crate) code: String,
    pub(crate) bare: String,
    pub(crate) starts: Vec<usize>,
    moves_output: bool,
    brackets: OnceCell<(Vec<usize>, Vec<Option<usize>>)>,
    closers: OnceCell<HashMap<usize, usize>>,
    words: OnceCell<HashMap<String, Vec<usize>>>,
    ends: OnceCell<Vec<usize>>,
}

const DEEPEST: usize = 8;

/// `whole_templates`: JavaScript with the backticks of a template inside a template blanked, so the outer one is a
/// single string. With `code` the words of the inner ones are blanked too, and what they interpolate stays. ASCII.
pub(crate) fn whole_templates(text: String, code: bool) -> String {
    static NESTED: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    if !NESTED.get_or_init(|| Regex::new(r"\$\{[^`}]*`").unwrap()).is_match(&text) {
        return text;
    }
    let (mut inner, mut at) = (vec![], 0);
    while let Some(m) = rx().tokens_js.find_at(&text, at) {
        at = m.end();
        if m.as_str().starts_with('`') && m.as_str().contains("${") {
            let mut found = vec![];
            let Some(end) = template(text.as_bytes(), m.start(), &mut found, 0, code) else { break };
            inner.extend(found);
            at = end;
        }
    }
    let mut out = text.into_bytes();
    for i in inner {
        if out[i] != b'\n' {
            out[i] = b' ';
        }
    }
    String::from_utf8(out).unwrap()
}

/// `_template`: the end of the template that opens at `at`; in `inner` the backticks of those inside it and, with
/// `words`, what they hold beside code.
fn template(b: &[u8], at: usize, inner: &mut Vec<usize>, deep: usize, words: bool) -> Option<usize> {
    let mut i = at + 1;
    while i < b.len() {
        if words && deep > 0 && b[i] != b'`' {
            inner.extend(i..b.len().min(i + 1 + (b[i] == b'\\' || b[i..].starts_with(b"${")) as usize));
        }
        match b[i] {
            b'\\' => i += 2,
            b'`' => return Some(i + 1),
            b'$' if b.get(i + 1) == Some(&b'{') => {
                i += 2;
                let mut depth = 0i64;
                while i < b.len() {
                    match b[i] {
                        b'}' if depth == 0 => break,
                        b'}' => depth -= 1,
                        b'{' => depth += 1,
                        c @ (b'"' | b'\'') => {
                            let mut end = i + 1;
                            while end < b.len() && b[end] != c && b[end] != b'\n' {
                                end += if b[end] == b'\\' { 2 } else { 1 };
                            }
                            if b.get(end) == Some(&c) {
                                i = end;
                            }
                        }
                        b'`' => {
                            let end = if deep < DEEPEST { template(b, i, inner, deep + 1, words)? } else { return None };
                            inner.extend([i, end - 1]);
                            i = end - 1;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                if words && deep > 0 && i < b.len() {
                    inner.push(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// ASCII, each other character as `_`: the text that `File` takes the names of a file from, so a name is looked for in this.
pub(crate) fn folded(text: &str) -> std::borrow::Cow<'_, str> {
    if text.is_ascii() { text.into() } else { text.chars().map(|c| if c.is_ascii() { c } else { '_' }).collect::<String>().into() }
}

/// Whether the folded `text` holds the name. `_` is looked for as it is written: the `ρ` of `a.ρ` is folded to it.
pub(crate) fn holds_name(name: &str, text: &str, raw: &str) -> bool {
    memchr::memmem::find(if name.bytes().all(|b| b == b'_') { raw } else { text }.as_bytes(), name.as_bytes()).is_some()
}

impl<'a> File<'a> {
    pub(crate) fn new(text: &str, suffix: &'a str) -> File<'a> {
        let mut text = folded(text).into_owned();
        if JS.contains(&suffix) {
            text = whole_templates(crate::literals::plain(text, suffix), false);
        }
        let r = rx();
        let tokens = match suffix {
            ".py" => Some(&r.tokens_py),
            ".rb" | ".rake" => Some(&r.tokens_rb),
            ".php" => Some(&r.tokens_php),
            s if JS.contains(&s) => Some(&r.tokens_js),
            ".go" => Some(&r.tokens_go),
            ".json" => Some(&r.tokens_json),
            s if C_LIKE.contains(&s) => Some(&r.tokens_c),
            _ => None,
        };
        let (mut strings, mut code, mut bare, mut at) = (vec![], String::with_capacity(text.len()), String::with_capacity(text.len()), 0);
        let places = tokens.map_or(vec![], |t| {
            crate::literals::tokens(&text, suffix, |x, a, z| t.find_iter(&x[a..z]).map(|m| (a + m.start(), a + m.end())).collect())
        });
        for (start, end) in places {
            let token = &text[start..end];
            let between = &text[at..start];
            let blanked = blank(token);
            code.push_str(between);
            bare.push_str(between);
            if matches!(token.as_bytes()[0], b'"' | b'\'' | b'`' | b'r' | b'<') {
                strings.push((start, end));
                code.push_str(token);
                bare.push_str(&token[..1]);
                bare.push_str(&blanked[1..blanked.len() - 1]);
                bare.push_str(&token[token.len() - 1..]);
            } else {
                code.push_str(&blanked);
                bare.push_str(&blanked);
            }
            at = end;
        }
        code.push_str(&text[at..]);
        bare.push_str(&text[at..]);
        let starts = std::iter::once(0).chain(text.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i + 1)).collect();
        let moves_output = r.redirects.is_match(&code);
        File { suffix, text, strings, code, bare, starts, moves_output, brackets: OnceCell::new(), closers: OnceCell::new(), words: OnceCell::new(), ends: OnceCell::new() }
    }

    pub(crate) fn line_of(&self, position: usize) -> usize {
        self.starts.partition_point(|s| *s <= position) - 1
    }

    pub(crate) fn span(&self, line: usize) -> (usize, usize) {
        (self.starts[line], self.starts.get(line + 1).map_or(self.text.len(), |s| s - 1))
    }

    /// Each bracket's position, and the position of the one open after it.
    pub(crate) fn brackets(&self) -> &(Vec<usize>, Vec<Option<usize>>) {
        self.brackets.get_or_init(|| {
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
        })
    }

    /// The position of the bracket open around this one.
    pub(crate) fn opener(&self, position: usize) -> Option<usize> {
        let (places, tops) = self.brackets();
        let i = places.partition_point(|p| *p < position);
        if i == 0 { None } else { tops[i - 1] }
    }

    /// The position of the bracket that closes this one, or the end of the file.
    pub(crate) fn closer(&self, opener: usize) -> usize {
        let (places, tops) = self.brackets();
        let closers = self.closers.get_or_init(|| {
            let (mut out, mut stack) = (HashMap::new(), vec![]);
            for p in places {
                if matches!(self.byte(*p), b'(' | b'[' | b'{') {
                    stack.push(*p);
                } else if let Some(o) = stack.pop() {
                    out.insert(o, *p);
                }
            }
            out.extend(stack.into_iter().map(|o| (o, self.bare.len())));
            out
        });
        if let Some(at) = closers.get(&opener) {
            return *at;
        }
        let i = places.partition_point(|p| *p < opener);
        let around = if i == 0 { None } else { tops[i - 1] };
        (i + 1..places.len()).find(|j| tops[*j] == around).map_or(self.bare.len(), |j| places[j])
    }

    /// The positions where the code holds this word as one of its own. The file is read once for all its
    /// words: a pass that asks for the name on each of 20,000 lines stays linear.
    pub(crate) fn places(&self, word: &str) -> &[usize] {
        let all = self.words.get_or_init(|| {
            let mut out: HashMap<String, Vec<usize>> = HashMap::new();
            for (w, at, _) in crate::unseen::words(&self.bare) {
                match out.get_mut(w) {
                    Some(v) => v.push(at),
                    None => {
                        out.insert(w.to_string(), vec![at]);
                    }
                }
            }
            out
        });
        all.get(word).map_or(&[], |v| v)
    }

    /// The string literals that begin between these two positions.
    pub(crate) fn strings_from(&self, start: usize, end: usize) -> &[(usize, usize)] {
        let (a, b) = (self.strings.partition_point(|s| s.0 < start), self.strings.partition_point(|s| s.0 < end));
        &self.strings[a..b.max(a)]
    }

    /// The first line after this one (which has code) that stands further left, or the number of lines.
    pub(crate) fn dedent(&self, line: usize) -> usize {
        self.ends.get_or_init(|| {
            let (mut out, mut open) = (vec![self.starts.len(); self.starts.len()], vec![]);
            for n in 0..self.starts.len() {
                let (a, b) = self.span(n);
                let text = &self.bare[a..b];
                let indent = text.len() - text.trim_start_matches([' ', '\t']).len();
                if text.trim_matches([' ', '\t', '\r', '\n']).is_empty() {
                    continue;
                }
                while let Some((m, _)) = open.pop_if(|(_, i): &mut (usize, usize)| *i > indent) {
                    out[m] = n;
                }
                open.push((n, indent));
            }
            out
        })[line]
    }

    /// The string literal this position is in.
    pub(crate) fn string_at(&self, position: usize) -> Option<(usize, usize)> {
        let i = self.strings.partition_point(|s| s.0 <= position);
        (i > 0 && position < self.strings[i - 1].1).then(|| self.strings[i - 1])
    }

    /// Whether this text is one print or log call to the console, with no call nested in it.
    pub(crate) fn only_prints(&self, start: usize, end: usize) -> bool {
        let r = rx();
        let text = &self.code[start..end];
        !self.moves_output
            && r.prints.is_match(text)
            && !r.call_in_a_template.is_match(text)
            && r.file_argument.captures_iter(&self.bare[start..end]).all(|m| CONSOLE.contains(&&m[1]))
    }

    pub(crate) fn byte(&self, position: usize) -> u8 {
        self.bare.as_bytes()[position]
    }

    pub(crate) fn next_char(&self, position: usize) -> Option<u8> {
        self.bare.as_bytes()[position..].iter().copied().find(|b| !b" \t\r\n".contains(b))
    }

    pub(crate) fn previous_char(&self, position: usize) -> Option<u8> {
        self.bare.as_bytes()[..position].iter().rev().copied().find(|b| !b" \t\r\n".contains(b))
    }

    /// (name, its position, the position after the `=`) where the line declares a name.
    pub(crate) fn declares(&self, line: usize) -> Option<(&str, usize, usize)> {
        let r = rx();
        let (start, end) = self.span(line);
        let text = &self.bare[start..end];
        let re = match self.suffix {
            ".py" => &r.declares_py,
            ".rb" | ".rake" => &r.declares_rb,
            ".php" => &r.declares_php,
            s if JS.contains(&s) => &r.declares_js,
            ".go" => &r.declares_go,
            ".kt" | ".kts" | ".scala" | ".swift" => &r.declares_val,
            ".rs" => &r.declares_rs,
            s if C_LIKE.contains(&s) => &r.declares_typed,
            _ => return None,
        };
        let typed = std::ptr::eq(re, &r.declares_typed);
        if typed && let Some(m) = r.define.captures(text) {
            let name = m.get(1).unwrap();
            return Some((name.as_str(), start + name.start(), start + name.end()));
        }
        let m = re.captures(text)?;
        let (all, name) = (m.get(0).unwrap(), m.get(1).unwrap());
        if one_of(text.as_bytes().get(all.end()).copied(), b"=~>") {
            return None;
        }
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

    /// The display key string number `k` is the whole value of.
    pub(crate) fn display_value(&self, k: usize) -> Option<&str> {
        let r = rx();
        let (start, end) = self.strings[k];
        if !one_of(self.next_char(end), b",)}]") {
            return None;
        }
        let opener = self.opener(start);
        let bracket = opener.map(|o| self.byte(o));
        if k > 0 {
            let (a, b) = self.strings[k - 1];
            let key = self.text[a..b].trim_matches(['"', '\'', '`']);
            if r.key_separator.is_match(&self.bare[b..start]) && display_key(key) && one_of(self.previous_char(a), b"{,[(") {
                return (bracket == Some(b'{') || [".rb", ".rake", ".php", ".swift"].contains(&self.suffix)).then_some(key);
            }
        }
        let before = &self.bare[start.saturating_sub(200)..start];
        let equals = EQUALS_LANGUAGES.contains(&self.suffix);
        let mut m = if JS.contains(&self.suffix) || COLON_LANGUAGES.contains(&self.suffix) { r.key_colon.captures(before) } else { None };
        if m.is_none() && equals {
            m = r.key_equals.captures(before);
        }
        if m.is_none() && RUBY.contains(&self.suffix) {
            m = r.key_symbol.captures(before);
        }
        let (key, opener) = (m?.get(1).unwrap().as_str(), opener?);
        if !display_key(key) {
            return None;
        }
        let shown = if bracket == Some(b'(') {
            let head = &self.bare[opener.saturating_sub(200)..opener];
            // A key's label handed to a function that makes the key, and a parameter's default.
            r.callee.captures(head).is_some_and(|c| !r.selects.is_match(&c[1])) && !r.defines_function.is_match(head)
        } else {
            bracket == Some(b'{') && !(equals && self.suffix != ".cs")
        };
        shown.then_some(key)
    }

    /// The name of the plain list string number `k` is an element of, where that name selects no
    /// algorithm, and what it is.
    pub(crate) fn list_name(&self, k: usize) -> Option<(&str, Kind)> {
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
        if r.words.is_match(name) {
            return Some((name, Kind::Words));
        }
        (!r.selects.is_match(name)).then_some((name, Kind::List))
    }

    /// The variable the line declares, where its whole right-hand side is one string literal.
    pub(crate) fn declared_name(&self, line: usize, inside: &[usize]) -> Option<&str> {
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
    /// line that only prints or logs it. A string that holds it counts. A list may also be looped
    /// over to print it, one of words tested for membership.
    pub(crate) fn refers(&self, name: &str, kind: Kind) -> bool {
        let bytes = self.code.as_bytes();
        for (at, _) in self.code.match_indices(name) {
            let after = at + name.len();
            if word(at.checked_sub(1).and_then(|i| bytes.get(i))) || word(bytes.get(after)) {
                continue;
            }
            let line = self.line_of(at);
            let (start, end) = self.span(line);
            if end - start > LONGEST_LINE {
                return true;
            }
            if self.declares(line).is_some_and(|d| d.1 == at)
                || self.only_prints(start, end) && self.at_statement(line)
                || kind == Kind::Words && self.tests_membership(start, at, after)
                || kind != Kind::Var && self.loop_only_prints(line, at, after)
            {
                continue;
            }
            return true;
        }
        false
    }

    fn tests_membership(&self, start: usize, at: usize, after: usize) -> bool {
        let r = rx();
        let before = &self.bare[start..at];
        if r.member_call.is_match(&self.bare[after..(after + 40).min(self.bare.len())]) || r.member_of.is_match(before) {
            return true;
        }
        if ![".py", ".kt", ".kts"].contains(&self.suffix) || !r.in_.is_match(before) || one_of(self.next_char(after), b"[.(+|&-*%") {
            return false;
        }
        // `for w in words` is a loop; `for t in ts if t not in words` tests.
        r.for_word.find_iter(before).last().is_none_or(|m| r.in_word.find_iter(&before[m.end()..]).count() > 1)
    }

    /// Whether this is the list of a `for` loop whose body only prints.
    fn loop_only_prints(&self, mut line: usize, at: usize, after: usize) -> bool {
        let r = rx();
        let (start, end) = self.span(line);
        let (before, rest) = (&self.bare[start..at], &self.bare[after..end]);
        let (head, tail) = if self.suffix == ".php" { (&r.loop_php, &r.loop_php_after) } else { (&r.loop_, &r.loop_after) };
        let Some(m) = head.is_match(before).then(|| tail.captures(rest)).flatten() else { return false };
        if (&m[1] == ":") != (self.suffix == ".py") {
            return false;
        }
        let body = after + m.get(0).unwrap().end();
        let mut parts: Vec<(usize, usize)> = vec![];
        if self.suffix != ".py" {
            let close = self.closer(body - 1);
            let mut from = body;
            for i in body..close {
                if matches!(self.byte(i), b'\n' | b';') {
                    parts.push((from, i));
                    from = i + 1;
                }
            }
            parts.push((from, close));
        } else if !empty(&self.code[body..end]) {
            parts.push((body, end));
        } else {
            let indent = before.len() - before.trim_start_matches(blanks).len();
            while line + 1 < self.starts.len() {
                line += 1;
                let (start, end) = self.span(line);
                let text = &self.code[start..end];
                if !empty(text) {
                    if text.len() - text.trim_start_matches(blanks).len() <= indent {
                        break;
                    }
                    parts.push((start, end));
                }
            }
        }
        parts.iter().all(|(a, b)| empty(&self.code[*a..*b]) || self.only_prints(*a, *b))
    }

    /// Whether the file reads this display key (in lower case) back in a call that selects:
    /// `KeyEncapsulation(row["label"])`, `Kem.create(row.label)`, `encaps(cfg.get("label"))`.
    /// `lowered`: the code in lower case.
    pub(crate) fn selects_with(&self, key: &str, lowered: &str) -> bool {
        let r = rx();
        let code = self.code.as_bytes();
        for (at, _) in lowered.match_indices(key) {
            let (mut a, b) = (at, at + key.len());
            if word(code.get(b)) {
                continue;
            }
            let string = self.string_at(a);
            let inside = match string {
                Some((first, last)) if (a, b) == (first + 1, last - 1) => Some((first, last)),
                Some(_) => continue,
                None if RUBY.contains(&self.suffix) && a > 0 && code[a - 1] == b':' => Some((a - 1, b)),
                None => None,
            };
            let place = match inside {
                None => {
                    let before = &lowered[a.saturating_sub(4)..a];
                    a -= if before == "get_" { 4 } else if before.ends_with("get") { 3 } else { 0 };
                    if !lowered[..a].ends_with('.') && !lowered[..a].ends_with("->") {
                        continue;
                    }
                    a
                }
                Some((first, last)) => {
                    let Some(place) = self.opener(first) else { continue };
                    if self.previous_char(first) != Some(self.byte(place)) {
                        continue;
                    }
                    let read = match self.byte(place) {
                        b'[' => self.next_char(last) == Some(b']') && self.previous_char(place).is_some_and(|c| c.is_ascii_alphanumeric() || b"_)]".contains(&c)),
                        b'(' => r.gets.is_match(&self.bare[place.saturating_sub(60)..place]),
                        _ => false,
                    };
                    if !read {
                        continue;
                    }
                    place
                }
            };
            let mut opener = self.opener(place);
            while let Some(o) = opener {
                if self.byte(o) == b'(' && r.callee.captures(&self.bare[o.saturating_sub(200)..o]).is_some_and(|c| r.selects.is_match(&c[1])) {
                    return true;
                }
                opener = self.opener(o);
            }
            if RUBY.contains(&self.suffix) && r.ruby_call.captures(&self.bare[self.starts[self.line_of(place)]..place]).is_some_and(|c| r.selects.is_match(&c[1])) {
                return true;
            }
        }
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Var,
    List,
    Words,
}

fn word(b: Option<&u8>) -> bool {
    b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn empty(text: &str) -> bool {
    text.trim_matches([' ', '\t', '\r']).is_empty()
}

fn display_key(name: &str) -> bool {
    DISPLAY_KEYS.contains(&name.replace(['_', '-'], "").to_ascii_lowercase().as_str())
}

/// Whether a string literal that is the value or the default of an annotated Python name on this
/// line (from 1) names the algorithm: `alg: str = "ML-KEM-768"`, not `k: "MLKEM768Key"`.
pub fn value_names(text: &str, line: usize, algorithm: &str) -> bool {
    let f = File::new(text, ".py");
    if line == 0 || line > f.starts.len() {
        return false;
    }
    let (start, end) = f.span(line - 1);
    f.strings.iter().filter(|(a, b)| start <= *a && *a < end && *b <= end).any(|(a, b)| {
        let mut at = *a;
        while at > start && b"rRbBuUfF".contains(&f.byte(at - 1)) {
            at -= 1;
        }
        while f.previous_char(at) != Some(b'=') {
            match f.opener(at) {
                Some(o) => at = o,
                None => return false,
            }
        }
        crate::detect::names_algorithm(algorithm, &f.text[*a..*b])
    })
}

/// A constant other files may read: its row, its file, its name, whether its own file is still
/// to be read.
pub struct Constant {
    pub row: usize,
    pub path: String,
    pub name: String,
    pub own: bool,
}

struct Waiting<'a> {
    row: usize,
    path: &'a str,
    shape: &'static str,
    /// The names that must not be read, with their kind; the display keys.
    names: BTreeSet<(String, Kind)>,
    keys: BTreeSet<String>,
    /// Whether the row's own file counts.
    own: bool,
}

/// The rows (by file, with the file's text) whose line only declares or shows the algorithm, and
/// the constants that no file reads, get `offered`.
pub fn mark(findings: &mut [Finding], by_file: &[(String, String, Vec<usize>)], constants: &[Constant], files_read: &[String], files_skipped: &[String], root: &Path) {
    let suffixes: Vec<String> = by_file.iter().map(|(path, _, _)| crate::preproc::suffix_lower(path)).collect();
    let files: Vec<File> = by_file.iter().zip(&suffixes).map(|((_, text, _), s)| File::new(text, s)).collect();
    let mut wait: Vec<Waiting> = constants
        .iter()
        .map(|c| Waiting { row: c.row, path: &c.path, shape: "constant", names: [(folded(&c.name).into_owned(), Kind::Var)].into(), keys: BTreeSet::new(), own: c.own })
        .collect();
    for (f, (path, _, items)) in files.iter().zip(by_file) {
        for &row in items {
            let Some(line) = findings[row].line.checked_sub(1).filter(|l| *l < f.starts.len()) else { continue };
            let (start, end) = f.span(line);
            if end - start > LONGEST_LINE {
                continue;
            }
            let inside: Vec<usize> = (f.strings.partition_point(|s| s.0 < start)..f.strings.partition_point(|s| s.0 < end)).filter(|k| f.strings[*k].1 <= end).collect();
            if inside.is_empty() {
                continue;
            }
            if let Some(name) = f.declared_name(line, &inside) {
                wait.push(Waiting { row, path, shape: "declared_only", names: [(name.to_string(), Kind::Var)].into(), keys: BTreeSet::new(), own: true });
                continue;
            }
            let (mut keys, mut names) = (BTreeSet::new(), BTreeSet::new());
            let whole = &f.code[start..end];
            let mut left = whole.to_string();
            for &k in &inside {
                if let Some(key) = f.display_value(k) {
                    keys.insert(key.to_ascii_lowercase());
                } else if let Some((of, kind)) = f.list_name(k) {
                    names.insert((of.to_string(), kind));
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
            let algorithm = &findings[row].algorithm;
            if crate::detect::names_algorithm(algorithm, &left) || !crate::detect::names_algorithm(algorithm, whole) {
                continue;
            }
            let shape = if keys.is_empty() { "word_list" } else { "display_text" };
            wait.push(Waiting { row, path, shape, names, keys, own: true });
        }
    }
    let names: BTreeSet<&(String, Kind)> = wait.iter().flat_map(|w| &w.names).collect();
    let keys: BTreeSet<&str> = wait.iter().flat_map(|w| &w.keys).map(String::as_str).collect();
    if names.is_empty() && keys.is_empty() {
        return;
    }
    let at: HashMap<&str, usize> = by_file.iter().enumerate().map(|(i, (path, _, _))| (path.as_str(), i)).collect();
    // Each file once: the rows' own, the files read, the component files the scan does not read.
    let mut paths: Vec<String> = by_file.iter().map(|(p, _, _)| p.clone()).chain(constants.iter().map(|c| c.path.clone())).chain(files_read.iter().cloned()).collect();
    paths.extend(files_skipped.iter().filter(|p| UNREAD_COMPONENTS.contains(&crate::preproc::suffix_lower(p).as_str())).cloned());
    paths.sort();
    paths.dedup();
    let ask = |f: &File| -> (Vec<&(String, Kind)>, Vec<&str>) {
        let read = names.iter().copied().filter(|(n, kind)| f.refers(n, *kind)).collect();
        let is_code = f.suffix != ".json" && (JS.contains(&f.suffix) || C_LIKE.contains(&f.suffix) || [".py", ".rb", ".rake", ".php", ".go"].contains(&f.suffix));
        if keys.is_empty() || !is_code {
            return (read, vec![]);
        }
        let lowered = f.code.to_ascii_lowercase();
        (read, keys.iter().copied().filter(|k| f.selects_with(k, &lowered)).collect())
    };
    let answers = crate::each::par_map(&paths, |path| {
        let suffix = crate::preproc::suffix_lower(path);
        if PROSE.contains(&suffix.as_str()) || at.contains_key(path.as_str()) {
            return (vec![], vec![]);
        }
        let Ok(mut raw) = std::fs::read(root.join(path)) else { return (vec![], vec![]) };
        raw.retain(|b| *b != 0); // UTF-16
        let written = crate::text::decode_text_replace(&raw);
        let text = folded(&written);
        let lowered = if keys.is_empty() { String::new() } else { text.to_ascii_lowercase() };
        if !names.iter().any(|(n, _)| holds_name(n, &text, &written)) && !keys.iter().any(|k| holds_name(k, &lowered, &lowered)) {
            return (vec![], vec![]);
        }
        ask(&File::new(&text, &suffix))
    });
    let mut read: BTreeMap<&(String, Kind), BTreeSet<&str>> = BTreeMap::new();
    let mut selects: BTreeSet<&str> = BTreeSet::new();
    let own = files.iter().zip(by_file).map(|(f, (path, _, _))| (path.as_str(), ask(f)));
    for (path, (found, chosen)) in paths.iter().map(String::as_str).zip(answers).chain(own) {
        for name in found {
            read.entry(name).or_default().insert(path);
        }
        selects.extend(chosen);
    }
    let offered: Vec<(usize, &str)> = wait
        .iter()
        .filter(|w| !w.keys.iter().any(|k| selects.contains(k.as_str())) && !w.names.iter().any(|n| read.get(n).is_some_and(|by| by.iter().any(|p| w.own || *p != w.path))))
        .map(|w| (w.row, w.shape))
        .collect();
    for (row, shape) in offered {
        findings[row].extra.entry("offered").or_insert_with(|| json!(shape));
    }
}
