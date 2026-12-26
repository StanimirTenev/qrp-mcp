//! Row 1019 (qrp-mcp's `notuse`): an algorithm's word in a list, a description or a name is not a
//! use. `stopwords = ["and", "ecdsa"]`, a Terraform `description`, `rsaToken = "user-session"`, a
//! PEM marker only compared, `fn helper(rsa_config: &str)`. A row is closed only where the
//! detectors no longer give it once these texts and names are blanked.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::json;

use crate::declared::{C_LIKE, File, JS, Kind, LONGEST_LINE, PROSE, UNREAD_COMPONENTS, rx};
use crate::detect::{FileCtx, Finding, scan_source_file};
use crate::preproc::suffix_lower;

const HCL: [&str; 3] = [".tf", ".tfvars", ".hcl"];
/// No key of a C literal has a value: `display_value` answers none there.
const C: [&str; 8] = [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"];
const DATA: [&str; 3] = [".yaml", ".yml", ".toml"];

struct Re {
    hcl_text: Regex,
    data_text: Regex,
    data_list: Regex,
    data_key: Regex,
    data_item: Regex,
    key_of_a_list: Regex,
    may_show: Regex,
    may_list: Regex,
    may_name: Regex,
    plain: Regex,
    run: Regex,
    names_one: Regex,
    marker: Regex,
    holds: Regex,
    callee: Regex,
    harmless: Regex,
    compares: Regex,
    equals_after: Regex,
    equals_before: Regex,
    module_line: Regex,
    rs: Regex,
    go: Regex,
    py: Regex,
    ts: Regex,
}

fn re() -> &'static Re {
    static S: OnceLock<Re> = OnceLock::new();
    S.get_or_init(|| {
        let f = |p: &str| Regex::new(p).unwrap();
        Re {
            hcl_text: f(r#"(?:^|[{;])[ \t]*(?:description|error_message|title|display_name|comment)[ \t]*=[ \t]*(?:("(?:\\.|[^"\\])*")|<<-?[ \t]*([A-Za-z_][A-Za-z0-9_]*))"#),
            data_text: f(r#"^[ \t]*(?:-[ \t]+)?["']?(?:title|caption|description|tooltip|placeholder|help|help_?[tT]ext|display_?[nN]ame)["']?[ \t]*[:=][ \t]*([^ \t|>].*)$"#),
            data_list: f(r#"^[ \t]*(?:-[ \t]+)?["']?([A-Za-z0-9_.-]+)["']?[ \t]*[:=][ \t]*\[(.*)$"#),
            data_key: f(r#"^([ \t]*)(?:-[ \t]+)?["']?([A-Za-z0-9_.-]+)["']?[ \t]*:[ \t]*(?:#.*)?$"#),
            data_item: f(r#"^([ \t]*)-[ \t]+(.*)$"#),
            key_of_a_list: f(r#"(?:["']([A-Za-z0-9_-]+)["']|([A-Za-z_][A-Za-z0-9_]*))[ \t]*(?::|=>|=)[ \t\r\n]*\z"#),
            may_show: f(r#"(?i)label|title|caption|description|tooltip|placeholder|help|message|display|error_message|comment"#),
            may_list: f(r#"(?i)(?:words?|vocab|vocabulary|labels|titles|captions|descriptions|messages)["']?[ \t]*(?::|=)"#),
            may_name: f(r#"=[ \t]*&?["'`][^"'`]*["'`][ \t]*;?[ \t\r]*$|\([^()]*\b(?:str|string|String)\b"#),
            plain: f(r#"^[A-Za-z0-9 _.,:;'!?()-]{1,200}\z"#),
            run: f(r#"[A-Za-z0-9]{24,}|\.[A-Za-z0-9]{2,5}\z"#),
            // A text that names an algorithm is no plain text (`const SSH_ED25519 = 'ssh-ed25519'`).
            names_one: f(r#"(?i)(?:^|[^a-z])(?:rsa|dsa|ecdsa|ecdh|eddsa|dhe|ecdhe|diffie|elgamal|gost|ed25519|ed448|x25519|x448|curve25519|curve448|nistp|nistk|secp|sect|prime256|brainpool|p-?(?:256|384|521)|(?:rs|es|ps)(?:256|384|512)|ml-?(?:kem|dsa)|slh|kem|kyber|dilithium|falcon|fn-?dsa|sphincs|xmss|frodo|hqc|mceliece|ntru|sntrup|bike)|(?:^|[^a-z])(?:dh|ec|ecc|lms|hss|sm2|sm9)(?:[^a-z]|$)"#),
            marker: f(r#"-----(?:BEGIN|END) [A-Z0-9 ]+-----(?:\\[rn])*\z"#),
            holds: f(r#"(?i)key|priv|pub|pem|der|path|file|pass|secret|bits|size|len|curve|cert|oid|alg|kem|kex|cipher|scheme|hash|sig|mode|pad|type|kind|method|suite|param|group|jwk|url|uri"#),
            callee: f(r#"([A-Za-z0-9_.:$]+)!?[ \t]*\z"#),
            harmless: f(r#"(?i)hmac|hash|sha[0-9]|md5|blake|print|format|debug|trace|(?:^|[.:_])(?:log|info|warn|error)\z"#),
            compares: f(r#"(?i)(?:starts_?with|ends_?with|hasprefix|hassuffix|includes|contains|indexof|equals|strn?cmp|memcmp|strstr|bytes\.equal)\z"#),
            equals_after: f(r#"[ \t]*[!=]==?"#),
            equals_before: f(r#"[!=]==?[ \t]*\z"#),
            module_line: f(r#"[ \t]*(?:export[ \t]*\{|import\b|module\.exports)"#),
            rs: f(r#"(?:^|[(,])[ \t]*(?:mut[ \t]+)?([a-z_][a-z0-9_]*)[ \t]*:[ \t]*(?:&(?:'[a-z_]+[ \t]+)?str|&?String)[ \t]*"#),
            go: f(r#"(?:^|[(,])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]+string[ \t]*"#),
            py: f(r#"(?:^|[(,])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*str[ \t]*"#),
            ts: f(r#"(?:^|[(,])[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)\??[ \t]*:[ \t]*string[ \t]*"#),
        }
    })
}

/// A span to blank: the rule, the name or key that must not be read back, whether it may close a
/// post-quantum row.
struct Span {
    at: (usize, usize),
    rule: &'static str,
    name: Option<(String, Kind)>,
    key: Option<String>,
    pqc: bool,
}

struct Texts<'a> {
    f: File<'a>,
    spans: Vec<Span>,
}

fn tail(text: &str) -> &str {
    &text[text.len().saturating_sub(200)..]
}

impl<'a> Texts<'a> {
    fn new(text: &str, ext: &'a str, rows: &BTreeSet<usize>) -> Texts<'a> {
        let mut t = Texts { f: File::new(text, ext), spans: vec![] };
        let lines: Vec<usize> = rows.iter().copied().filter(|n| *n < t.f.starts.len() && t.f.span(*n).1 - t.f.span(*n).0 <= LONGEST_LINE).collect();
        if HCL.contains(&ext) {
            t.terraform();
        } else {
            for n in lines {
                if DATA.contains(&ext) { t.data(n) } else { t.code(n) }
            }
        }
        t
    }

    fn push(&mut self, a: usize, b: usize, rule: &'static str, name: Option<(String, Kind)>, key: Option<String>, pqc: bool) {
        self.spans.push(Span { at: (a, b), rule, name, key, pqc });
    }

    fn terraform(&mut self) {
        let mut ends = 0;
        for n in 0..self.f.starts.len() {
            let (start, end) = self.f.span(n);
            if start < ends {
                continue;
            }
            let line = self.f.text[start..end].to_string();
            for m in re().hcl_text.captures_iter(&line) {
                if let Some(s) = m.get(1) {
                    if !s.as_str().contains("${") {
                        self.push(start + s.start() + 1, start + s.end() - 1, "display_text", None, None, true);
                    }
                    continue;
                }
                let close = Regex::new(&format!(r"(?m)^[ \t]*{}[ \t\r]*$", &m[2])).unwrap();
                ends = close.find_at(&self.f.text, end).map_or(self.f.text.len(), |c| c.start());
                if !self.f.text[end..ends].contains("${") {
                    self.push(end, ends, "display_text", None, None, true);
                }
            }
        }
    }

    fn data(&mut self, n: usize) {
        let r = re();
        let (start, end) = self.f.span(n);
        let toml = self.f.suffix == ".toml";
        let text = self.f.text[start..end].to_string();
        if let Some(m) = r.data_text.captures(&text) {
            return self.push(start + m.get(1).unwrap().start(), end, "display_text", None, None, false);
        }
        if let Some(m) = r.data_list.captures(&text) {
            if rx().words.is_match(&m[1]) {
                self.push(start + m.get(2).unwrap().start(), end, "word_list", None, Some(m[1].to_ascii_lowercase()), false);
            }
            return;
        }
        let item = if toml { None } else { r.data_item.captures(&text) };
        for up in (n.saturating_sub(1999)..n).rev() {
            let (a, b) = self.f.span(up);
            let line = self.f.text[a..b].to_string();
            let Some(item) = &item else {
                let opens = r.data_list.captures(&line);
                if let Some(o) = opens.as_ref().filter(|o| !o[2].contains(']') && rx().words.is_match(&o[1])) {
                    self.push(start, end, "word_list", None, Some(o[1].to_ascii_lowercase()), false);
                }
                if opens.is_some() || line.contains(['=', ']', ':']) {
                    return;
                }
                continue;
            };
            if let Some(key) = r.data_key.captures(&line).filter(|k| k[1].len() <= item[1].len()) {
                if rx().words.is_match(&key[2]) {
                    self.push(start + item.get(2).unwrap().start(), end, "word_list", None, Some(key[2].to_ascii_lowercase()), false);
                }
                return;
            }
            let sibling = r.data_item.captures(&line).is_some_and(|o| o[1].len() == item[1].len());
            if !line.trim_matches([' ', '\t', '\r']).is_empty() && !sibling && !line.trim_start_matches([' ', '\t']).starts_with('#') {
                return;
            }
        }
    }

    fn code(&mut self, n: usize) {
        let r = re();
        let (start, end) = self.f.span(n);
        let strings = &self.f.strings;
        let inside: Vec<usize> = (strings.partition_point(|s| s.0 < start)..strings.partition_point(|s| s.0 < end)).filter(|k| strings[*k].1 <= end).collect();
        if let Some(name) = self.f.declared_name(n, &inside).map(str::to_string) {
            let (a, b) = self.f.strings[inside[0]];
            let value = self.f.text[a..b].trim_matches(['"', '\'', '`']);
            let marker = r.marker.is_match(value);
            let plain = r.plain.is_match(value) && value.bytes().any(|c| c.is_ascii_lowercase()) && !r.run.is_match(value) && !r.holds.is_match(&name)
                && !r.names_one.is_match(value);
            if marker || plain {
                self.name(&name, if marker { "marker" } else { "text" });
            }
            return;
        }
        let mut found = vec![];
        for &k in &inside {
            let (a, b) = self.f.strings[k];
            if let Some(key) = self.f.display_value(k) {
                if !key.eq_ignore_ascii_case("text") {
                    found.push((a + 1, b - 1, "display_text", None, Some(key.to_ascii_lowercase())));
                }
                continue;
            }
            match self.f.list_name(k) {
                Some((name, Kind::Words)) => found.push((a + 1, b - 1, "word_list", Some((name.to_string(), Kind::Words)), None)),
                Some(_) => {}
                None => {
                    let Some(opener) = self.f.opener(a).filter(|o| self.f.byte(*o) == b'[') else { continue };
                    if !matches!(self.f.next_char(b), Some(b',' | b']')) || !matches!(self.f.previous_char(a), Some(b'[' | b',')) {
                        continue;
                    }
                    let Some(m) = r.key_of_a_list.captures(tail(&self.f.code[..opener])) else { continue };
                    let key = m.get(1).or(m.get(2)).unwrap().as_str();
                    if !m[0].trim_end_matches([' ', '\t', '\r', '\n']).ends_with('=') && rx().words.is_match(key) {
                        found.push((a + 1, b - 1, "word_list", None, Some(key.to_ascii_lowercase())));
                    }
                }
            }
        }
        for (a, b, rule, name, key) in found {
            self.push(a, b, rule, name, key, false);
        }
        let parameters = match self.f.suffix {
            ".rs" => &r.rs,
            ".go" => &r.go,
            ".py" => &r.py,
            ".ts" | ".tsx" | ".mts" | ".cts" => &r.ts,
            _ => return,
        };
        let line = &self.f.bare[start..end];
        let names: Vec<String> = parameters
            .captures_iter(line)
            .filter(|m| matches!(line.as_bytes().get(m.get(0).unwrap().end()), None | Some(b',' | b')')))
            .filter(|m| {
                let opener = self.f.opener(start + m.get(1).unwrap().start());
                opener.is_some_and(|o| self.f.byte(o) == b'(' && rx().defines_function.is_match(tail(&self.f.bare[..o]))) && !r.holds.is_match(&m[1])
            })
            .map(|m| m[1].to_string())
            .collect();
        for name in names {
            self.name(&name, "parameter");
        }
    }

    /// The name blanked wherever it stands, if every read of it is one its kind allows.
    fn name(&mut self, name: &str, kind: &str) {
        let r = re();
        let f = &self.f;
        let word = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'));
        let bytes = f.code.as_bytes();
        let mut places = vec![];
        for (a, _) in f.code.match_indices(name) {
            let b = a + name.len();
            if a > 0 && word(bytes.get(a - 1)) || word(bytes.get(b)) || f.string_at(a).is_some_and(|s| f.text.as_bytes()[s.0] != b'`') {
                continue;
            }
            places.push((a, b));
            let (start, end) = f.span(f.line_of(a));
            if f.declares(f.line_of(a)).is_some_and(|d| d.1 == a) {
                continue;
            }
            let mut opener = f.opener(a);
            let head = |o: usize| tail(&f.bare[..o]);
            if kind == "parameter" && opener.is_some_and(|o| rx().defines_function.is_match(head(o))) || f.only_prints(start, end) {
                continue;
            }
            let callee = |o: Option<usize>| o.filter(|o| f.byte(*o) == b'(').and_then(|o| r.callee.captures(head(o))).map(|c| c[1].to_string());
            let allowed = match kind {
                "parameter" => callee(opener).is_some_and(|c| r.harmless.is_match(&c)),
                "marker" => {
                    callee(opener).is_some_and(|c| r.compares.is_match(&c))
                        || r.module_line.is_match(&f.bare[start..end])
                        || r.equals_after.is_match(&f.bare[b..end])
                        || r.equals_before.is_match(&f.bare[start..a])
                }
                _ => {
                    let mut free = true;
                    while let Some(o) = opener {
                        free &= !callee(opener).is_some_and(|c| rx().selects.is_match(&c) && !r.harmless.is_match(&c));
                        opener = f.opener(o);
                    }
                    free
                }
            };
            if !allowed {
                return;
            }
        }
        for (a, b) in places {
            self.push(a, b, "name_of_a_text", None, None, true);
        }
    }
}

/// `_named_in`: the line and algorithm of every use the pattern rules find in these lines.
fn named_in(rel_path: &str, ext: &str, lines: &[String]) -> HashSet<(usize, String)> {
    let raw = lines.join("\n");
    let ctx = FileCtx { rel_path, ext, in_test_code: false, lines, raw: raw.as_bytes() };
    let source = crate::claim::claim().source_ext.contains(ext);
    let mut rows = scan_source_file(&ctx, !source);
    if !source {
        rows.extend(crate::passes060::iac_algorithm_rows(rel_path, lines, false));
    }
    rows.into_iter().filter(|f| f.evidence_kind != "comment" && f.evidence_kind != "ban").map(|f| (f.line, f.algorithm)).collect()
}

/// The rows closed: their index and rule.
pub fn closed(rows: &[&Finding], files_read: &[String], files_skipped: &[String], root: &Path) -> Vec<(usize, &'static str)> {
    let r = re();
    let mut by_file: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let ext = suffix_lower(&row.path);
        let e = ext.as_str();
        if row.evidence_kind != "comment" && row.evidence_kind != "ban" && !row.algorithm.is_empty()
            && (HCL.contains(&e) || DATA.contains(&e) || JS.contains(&e) || C_LIKE.contains(&e) || [".py", ".rb", ".rake", ".php", ".go", ".json"].contains(&e))
        {
            by_file.entry(row.path.clone()).or_default().push(i);
        }
    }
    let paths: Vec<String> = by_file.keys().cloned().collect();
    let exts: BTreeMap<&str, String> = paths.iter().map(|p| (p.as_str(), suffix_lower(p))).collect();
    let texts: Vec<Option<(Texts, Vec<String>)>> = crate::text::par_map(&paths, |path| {
        let ext = exts[path.as_str()].as_str();
        let raw = std::fs::read(root.join(path)).ok()?;
        let lines = crate::text::splitlines(&crate::text::decode_text(&raw));
        let lists = lines.iter().any(|l| r.may_list.is_match(l));
        let items = &by_file[path];
        let candidate = |line: &str| HCL.contains(&ext) || lists || !C.contains(&ext) && r.may_show.is_match(line) || !DATA.contains(&ext) && r.may_name.is_match(line);
        if !items.iter().any(|i| rows[*i].line.checked_sub(1).and_then(|n| lines.get(n)).is_some_and(|l| candidate(l))) {
            return None;
        }
        let at = items.iter().filter_map(|i| rows[*i].line.checked_sub(1)).collect();
        let t = Texts::new(&lines.join("\n"), ext, &at);
        (!t.spans.is_empty()).then_some((t, lines))
    });
    let spans = || texts.iter().flatten().flat_map(|(t, _)| &t.spans);
    let names: BTreeSet<&(String, Kind)> = spans().filter_map(|s| s.name.as_ref()).collect();
    let keys: BTreeSet<&str> = spans().filter_map(|s| s.key.as_deref()).collect();
    let (mut read, mut selects) = (BTreeSet::new(), BTreeSet::new());
    if !names.is_empty() || !keys.is_empty() {
        let mut all: Vec<String> = files_read.iter().chain(files_skipped.iter().filter(|p| UNREAD_COMPONENTS.contains(&suffix_lower(p).as_str()))).cloned().collect();
        all.sort();
        all.dedup();
        let answers = crate::text::par_map(&all, |path| {
            let suffix = suffix_lower(path);
            if PROSE.contains(&suffix.as_str()) {
                return (vec![], vec![]);
            }
            let Ok(mut raw) = std::fs::read(root.join(path)) else { return (vec![], vec![]) };
            raw.retain(|b| *b != 0);
            let lowered = raw.to_ascii_lowercase();
            let holds = |data: &[u8], n: &str| memchr::memmem::find(data, n.as_bytes()).is_some();
            if !names.iter().any(|(n, _)| holds(&raw, n)) && !keys.iter().any(|k| holds(&lowered, k)) {
                return (vec![], vec![]);
            }
            let f = File::new(&crate::text::decode_text_replace(&raw), &suffix);
            let code = suffix != ".json" && (JS.contains(&suffix.as_str()) || C_LIKE.contains(&suffix.as_str()) || [".py", ".rb", ".rake", ".php", ".go"].contains(&suffix.as_str()));
            let low = f.code.to_ascii_lowercase();
            (
                names.iter().copied().filter(|(n, kind)| f.refers(n, *kind)).collect::<Vec<_>>(),
                keys.iter().copied().filter(|k| code && f.selects_with(k, &low)).collect::<Vec<_>>(),
            )
        });
        for (n, k) in answers {
            read.extend(n);
            selects.extend(k);
        }
    }
    let mut out = vec![];
    for (path, entry) in paths.iter().zip(&texts) {
        let Some((t, lines)) = entry else { continue };
        let mut text = t.f.text.clone();
        let mut rules: BTreeMap<usize, Vec<(&'static str, bool)>> = BTreeMap::new();
        for s in t.spans.iter().filter(|s| !s.name.as_ref().is_some_and(|n| read.contains(n)) && !s.key.as_deref().is_some_and(|k| selects.contains(k))) {
            let (a, b) = s.at;
            let fill = if s.rule == "name_of_a_text" { 'x' } else { ' ' };
            let blank: String = text[a..b].chars().map(|c| if c == '\n' { c } else { fill }).collect();
            text.replace_range(a..b, &blank);
            for line in t.f.line_of(a)..=t.f.line_of(a.max(b.saturating_sub(1))) {
                rules.entry(line + 1).or_default().push((s.rule, s.pqc));
            }
        }
        let found: Vec<usize> = by_file[path].iter().copied().filter(|i| rules.contains_key(&rows[*i].line)).collect();
        if found.is_empty() {
            continue;
        }
        let ext = exts[path.as_str()].as_str();
        let blanked: Vec<String> = text.split('\n').map(str::to_string).collect();
        let (without, before) = (named_in(path, ext, &blanked), named_in(path, ext, lines));
        for i in found {
            let place = (rows[i].line, rows[i].algorithm.clone());
            let post_quantum = crate::classifier::is_pqc_scheme(&place.1);
            if let Some((rule, _)) = rules[&place.0].iter().find(|(_, pqc)| *pqc || !post_quantum) {
                if before.contains(&place) && !without.contains(&place) {
                    out.push((i, *rule));
                }
            }
        }
    }
    out
}

/// Close the rows whose algorithm only such a text or name says.
pub fn mark(source: &mut [Finding], iac: &mut [Finding], files_read: &[String], files_skipped: &[String], root: &Path) {
    let rows: Vec<&Finding> = source.iter().chain(iac.iter()).collect();
    let found = closed(&rows, files_read, files_skipped, root);
    let first = source.len();
    for (i, rule) in found {
        let row = if i < first { &mut source[i] } else { &mut iac[i - first] };
        row.set_kind("comment");
        row.extra.insert("not_a_use_rule".into(), json!(rule));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    /// The inputs of tests/test_batch062_1019.py with Python's answers (tests/_cases_1019.py).
    #[test]
    fn r1019_a_word_in_a_list_a_description_or_a_name_is_not_a_use() {
        let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/fixtures/row1019.json")).unwrap();
        assert!(cases.len() > 50);
        let mut wrong = vec![];
        for case in &cases {
            let doc = crate::testtree::document(&case["files"]);
            let got = json!([doc["summary"], doc["findings"], doc["evidence"]["source_code"], doc["evidence"]["iac"], doc["named_but_not_used_lines"]]);
            let want = json!([case["summary"], case["findings"], case["source_code"], case["iac"], case["named_but_not_used_lines"]]);
            if got != want {
                wrong.push(format!("{}\n got {got}\nwant {want}", case["name"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
