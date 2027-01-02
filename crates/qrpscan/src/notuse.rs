//! Row 1019 (qrp-mcp's `notuse`): an algorithm's word in a list, a description or a name is not a
//! use. `stopwords = ["and", "ecdsa"]`, a Terraform `description`, `rsaToken = "user-session"`, a
//! PEM marker only compared, `fn helper(rsa_config: &str)`. A row is closed only where the
//! detectors no longer give it once these texts and names are blanked.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::bodies::Tree;
use crate::declared::{C_LIKE, File, JS, Kind, LONGEST_LINE, PROSE, UNREAD_COMPONENTS, holds_name, rx};
use crate::detect::{FileCtx, Finding, scan_source_file};
use crate::preproc::suffix_lower;

const HCL: [&str; 3] = [".tf", ".tfvars", ".hcl"];
/// No key of a C literal has a value: `display_value` answers none there.
const C: [&str; 8] = [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".inc"];
const DATA: [&str; 3] = [".yaml", ".yml", ".toml"];
/// A table of short codes (`place_code`): the lines looked at on each side, the other codes it takes, the codes of one
/// window, and the words of cryptography that are no such code.
const CODES_NEAR: usize = 120;
const CODES_LEAST: usize = 20;
const CODES_LIMIT: usize = 4000;
const CRYPTO_CODES: &[&str] = &["3DE", "AEA", "AES", "ARC", "BLS", "CBC", "CCM", "CFB", "CHA", "CMS", "CRL", "CSR", "CTR", "DER", "DES", "DH", "DHE", "DSA", "DSS", "EAX", "EC", "ECB", "ECC", "ENC", "ES2", "ES3", "ES5", "GCM", "GOS", "HKD", "HMA", "HQC", "HSS", "IKE", "JWE", "JWK", "JWS", "JWT", "KDF", "KEM", "KEX", "KEY", "KW", "KZG", "LMS", "MAC", "MD", "MD2", "MD4", "MD5", "NTR", "OCB", "OFB", "OID", "OKP", "PBE", "PEM", "PGP", "PKI", "PRF", "PS2", "PS3", "PS5", "PSK", "PSS", "RC2", "RC4", "RC5", "RC6", "RNG", "RS1", "RS2", "RS3", "RS5", "RSA", "SHA", "SIG", "SIV", "SM2", "SM3", "SM4", "SM9", "SRP", "SSH", "SSL", "TLS", "X25", "X44", "XOF", "XTS"];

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
    code: Regex,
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
            code: f(r#""((?:[A-Z]{2}[- ])?[A-Z0-9]{2,3})"|'((?:[A-Z]{2}[- ])?[A-Z0-9]{2,3})'"#),
            rs: f(r#"(?:^|[(,])[ \t]*(?:mut[ \t]+)?([a-z_][a-z0-9_]*)[ \t]*:[ \t]*(?:&(?:'[a-z_]+[ \t]+)?str|&?String)[ \t]*"#),
            go: f(r#"(?:^|[(,])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]+string[ \t]*"#),
            py: f(r#"(?:^|[(,])[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*str[ \t]*"#),
            ts: f(r#"(?:^|[(,])[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)\??[ \t]*:[ \t]*string[ \t]*"#),
        }
    })
}

/// A text that is only a short code: where, its last part, and its form -- length, the separator, what stands before it
/// in its brackets or list, and what follows.
type Code = (usize, usize, String, (usize, char, String, char));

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
                t.place_codes(n);
            }
        }
        t
    }

    fn push(&mut self, a: usize, b: usize, rule: &'static str, name: Option<(String, Kind)>, key: Option<String>, pqc: bool) {
        self.spans.push(Span { at: (a, b), rule, name, key, pqc });
    }

    fn line_codes(&self, n: usize) -> Vec<Code> {
        let (start, end) = self.f.span(n);
        let text = &self.f.text[start..end];
        let mut out = vec![];
        for m in re().code.captures_iter(text) {
            let (whole, code) = (m.get(0).unwrap(), m.get(1).or(m.get(2)).unwrap());
            let split = code.len() > 3;
            let head = &text[..whole.start()];
            let lead = head[head.rfind([',', '(', '[', '{']).map_or(0, |i| i + 1)..].trim_matches([' ', '\t']);
            if !lead.is_empty() && (!lead.ends_with([':', '=', '>', '-']) || lead.ends_with("==")) {
                continue; // `case "RC4":`, `mode == "RC4"`: a choice
            }
            let follows = text[whole.end()..].trim_start_matches([' ', '\t', '\r']).chars().next();
            let follows = follows.filter(|c| ![')', ']', '}'].contains(c)).unwrap_or(',');
            let sep = if split { code.as_str().as_bytes()[2] as char } else { '\0' };
            out.push((start + code.start(), start + code.end(), code.as_str()[if split { 3 } else { 0 }..].to_string(), (code.len(), sep, lead.to_string(), follows)));
        }
        out
    }

    /// `_place_codes`: the row's code in a table with at least twenty others that are no word of cryptography.
    fn place_codes(&mut self, n: usize) {
        let here: Vec<Code> = self.line_codes(n).into_iter().filter(|c| CRYPTO_CODES.contains(&c.2.as_str())).collect();
        if here.is_empty() {
            return;
        }
        let mut near: Vec<Code> = vec![];
        for k in n.saturating_sub(CODES_NEAR)..self.f.starts.len().min(n + CODES_NEAR + 1) {
            if self.f.span(k).1 - self.f.span(k).0 <= LONGEST_LINE && near.len() < CODES_LIMIT {
                near.extend(self.line_codes(k));
            }
        }
        let (start, end) = self.f.span(n);
        let mut found = vec![];
        for (a, b, _, form) in &here {
            let others: BTreeSet<&str> = near.iter().filter(|c| c.3 == *form).map(|c| &self.f.text[c.0..c.1]).collect();
            let crypto = others.iter().filter(|w| CRYPTO_CODES.contains(&w[w.len().saturating_sub(3)..].trim_start_matches(['-', ' ']))).count();
            if others.len() - crypto < CODES_LEAST || crypto * 5 > others.len() {
                continue;
            }
            found.push((*a, *b));
            // The label that begins with the code: `KZG (Kitzingen, Bavaria, DE)`.
            let (code, line) = (&self.f.text[*a..*b], &self.f.text[start..end]);
            for (i, _) in line.match_indices(code) {
                let rest = &line[i + code.len()..];
                if line[..i].ends_with(['"', '\'']) && rest.starts_with(' ') && rest[1..].chars().next().is_some_and(|c| !c.is_ascii_alphanumeric()) {
                    found.push((start + i, start + i + code.len()));
                }
            }
        }
        for (a, b) in found {
            self.push(a, b, "place_code", None, None, true);
        }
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
    let texts: Vec<Option<(Texts, Vec<String>)>> = crate::each::par_map(&paths, |path| {
        let ext = exts[path.as_str()].as_str();
        let raw = std::fs::read(root.join(path)).ok()?;
        let lines = crate::text::splitlines(&crate::text::decode_text(&raw));
        let lists = lines.iter().any(|l| r.may_list.is_match(l));
        let items = &by_file[path];
        let candidate = |line: &str| HCL.contains(&ext) || lists || r.code.is_match(line) || !C.contains(&ext) && r.may_show.is_match(line) || !DATA.contains(&ext) && r.may_name.is_match(line);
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
        let answers = crate::each::par_map(&all, |path| {
            let suffix = suffix_lower(path);
            if PROSE.contains(&suffix.as_str()) {
                return (vec![], vec![]);
            }
            let Ok(mut raw) = std::fs::read(root.join(path)) else { return (vec![], vec![]) };
            raw.retain(|b| *b != 0);
            let written = crate::text::decode_text_replace(&raw);
            let text = crate::declared::folded(&written);
            let lowered = text.to_ascii_lowercase();
            if !names.iter().any(|(n, _)| holds_name(n, &text, &written)) && !keys.iter().any(|k| holds_name(k, &lowered, &lowered)) {
                return (vec![], vec![]);
            }
            let f = File::new(&text, &suffix);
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

// -- Row 1031: use or mention (the second half of `notuse.py`), function by function -------------
const SETS: &[&str] = &["algorithm", "algorithms", "cipher", "ciphers", "ciphersuites", "curve", "curves", "group", "groups", "padding", "scheme", "sigalgs"];
const DESCRIBES: &[&str] = &["desc", "descriptor", "impl", "method", "ops", "vtable"];
const CONVERTS: &[&str] = &["alg", "algorithm", "algorithms", "id", "identifier", "kind", "name", "oid", "type"];
const PARTS: &[&str] = &["args", "attribute", "attributes", "block", "comparator", "converter", "deserializer", "entry", "event", "factory", "formatter", "info", "listener", "message", "msg", "packet", "parms", "point", "record", "reply", "request", "response", "serializer", "session", "value"];
const EXPORTS: &[&str] = &["export", "marshal", "serialize"];
const FORMS: &[&str] = &["array", "base64", "bin", "blob", "buffer", "bytes", "der", "hex", "json", "jwk", "jwks", "mpint", "name", "nid", "oid", "pem", "slice", "str", "string", "text"];
const RECORDS: &[&str] = &["attribute", "attributes", "capabilities", "capability", "descriptor", "entry", "info", "mechanism", "mechanisms"];
const CHOSEN_BY: &[&str] = &["attribute", "attributes", "curve", "curves", "scheme", "schemes", "suite"];
/// An object that only names an algorithm or holds its parameters: `RSA_SignMechanism(...)`, `MlDsaConstants mode(m)`.
const ONLY_NAMES: &[&str] = &["algorithm", "algorithms", "constants", "identifier", "mechanism", "mechanisms", "oid"];
const ONLY_NAMES_CPP: &[&str] = &["algorithm", "algorithms", "constants", "identifier", "info", "mechanism", "mechanisms", "mode", "oid", "parameters", "params", "traits"];
const LOOKUPS: &[&str] = &["by", "create", "find", "for", "from", "get", "lookup", "new", "of", "parse", "try", "value"];
const NUMBERED: &[&str] = &["message", "msg", "packet"];
const CHECKS: &[&str] = &["check", "ensure", "valid", "validate"];
const OPERATES: &[&str] = &["newkeys", "accept", "agree", "agreement", "begin", "build", "check", "compute", "connect", "create", "decaps", "decapsulate", "decapsulation", "decipher", "decode", "decrypt", "decryptor", "derive", "digest", "encaps", "encapsulate", "encapsulation", "encipher", "encrypt", "encryptor", "exchange", "final", "finalize", "from", "gen", "generate", "genkey", "handshake", "hash", "hexdigest", "hmac", "import", "init", "instance", "issue", "keygen", "keypair", "load", "mac", "make", "mult", "multiply", "negotiate", "new", "open", "parse", "prepare", "prove", "read", "recover", "request", "scalarmult", "seal", "setup", "shared", "sign", "signature", "signer", "signing", "signs", "start", "unmarshal", "unseal", "unwrap", "update", "validate", "verification", "verifier", "verifies", "verify", "wrap"];
const BEGINS: &[&str] = &["create", "decode", "decrypt", "derive", "encrypt", "from", "gen", "generate", "import", "keygen", "load", "make", "new", "parse", "read", "sign", "unmarshal", "verify"];
const TEXT_TYPES: &[&str] = &["array", "bigint", "buffer", "bytes", "encoding", "integer", "list", "path", "set", "string", "stringbuilder", "uint8array", "utf8", "vec"];
const TEXT_NAME: &[&str] = &["banner", "context", "desc", "description", "domain", "header", "help", "info", "label", "magic", "message", "msg", "name", "prefix", "suffix", "title", "usage"];
const MEASURES: &[&str] = &["bits", "bytes", "columns", "count", "dimension", "exponent", "iterations", "len", "length", "magic", "max", "min", "modulus", "multiplier", "num", "offset", "prefix", "rounds", "rows", "shift", "size", "sizes"];
pub(crate) const ITERATES: &[&str] = &["each", "each_with_index", "entries", "every", "filter", "flatMap", "forEach", "items", "iter", "keys", "map", "pop", "shift", "some", "stream", "values"];
const FACTORY: &[&str] = &["cipher", "decryptor", "digest", "encryptor", "generator", "hash", "hasher", "mac", "signer", "verifier"];
const PICKS: &[&str] = &["allowed", "available", "best", "default", "expected", "known", "preferred", "requested", "supported", "valid"];
const KEY_WORDS: &[&str] = &["key", "keypair", "keys", "pk", "pkey", "priv", "private", "pub", "public", "signer", "sk"];
pub(crate) const KEYED: &[&str] = &["agree", "decaps", "decapsulate", "decrypt", "derive", "encaps", "encapsulate", "encrypt", "exchange", "seal", "sign", "unwrap", "verify", "wrap"];
const FREES: &[&str] = &["cleanse", "cleanup", "clear", "close", "delete", "destroy", "dispose", "drop", "erase", "free", "memzero", "release", "wipe", "zero", "zeroise", "zeroize"];
const ACCESSES: &[&str] = &["bits", "bytes", "clone", "comment", "copy", "count", "curve", "der", "describe", "display", "dump", "dumps", "eq", "equal", "equals", "export", "fingerprint", "format", "has", "hashcode", "hex", "id", "index", "info", "is", "json", "kind", "label", "len", "length", "marshal", "name", "names", "params", "pem", "print", "public", "repr", "serialize", "size", "str", "string", "supported", "supports", "text", "to", "tostring", "type"];
const COMPARE_CALLS: &[&str] = &["arrayequal", "assert", "asserteq", "assertequal", "assertequals", "assertfalse", "assertin", "assertisinstance", "assertne", "assertsame", "assertthat", "asserttrue", "compare", "compareto", "contains", "containskey", "containsstring", "deepequal", "deepstrictequal", "endswith", "eq", "equal", "equalfold", "equals", "equalsignorecase", "expect", "expected", "has", "hasattr", "haskey", "hasprefix", "hassuffix", "inarray", "includes", "indexof", "isinstance", "ismember", "issubclass", "match", "matches", "member", "memcmp", "notequal", "qcompare", "qverify", "require", "should", "startswith", "strcasecmp", "strcmp", "streq", "stricmp", "strictequal", "strncasecmp", "strncmp", "strstr", "tobe", "tocontain", "toequal", "toequals", "tomatch", "tostrictequal"];
const LOGS: &[&str] = &["abort", "anyhow", "bail", "console", "critical", "debug", "debugf", "describe", "die", "echo", "ensure", "eprint", "eprintln", "err", "error", "errorf", "errornew", "exception", "fatal", "fatalf", "format", "fprintf", "fprintln", "help", "info", "infof", "log", "logger", "message", "msg", "notice", "nslog", "panic", "perror", "print", "printf", "println", "puts", "raise", "snprintf", "sprint", "sprintf", "strerror", "syslog", "throw", "todo", "trace", "unimplemented", "unreachable", "usage", "warn", "warnf", "warning", "write", "write_line", "writeline", "writeln"];
const TESTS: &[&str] = &["context", "describe", "displayname", "feature", "fit", "it", "run", "scenario", "specify", "subtest", "suite", "test", "xit"];
const HOLDERS: &[&str] = &["arc", "array", "arrayof", "aslist", "borrowed", "box", "buildlist", "byte", "bytes", "dict", "entry", "forwardastuple", "freeze", "frozenset", "hashmap", "hashset", "hashtable", "immutablelist", "immutableset", "into", "list", "listof", "literal", "makepair", "maketuple", "map", "mapof", "newhashset", "of", "offsetof", "ok", "ordereddict", "owned", "pair", "rc", "set", "setof", "sizeof", "slice", "some", "sorted", "str", "string", "text", "toarray", "tuple", "vec"];
const CONTAINS: &[&str] = &["add", "addall", "append", "concat", "emplace", "emplaceback", "extend", "insert", "join", "push", "pushback", "put", "unshift"];
const MAKES_ONE: &[&str] = &["allocate_shared", "emplace", "make_optional", "make_shared", "make_unique", "new", "shared_ptr", "unique_ptr"];
const CHOOSES: &[&str] = &["alg", "algo", "algorithm", "algorithms", "algos", "algs", "cipher", "ciphers", "ciphersuite", "ciphersuites", "crv", "curve", "curves", "digest", "digestmod", "group", "groups", "hash", "hmac", "hostkeyalgorithms", "kdf", "kem", "kems", "kex", "keytype", "kty", "mac", "macs", "mechanism", "method", "padding", "prf", "scheme", "schemes", "serverhostkey", "sigalg", "sigalgs", "signature", "signingmethod", "suites", "type"];
const OPTION: &[&str] = &["alg", "algo", "algorithm", "algorithms", "algs", "cipher", "ciphers", "ciphersuites", "crv", "curve", "curvepreferences", "customermasterkeyspec", "digestmod", "hostkeyalgorithms", "kdf", "kem", "kex", "kexalgorithms", "keyalgorithm", "keyspec", "keytype", "kty", "namedcurve", "padding", "prf", "publickeyalgorithm", "serverhostkey", "sigalg", "sigalgs", "signaturealgorithm", "signaturealgorithms", "signingalgorithm", "signingmethod"];
/// The members of a Web Crypto algorithm that no other `{ name: ... }` has (W3C, RsaHashedKeyGenParams, EcKeyGenParams).
const WEB_CRYPTO: [&str; 4] = ["namedCurve", "modulusLength", "publicExponent", "hash"];
const SHOWN: &[&str] = &["caption", "comment", "desc", "description", "help", "label", "message", "name", "note", "placeholder", "reason", "summary", "text", "title", "tooltip", "usage"];
const TYPE_WORD: &[&str] = &["actor", "class", "enum", "extension", "impl", "interface", "mod", "module", "namespace", "object", "package", "protocol", "record", "struct", "trait", "type", "typedef", "union"];
pub(crate) const FUNCTION_WORD: &[&str] = &["def", "fn", "fun", "func", "function", "sub"];
pub(crate) const CONTROL: &[&str] = &["and", "catch", "do", "elif", "else", "elsif", "for", "foreach", "guard", "if", "in", "loop", "match", "not", "or", "return", "switch", "unless", "until", "when", "while", "with"];
pub(crate) const NOT_TYPE: &[&str] = &["and", "as", "assert", "await", "case", "defer", "delete", "do", "echo", "else", "extends", "from", "go", "goto", "if", "implements", "import", "in", "instanceof", "is", "move", "new", "not", "or", "print", "raise", "return", "sizeof", "throw", "throws", "typeof", "using", "when", "while", "yield"];
const MODIFIERS: &[&str] = &["abstract", "async", "auto", "const", "constexpr", "crate", "default", "explicit", "export", "extern", "external", "final", "friend", "inline", "internal", "let", "mut", "native", "open", "override", "partial", "private", "protected", "pub", "public", "readonly", "sealed", "static", "super", "suspend", "synchronized", "unsafe", "val", "var", "virtual", "volatile"];
pub(crate) const ERRORS: &[&str] = &["err", "error", "errors", "exception", "exceptions", "failure"];
pub(crate) const SCRIPT: &[&str] = &[".bash", ".bat", ".cmd", ".fish", ".ksh", ".ps1", ".psm1", ".sh", ".zsh"];
const ALGORITHM_CALLS: &[&str] = &["aes", "arc4", "arcfour", "des", "des3", "dh", "dhkem", "dsa", "ecdh", "ecdsa", "ed25519", "ed448", "hkdf", "md2", "md4", "md5", "mldsa", "mlkem", "oaep", "p256", "p384", "p521", "pairing", "pbkdf2", "pss", "rc2", "rc4", "rsa", "rsapss", "scalarmult", "scrypt", "secp256k1", "secp256r1", "sha1", "sha1sum", "sha256", "sha384", "sha512", "tripledes", "x25519", "x448"];
const ELSEWHERE: &[&str] = &["accessor", "cast", "comparison", "constant", "passed_on", "text", "type"];
const COMMANDS: &[&str] = &["openssl ", "ssh-keygen", "keytool ", "gpg ", "certtool", "cosign ", "cfssl", "certbot", "-newkey", "genrsa", "ssh-keyscan", "dnssec-keygen", "New-SelfSignedCertificate", "minisign", "easyrsa", "step ca", "step certificate"];
/// The names under which a configuration file chooses, beside OPTION: openssl.cnf's req section, ipsec.conf, the KMS of a
/// cloud provider, and the operations themselves (`"signing": "ECDSA-P256"`).
const SETTING: &[&str] = &["ah", "customermasterkeyspec", "defaultbits", "defaultmd", "encrypt", "encryption", "esp", "ike", "keyagreement", "keyexchange", "keyspec", "phase2alg", "policy", "ppk", "securitypolicy", "sign", "signature", "signing", "tokensignature"];
/// Swift, whose types say what is made, and the languages no lexer here reads: only the operation written out, as CryptoKit, Security and Solidity document it.
fn documented(ext: &str) -> &'static [&'static str] {
    match ext {
        ".swift" => &["signing.privatekey(", "signing.publickey(", "keyagreement.privatekey(", "keyagreement.publickey(", ".signature(for:",
            "isvalidsignature(", "sharedsecretfromkeyagreement(", "seckeycreaterandomkey(", "seckeycreatesignature(", "seckeyverifysignature(",
            "ksecattrkeytype as string: ksecattrkeytype"],
        // AWS KMS, the request a key is made, used or agreed with; russh, the hash an RSA key signs the login with (RFC 8332).
        ".java" | ".kt" => &[".keyspec(keyspec.", ".signingalgorithm(signingalgorithmspec.", ".encryptionalgorithm(encryptionalgorithmspec.",
            ".keyagreementalgorithm(keyagreementalgorithmspec."],
        ".cs" => &["keyspec = keyspec.", "signingalgorithm = signingalgorithmspec.", "encryptionalgorithm = encryptionalgorithmspec.",
            "keyagreementalgorithm = keyagreementalgorithmspec."],
        // jsonwebtoken's Header::new and Validation::new; ssh-key's PrivateKey::random.
        ".rs" => &[".best_supported_rsa_hash()", "header::new(algorithm::", "validation::new(algorithm::", "privatekey::random("],
        ".php" => &["private_key_type' => openssl_keytype_", "private_key_type\" => openssl_keytype_"], // openssl_pkey_new
        ".sol" => &["ecrecover(", "ecdsa.recover(", "ecdsa.tryrecover(", "p256.verify"],
        ".vy" => &["ecrecover("],
        _ => &[],
    }
}

/// The words that lists stand under in files of directives (nginx, Apache, HAProxy, OpenVPN, sshd).
const NAMED_LISTS: &[&str] = &["authentication", "ciphers", "curves", "groups", "integrity", "kexalgorithms", "macs", "sigalgs"];
const LOADS_FILE: &[&str] = &["tune.ssl.default-dh-param", "hostcertificate", "hostkey", "identityfile", "ssl_certificate", "sslcertificate", "keyfile", "certfile", "tls_cert", "tls_key", "privatekey", "private_key", "kexalgorithms", "pubkeyaccepted", "ciphers", "ssl_ciphers", "ssl_ecdh_curve", "ssl_groups", "tlsecdhcurves", "ssl_protocols", "hostkeyalgorithms", "ciphersuites", "ssl.keystore", "macs", "casignaturealgorithms", "kexalgorithm", "ssl_conf_command"];
const SPELLED: &[(&str, &[&str])] = &[
    ("RSA", &["rsa", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "pkcs1", "pkcs_1", "pss", "oaep", "publicencrypt", "privatedecrypt", "privateencrypt", "publicdecrypt", "1.2.840.113549.1.1"]),
    ("DSA", &["dsa", "dss"]),
    ("Schnorr", &["schnorr", "frost_core"]),
    ("ECDSA", &["ecdsa", "es256", "es384", "es512", "nistp", "p256", "p384", "p521", "secp256", "prime256", "ecc", "ec"]),
    ("ECDH", &["ecdh", "ecies", "x9_62", "nistp", "p256", "p384", "p521", "ec"]),
    ("EC", &["ec", "ecc", "ecdsa", "ecdh", "ecies", "nistp", "p256", "p384", "p521", "secp", "prime256", "brainpool", "sect", "elliptic", "es256", "es384", "es512", "1.3.132.0", "1.2.840.10045"]),
    ("DH", &["dh", "dhe", "diffie", "hellman", "modp", "ffdhe"]),
    ("Ed25519", &["ed25519", "eddsa", "1.3.101.112"]),
    ("Ed448", &["ed448", "eddsa"]),
    ("EdDSA", &["eddsa", "ed25519", "ed448"]),
    ("X25519", &["x25519", "curve25519", "cv25519", "1.3.101.110", "crypto_box", "cryptobox"]),
    ("X448", &["x448", "curve448"]),
    ("ML-KEM", &["mlkem", "ml_kem", "ml-kem", "kyber"]),
    ("ML-DSA", &["mldsa", "ml_dsa", "ml-dsa", "dilithium"]),
    ("SLH-DSA", &["slhdsa", "slh_dsa", "slh-dsa", "sphincs"]),
    ("SHA1", &["sha1", "sha-1", "sha_1", "ssha"]),
    ("MD5", &["md5"]),
    ("MD4", &["md4"]),
    ("MD2", &["md2"]),
    ("RC4", &["rc4", "arcfour", "arc4"]),
    ("RC2", &["rc2"]),
    ("DES", &["des"]),
    ("3DES", &["3des", "tripledes", "triple_des", "triple-des", "desede", "des_ede", "des-ede", "des3", "des_3"]),
    ("NTRU", &["ntru", "sntrup"]),
    ("Pairing", &["pairing", "bls12", "bn254", "bn256", "altbn", "miller"]),
    ("BLS", &["bls"]),
];
pub const USE_MEANING: &str = "use: the code creates, loads or agrees a key, signs, verifies, encrypts, decrypts, hashes or derives, or a setting selects the algorithm; mention: the line names it and does none of these, `use_reason` says what it does instead; not_established: the file does not settle it";

type Said = (&'static str, &'static str);
/// The names a value is given to; true where a reader of the name settles nothing: the row does not show
/// the algorithm that it holds.
pub(crate) type Names = Vec<(String, bool)>;
/// What holds a statement: `function`, `type` or nothing, with where it begins and ends.
pub(crate) type Scope = (&'static str, i64, i64);

pub(crate) fn is_in(set: &[&str], w: &str) -> bool {
    set.contains(&w)
}

pub(crate) fn any_in(words: &[String], set: &[&str]) -> bool {
    words.iter().any(|w| set.contains(&w.as_str()))
}

pub(crate) fn wordy(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

pub(crate) fn space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

const SPACES: [char; 4] = [' ', '\t', '\r', '\n'];

pub(crate) fn label_code(ext: &str) -> bool {
    JS.contains(&ext) || C_LIKE.contains(&ext) || [".py", ".rb", ".rake", ".php", ".go"].contains(&ext)
}

pub(crate) fn cpp(ext: &str) -> bool {
    C.contains(&ext)
}

fn ruby(ext: &str) -> bool {
    ext == ".rb" || ext == ".rake"
}

/// `getInstance` -> get, instance; `EVP_PKEY_get1_RSA` -> evp, pkey, get1, get, rsa.
pub(crate) fn words_of(name: &str) -> Vec<String> {
    let b = name.as_bytes();
    let (mut out, mut at) = (vec![], 0);
    for i in 1..=b.len() {
        if i < b.len() {
            let (x, y) = (b[i - 1], b[i]);
            let cut = y == b'_' || x == b'_' || y == b'$' || (x.is_ascii_lowercase() || x.is_ascii_digit()) && y.is_ascii_uppercase()
                || x.is_ascii_uppercase() && y.is_ascii_uppercase() && i + 1 < b.len() && b[i + 1].is_ascii_lowercase();
            if !cut {
                continue;
            }
        }
        let word = name[at..i].trim_matches(['_', '$']).to_ascii_lowercase();
        if !word.is_empty() {
            let short = matches!(word.as_str(), "get0" | "get1" | "set0" | "set1").then(|| word[..3].to_string());
            out.push(word);
            out.extend(short);
        }
        at = i;
    }
    out
}

pub(crate) fn flat(name: &str) -> String {
    name.chars().filter(|c| !matches!(c, '_' | '-' | '$')).collect::<String>().to_ascii_lowercase()
}

/// Whether a name's last word is a number's format: u64, be32, storage.
fn number(word: &str) -> bool {
    let kind = word.trim_end_matches(|c: char| c.is_ascii_digit());
    word == "storage" || kind != word && matches!(kind, "u" | "i" | "int" | "uint" | "signed" | "unsigned" | "be" | "le")
}

fn upper(name: &str) -> bool {
    !name.bytes().any(|c| c.is_ascii_lowercase())
}

fn capital(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
}

/// The words of a piece of code.
pub(crate) fn split(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii() && wordy(c as u8))).filter(|w| !w.is_empty()).collect()
}

/// The position of the assignment's `=` in the text before a value.
pub(crate) fn assigns(head: &str) -> Option<usize> {
    let h = head.as_bytes();
    let mut depth = 0i64;
    for i in (0..h.len()).rev() {
        match h[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' => depth -= 1,
            b'=' if depth == 0
                && !matches!(h.get(i + 1), Some(b'=' | b'>' | b'~'))
                && !(i > 0 && matches!(h[i - 1], b'=' | b'!' | b'<' | b'>')) => return Some(i),
            _ => {}
        }
    }
    None
}

/// Whether a `case` label's own colon is in this text (`::` is none).
fn colon(head: &str) -> bool {
    let h = head.as_bytes();
    let mut i = 0;
    while i < h.len() {
        if h[i] == b':' {
            if h.get(i + 1) != Some(&b':') {
                return true;
            }
            i += 1;
        }
        i += 1;
    }
    false
}

/// `use`, `free`, `accessor`, `cast`, `compare`, `log`, `test`, `holder`, `contain` or nothing: what the words of a function's name say of it.
pub(crate) fn verb(segments: &[&str], ext: &str) -> &'static str {
    let last = segments[segments.len() - 1];
    let (flat_last, words) = (flat(last), words_of(last));
    let fl = flat_last.as_str();
    if words.is_empty() {
        return "";
    }
    let owner = if segments.len() > 1 { flat(segments[segments.len() - 2]) } else { String::new() };
    let has = |w: &str| words.iter().any(|x| x == w);
    let (first, end) = (words[0].as_str(), words[words.len() - 1].as_str());
    let keyed = any_in(&words, KEYED);
    if ["getdigestbyname", "getcipherbyname", "getdiffiehellman", "fingerprintlegacymd5"].iter().any(|n| fl.ends_with(n))
        || matches!(last, "X25519" | "X448") && cpp(ext)
    {
        return "use"; // EVP_get_digestbyname("sha1"): the hash an operation is given
    }
    if matches!(fl, "opensslpkeygetpublic" | "opensslpkeygetprivate" | "opensslgetpublickey" | "opensslgetprivatekey") {
        return "use"; // PHP: reads the key out of its PEM, no field of an object
    }
    if matches!(fl, "rsaencode" | "rsadecode") {
        return "use"; // m^e mod n under another word: its body says it
    }
    if first == "log" && words.len() > 1 && !matches!(words[1].as_str(), "in" | "on") {
        return "log"; // log_build_warn_hmac(log, WINPR_MD_MD5)
    }
    let c = cpp(ext);
    let prior = if words.len() > 1 { words[words.len() - 2].as_str() } else { "" };
    const OPENS: &[&str] = &["begin", "check", "final", "import", "init", "issue", "load", "open", "request", "setup", "start", "update"];
    if c && upper(last) && any_in(&words, OPERATES) && words.iter().all(|w| !is_in(OPERATES, w) || is_in(OPENS, w)) {
        return ""; // LIST_BEGIN(...), PROVIDE_INIT(...): a macro that only opens something
    }
    if matches!(end, "padding" | "option" | "options" | "arg" | "args") && matches!(first, "parse" | "read" | "load") {
        return ""; // parse_rsa_padding(arg)
    }
    if end == "update" && matches!(prior, "group" | "groups" | "algo" | "algos" | "list" | "state" | "config" | "settings") {
        return "";
    }
    if has("wrap") && any_in(&words, &["private", "pkey"]) && !has("un") {
        return "cast"; // wrapRsaPrivateKey(asn1): a key put in another envelope
    }
    if c && words.len() > 2 && prior == "from" && matches!(end, "str" | "string" | "chars") && !any_in(&words, KEY_WORDS) && !any_in(&words, &["create", "new", "parse", "load"]) {
        return "holder"; // chunk_from_str("nistp521")
    }
    if end == "ptr" && upper(last) && c {
        return "cast"; // CK_ECDH1_DERIVE_PARAMS_PTR(p)->pPublicData
    }
    if is_in(LOGS, fl) || matches!(owner.as_str(), "log" | "logger" | "logging" | "console" | "slog" | "klog" | "tracing" | "fmt") {
        return "log";
    }
    if is_in(COMPARE_CALLS, fl) || matches!(first, "assert" | "expect") {
        return "compare";
    }
    if is_in(TESTS, fl) {
        return "test";
    }
    if any_in(&words, ERRORS) {
        return "log";
    }
    if is_in(HOLDERS, fl) {
        return "holder";
    }
    if is_in(CONTAINS, fl) {
        return "contain";
    }
    if segments.len() > 1 && matches!(fl, "from" | "valueof" | "getbytes") && is_in(TEXT_TYPES, &owner) {
        return "holder";
    }
    // KeyAlgorithm::MlDsa(...), ObjectIdentifier::new_unwrap("1.3.101.112")
    if segments.len() > 1 && words_of(segments[segments.len() - 2]).last().is_some_and(|w| is_in(CONVERTS, w)) && (last.as_bytes()[0].is_ascii_uppercase() || first == "new") {
        return "holder";
    }
    if let Some(what) = turns(segments, &words, ext) {
        return what;
    }
    if is_in(BEGINS, first) {
        return "use";
    }
    if has("validate") && !keyed && !any_in(&words, &["signature", "signatures", "mac"]) {
        return "";
    }
    if is_in(CHECKS, first) && !keyed && !any_in(&words, &["signature", "signatures", "mac"]) {
        return "";
    }
    if ext == ".go" && is_in(CONVERTS, end) && last.as_bytes()[0].is_ascii_uppercase() && !matches!(first, "get" | "set" | "with") && !keyed {
        return "holder"; // SignatureAlgorithm("PS256"): a conversion
    }
    if has("instance") || matches!(fl, "setalgorithm" | "setsignaturealgorithm" | "withalgorithm") {
        return "use";
    }
    if is_in(FREES, first) || is_in(FREES, end) || any_in(&words, &["cleanup", "free", "destroy", "close"]) {
        return "free";
    }
    if has("get0") && !keyed {
        return "accessor";
    }
    if has("set") && any_in(&words, &["key", "keys", "private", "public", "algorithm", "cipher", "ciphers", "curve", "curves", "group", "groups", "ciphersuites", "sigalgs", "scheme", "kex", "padding", "md", "keygen"]) {
        return "use";
    }
    if matches!(fl, "cast" | "staticcast" | "reinterpretcast" | "dynamiccast" | "constcast") {
        return "cast";
    }
    if has("get") && (has("evp") || has("pkey")) || first == "as" {
        return "cast";
    }
    if first == "get" && is_in(FACTORY, end) && segments.len() > 1 {
        return "use";
    }
    if first == "set" {
        return "";
    }
    if matches!(first, "to" | "is" | "has" | "supports") || is_in(ACCESSES, end) && !keyed && !any_in(&words, BEGINS) {
        return "accessor";
    }
    if any_in(&words, PICKS) && !keyed && !any_in(&words, BEGINS) {
        return "";
    }
    if any_in(&words, OPERATES) && !(first == "get" && !keyed) {
        return "use";
    }
    if is_in(ACCESSES, end) {
        return "accessor";
    }
    ""
}

/// Row 1031, second round: what turns a key into bytes, a name into an identifier, or a type into
/// its neighbour, though its name holds the word of an operation.
fn turns(segments: &[&str], words: &[String], ext: &str) -> Option<&'static str> {
    let (c, go) = (cpp(ext), ext == ".go");
    let last = segments[segments.len() - 1];
    let n = words.len();
    let has = |w: &str| words.iter().any(|x| x == w);
    let word = |i: usize| words.get(i).map_or("", String::as_str);
    let (first, end, prior) = (word(0), word(n - 1), if n > 1 { word(n - 2) } else { "" });
    if c && (matches!(last, "begin" | "end") || end == "convert" || number(end) && (has("from") || has("read"))) {
        return Some("cast"); // out.begin(), signature_convert(...), scalar_from_u64(...), read_be32(...)
    }
    let from = words.iter().position(|w| w == "from");
    if c && (from.is_some_and(|i| any_in(&words[..i], &["pub", "pubkey"])) || has("keypair")) && matches!(end, "pub" | "pubkey")
        && !any_in(words, KEYED) && !words.iter().any(|w| w != "from" && is_in(BEGINS, w))
    {
        return Some("accessor"); // xonly_pubkey_from_pubkey(...), keypair_xonly_pub(...)
    }
    if c && end == "verify" && matches!(prior, "seckey" | "privkey") {
        return Some(""); // ec_seckey_verify(key): whether a number is a key
    }
    // The words after the last operation of the name.
    let rest = words.iter().rposition(|w| is_in(KEYED, w)).map_or(0, |i| i + 1);
    let keyed = rest > 0;
    if any_in(&words[rest..], EXPORTS) {
        return Some("accessor"); // sign_export_private_key(...)
    }
    let written = is_in(KEYED, first) && !any_in(words, KEY_WORDS) && !has("signature"); // encryptMD5ToString(data): it encrypts, and writes the result
    if !written && (rest.max(1)..n).any(|i| words[i] == "to" && is_in(FORMS, word(i + 1))) {
        return Some("accessor"); // ed25519_signature_to_blob(sig)
    }
    if (1..n).any(|i| matches!(word(i), "from" | "into" | "as") && matches!(word(i - 1), "type" | "types" | "nid" | "oid" | "id" | "alg" | "algorithm" | "name" | "kind")) {
        return Some("cast"); // types_from_17_35(...), nid_from_name(...)
    }
    if c && prior == "sig" && end == "new" {
        return Some(""); // ECDSA_SIG_new(): room for a signature
    }
    if prior == "get" && end == "signature" && matches!(ext, ".swift" | ".kt" | ".ts" | ".js" | ".py") {
        return Some(""); // key_record_get_signature(r): reads one, or signs
    }
    if let Some(i) = (1..n).find(|i| words[*i] == "get")
        && is_in(KEY_WORDS, end) && !any_in(&words[i..], KEYED) && !any_in(&words[i..], &["generate", "gen", "load"])
    {
        return Some("accessor"); // dh_keypair_get_keys(...)
    }
    if matches!(end, "oid" | "nid" | "id") && n > 1 && !keyed && !any_in(words, BEGINS) && !any_in(words, &["new", "by", "for", "with", "set", "get"]) {
        return Some(""); // rsa_hash_alg_oid(...)
    }
    if is_in(RECORDS, end) && has("register") {
        return Some("");
    }
    if flat(last).starts_with("extend") {
        return Some("contain");
    }
    if matches!(first, "match" | "matches" | "compare") && !keyed {
        return Some("compare");
    }
    if go && matches!(segments[0], "io" | "binary" | "bufio" | "bytes") {
        return Some("");
    }
    if (go || ext == "go") && segments.len() > 1 && last.strip_prefix("Sum").is_some_and(|r| r.bytes().all(|c| c.is_ascii_digit())) {
        return Some("use"); // sha1.Sum(data), sha256.Sum256(data)
    }
    if go && first == "from" && has("key") && !any_in(words, FORMS) && !any_in(words, &["raw", "seed", "pkcs1", "pkcs8"]) {
        return Some("cast"); // fromRsaPublicKey(key): a key written as a JWK
    }
    if is_in(RECORDS, end) && any_in(words, &["new", "create", "make", "build", "add", "register", "init"]) && !keyed {
        return Some(""); // new_mechanism(CKM_RSA_PKCS, ...): an entry of a table
    }
    if is_in(CONVERTS, end) && n > 1 && !matches!(prior, "by" | "from" | "for" | "with" | "new" | "set")
        && matches!(first, "load" | "read" | "parse" | "decode" | "import" | "lookup" | "find") && !keyed
    {
        return Some("");
    }
    if segments.len() > 1 && is_in(LOOKUPS, first) && capital(segments[segments.len() - 2]) {
        let owner = words_of(segments[segments.len() - 2]);
        if owner.last().is_some_and(|w| is_in(CHOSEN_BY, w)) || owner.ends_with(&["parameter".into(), "set".into()])
            || !has("instance") && owner.last().is_some_and(|w| is_in(ONLY_NAMES_CPP, w))
        {
            return Some(""); // EcCurve::from_oid(oid), RsaAttributes::parse(...)
        }
    }
    if go && first == "new" && is_in(CONVERTS, end) && n > 2 && !keyed {
        return Some(""); // NewSignatureAlgorithm("ES256"): a name of the library's own table
    }
    if matches!(end, "bits" | "bitlen" | "len" | "length" | "size") && !has("set") && (!is_in(BEGINS, first) || any_in(words, &["min", "max", "default"]))
        || has("get") && any_in(words, &["min", "max"])
    {
        return Some("accessor"); // keygen_min_bits(PGP_PKA_RSA), ecdsa_get_min_hash(curve)
    }
    if end == "key" && has("check") {
        return Some(""); // EC_KEY_check_key(key)
    }
    if matches!(end, "flag" | "flags") && has("set") {
        return Some(""); // EC_GROUP_set_asn1_flag(...): how a key is written
    }
    None
}

/// One source file, read for the place each word stands in. Positions are signed: -1 is none.
pub(crate) struct Places<'a> {
    pub(crate) f: File<'a>,
    pub(crate) low: String,
    pair: HashMap<usize, usize>,
    path: &'a str,
    tree: &'a Tree,
    /// Only the names count: the tree is not asked.
    pub(crate) by_name: Cell<bool>,
    /// A call was no use because of its body, or because only its name says that it operates.
    doubted: Cell<bool>,
    /// Python: the line of a definition -> where it ends.
    ends: RefCell<HashMap<usize, i64>>,
}

impl<'a> Places<'a> {
    pub(crate) fn new(text: &str, ext: &'a str, path: &'a str, tree: &'a Tree) -> Places<'a> {
        let f = File::new(text, ext);
        let low = f.text.to_ascii_lowercase();
        let (mut pair, mut stack) = (HashMap::new(), vec![]);
        for (i, c) in f.bare.bytes().enumerate() {
            match c {
                b'(' | b'[' | b'{' => stack.push(i),
                b')' | b']' | b'}' => {
                    if let Some(o) = stack.pop() {
                        pair.insert(o, i);
                    }
                }
                _ => {}
            }
        }
        Places { f, low, pair, path, tree, by_name: Cell::new(false), doubted: Cell::new(false), ends: RefCell::default() }
    }

    pub(crate) fn ext(&self) -> &str {
        self.f.suffix
    }

    fn js(&self) -> bool {
        JS.contains(&self.f.suffix)
    }

    fn len(&self) -> i64 {
        self.f.bare.len() as i64
    }

    /// A slice of the code as Python cuts it.
    pub(crate) fn cut(&self, a: i64, b: i64) -> &str {
        let (a, b) = (a.clamp(0, self.len()) as usize, b.clamp(0, self.len()) as usize);
        if a < b { &self.f.bare[a..b] } else { "" }
    }

    pub(crate) fn close(&self, opener: i64) -> i64 {
        self.pair.get(&(opener as usize)).map_or(self.len(), |p| *p as i64)
    }

    pub(crate) fn opener(&self, at: i64) -> i64 {
        self.f.opener(at.max(0) as usize).map_or(-1, |p| p as i64)
    }

    pub(crate) fn char(&self, at: i64) -> u8 {
        if at >= 0 && at < self.len() { self.f.bare.as_bytes()[at as usize] } else { 0 }
    }

    fn word(&self, at: i64) -> bool {
        wordy(self.char(at))
    }

    pub(crate) fn before(&self, at: i64) -> i64 {
        let mut at = at - 1;
        while at >= 0 && space(self.char(at)) {
            at -= 1;
        }
        at
    }

    pub(crate) fn after(&self, at: i64) -> i64 {
        let mut at = at;
        while at < self.len() && space(self.char(at)) {
            at += 1;
        }
        at
    }

    pub(crate) fn word_before(&self, at: i64) -> &str {
        let end = self.before(at) + 1;
        let mut start = end;
        while start > 0 && self.word(start - 1) {
            start -= 1;
        }
        self.cut(start, end)
    }

    /// The qualified name this position is in: `Botan::RSA_PrivateKey`, `rsa.GenerateKey`.
    pub(crate) fn chain(&self, at: i64) -> (i64, i64) {
        let (mut start, mut end) = (at, at);
        while start > 0 {
            let c = self.char(start - 1);
            if wordy(c) {
                start -= 1;
            } else if c == b'.' && start > 2 && (self.word(start - 2) || matches!(self.char(start - 2), b'?' | b'!') && self.word(start - 3)) {
                start -= if self.word(start - 2) { 1 } else { 2 };
            } else if matches!(self.cut(start - 2, start), "::" | "->") && start > 2 && self.word(start - 3) {
                start -= 2;
            } else {
                break;
            }
        }
        while end < self.len() {
            let c = self.char(end);
            if wordy(c) {
                end += 1;
                continue;
            }
            let go = if b".:-?!".contains(&c) { end } else { self.after(end) };
            if go != end && (matches!(self.ext(), ".py" | ".go") || ruby(self.ext())) {
                break;
            }
            let step = if self.char(go) == b'.' { 1 } else if matches!(self.cut(go, go + 2), "::" | "->" | "?." | "!.") { 2 } else { 0 };
            if step == 0 || !self.word(go + step) {
                break;
            }
            end = go + step;
        }
        (start, end)
    }

    pub(crate) fn segments(&self, start: i64, end: i64) -> Vec<&str> {
        let out = split(self.cut(start, end));
        if out.is_empty() { vec![""] } else { out }
    }

    pub(crate) fn last(&self, name: (i64, i64)) -> &str {
        self.segments(name.0, name.1).last().copied().unwrap_or("")
    }

    /// The name called by this `(`, over a macro's `!` and type arguments.
    pub(crate) fn callee(&self, opener: i64) -> Option<(i64, i64)> {
        let mut at = self.before(opener);
        if self.char(at) == b'!' {
            at -= 1;
        }
        if self.char(at) == b'>' && !matches!(self.char(at - 1), b'-' | b'=') {
            let mut depth = 0;
            while at >= 0 {
                let c = self.char(at);
                depth += (c == b'>') as i64 - (c == b'<') as i64;
                if depth == 0 || matches!(c, b';' | b'{' | b'}') {
                    break;
                }
                at -= 1;
            }
            at = self.before(at);
            while self.char(at) == b':' {
                at -= 1;
            }
        }
        (at >= 0 && self.word(at)).then(|| self.chain(at))
    }

    /// Where the statement around this position starts.
    pub(crate) fn statement(&self, at: i64) -> i64 {
        let floor = self.opener(at) + 1;
        let by_line = matches!(self.ext(), ".py" | ".go" | ".kt" | ".kts" | ".scala" | ".swift") || ruby(self.ext()) || self.js();
        let mut i = at;
        while i > floor {
            let c = self.char(i - 1);
            if c == b';' || c == b'{' || c == b'}' && !matches!(self.char(self.after(i)), b'.' | b',' | b')') {
                break;
            }
            if c == b'\n' && by_line {
                let before = self.char(self.before(i - 1));
                if (!b"=,+|&.(?:".contains(&before) || before == b':' && self.ext() == ".py") && !b".?|&".contains(&self.char(self.after(i))) {
                    break;
                }
            }
            i -= 1;
        }
        self.after(i)
    }

    /// The first word of a statement after its modifiers: `pub(crate) enum` -> enum.
    pub(crate) fn first_word(&self, at: i64) -> &str {
        let mut at = at;
        for _ in 0..12 {
            at = self.after(at);
            if self.char(at) == b'#' && self.char(at + 1) == b'[' {
                at = self.close(at + 1) + 1; // #[derive(Debug)]
                continue;
            }
            if matches!(self.char(at), b'@' | b'#') {
                while at < self.len() && !matches!(self.char(at), b'\n' | b'(') {
                    at += 1;
                }
                if matches!(self.char(at), b'(' | b'[') {
                    at = self.close(at) + 1;
                }
                continue;
            }
            let mut end = at;
            while end < self.len() && self.word(end) {
                end += 1;
            }
            let word = self.cut(at, end);
            if word.is_empty() || !is_in(MODIFIERS, word) {
                return word;
            }
            at = end;
            if self.char(at) == b'(' {
                at = self.close(at) + 1;
            }
        }
        ""
    }

    /// What a `{` opens: `enum`, `type`, `function`, `control`, `scope` or `literal`.
    pub(crate) fn block(&self, opener: i64) -> &'static str {
        let at = self.before(opener);
        let c = self.char(at);
        // switch (type) {: from its start, not from inside its brackets
        let opened = if c == b')' { self.opener(at) } else { -1 };
        let start = self.statement(if opened > 0 { opened } else { at.max(0) });
        let first = self.first_word(start);
        let head = self.cut(start, opener);
        if cpp(self.ext()) && wordy(c) && split(head).iter().rev().take(2).any(|w| *w == "namespace") {
            return "scope"; // BSSL_NAMESPACE_BEGIN, and below it `namespace {`
        }
        if is_in(TYPE_WORD, first) && (first != "object" || matches!(self.ext(), ".kt" | ".kts" | ".scala" | ".sc")) || first == "template" {
            let an_enum = split(head).contains(&"enum");
            if head.contains('=') && !an_enum {
                return "literal";
            }
            if head.contains('(') && !is_in(TYPE_WORD, first) {
                return "function";
            }
            return if an_enum { "enum" } else if matches!(first, "namespace" | "module" | "mod" | "package") { "scope" } else { "type" };
        }
        if is_in(FUNCTION_WORD, first) {
            return "function";
        }
        if at < 0 {
            return "scope";
        }
        if c == b')' {
            let opened = self.opener(at);
            let word = if opened >= 0 { self.callee(opened).map_or("", |n| self.last(n)) } else { "" };
            return if is_in(CONTROL, word) { "control" } else { "function" };
        }
        if c == b'>' && self.char(at - 1) == b'=' {
            return "function";
        }
        if first == "extern" || c == b'"' {
            return "scope";
        }
        let word = self.word_before(opener);
        if word != "return" && (is_in(CONTROL, word) || matches!(word, "else" | "try" | "finally" | "do" | "unsafe" | "loop" | "default" | "async" | "move")) {
            return "control";
        }
        if is_in(CONTROL, first) && first != "return" && wordy(c) {
            return "control";
        }
        if matches!(word, "const" | "noexcept" | "override" | "final") {
            return "function";
        }
        if c == b'|' && self.ext() == ".rs" {
            return "function";
        }
        if self.ext() == ".java" && first.is_empty() || matches!(c, b';' | b'{' | b'}') {
            return "scope";
        }
        if split(head).contains(&"throws") {
            return "function";
        }
        "literal"
    }

    pub(crate) fn in_function(&self, at: i64) -> bool {
        let mut opener = self.opener(at);
        while opener >= 0 {
            if self.char(opener) == b'{' {
                match self.block(opener) {
                    "function" => return true,
                    "type" | "enum" => return false,
                    _ => {}
                }
            }
            opener = self.opener(opener);
        }
        false
    }

    /// What holds the statement at this position.
    pub(crate) fn scope(&self, at: i64) -> Scope {
        if self.ext() != ".py" {
            let mut opener = self.opener(at);
            while opener >= 0 {
                if self.char(opener) == b'{' {
                    match self.block(opener) {
                        "function" => return ("function", opener, self.close(opener)),
                        "type" | "enum" => return ("type", opener, self.close(opener)),
                        _ => {}
                    }
                }
                opener = self.opener(opener);
            }
            return ("", 0, self.len());
        }
        let start = |n: usize| self.f.span(n).0 as i64;
        let mut n = self.f.line_of(self.statement(at) as usize);
        let mut depth = self.indent(n);
        while n > 0 && depth.is_some_and(|d| d > 0) {
            n -= 1;
            let Some(here) = self.indent(n).filter(|h| Some(*h) < depth && self.opener(start(n)) < 0) else { continue };
            depth = Some(here);
            let kind = match self.first_word(start(n) + here as i64) {
                "def" => "function",
                "class" => "type",
                _ => continue,
            };
            let end = *self.ends.borrow_mut().entry(n).or_insert_with(|| {
                let mut last = n + 1;
                while last < self.f.starts.len() && (self.indent(last).is_none_or(|i| i > here) || self.opener(start(last)) >= 0) {
                    last += 1;
                }
                self.f.span(last - 1).1 as i64
            });
            return (kind, start(n), end);
        }
        ("", 0, self.len())
    }

    /// The spaces before a line of code; none where the line has no code.
    pub(crate) fn indent(&self, n: usize) -> Option<usize> {
        let (a, b) = self.f.span(n);
        let line = &self.f.bare[a..b];
        (!line.trim_matches(SPACES).is_empty()).then(|| line.len() - line.trim_start_matches([' ', '\t']).len())
    }

    /// Whether a parameter of the function around has this name: what stands here is not the constant.
    fn hidden(&self, name: &str, at: i64) -> bool {
        let (what, start, _) = self.scope(at);
        let head = if self.ext() == ".py" { (start, self.header_end(start)) } else { (self.statement(self.before(start)), start) };
        what == "function" && split(self.cut(head.0, head.1)).contains(&name)
    }

    /// `verb` of the name, where the call goes somewhere that is known to operate: a library of the scanner's
    /// tables or a function of the tree whose body does. `idle`: its body was read and does nothing; `open`:
    /// only the name says that it operates.
    pub(crate) fn does(&self, name: (i64, i64)) -> &'static str {
        let segments = self.segments(name.0, name.1);
        let verb = verb(&segments, self.ext());
        if verb == "use" && self.names_only(segments[segments.len() - 1]) {
            return ""; // RSA_SignMechanism(CKM_RSA_PKCS): what it holds is used elsewhere, or not
        }
        if verb != "use" || self.by_name.get() {
            return verb;
        }
        let mut whole = self.holder(name.0);
        whole.extend(&segments);
        let said = self.tree.says(&whole, self.path, self.ext());
        if said == "open" {
            let words = words_of(segments[segments.len() - 1]);
            if words.iter().any(|w| w == "set") && any_in(&words, SETS) {
                return verb; // setAlgorithm("..."): a setting says it itself
            }
        }
        self.settled(said)
    }

    /// Whether the call only makes an object that holds a name or parameters.
    pub(crate) fn names_only(&self, name: &str) -> bool {
        (cpp(self.ext()) || matches!(self.ext(), ".py" | ".cs" | ".kt" | ".kts")) && capital(name) && !upper(name)
            && words_of(name).last().is_some_and(|w| is_in(if cpp(self.ext()) { ONLY_NAMES_CPP } else { ONLY_NAMES }, w))
    }

    fn settled(&self, said: &'static str) -> &'static str {
        if matches!(said, "idle" | "open") {
            self.doubted.set(true);
            return said;
        }
        "use"
    }

    /// What a function named after an algorithm does: `sha1(...)`, `rsa(...)`.
    fn called(&self, name: (i64, i64)) -> &'static str {
        if self.by_name.get() { "use" } else { self.settled(self.tree.says(&self.segments(name.0, name.1), self.path, self.ext())) }
    }

    /// What a call is made on, where the name alone does not show it: `ecdh.P256().GenerateKey`, `Groth16::<C>::prove`.
    fn holder(&self, start: i64) -> Vec<&str> {
        let (mut start, mut out) = (start, vec![]);
        for _ in 0..4 {
            let mut at = start - 1;
            if self.char(at) == b'.' {
                at -= 1;
            } else if self.char(at) == b':' && self.char(at - 1) == b':' {
                at -= 2;
            }
            at = self.before(at + 1);
            let c = self.char(at);
            if at < 0 || at == self.before(start) || !matches!(c, b')' | b'>') {
                break;
            }
            let name = if c == b')' {
                self.callee(self.opener(at))
            } else {
                let mut depth = 0i64;
                while at >= 0 && !matches!(self.char(at), b';' | b'{' | b'}') {
                    depth += (self.char(at) == b'>') as i64 - (self.char(at) == b'<') as i64;
                    if depth == 0 {
                        break;
                    }
                    at -= 1;
                }
                at = self.before(at);
                while self.char(at) == b':' {
                    at -= 1;
                }
                self.word(at).then(|| self.chain(at))
            };
            let Some(name) = name else { break };
            let mut whole = self.segments(name.0, name.1);
            whole.append(&mut out);
            (out, start) = (whole, name.0);
        }
        out
    }

    /// Where the value written at [a, b) goes. A name it is given to is added to `names`.
    pub(crate) fn goes(&self, a: i64, b: i64, mut names: Option<&mut Names>, depth: usize) -> Said {
        if depth > 12 {
            return ("not_established", "not_settled");
        }
        let (mut p, n) = (self.before(a), self.after(b));
        while matches!(self.char(p), b'&' | b'*') && self.char(p - 1) != self.char(p) {
            p = self.before(p);
        }
        let signs = |s: &str| matches!(s, "==" | "!=" | "=~" | "<>");
        if signs(self.cut(p - 1, p + 1)) || signs(self.cut(n, n + 2)) {
            return ("mention", "comparison");
        }
        let word = self.word_before(a);
        if word == "in" {
            let before = split(self.cut(self.statement(a), a));
            let n = before.len();
            if before.first() == Some(&"for") || before[n.saturating_sub(4)..n.saturating_sub(1)].contains(&"for") {
                return ("not_established", "table"); // x for x in (A, B)
            }
        }
        if matches!(word, "case" | "when") {
            return self.branch(b, names.is_some());
        }
        if matches!(word, "instanceof" | "is" | "isa") || word == "in" && self.ext() == ".py" {
            return ("mention", "comparison");
        }
        if self.char(n) == b'.' && self.word(n + 1) {
            let to = self.chain(n + 1).1;
            let does = self.does((n + 1, to));
            if does == "compare" {
                return ("mention", "comparison");
            }
            if is_in(ITERATES, self.cut(n + 1, to)) {
                return ("not_established", "table");
            }
            if self.char(to) == b'(' {
                return if matches!(does, "holder" | "accessor") { self.goes(a, self.close(to) + 1, names, depth + 1) } else { ("not_established", "argument") };
            }
            if does == "holder" {
                return self.goes(a, to, names, depth + 1);
            }
        }
        let following = if self.word(n) { self.chain(n) } else { (n, n) };
        if matches!(self.cut(following.0, following.1), "in" | "is" | "instanceof") && (matches!(self.ext(), ".py" | ".kt" | ".kts" | ".java" | ".php" | ".cs") || self.js()) {
            return ("mention", "comparison");
        }
        if self.arm(a, b) {
            return self.branch(b, names.is_some());
        }
        let opener = self.opener(a);
        let kind = self.char(opener);
        if kind == b'(' && !(self.ext() == ".go" && matches!(self.word_before(opener), "const" | "var")) {
            return self.argument(opener, a, b, names, depth);
        }
        if kind == b'[' {
            let at = self.before(opener);
            if (self.word(at) || matches!(self.char(at), b')' | b']')) && !is_in(NOT_TYPE, self.word_before(opener))
                && !(self.ext() == ".go" && self.word(self.close(opener) + 1))
                && (!ruby(self.ext()) || at == opener - 1)
            {
                let to = self.close(opener) + 1;
                let step = if self.char(to) == b'.' { 1 } else { 2 };
                if cpp(self.ext()) && (step == 1 || self.cut(to, to + 2) == "->") && upper(self.cut(a, b)) && self.char(self.after(self.chain(to + step).1)) != b'(' {
                    return ("mention", "lookup"); // el[KEYEL_RSA_N].len: a part of a key, by its number
                }
                return ("not_established", "lookup");
            }
        }
        if kind == b'[' || kind == b'{' && self.block(opener) == "literal" {
            return self.element(opener, a, b, names, depth);
        }
        if kind == b'{' && self.block(opener) == "enum" {
            return ("mention", "type");
        }
        let start = self.statement(a);
        let head = self.cut(start, a);
        let words = split(head);
        let first = words.first().copied().unwrap_or("");
        if matches!(first, "case" | "when" | "default") && !head.contains(':') && !head.contains("=>") {
            return self.branch(b, names.is_some());
        }
        if words.iter().take(2).any(|w| *w == "return") || (matches!(self.ext(), ".rs" | ".kt" | ".scala") || ruby(self.ext())) && head.trim_matches(SPACES).is_empty() && self.char(n) == b'}' {
            return ("not_established", "returned");
        }
        if let Some(eq) = assigns(head) {
            let left = head[..eq].trim_end_matches([' ', '\t', ':', '?', '+', '|']);
            let mut whole = left;
            while let Some(c) = whole.bytes().last().filter(|c| !wordy(*c)) {
                whole = if b"[]> \t".contains(&c) { &whole[..whole.len() - 1] } else { "" };
            }
            let i = whole.len() - whole.bytes().rev().take_while(|c| wordy(*c)).count();
            let mut name = &whole[i..];
            if (matches!(self.ext(), ".rs" | ".py" | ".kt" | ".kts" | ".scala" | ".swift") || self.js()) && left.contains(':') {
                whole = left.split(':').next().unwrap_or("");
                if self.ext() == ".py" && split(whole).first().is_some_and(|w| is_in(CONTROL, w) || matches!(*w, "try" | "finally")) {
                    whole = left.rsplit(':').next().unwrap_or(""); // if x: alg = "..."
                }
                name = split(whole).last().copied().unwrap_or(name);
            }
            let owned = i > 0 && whole.get(..i).unwrap_or(whole).trim_end_matches(SPACES).ends_with(['.', '>']) && self.ext() != ".java";
            let body = whole.trim_start_matches(SPACES);
            if owned || body.starts_with("this.") || body.starts_with("self.") || body.starts_with('@') {
                return ("not_established", "field");
            }
            // if (...) name = "x"; hash = "sha-1": declared elsewhere, `label` asks who reads it
            let plain = split(&left[left.rfind(')').map_or(0, |i| i + 1)..]).into_iter().filter(|w| !is_in(CONTROL, w)).count();
            let named = words_of(name);
            let says_type = cpp(self.ext()) && named.last().is_some_and(|w| w == "type");
            if depth == 0 && !name.is_empty() && plain == 1 && !says_type && (cpp(self.ext()) || matches!(self.ext(), ".java" | ".cs") || self.js()) && self.in_function(a)
                && let Some(names) = names.as_mut()
            {
                names.push((name.to_string(), false));
                return ("mention", "assigned");
            }
            if !name.is_empty() && !says_type && (named.last().is_some_and(|w| is_in(OPTION, w) || is_in(CHOOSES, w)) || is_in(TEXT_NAME, &name.to_lowercase()))
                && let Some(names) = names.as_mut()
            {
                names.push((name.to_string(), false));
                return ("mention", "assigned"); // algorithm = "...": who reads it, or not settled
            }
            let ends_in = |set: &[&str]| named.last().is_some_and(|w| is_in(set, w));
            if any_in(&named, TEXT_NAME) && !(ends_in(&["name", "names"]) && any_in(&named, CHOOSES)) || ends_in(MEASURES) {
                return ("mention", "constant");
            }
            if says_type {
                return ("not_established", "field"); // key_type = KEY_RSA: says what the key is
            }
            if !name.is_empty() && let Some(names) = names.as_mut() {
                names.push((name.to_string(), false));
                return ("mention", if any_in(&named, PICKS) { "assigned" } else { "constant" }); // _preferred_pubkeys = (...)
            }
            return ("not_established", "not_settled");
        }
        if matches!(first, "for" | "foreach") {
            return ("not_established", "table");
        }
        if is_in(CONTROL, first) && first != "return" {
            return ("mention", "passed_on");
        }
        ("not_established", "not_settled")
    }

    /// Whether [a, b) is in the pattern of a match arm or a `case` label.
    fn arm(&self, a: i64, b: i64) -> bool {
        let mut n = self.after(b);
        let mut opener = self.opener(a);
        while opener >= 0 && self.char(opener) == b'(' && matches!(self.ext(), ".rs" | ".scala") {
            n = self.after(self.close(opener) + 1);
            opener = self.opener(opener);
        }
        if matches!(self.ext(), ".rs" | ".php" | ".cs" | ".scala" | ".kt" | ".kts" | ".java") && opener >= 0 && self.char(opener) == b'{' {
            let arrow = if matches!(self.ext(), ".kt" | ".kts" | ".java") { "->" } else { "=>" };
            let (mut i, limit) = (n, self.len().min(n + 600));
            while i < limit {
                let c = self.char(i);
                if self.cut(i, i + 2) == arrow {
                    let head = self.cut((opener + 1).max(self.arm_start(a, opener)), a);
                    return !head.contains(arrow) && !head.contains(';');
                }
                if matches!(c, b'(' | b'[' | b'{') {
                    i = self.close(i) + 1;
                    continue;
                }
                if matches!(c, b';' | b')' | b']' | b'}') || c == b'=' && !matches!(self.char(i + 1), b'=' | b'>') {
                    break;
                }
                if c == b',' && self.ext() == ".rs" {
                    break;
                }
                i += 1;
            }
        }
        let head = self.cut(self.statement(a), a);
        let words = split(head);
        matches!(words.first(), Some(&"case" | &"when")) && !colon(head) && !head.contains("=>") && !head.contains("->")
            && (!ruby(self.ext()) || !head.trim_matches(SPACES).contains('\n') && !words.contains(&"then"))
    }

    /// A `case` label or a match arm: what its branch does. `named` is false where only a name is read.
    fn branch(&self, b: i64, named: bool) -> Said {
        let mention = ("mention", "comparison");
        if !named || !(cpp(self.ext()) || matches!(self.ext(), ".java" | ".cs" | ".go" | ".php" | ".js" | ".ts" | ".tsx" | ".mjs" | ".rs")) {
            return mention;
        }
        let mut around = self.opener(b);
        while around >= 0 && self.char(around) != b'{' {
            around = self.opener(around);
        }
        if around < 0 {
            return mention;
        }
        let (mut i, close, mut ends) = (b, self.close(around), 0);
        while i < close {
            let c = self.char(i);
            if matches!(c, b'(' | b'[' | b'{') {
                i = self.close(i) + 1;
                continue;
            }
            let next = self.char(i + 1);
            if c == b':' && next == b':' {
                i += 2;
                continue;
            }
            if c == b':' || matches!((c, next), (b'=' | b'-', b'>')) {
                i = self.after(i + if c == b':' { 1 } else { 2 });
                ends = i;
                if c == b':' && self.char(i + 4) != 0 && self.f.bare.as_bytes()[i as usize..].starts_with(b"case") && matches!(self.char(i + 4), b' ' | b'(' | b'\t') {
                    continue;
                }
                break;
            }
            if matches!(c, b';' | b'}') {
                break;
            }
            i += 1;
        }
        if ends == 0 {
            return mention;
        }
        let mut found = false;
        while i < close {
            let c = self.char(i);
            if c == b'(' && let Some(called) = self.callee(i)
                && called.0 >= ends && !is_in(CONTROL, self.last(called)) && !self.raised(called.0)
            {
                let does = self.does(called);
                found |= does == "use" || self.word_before(called.0) == "new" && !matches!(does, "log" | "holder");
            }
            if wordy(c) && !wordy(self.char(i - 1)) {
                let word = split(self.cut(i, i + 9)).first().copied().unwrap_or("");
                if matches!(word, "case" | "default" | "break") && self.opener(i) == around {
                    break;
                }
            }
            if c == b',' && matches!(self.ext(), ".rs" | ".php") && self.opener(i) == around {
                break;
            }
            i += 1;
        }
        if found { ("not_established", "branch") } else { mention }
    }

    /// Whether the call only raises: `throw new X(...)`.
    fn raised(&self, at: i64) -> bool {
        let word = self.word_before(at);
        matches!(word, "throw" | "raise") || word == "new" && self.word_before(self.before(at) - 2) == "throw"
    }

    fn arm_start(&self, a: i64, opener: i64) -> i64 {
        let mut i = a;
        while i > opener + 1 && !matches!(self.char(i - 1), b',' | b';' | b'{' | b'}') {
            i -= 1;
        }
        i
    }

    fn argument(&self, opener: i64, a: i64, b: i64, names: Option<&mut Names>, depth: usize) -> Said {
        let word = self.callee(opener).map_or("", |c| self.last(c));
        if self.callee(opener).is_some_and(|c| self.cut(c.0, c.1) == "case") {
            return self.branch(self.close(opener) + 1, names.is_some()); // case (self::HMAC_SHA1):
        }
        let called = match self.callee(opener) {
            Some(c) if !is_in(CONTROL, word) => c,
            _ => {
                if matches!(word, "if" | "while" | "switch" | "match" | "when" | "elif" | "unless") {
                    return ("mention", "passed_on");
                }
                return self.goes(opener, self.close(opener) + 1, names, depth + 1);
            }
        };
        if self.defines(called.0, called.1, opener) {
            if self.char(self.before(a)) == b'=' {
                return ("not_established", "default"); // def f(alg="ML-KEM-768"): the caller decides
            }
            return ("mention", "declaration");
        }
        let does = self.does(self.object(called.0).unwrap_or(called));
        if cpp(self.ext()) && self.cut(called.0, called.1).starts_with("ENUM") {
            return ("mention", "table"); // ENUM_BEGIN(cipher_names, FIRST, LAST, "RSA", ...): names of numbers
        }
        if self.ext() == ".go" && matches!(self.cut(called.0, called.1), "new" | "make") {
            return ("not_established", "creates"); // new(dsa.PrivateKey): filled later
        }
        if self.word_before(called.0) == "new" && words_of(word).last().is_some_and(|w| is_in(CONVERTS, w)) {
            return self.goes(called.0, self.close(opener) + 1, names, depth + 1); // new SignatureAlgorithm(JCA_ML_DSA_65)
        }
        if matches!(does, "" | "accessor") && self.word_before(called.0) == "new" {
            return ("not_established", "argument");
        }
        let key = flat(&self.key(opener, a));
        if is_in(SHOWN, &key) && does != "use" {
            return if self.shown_is_read(&self.key(opener, a), a) { ("not_established", "table") } else { ("mention", "text") };
        }
        if does == "use" {
            return ("use", "argument_of_an_operation");
        }
        if does == "test" && !matches!(self.char(a), b'"' | b'\'' | b'`') {
            return ("not_established", "argument");
        }
        match does {
            "compare" => return ("mention", "comparison"),
            "log" => return ("mention", "text"),
            "test" => return ("mention", "test_name"),
            "free" => return ("mention", "free"),
            _ => {}
        }
        if is_in(OPTION, &key) {
            return ("use", "option");
        }
        let around = self.opener(called.0);
        if around >= 0 && self.char(around) == b'{' && self.block(around) == "enum" {
            return ("mention", "type");
        }
        if !matches!(does, "holder" | "idle" | "open") && is_in(ALGORITHM_CALLS, &flat(word)) && self.called(called) == "use" {
            return ("use", "argument_of_an_operation");
        }
        if matches!(does, "idle" | "open") && self.takes_a_padding(a, b, called) {
            return ("use", "argument_of_an_operation");
        }
        if does == "idle" {
            return ("mention", "body_does_not_operate");
        }
        match does {
            "holder" => self.goes(called.0, self.close(opener) + 1, names, depth + 1),
            "contain" => ("not_established", "passed_on"),
            "accessor" => ("mention", "accessor"),
            "cast" => ("mention", "cast"),
            _ => ("not_established", "argument"),
        }
    }

    /// Python: `self._key.sign(m, _PADDING, h)` in a `sign` of the file's own, where `_PADDING = padding.PKCS1v15()` stands once,
    /// outside of any function: only a key of pyca/cryptography takes such an object, so the call is not the file's own `sign`.
    fn takes_a_padding(&self, a: i64, b: i64, called: (i64, i64)) -> bool {
        let (name, parts) = (self.cut(a, b), self.segments(called.0, called.1));
        let n = parts.len();
        if self.ext() != ".py" || n < 2 || !matches!(parts[n - 1], "sign" | "verify" | "encrypt" | "decrypt") || matches!(parts[n - 2], "self" | "cls" | "super")
            || name.is_empty() || !name.bytes().all(wordy) || self.hidden(name, a)
        {
            return false;
        }
        let mut given = -1;
        for (i, j) in self.stands(name, 0, self.len()) {
            if self.char(i - 1) == b'.' {
                continue;
            }
            let opener = self.opener(i);
            if opener < 0 {
                if given >= 0 || self.statement(i) != i || self.char(self.after(j)) != b'=' || !self.scope(i).0.is_empty() {
                    return false; // another value, or one that only a function gives
                }
                given = self.after(self.after(j) + 1);
            } else if self.word_before(i) == "for" || self.char(opener) == b'(' && self.callee(opener).is_none() {
                return false;
            }
        }
        if given < 0 {
            return false;
        }
        let (from, to) = self.chain(given);
        let made = self.segments(from, to);
        let whole = self.tree.import_of(made[0], self.path);
        self.char(self.after(to)) == b'(' && std::iter::once(whole.as_str()).chain(made[1..].iter().copied()).collect::<Vec<_>>().join(".")
            .strip_prefix("cryptography.hazmat.primitives.asymmetric.padding.").is_some_and(|n| matches!(n, "PKCS1v15" | "PSS" | "OAEP"))
    }

    /// The key or the keyword the value at `a` is written under, or the empty string.
    /// Whether the value under a label may choose something: the file reads the label back
    /// (`row["label"]`, `row.label`, `row.getLabel()`), or the table is given to other files.
    fn shown_is_read(&self, key: &str, a: i64) -> bool {
        let exported = |at: i64| split(self.cut(self.statement(at), at)).first() == Some(&"export");
        let opener = self.opener(a);
        if self.first_word(self.statement(a)) == "export" || exported(a) || opener >= 0 && exported(opener) {
            return true;
        }
        let (text, want) = (self.low.as_bytes(), key.to_ascii_lowercase());
        let at = |i: i64| if i >= 0 { text.get(i as usize).copied().unwrap_or(0) } else { 0 };
        let ends = |i: i64, s: &str| i >= s.len() as i64 && text[..i as usize].ends_with(s.as_bytes());
        let mut from = 0;
        while let Some(found) = self.low.get(from..).and_then(|t| t.find(want.as_str())) {
            let i = (from + found) as i64;
            let j = i + want.len() as i64;
            from = j as usize;
            if matches!(at(i - 1), b'\'' | b'"') && at(j) == at(i - 1) {
                let before = self.before(i - 1);
                let c = self.char(before);
                if c == b'[' && (self.word(before - 1) || matches!(self.char(before - 1), b')' | b']')) {
                    return true;
                }
                if c == b'(' && matches!(self.cut(before - 4, before), ".get" | "etch") {
                    return true;
                }
            } else if ends(i, "[:") && at(j) == b']' {
                return true;
            } else if (ends(i, ".") || ends(i, "->") || ends(i, ".get")) && self.word(i) && !self.word(j) && !matches!(self.char(self.after(j)), b'=' | b':') {
                return true;
            }
        }
        false
    }

    pub(crate) fn key(&self, opener: i64, a: i64) -> String {
        let mut i = self.before(a);
        if self.char(i) == b'>' && self.char(i - 1) == b'=' {
            i = self.before(i - 1);
        } else if matches!(self.char(i), b':' | b'=') && !matches!(self.char(i - 1), b'=' | b'!' | b':' | b'<' | b'>') {
            let colon = self.char(i) == b':';
            i = self.before(i);
            if i >= 0 {
                let from = self.f.string_at(i as usize).map_or_else(|| self.chain(i).0, |s| s.0 as i64);
                if colon && self.char(self.before(from)) == b'?' {
                    return String::new(); // alg: x ? "a" : "b"
                }
            }
        } else {
            return String::new();
        }
        if i <= opener {
            return String::new();
        }
        if let Some((a, b)) = self.f.string_at(i as usize) {
            return if b - a >= 2 { self.f.text[a + 1..b - 1].to_string() } else { String::new() };
        }
        let end = i + 1;
        while i >= 0 && self.word(i) {
            i -= 1;
        }
        self.cut(i + 1, end).to_string()
    }

    /// An element, a key or a value of a list, a dict or a composite literal.
    fn element(&self, opener: i64, a: i64, b: i64, names: Option<&mut Names>, depth: usize) -> Said {
        let n = self.after(b);
        if self.char(n) == b':' && self.char(n + 1) != b':' || self.cut(n, n + 2) == "=>" {
            return ("mention", "table");
        }
        let key = flat(&self.key(opener, a));
        if is_in(SHOWN, &key) {
            if key == "name" && self.goes(opener, self.close(opener) + 1, None, depth + 1).0 == "use" {
                return ("use", "option"); // generateKey({ name: "RSA-OAEP" })
            }
            if key == "name" && self.js() && !self.f.places("subtle").is_empty()
                && WEB_CRYPTO.iter().any(|w| self.f.places(w).iter().any(|i| opener < *i as i64 && (*i as i64) < self.close(opener)))
            {
                return ("use", "option"); // { name: "ECDSA", namedCurve: "P-256" }, beside crypto.subtle
            }
            if key == "name" && self.js() || self.shown_is_read(&self.key(opener, a), a) {
                return ("not_established", "table");
            }
            return ("mention", if matches!(key.as_str(), "desc" | "name" | "title" | "description") { "test_name" } else { "text" });
        }
        let mut start = opener;
        let mut at = self.before(opener);
        if self.char(opener) == b'{' && (self.word(at) || matches!(self.char(at), b']' | b'>')) {
            if self.word(at) {
                start = self.chain(at).0;
                at = self.before(start);
            }
            while matches!(self.char(at), b']' | b'*') {
                if self.char(at) == b']' {
                    at = self.opener(at);
                }
                start = at;
                at = self.before(at);
            }
        }
        let mut given = vec![];
        let (verdict, reason) = self.goes(start, self.close(opener) + 1, Some(&mut given), depth + 1);
        let chooses = is_in(OPTION, &key) && (verdict == "use" || !matches!(key.as_str(), "crv" | "kty"));
        if verdict == "use" && (key.is_empty() || chooses || is_in(CHOOSES, &key)) {
            return ("use", "option");
        }
        if chooses && start < opener && self.word(start) && matches!(reason, "constant" | "table" | "assigned" | "choices") {
            return ("use", "option");
        }
        if chooses && matches!(reason, "argument" | "returned" | "field" | "passed_on") {
            return ("use", "option");
        }
        if let Some(names) = names {
            names.extend(given);
        }
        if verdict == "mention" && matches!(reason, "constant" | "assigned") {
            return ("mention", if reason == "assigned" || chooses { "choices" } else { "table" });
        }
        if verdict == "use" {
            return ("not_established", "option");
        }
        (verdict, reason)
    }

    /// Whether `name(` is a function's own definition or prototype, not a call.
    pub(crate) fn defines(&self, start: i64, end: i64, opener: i64) -> bool {
        let header = self.statement(start);
        let before = self.word_before(start);
        if is_in(FUNCTION_WORD, before) {
            return true;
        }
        if self.ext() == ".go" && self.first_word(header) == "func" {
            return self.f.bare[header as usize..].find('{').is_some_and(|b| start < header + b as i64);
        }
        if matches!(self.ext(), ".py" | ".go" | ".rs" | ".php" | ".kt" | ".kts" | ".scala" | ".swift") || ruby(self.ext()) {
            return false;
        }
        let n = self.after(self.close(opener) + 1);
        let p = self.char(self.before(start));
        if self.js() {
            return self.char(n) == b'{' && !is_in(NOT_TYPE, before) && matches!(p, b'{' | b'}' | b';' | 0) && !is_in(CONTROL, self.last((start, end)));
        }
        let number = !before.is_empty() && before.bytes().all(|c| c.is_ascii_digit());
        if !(wordy(p) && !is_in(NOT_TYPE, before) && !number || matches!(p, b'*' | b'&' | b'>' | b']') && !matches!(self.cut(self.before(start) - 1, self.before(start) + 1), "=>" | "->")
            || p == b'?' && self.ext() == ".cs" && self.word(self.before(start) - 1) && !self.in_function(start))
        {
            return self.member(start);
        }
        let tail = self.first_after(n);
        let inside = self.in_function(start);
        if tail == b'{' && !inside {
            return true;
        }
        if inside {
            return self.parameters(opener);
        }
        matches!(tail, b';' | b'{' | 0) && !self.values(opener) || self.parameters(opener) || !matches!(tail, b';' | b'{' | b'=' | b':')
    }

    /// The type, where the name is an object declared in a body with its arguments: `Attribute type(value)`.
    fn object(&self, start: i64) -> Option<(i64, i64)> {
        let (at, word) = (self.before(start), self.word_before(start));
        let one = cpp(self.ext()) && at >= 0 && self.word(at) && !is_in(NOT_TYPE, word) && !is_in(CONTROL, word) && word != "const";
        (one && !self.cut(at, start).contains('\n') && self.in_function(start)).then(|| self.chain(at))
    }

    /// Whether the name stands where a class body declares a constructor or a destructor, or is the
    /// class's own outside it: `Key::Key(...)`, `~Key()`.
    pub(crate) fn member(&self, start: i64) -> bool {
        if !(cpp(self.ext()) || matches!(self.ext(), ".java" | ".cs")) {
            return false;
        }
        if self.char(self.before(start)) == b'~' && self.char(start).is_ascii_uppercase() {
            return true;
        }
        let name = self.chain(start);
        let parts = self.segments(name.0, name.1);
        if cpp(self.ext()) && parts.len() > 1 && parts[parts.len() - 1] == parts[parts.len() - 2] && !self.in_function(start) {
            return true;
        }
        let opener = self.opener(start);
        if opener < 0 || self.char(opener) != b'{' || self.block(opener) != "type" {
            return false;
        }
        let head = self.cut(self.statement(start), start);
        head.bytes().all(|c| wordy(c) || b" \t\r\n:~".contains(&c)) && split(head).iter().all(|w| is_in(MODIFIERS, w))
    }

    fn first_after(&self, n: i64) -> u8 {
        let mut n = n;
        for _ in 0..8 {
            if !self.word(n) {
                return self.char(n);
            }
            let mut end = n;
            while self.word(end) {
                end += 1;
            }
            if self.cut(n, end) == "throws" {
                while !matches!(self.char(end), b'{' | b';' | 0) {
                    end += 1;
                }
            }
            n = self.after(end);
            if self.char(n) == b'(' {
                n = self.after(self.close(n) + 1);
            }
        }
        self.char(n)
    }

    pub(crate) fn pieces(&self, opener: i64) -> Vec<&str> {
        let (mut out, mut at, mut i, close) = (vec![], opener + 1, opener + 1, self.close(opener));
        while i < close {
            if matches!(self.char(i), b'(' | b'[' | b'{') {
                i = self.close(i) + 1;
                continue;
            }
            if self.char(i) == b',' {
                out.push(self.cut(at, i));
                at = i + 1;
            }
            i += 1;
        }
        out.push(self.cut(at, close));
        out.into_iter().map(|p| p.trim_matches(SPACES)).collect()
    }

    /// Whether what is in the brackets declares parameters: `const Key& k, int n`.
    fn parameters(&self, opener: i64) -> bool {
        let pieces = self.pieces(opener);
        if pieces == [""] {
            return false;
        }
        pieces.iter().all(|piece| {
            let words = split(piece);
            if matches!(*piece, "void" | "...") {
                return true;
            }
            !(words.len() < 2 || piece.contains(['"', '(']) || words[0].bytes().all(|c| c.is_ascii_digit()) || is_in(NOT_TYPE, words[0]))
                && !(piece.contains(['+', '-', '/', '.']) && piece.contains("->"))
        })
    }

    /// Whether an argument can only be a value: a number, a string, a dereference, a call.
    fn values(&self, opener: i64) -> bool {
        self.pieces(opener).iter().any(|piece| {
            piece.starts_with(['*', '"', '&', '-']) || split(piece).first().is_some_and(|w| w.bytes().all(|c| c.is_ascii_digit())) || piece.contains('(')
        })
    }

    /// Where the body of the definition that starts here begins.
    pub(crate) fn header_end(&self, statement: i64) -> i64 {
        let mut i = statement;
        while i < self.len() {
            match self.char(i) {
                b'(' | b'[' => {
                    i = self.close(i) + 1;
                    continue;
                }
                b'{' | b';' => return i,
                b':' if self.ext() == ".py" => return i,
                b'=' if self.ext() != ".py" && self.char(i + 1) != b'>' => return i,
                b'\n' if ruby(self.ext()) => return i,
                _ => {}
            }
            i += 1;
        }
        i
    }

    /// Whether the line signs, verifies, encrypts, derives or generates, whatever it names.
    fn operates_here(&self, start: i64, end: i64) -> bool {
        self.calls(start, end).into_iter().any(|(called, at)| {
            let words = words_of(self.last(called));
            (any_in(&words, KEYED) || any_in(&words, &["generate", "keygen", "genkey", "load", "parse", "import", "from", "prepare"])) && self.does(called) == "use" && !self.defines(called.0, called.1, at)
        })
    }

    pub(crate) fn calls(&self, start: i64, end: i64) -> Vec<((i64, i64), i64)> {
        (start..end).filter(|i| self.char(*i) == b'(').filter_map(|i| self.callee(i).map(|c| (c, i))).collect()
    }

    /// The places in [from, to) where a name stands alone, as (start, end).
    fn stands(&self, name: &str, from: i64, to: i64) -> Vec<(i64, i64)> {
        memchr::memmem::find_iter(self.cut(from, to).as_bytes(), name.as_bytes())
            .map(|i| (from + i as i64, from + (i + name.len()) as i64))
            .filter(|(i, j)| !self.word(i - 1) && !self.word(*j) && *j < self.len())
            .collect()
    }
}

fn word_edge(text: &[u8], at: usize) -> bool {
    if at == 0 || at >= text.len() {
        return true;
    }
    let (a, b) = (text[at - 1], text[at]);
    let (lower, upper, digit) = (|c: u8| c.is_ascii_lowercase() || c == LOWER, |c: u8| c.is_ascii_uppercase() || c == UPPER, |c: u8| c.is_ascii_digit() || c == DIGIT);
    let letter_or_digit = |c: u8| c.is_ascii_alphanumeric() || matches!(c, LOWER | UPPER | DIGIT | LETTER);
    !letter_or_digit(a) || !letter_or_digit(b) || digit(a) != digit(b) || lower(a) && upper(b) || upper(a) && upper(b) && text.get(at + 1).is_some_and(|c| lower(*c))
}

/// What a character that is not ASCII is, where a line is read a byte for each character (`one_byte`).
const LOWER: u8 = 0x80;
const UPPER: u8 = 0x81;
const LETTER: u8 = 0x82;
const DIGIT: u8 = 0x83;
const OTHER: u8 = 0x84;

/// A line for `hits`, as it stands and in lower case, a byte for each character: a place in one is then a place in the other, as in Python,
/// whatever letters stand before it. Of all characters only `\u{130}` gives two in lower case; here it is `i`.
pub(crate) fn one_byte(line: &str) -> (Vec<u8>, String, String) {
    let kind = |c: char| match c {
        c if c.is_ascii() => c as u8,
        c if c.is_lowercase() => LOWER,
        c if c.is_uppercase() => UPPER,
        c if c.is_numeric() => DIGIT,
        c if c.is_alphabetic() => LETTER,
        _ => OTHER,
    };
    let plain = |s: &str| s.chars().map(|c| if c.is_ascii() { c } else if c.is_whitespace() { ' ' } else { '\x01' }).collect::<String>();
    (line.chars().map(kind).collect(), plain(line), plain(&line.replace('\u{130}', "i").to_lowercase()))
}

/// Whether the `des` at [at, to) is 3DES's: `3des`, `triple_des`, `desede`, `des-ede3`, `des3`.
fn triple(low: &str, at: usize, to: usize) -> bool {
    let (before, after) = (&low[..at], &low[to..]);
    ["3", "3-", "3_", "triple", "triple_", "triple-", "triple "].iter().any(|s| before.ends_with(s)) || ["ede", "_ede", "-ede", "3", "_3"].iter().any(|s| after.starts_with(s))
}

/// Whether one of these places of a name is the constant given at `own`: inside the function that gives it,
/// and no parameter of the function around.
pub(crate) fn reads_the_constant(text: &str, ext: &str, own: usize, places: &[(&str, usize)]) -> bool {
    let tree = Tree::new(&[], Path::new(""), verb);
    let p = Places::new(text, ext, "", &tree);
    let (what, low, high) = p.scope(own as i64);
    places.iter().any(|(name, i)| (what != "function" || low <= *i as i64 && (*i as i64) < high) && !p.hidden(name, *i as i64))
}

/// Where a spelling of the family stands in this part of the text; negative (-1 - position) where
/// it is a neighbour's name (the DES of TripleDES).
pub(crate) fn hits(text: &str, low: &str, start: usize, end: usize, family: &str) -> Vec<i64> {
    hits_in(text.as_bytes(), low, start, end, family)
}

pub(crate) fn hits_in(t: &[u8], low: &str, start: usize, end: usize, family: &str) -> Vec<i64> {
    let lower = family.to_lowercase();
    let own = [lower.clone(), lower.replace('-', ""), lower.replace('-', "_")];
    let mut spellings: Vec<&str> = SPELLED.iter().find(|(f, _)| *f == family).map_or_else(|| own.iter().map(String::as_str).collect(), |(_, s)| s.to_vec());
    // FROST's ciphersuite: the curve's name is the scheme's here
    if family == "Schnorr" && low.get(start..end).is_some_and(|part| part.contains("secp256k1sha256") || part.contains("frost_core::")) {
        spellings.push("secp256k1");
    } else if family == "ElGamal" {
        spellings.push("secp256k1_mpt.h"); // mpt-crypto's header (row 1106)
    }
    let mut out = BTreeSet::new();
    for spelled in spellings {
        let mut from = start;
        while let Some(i) = low.get(from..end).and_then(|part| part.find(spelled)) {
            let (at, to) = (from + i, from + i + spelled.len());
            from = at + 1;
            if spelled == "hellman" && low[..at].trim_end_matches(['-', '_', ' ']).ends_with("diffie") {
                continue; // read with its first half
            }
            if spelled.len() <= 4 && !word_edge(t, at) && !word_edge(t, to) {
                continue;
            }
            let before = &low[..at]; // only asked how it ends: four bytes may begin inside a letter
            let next = t.get(to).copied().unwrap_or(0);
            let whole = &low[to..end];
            if family == "DSA" && (before.ends_with("red") || spelled == "dsa" && (whole.starts_with("digestsigner") || whole.starts_with("encoding")) && low[start..end].contains("ecdsa"))
                || family == "DH" && ["x25519", "x448", "curve25519", "ec"].iter().any(|s| low[..at].trim_end_matches(['-', '_']).ends_with(s))
            {
                out.insert(-1 - at as i64);
                continue;
            }
            if family == "DSA" && (["ec", "ed", "ml"].iter().any(|s| before.ends_with(s)) || before.ends_with(['_', '-']) && ["ml", "slh", "fn"].iter().any(|s| before[..before.len() - 1].ends_with(s))) {
                continue;
            }
            if family == "DES" {
                if triple(low, at, to) {
                    out.insert(-1 - at as i64);
                    continue;
                }
                if (next.is_ascii_lowercase() || matches!(next, LOWER | LETTER)) && !["cbc", "ecb", "key"].iter().any(|s| low[to..].starts_with(s)) {
                    continue;
                }
            }
            if spelled == "ec" && !(word_edge(t, at) && word_edge(t, to)) {
                continue;
            }
            out.insert(at as i64);
        }
    }
    out.into_iter().collect()
}

/// A string that is no language's words and no algorithm's name: a fixture of random characters.
fn random_text(value: &str) -> bool {
    value.len() >= 24 && value.bytes().filter(|c| !(c.is_ascii_alphanumeric() || b" _.,:;/+=-()'\\\n".contains(c))).count() * 8 > value.len()
}

/// Whether the text writes this command, not a variable after its word: `openssl $VERSION`.
fn commanded(text: &str, command: &str) -> bool {
    text.find(command).is_some_and(|i| !text[i + command.len()..].starts_with('$'))
}

const BY_NAME: [&str; 19] = [
    "hashbytes", "standard_hash", "digest", "hmac", "hash", "crypt_hash", "get_digest", "create_digest", "hash_hmac", "encrypt", "decrypt", "encrypt_iv", "decrypt_iv",
    "gen_salt", "encryptbykey", "asymmetric_sign", "asymmetric_verify", "create_asymmetric_priv_key", "create_asymmetric_pub_key",
];

/// `"INSERT INTO users VALUES\n  (1, MD5('x'))"`: what a string over several lines calls, a database computes. Whether the text is SQL is not
/// asked: a statement is made of parts. Only for the strings of which 0.63.0 said so: PHP, `@"` of C#, `"` of Rust and `R"(` of C++.
fn in_lines(p: &Places, a: usize, b: usize, at: usize) -> Option<Said> {
    let (text, ext) = (p.f.text.as_bytes(), p.ext());
    let before = &text[a.saturating_sub(2)..a];
    let read = ext == ".php"
        || ext == ".rs" && text[a] == b'"'
        || cpp(ext) && before.ends_with(b"R")
        || ext == ".cs" && (!text[a..].starts_with(b"\"\"\"") || before.contains(&b'@'));
    if !read || !text[a..b].contains(&b'\n') {
        return None;
    }
    let gap = |c: &u8| matches!(c, b' ' | b'\t' | b'\r' | b'\n');
    let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    let named = |c: &u8| word(c) || *c == b'$';
    // the end of what is not white space, and the word that ends there
    let ends = |to: usize| a + text[a..to].iter().rposition(|c| !gap(c)).map_or(0, |n| n + 1);
    let begins = |to: usize| a + text[a..to].iter().rposition(|c| !named(c)).map_or(0, |n| n + 1);
    let is = |from: usize, to: usize, names: &[&str]| names.iter().any(|n| text[from..to].eq_ignore_ascii_case(n.as_bytes()));
    let line = text[a..at].rsplit(|c| *c == b'\n').next().unwrap_or(b"");
    let line = &line[line.iter().take_while(|c| gap(c)).count()..];
    if let Some(noted) = memchr::memmem::rfind(line, b"/*")
        && memchr::memmem::find(&line[noted..], b"*/").is_none()
        && line.get(noted + 2) != Some(&b'!')
        && (noted == 0 || line.get(noted + 2) == Some(&b' '))
        && memchr::memmem::find(&text[at..b], b"*/").is_some()
    {
        return None; // /* MD5(a) */, but not /*! MD5(a) */, which MySQL runs
    }
    let to = match text[b - 1] {
        _ if cpp(ext) => text[at..b].iter().rposition(|c| *c == b')').map_or(at, |n| at + n),
        b'\'' | b'"' => b - 1,
        _ => b,
    };
    let unsure = Some(("not_established", "argument"));
    let name = at + text[at..to].iter().take_while(|c| word(c)).count();
    let open = name + text[name..to].iter().take_while(|c| gap(c)).count();
    if text[open..to].first() == Some(&b'(') && text[open + 1..to].iter().find(|c| !gap(c)) != Some(&b')') {
        // "RSA (2048 bits)" is a sentence, MD5 (x) is a call: where a space stands between them, PHP alone was said to call.
        return if open > name && ext != ".php" { unsure } else { Some(("use", "operation")) };
    }
    let start = begins(at);
    if is(a.max(start.saturating_sub(12)), start, &["dbms_crypto."]) {
        return Some(("use", "operation")); // DBMS_CRYPTO.HMAC_MD5
    }
    let mut opens = at;
    while opens > (a + 1).max(at.saturating_sub(60)) && (named(&text[opens - 1]) || b"=-,:/".contains(&text[opens - 1])) {
        opens -= 1;
    }
    opens -= 1; // HASHBYTES('MD5', x), pgp_sym_encrypt(x, k, 'cipher-algo=3des')
    let mark = (opens > a && matches!(text[opens], b'\'' | b'"')).then(|| text[opens]);
    let from = if mark.is_some() { opens } else { start };
    let (end, given) = match ends(from) {
        e if e > a && text[e - 1] == b'=' => (ends(e - 1), true),
        e => (e, false),
    };
    let key = a + text[a..end].iter().rposition(|c| !word(c)).map_or(0, |n| n + 1);
    if given && is(key, end, &["algorithm", "algo", "password_encryption", "encryption"])
        || !given && mark.is_some() && is(key, end, &["using"])
        || is(a.max(start.saturating_sub(5)), start, &["algo="])
    {
        return Some(("not_established", "option")); // WITH ALGORITHM = RSA_2048, ENCRYPT USING '3DES168'
    }
    let mark = mark?;
    let (mut depth, mut quoted, mut inside) = (0, false, false);
    for i in (a.max(opens.saturating_sub(2000)) + 1..opens).rev() {
        match text[i] {
            c if c == mark => quoted = !quoted,
            _ if quoted => {}
            b';' => break,
            b')' => depth += 1,
            b'(' if depth > 0 => depth -= 1,
            b'(' => {
                let end = ends(i);
                let start = begins(end);
                if is(start, end, &BY_NAME) {
                    return if end < i && ext != ".php" { unsure } else { Some(("use", "operation")) };
                }
                if is(start, end, &["values", "in", "enum", "set"]) {
                    return None;
                }
                inside |= end > start;
            }
            _ => {}
        }
    }
    if inside { unsure } else { None }
}

pub(crate) fn of_string(p: &Places, a: usize, b: usize, names: &mut Names, hit: usize) -> Said {
    let text = &p.f.text;
    let value = if b - a >= 2 { &text[a + 1..b - 1] } else { "" };
    if value.contains('\n') {
        // CONF = """ssl_ciphers AES128-SHA; ...
        let line = p.low[p.low[..hit].rfind('\n').map_or(0, |i| i + 1)..b].trim_start_matches([' ', '\t']);
        if LOADS_FILE.iter().any(|k| line.strip_prefix(k).is_some_and(|rest| rest.starts_with([' ', '=', ':', '\t']))) {
            return ("not_established", "option");
        }
    }
    if random_text(value) {
        return ("mention", "text");
    }
    let trimmed = value.trim_matches(SPACES);
    let (at, to) = (a as i64, b as i64);
    if p.ext() == ".py" && (text[a..].starts_with("\"\"\"") || text[a..].starts_with("'''")) {
        return ("mention", "text");
    }
    let line_head = p.cut(p.statement(at), at).trim_matches(SPACES);
    if cpp(p.ext()) && line_head.starts_with('#') {
        if let ["define", name] = split(line_head)[..] {
            names.push((name.to_string(), false));
        }
        return ("mention", if line_head.contains("include") { "declaration" } else { "constant" });
    }
    let opener = p.opener(at);
    if p.ext() == ".go" && (opener >= 0 && p.word_before(opener) == "import" || p.first_word(p.statement(at)) == "import") {
        return ("mention", "declaration"); // import x "crypto/ecdsa"
    }
    let said = p.goes(at, to, Some(names), 0);
    if trimmed.contains(SPACES) {
        let mut words = trimmed.split(|c: char| c.is_ascii_whitespace() || ('\x1c'..='\x1f').contains(&c)).filter(|w| !w.is_empty());
        if words.nth(1).is_some_and(|w| w.starts_with("AAAA") && w.len() > 40) {
            return ("use", "key_material"); // "ecdsa-sha2-nistp256 AAAAE2VjZHNh...": a public key
        }
        if said.0 == "use" && trimmed.starts_with('{') {
            return ("use", "key_material");
        }
        if COMMANDS.iter().any(|c| commanded(value, c)) && !matches!(said.1, "text" | "comparison") {
            return ("use", "command");
        }
        if said == ("use", "argument_of_an_operation") && trimmed.split(|c: char| c.is_ascii_whitespace() || ('\x1c'..='\x1f').contains(&c)).filter(|w| !w.is_empty()).count() <= 3 && p.opener(at) >= 0 {
            return said;
        }
        return ("mention", if matches!(said.1, "comparison" | "test_name") { said.1 } else { "text" });
    }
    let low = value.to_ascii_lowercase();
    if (low.contains("algorithms=") || low.contains("ciphers=")) && said.0 != "mention" {
        return ("use", "option");
    }
    if matches!(low.rsplit('.').next().unwrap_or(""), "pub" | "pem" | "key" | "crt" | "cer" | "der" | "p12" | "pfx" | "jks" | "go" | "py" | "js" | "c" | "h") {
        return if said.0 != "use" { ("mention", "file_name") } else { ("not_established", "file_name") };
    }
    said
}

pub(crate) fn of_name(p: &Places, at: i64, family: &str, names: &mut Names, in_test: bool) -> Said {
    let ext = p.ext();
    let (start, end) = p.chain(at);
    let segments = p.segments(start, end);
    let held = (0..segments.len()).rev().find(|i| !hits(segments[*i], &segments[*i].to_ascii_lowercase(), 0, segments[*i].len(), family).is_empty()).unwrap_or(0);
    let mut last = segments[segments.len() - 1];
    if matches!(family, "EC" | "ECDH" | "ECDSA") && held < segments.len() - 1 && last.contains("25519") && !segments[held].contains("25519") {
        return ("mention", "wrong_family");
    }
    let line_start = p.f.span(p.f.line_of(at as usize)).0 as i64;
    let text = p.cut(line_start, at);
    if text.trim_start_matches([' ', '\t']).starts_with('#') && (cpp(ext) || ext == ".cs") {
        let words = split(text);
        let directive = words.first().copied().unwrap_or("");
        match directive {
            "if" | "ifdef" | "ifndef" | "elif" | "undef" => return ("mention", "build"),
            "include" | "import" | "pragma" | "error" | "warning" => return ("mention", "declaration"),
            "define" if words.len() == 1 || words.len() == 2 && text.ends_with(words[1]) => return ("mention", "constant"),
            "define" if renames(p, line_start) => return ("mention", "declaration"),
            "define" if p.char(p.after(end)) != b'(' && p.opener(at) == p.opener(line_start) => {
                if words.len() == 2 && !any_in(&words_of(words[1]), NUMBERED) {
                    names.push((words[1].to_string(), false));
                }
                return ("mention", "constant");
            }
            _ => {}
        }
    }
    if cpp(ext) {
        let mut above = line_start;
        while above > 1 && p.char(above - 2) == b'\\' {
            above = p.cut(0, above - 1).rfind('\n').map_or(0, |i| i as i64 + 1); // the second line of a macro
        }
        if above < line_start && split(p.cut(above, line_start)).first() == Some(&"define") && renames(p, above) {
            return ("mention", "declaration");
        }
    }
    let statement = p.statement(at);
    let first = p.first_word(statement);
    let head = p.cut(statement, start);
    let of_use = matches!(ext, ".rs" | ".php");
    if (first != "use" || of_use) && matches!(first, "import" | "from" | "use" | "using" | "package" | "require" | "include") && !head.split("import").next().unwrap_or("").contains('{') {
        let called = first == "using" && (head.contains('(') || p.cut(statement, p.header_end(statement) + 1).contains('=')) || matches!(first, "require" | "include") && head.contains('(');
        if !called {
            return ("mention", "declaration");
        }
    }
    let before = p.word_before(start);
    let mut n = p.after(end);
    let around = p.opener(at);
    if around >= 0 {
        let from = p.statement(around);
        if (matches!(p.first_word(from), "import" | "from") || of_use && matches!(p.first_word(from), "use" | "require_once")) && !(p.js() && p.cut(from, around).contains('=')) {
            return ("mention", "declaration");
        }
    }
    if is_in(TYPE_WORD, before) || is_in(FUNCTION_WORD, before) {
        return ("mention", named(p, start, before, last, in_test));
    }
    if is_in(FUNCTION_WORD, first) && (ext != ".py" || !head.contains(':') || around >= 0) && start < p.header_end(statement) {
        return ("mention", "declaration");
    }
    if matches!(first, "class" | "interface" | "impl" | "struct" | "trait" | "typedef" | "type" | "enum" | "extension") && start < p.header_end(statement) {
        return ("mention", "type");
    }
    if cpp(ext) {
        let mut q = n;
        while matches!(p.char(q), b'*' | b'&') {
            q = p.after(q + 1);
        }
        if q > n && p.char(q) == b'>' {
            n = q; // dynamic_cast<const RsaMaterial *>(&sig)
        }
    }
    if matches!(p.char(n), b'>' | b',') && p.char(n + 1) != b'=' {
        let mut i = start;
        while i > statement && !matches!(p.char(i - 1), b';' | b'{' | b'}' | b'<') {
            i -= 1;
        }
        let mut close = n;
        while close < p.len() && !matches!(p.char(close), b'>' | b';' | b'{' | b'}' | b'(') {
            close += 1;
        }
        if p.char(i - 1) == b'<' && p.char(close) == b'>' {
            if p.char(p.after(close + 1)) == b'(' {
                let m = p.before(i - 1);
                let maker = p.chain(m);
                let name = if p.word(m) { p.last(maker) } else { "" };
                if name.ends_with("_cast") {
                    return ("mention", "cast");
                }
                if is_in(MAKES_ONE, name) {
                    return (made(last), "creates");
                }
                if any_in(&words_of(name), KEYED) || p.does(maker) == "use" {
                    return ("use", "argument_of_an_operation");
                }
            }
            let to = p.after(close + 1);
            if p.cut(to, to + 2) == "::" {
                let called = p.chain(to + 2);
                if p.char(p.after(called.1)) == b'(' && p.does(called) == "use" {
                    return ("use", "argument_of_an_operation"); // Groth16::<Bls12_381>::prove(&pk, c)
                }
            }
            return ("mention", "type");
        }
    }
    if p.char(n) == b'<' && matches!(ext, ".rs" | ".java" | ".cs" | ".kt" | ".cpp" | ".hpp" | ".h" | ".cc" | ".ts") {
        let (mut depth, mut i) = (0i64, n);
        while i < p.len() && !matches!(p.char(i), b';' | b'{' | b'}') {
            depth += (p.char(i) == b'<') as i64 - (p.char(i) == b'>') as i64;
            i += 1;
            if depth == 0 {
                break;
            }
        }
        if depth == 0 {
            n = p.after(i);
        }
        if p.cut(n, n + 2) == "::" {
            n = p.after(p.chain(n + 2).1);
            last = p.last(p.chain(p.before(n)));
        }
    }
    if p.char(n) == b'!' && p.char(n + 1) == b'(' {
        n += 1;
    }
    if any_in(&words_of(last), ERRORS) && held == segments.len() - 1 {
        return ("mention", "type");
    }
    if p.char(n) == b'(' {
        return of_call(p, start, end, n, held, &segments, family, names, in_test);
    }
    if ruby(ext) && segments.len() > 1 && verb_of_ruby(&segments, p.does((start, end))) {
        return ("use", "operation"); // Digest::MD5.new: Ruby calls without brackets
    }
    if ruby(ext) && (p.word(n) || matches!(p.char(n), b'"' | b'\'' | b':')) && p.f.line_of(n as usize) == p.f.line_of(end as usize - 1) && p.does((start, end)) == "use" && n > end {
        return ("use", "operation");
    }
    let mut q = n;
    while matches!(p.char(q), b'*' | b'&') {
        q = p.after(q + 1);
    }
    if (cpp(ext) || matches!(ext, ".java" | ".cs" | ".php")) && p.word(q) && q > end {
        let to = p.chain(q).1;
        let word = p.cut(q, to);
        let at_open = p.after(to);
        if !is_in(NOT_TYPE, word) && !is_in(CONTROL, word) {
            if matches!(p.char(at_open), b'(' | b'{') && q == n && cpp(ext) {
                if p.pieces(at_open) != [""] && !p.parameters(at_open) && (p.in_function(start) || p.char(p.after(p.close(at_open) + 1)) != b'{' && p.values(at_open)) {
                    return (made(last), "creates");
                }
                return ("mention", "declaration");
            }
            return ("mention", "type");
        }
    }
    if before == "new" {
        return (if p.char(n) == b'[' { "not_established" } else { "use" }, "creates"); // new PrimeInfo[n]: an empty array
    }
    if cpp(ext) && p.cut(n, n + 2) == "::" && p.char(n + 2) == b'~' {
        return ("mention", "declaration");
    }
    if ext == ".go" && p.char(n) == b')' && [".(", ".(*"].iter().any(|s| p.cut(start - 3, start).ends_with(s)) {
        return ("mention", "cast");
    }
    if before == "as" {
        return ("mention", "cast");
    }
    if matches!(p.char(p.before(start)), b'(' | b'*') && matches!(p.char(p.after(n)), b')' | b'*') && (cpp(ext) || matches!(ext, ".java" | ".cs")) {
        let i = p.opener(at);
        if i >= 0 && p.char(i) == b'(' && p.callee(i).is_none() && p.cut(i + 1, p.close(i)).bytes().all(|c| wordy(c) || b" \t*&.:".contains(&c)) {
            let following = p.char(p.after(p.close(i) + 1));
            if wordy(following) || matches!(following, b'(' | b'&' | b'*') {
                return of_cast(p, i);
            }
        }
    }
    if matches!(p.char(p.before(start)), b':' | b'>') && p.char(start - 2) != b':' && typed_here(p, start, statement)
        || p.char(p.before(start)) == b':' && p.char(start - 3) != b':' && in_a_header(p, start)
    {
        return ("mention", "type");
    }
    if ext == ".go" && p.char(n) == b'{' {
        let said = p.goes(start, p.close(n) + 1, None, 0);
        if matches!(said.1, "constant" | "comparison") && split(head).iter().take(2).any(|w| *w == "_") {
            return ("mention", "type");
        }
        return if said == ("mention", "comparison") { said } else { ("not_established", "creates") };
    }
    let opener = around;
    if opener >= 0 && p.char(opener) == b'{' && matches!(p.block(opener), "enum" | "type") {
        return ("mention", "type");
    }
    if p.char(n) == b'=' && !matches!(p.char(n + 1), b'=' | b'>' | b'~') || p.cut(n, n + 2) == ":=" {
        let after = p.after(n + if p.char(n) == b'=' { 1 } else { 2 });
        let (mut i, stop) = (after, p.len().min(after + 400));
        while i < stop && !matches!(p.char(i), b';' | b'\n') {
            if p.char(i) == b'(' && p.callee(i).is_some_and(|c| c.0 >= after && p.does(c) == "use") {
                return ("not_established", "result_kept_under_the_name");
            }
            i += 1;
        }
        let upper = last.bytes().any(|c| c.is_ascii_uppercase()) && !last.bytes().any(|c| c.is_ascii_lowercase());
        return ("mention", if upper || matches!(before, "const" | "final") { "constant" } else { "passed_on" });
    }
    if matches!(ext, ".ts" | ".tsx" | ".mts" | ".cts" | ".kt" | ".rs") && p.char(n) == b':' && p.char(n + 1) != b':' && opener >= 0 && p.char(opener) == b'('
        && p.word_before(start).is_empty() && matches!(p.char(p.before(start)), b'(' | b',')
    {
        return ("mention", "declaration"); // New(kyber_signature: Bytes): a parameter
    }
    if p.char(n) == b':' && p.char(n + 1) != b':' && (opener < 0 || p.char(opener) == b'{' && p.block(opener) == "literal") {
        return ("mention", "table");
    }
    let verb = if last == "INSTANCE" { "" } else { p.does((start, end)) }; // KeyConverter.INSTANCE: an object, not a call
    let said = p.goes(start, end, Some(names), 0);
    let (low, words) = (last.to_ascii_lowercase(), words_of(last));
    if any_in(&words, MEASURES) || ["BYTES", "LEN", "LENGTH", "SIZE"].iter().any(|s| last.ends_with(s)) {
        if said.0 == "use" {
            return ("not_established", "size");
        }
        names.clear();
        return ("mention", if matches!(said.1, "comparison" | "table" | "build") { said.1 } else { "constant" });
    }
    let constant = last != low && (last.to_ascii_uppercase() == last || last.as_bytes()[0].is_ascii_uppercase() || segments.len() > 1);
    if upper(last) && any_in(&words, NUMBERED) {
        names.clear();
        return ("mention", if matches!(said.1, "comparison" | "table") { said.1 } else { "constant" }); // SSH2_MSG_KEX_ECDH_INIT
    }
    if cpp(ext) && !constant && matches!(said.1, "argument" | "argument_of_an_operation") && words.last().is_some_and(|w| is_in(DESCRIBES, w)) {
        return ("not_established", "argument"); // register_cipher(&des3_desc)
    }
    if said.0 == "use" {
        let value = cpp(ext) && words.last().is_some_and(|w| matches!(w.as_str(), "digest" | "hash" | "signature" | "mac")) && !is_function(p, last);
        let keyed = opener >= 0 && p.char(opener) == b'(' && p.callee(opener).is_some_and(|c| any_in(&words_of(p.last(c)), KEYED));
        if constant || verb == "use" && !value || segments.len() > 1 && (!cpp(ext) || keyed) {
            return said;
        }
        if segments.len() > 1 && any_in(&words, KEY_WORDS) {
            return ("not_established", "argument"); // read_binary(&x, session->curve25519_privkey)
        }
        if keyed && any_in(&words, KEY_WORDS) {
            return ("use", "key_of_an_operation");
        }
        if segments.len() > 1 {
            return ("not_established", "argument"); // hash_update(&hashes->md5_sha1, data)
        }
        let lower = family.to_lowercase();
        if !words.is_empty() && words.iter().all(|w| *w == lower) || matches!(low.as_str(), "rsa" | "ec" | "ecdsa" | "ed25519" | "x25519" | "dh" | "dsa") {
            return ("not_established", "passed_on");
        }
        return ("mention", "passed_on");
    }
    if verb == "use" && matches!(said.1, "table" | "argument" | "constant" | "option" | "returned" | "field") && (segments.len() > 1 || is_function(p, last)) {
        if said.1 == "table" && table_called(p, start) {
            return ("use", "function_of_a_table");
        }
        return if said.1 == "argument" { ("use", "callback") } else { ("not_established", "function_value") };
    }
    if cpp(ext) && p.char(p.before(start)) == b'&' && said.0 == "mention" && matches!(said.1, "table" | "argument" | "constant") {
        return ("not_established", "function_value"); // &sha1_done in a table of functions
    }
    if said.1 == "argument" && !constant {
        match if segments.len() == 1 { holds_a_running_one(p, last, start, family) } else { "" } {
            "finished" => return ("mention", "passed_on"), // setAttribute("id", md5ForLink): the hash was made above
            "running" => return ("use", "object_of_an_operation"), // save(sha1io): what is written to it is hashed
            _ => {}
        }
        return if any_in(&words, KEY_WORDS) || low == family.to_lowercase() { ("not_established", "argument") } else { ("mention", "passed_on") };
    }
    if !names.is_empty() && (cpp(ext) || ext == ".go") && record(p, start) {
        names.clear();
        return ("not_established", "table"); // {TLS_RSA_WITH_RC4_128_SHA, 16, 20, rsaKA, cipherRC4}
    }
    if !constant && matches!(said.1, "constant" | "assigned") {
        names.iter_mut().for_each(|n| n.1 = true); // params = (rsa_flag,): what the name holds is not shown
    }
    if !constant && !names.is_empty() && matches!(said.1, "constant" | "assigned") && (cpp(ext) || matches!(ext, ".java" | ".cs" | ".go")) {
        names.clear(); // loc = &crypto->curve25519_pubkey: a value carried on
        return (if ext == ".go" && segments.len() == 1 { "not_established" } else { "mention" }, "passed_on");
    }
    if said.1 == "not_settled" && !constant {
        return ("mention", "passed_on");
    }
    said
}

/// `verify(sig, (ecc_key*)key)`: the cast says which key the operation takes; `((RsaKey *)k)->load(d)`: which it loads.
fn of_cast(p: &Places, opener: i64) -> Said {
    let around = p.opener(opener);
    if around < 0 || p.char(around) != b'(' {
        return ("mention", "cast");
    }
    if let Some(called) = p.callee(around) {
        let operates = !is_in(CONTROL, p.last(called)) && !p.defines(called.0, called.1, around) && p.does(called) == "use";
        return if operates { ("use", "key_of_an_operation") } else { ("mention", "cast") };
    }
    let close = p.close(around) + 1;
    let n = close + if p.cut(close, close + 2) == "->" { 2 } else { (p.char(close) == b'.') as i64 };
    if n > close && p.word(n) {
        let end = p.chain(n).1;
        if p.char(end) == b'(' && verb(&p.segments(n, end), p.ext()) == "use" {
            return ("not_established", "cast");
        }
    }
    ("mention", "cast")
}

/// Whether a macro only gives a call another name: `#define rsa_new(a, b) lib_rsa_new(a, b)`. Its body
/// is one call and every argument of it is a parameter of the macro.
fn renames(p: &Places, line_start: i64) -> bool {
    let Some(at) = p.cut(line_start, p.len()).find("define") else { return false };
    let opener = p.chain(p.after(line_start + at as i64 + 6)).1;
    if p.char(opener) != b'(' {
        return false;
    }
    let given = p.pieces(opener);
    let mut start = p.after(p.close(opener) + 1);
    while matches!(p.char(start), b'(' | b'\\' | b' ' | b'\t' | b'\n') {
        start += 1;
    }
    if !p.word(start) {
        return false;
    }
    let opener = p.after(p.chain(start).1);
    if p.char(opener) != b'(' {
        return false;
    }
    let rest = p.cut(p.close(opener) + 1, p.len()).split('\n').next().unwrap_or("");
    rest.trim_matches([' ', '\t', '\r', ')', ';']).is_empty()
        && p.pieces(opener).iter().all(|x| given.contains(&x.trim_matches([' ', '\t', '\r', '\n', '\\', '(', ')'])))
}

/// What the object made here with `new` is: a message, a point, parameters to be filled in or a copy
/// is no key and no operation.
fn made_with(p: &Places, name: &str, opener: i64) -> &'static str {
    let (words, given) = (words_of(name), p.pieces(opener));
    let empty = match words.last().map_or("", String::as_str) {
        "" => false,
        "material" if any_in(&words, &["sig", "enc", "signature", "encrypted"]) => true,
        "param" | "params" | "parameter" | "parameters" if given == [""] => true,
        w => is_in(PARTS, w) || is_in(if cpp(p.ext()) { ONLY_NAMES_CPP } else { ONLY_NAMES }, w) || cpp(p.ext()) && given.len() == 1 && given[0].contains("*this"),
    };
    if empty { "not_established" } else { "use" }
}

/// Whether the name is in a row of a table of records: `{ {A, 16, f}, {B, 32, g} }`, values without keys.
fn record(p: &Places, at: i64) -> bool {
    let opener = p.opener(at);
    let around = if opener >= 0 && p.char(opener) == b'{' { p.opener(opener) } else { -1 };
    around >= 0 && p.char(around) == b'{' && p.block(around) == "literal" && p.pieces(opener).len() >= 4 && p.key(opener, at).is_empty()
}

/// `Digest::MD5.new`, `OpenSSL::PKey::RSA.generate`: a method of a constant, called.
fn verb_of_ruby(segments: &[&str], does: &str) -> bool {
    let last = segments[segments.len() - 1];
    last.as_bytes().first().is_some_and(u8::is_ascii_lowercase) && capital(segments[segments.len() - 2]) && (does == "use" || last == "file" && segments.contains(&"Digest"))
}

fn is_function(p: &Places, name: &str) -> bool {
    ["def ", "fn ", "func ", "function ", "fun "].iter().any(|w| p.f.bare.contains(&format!("{w}{name}"))) || p.f.bare.contains(&format!("{name}("))
}

/// Whether the table the value stands in is called through: `SIGN[alg](key)`, `SIGN.get(alg)(key)`.
fn table_called(p: &Places, at: i64) -> bool {
    let mut opener = p.opener(at);
    while opener >= 0 {
        let mut names = vec![];
        p.goes(opener, p.close(opener) + 1, Some(&mut names), 0);
        for name in &names {
            for (i, j) in p.stands(&name.0, 0, p.len()) {
                let k = if p.cut(j, j + 5) == ".get(" { p.close(j + 4) + 1 } else if p.char(j) == b'[' { p.close(j) + 1 } else { j };
                if k > j {
                    return p.char(k) == b'(' || p.cut(k, k + 5) == ".call" || assigns(p.cut(p.statement(i), i)).is_some();
                }
                if p.char(j) == b'.' {
                    return true;
                }
            }
        }
        opener = p.opener(opener);
    }
    false
}

/// `name: Type` of a parameter, a field or a variable; not a key's value.
/// `class Request(val curve: Curve)`, `private constructor(val curve: Curve)`: Kotlin's primary constructor.
fn in_a_header(p: &Places, start: i64) -> bool {
    let opener = p.opener(start);
    matches!(p.ext(), ".kt" | ".kts") && opener >= 0 && p.char(opener) == b'(' && p.callee(opener).is_some_and(|c| p.word_before(c.0) == "class" || p.last(c) == "constructor")
}

fn typed_here(p: &Places, start: i64, statement: i64) -> bool {
    if !matches!(p.ext(), ".rs" | ".ts" | ".tsx" | ".kt" | ".kts" | ".scala" | ".swift" | ".py" | ".php" | ".mts" | ".cts") {
        return false;
    }
    let i = p.before(start);
    if p.char(i) == b'>' {
        return p.char(i - 1) == b'-';
    }
    let opener = p.opener(start);
    if opener >= 0 && p.char(opener) == b'(' {
        return p.callee(opener).is_some_and(|c| is_in(FUNCTION_WORD, p.word_before(c.0))) || in_a_header(p, start);
    }
    if opener >= 0 && (p.char(opener) == b'[' || p.char(opener) == b'{' && p.block(opener) == "literal") {
        return false;
    }
    !matches!(p.first_word(statement), "case" | "default" | "if" | "else" | "return")
}

fn named(p: &Places, start: i64, word: &str, name: &str, in_test: bool) -> &'static str {
    let words = words_of(name);
    let above = p.cut((p.statement(start) - 120).max(0), start);
    if in_test && (any_in(&words, &["test", "tests"]) || above.contains("[test") || above.contains("rstest") || above.contains("@Test")) || words.first().is_some_and(|w| w == "test") {
        return "test_name";
    }
    if is_in(TYPE_WORD, word) { "type" } else { "declaration" }
}

/// What creating a value of this type is: a point or a message is no key.
fn made(name: &str) -> &'static str {
    if words_of(name).last().is_some_and(|w| is_in(PARTS, w) || is_in(ONLY_NAMES_CPP, w)) { "not_established" } else { "use" }
}

#[allow(clippy::too_many_arguments)]
fn of_call(p: &Places, start: i64, end: i64, opener: i64, held: usize, segments: &[&str], family: &str, names: &mut Names, in_test: bool) -> Said {
    let (last, count) = (segments[segments.len() - 1], segments.len());
    let close = p.close(opener);
    if p.arm(start, close + 1) {
        return p.branch(close + 1, true);
    }
    let around = p.opener(start);
    if around >= 0 && p.char(around) == b'{' && p.block(around) == "enum" {
        return ("mention", "type");
    }
    let words = words_of(last);
    if p.defines(start, end, opener) {
        return ("mention", if in_test && any_in(&words, &["test"]) { "test_name" } else { "declaration" });
    }
    if held == count - 1 && own_function(p, start, segments) {
        return ("mention", "own_function");
    }
    let does = p.does(p.object(start).unwrap_or((start, end)));
    if family == "Pairing" && matches!(flat(last).as_str(), "pair" | "pairing" | "pairingcheck" | "millerloop" | "finalexponentiation" | "multimillerloop") {
        return ("use", "operation");
    }
    if does == "log" && any_in(&words, ERRORS) {
        return ("mention", "type");
    }
    if p.word_before(start) == "new" {
        return (made_with(p, last, opener), "creates");
    }
    if held == count - 1 && p.names_only(last) {
        return ("not_established", "creates");
    }
    if matches!(last, "begin" | "end") && p.pieces(opener) == [""] && cpp(p.ext()) {
        return ("not_established", "unknown_function");
    }
    if cpp(p.ext()) && does == "use" && upper(last) && words.last().is_some_and(|w| w == "verify") && p.pieces(opener).len() == 1 {
        return ("not_established", "unknown_function"); // FE_VERIFY(r): one argument, no signature
    }
    let named_after = |w: &str| !hits(w, &w.to_ascii_lowercase(), 0, w.len(), family).is_empty();
    if does == "use" && cpp(p.ext()) && held == count - 1 && p.pieces(opener) == [""] && named_after(last)
        && words.last().is_some_and(|w| last.to_ascii_lowercase().ends_with(w.as_str()) && named_after(w))
    {
        let said = p.goes(start, close + 1, Some(names), 0); // evp_aes_128_cbc_hmac_sha1(): which one, not that it runs
        return if said.0 == "use" { said } else { ("not_established", "function_value") };
    }
    let flat_last = flat(last);
    if does == "use" || flat_last.contains("tocurve25519") || flat_last.contains("tox25519") {
        return ("use", "operation");
    }
    let after = p.after(close + 1);
    let operated = || {
        p.char(after) == b'.' && p.word(after + 1) && {
            let chained = p.chain(after + 1);
            p.char(p.after(chained.1)) == b'(' && p.does((after + 1, chained.1)) == "use"
        }
    };
    if matches!(does, "accessor" | "cast") && around >= 0 && p.char(around) == b'('
        && let Some(taker) = p.callee(around)
        && !is_in(CONTROL, p.last(taker)) && !p.defines(taker.0, taker.1, around)
    {
        let said = p.does(taker);
        if matches!(said, "use" | "open") || does == "cast" && said.is_empty() {
            return ("not_established", "argument"); // deserialize(kyber_key.as_slice())
        }
    }
    match does {
        "idle" => return ("mention", "body_does_not_operate"),
        "open" => return ("not_established", "unknown_function"),
        "compare" => return ("mention", "comparison"),
        "free" => return ("mention", "free"),
        "accessor" => return ("mention", "accessor"),
        "cast" => return ("mention", "cast"),
        "log" => return ("mention", "text"),
        "holder" if operated() => return ("use", "operation"), // Curve.from_name("P-256").generate()
        "holder" if p.goes(start, close + 1, None, 0).0 == "use" => return ("not_established", "argument"),
        "contain" if count == 2 && held == 0 && declared_as_one(p, segments[0], family) => return ("use", "operation"), // MD5 md; md.add(data, size): no list
        "holder" | "contain" | "test" => return ("mention", "passed_on"),
        _ => {}
    }
    if held == count - 1 {
        if operated() {
            return ("use", "operation");
        }
        if p.pieces(opener) == [""] {
            let said = p.goes(start, close + 1, Some(names), 0);
            return if said.1 != "constant" { said } else { ("not_established", "constant") };
        }
        let bare_name = last.to_ascii_lowercase().replace('_', "");
        let capital = last.as_bytes().first().is_some_and(u8::is_ascii_uppercase);
        if p.ext() == ".rs" && count > 1 && capital {
            let said = p.goes(start, close + 1, Some(names), 0);
            return if said.0 == "use" { said } else { ("not_established", "creates") };
        }
        let known = is_in(ALGORITHM_CALLS, &bare_name);
        if (known || capital && !cpp(p.ext()) && !matches!(p.ext(), ".go" | ".cs")) && p.called((start, end)) == "use" {
            return ("use", if known { "operation" } else { "creates" });
        }
        if does.is_empty() && !any_in(&words, CHECKS) && !p.by_name.get() && p.tree.reaches(segments, p.path, p.ext()) {
            return ("use", "body_operates");
        }
    }
    ("not_established", "unknown_function")
}

/// `_own_function` (M10, 0.63.0): the call names an algorithm, and the function of that name is the
/// file's own: defined here, with its body, and the file imports no other of the name.
fn own_function(p: &Places, start: i64, segments: &[&str]) -> bool {
    let name = segments[segments.len() - 1];
    let on_object = segments.len() == 2 && matches!(segments[0], "self" | "this" | "$this" | "Self" | "static");
    if !is_in(ALGORITHM_CALLS, &name.to_ascii_lowercase().replace('_', "")) || !(segments.len() == 1 || on_object) {
        return false;
    }
    let mut found = false;
    for (i, j) in p.stands(name, 0, p.len()) {
        if i != start || i == 0 {
            if matches!(p.first_word(p.statement(i)), "import" | "from" | "use" | "using") {
                return false;
            }
            found = found || defined_here(p, i, j, on_object);
        }
    }
    found
}

/// `_defined_here`: a function with a body is defined at this name; for a call on `self`, a method.
fn defined_here(p: &Places, start: i64, end: i64, on_object: bool) -> bool {
    let (mut n, before) = (p.after(end), p.word_before(start));
    if p.js() && matches!(before, "const" | "let" | "var") && p.char(n) == b'=' {
        n = p.after(n + 1);
        if p.cut(n, n + 6) == "async " {
            n = p.after(n + 6);
        }
        let arrow = if p.char(n) == b'(' { p.after(p.close(n) + 1) } else { p.after(p.chain(n).1) };
        return !on_object && (p.cut(n, n + 8) == "function" || p.cut(arrow, arrow + 2) == "=>");
    }
    if p.char(n) != b'(' {
        return false;
    }
    let named = is_in(FUNCTION_WORD, before);
    let receiver = p.ext() == ".go" && before.is_empty() && p.first_word(p.statement(start)) == "func" && p.defines(start, end, n);
    if !named && !receiver && !p.defines(start, end, n) {
        return false;
    }
    let at = p.header_end(p.close(n) + 1);
    let body = p.char(at) == b'{' || p.ext() == ".py" || ruby(p.ext()) || p.char(at) == b'=' && matches!(p.ext(), ".kt" | ".kts" | ".scala");
    // Languages in which a bare name never reaches a method of the class.
    if !body || !(p.js() || matches!(p.ext(), ".py" | ".php" | ".rs" | ".go")) {
        return body;
    }
    on_object == (receiver || !named || in_class(p, start))
}

/// `_in_class`: the definition here stands in the body of a class.
fn in_class(p: &Places, start: i64) -> bool {
    if p.ext() != ".py" {
        let opener = p.opener(start);
        return opener >= 0 && split(p.cut(p.statement(opener), opener)).iter().any(|w| matches!(*w, "class" | "impl" | "trait" | "interface"));
    }
    const BLANK: [char; 2] = [' ', '\t'];
    let line_start = |at: i64| p.cut(0, at).rfind('\n').map_or(0, |i| i as i64 + 1);
    let indent = |text: &str| text.len() - text.trim_start_matches(BLANK).len();
    let mut line = line_start(start);
    let mut deep = indent(p.cut(line, start));
    while line > 0 && deep > 0 {
        let above = line_start(line - 1);
        let text = p.cut(above, line - 1);
        let here = indent(text);
        if !text.trim_matches([' ', '\t', '\r']).is_empty() && here < deep {
            deep = here;
            let word = text.trim_matches(BLANK).split(' ').next().unwrap_or("");
            if matches!(word, "class" | "def" | "async") {
                return word == "class";
            }
        }
        line = above;
    }
    false
}

/// Whether the file declares the name as an object of the hash's own class: `MD5 digestMd5;`, `SHA1 sha1 = ...`.
fn declared_as_one(p: &Places, name: &str, family: &str) -> bool {
    is_in(RUNS, family) && (cpp(p.ext()) || matches!(p.ext(), ".java" | ".cs")) && p.stands(name, 0, p.len()).into_iter().any(|(i, j)| {
        let word = p.word_before(i);
        matches!(p.char(p.after(j)), b';' | b'=' | b',' | b'(' | b'{') && word != name && word.to_ascii_uppercase() == family
    })
}

/// The commands that compute a hash, by family (coreutils, BSD md5(1), perl's shasum, certutil, Get-FileHash, openssl-dgst).
fn hash_tools(family: &str) -> Option<(&'static str, &'static [&'static str])> {
    Some(match family {
        "MD5" => ("md5", &["md5sum", "gmd5sum", "md5"]),
        "SHA1" => ("sha1", &["sha1sum", "gsha1sum", "sha1"]),
        "MD4" => ("md4", &[]),
        "MD2" => ("md2", &[]),
        _ => return None,
    })
}

const BEFORE_A_COMMAND: &[&str] = &["!", "&", "-", "-exec", "call", "cmd:", "command", "do", "elif", "else", "env", "exec", "if", "nohup", "run", "run:", "script:", "shell", "sudo", "then", "time", "until", "while", "xargs", "{"];
const CERTUTIL: &[&str] = &["md2", "md4", "md5", "sha1", "sha256", "sha384", "sha512"];

fn until<'t>(text: &'t str, at: usize, ends: &[char]) -> &'t str {
    let rest = text.get(at..).unwrap_or("");
    &rest[..rest.find(ends).unwrap_or(rest.len())]
}

/// Whether a line of a script runs a command that computes a hash of this family, whatever it does with the result:
/// `if echo "$sum  $f" | md5sum -c`, `[ "$(openssl dgst -md5 f)" = "$x" ]`, `certutil -hashfile f MD5 | find "%x%"`.
fn hashes_here(low: &str, family: &str, script: bool) -> bool {
    let Some((name, tools)) = hash_tools(family) else { return false };
    if ["#", "::", "rem "].iter().any(|x| low.starts_with(x)) {
        return false;
    }
    let bare = low.trim_start_matches('@');
    if !["echo ", "write-host \"", "write-host '", "write-output \""].iter().any(|x| bare.starts_with(x)) {
        for (at, _) in low.match_indices("certutil") {
            let words: Vec<&str> = until(low, at, &['|', '&', ')']).split_whitespace().map(|w| w.trim_matches(['"', '\'', '^'])).collect();
            for option in ["-hashfile", "/hashfile"] {
                if let Some(i) = words.iter().position(|w| *w == option) {
                    let given = words.iter().skip(i + 2).rfind(|w| is_in(CERTUTIL, w));
                    if given == Some(&name) || given.is_none() && name == "sha1" {
                        return true; // SHA1 where none is said
                    }
                }
            }
        }
        for (at, _) in low.match_indices("get-filehash") {
            let words: Vec<&str> = until(low, at, &['|', ';']).split_whitespace().collect();
            if words.windows(2).any(|w| w[0].len() > 1 && "-algorithm".starts_with(w[0]) && w[1].trim_matches(['"', '\'']).split(')').next().unwrap_or("").trim_matches(['"', '\'']) == name) {
                return true;
            }
        }
        if let Some(at) = low.find(&format!("cryptography.{name}")) {
            let rest = &low[at + 13 + name.len()..];
            let made = ["cryptoserviceprovider", "managed", "cng"].iter().any(|x| rest.starts_with(x));
            if rest.starts_with("]::create(") || rest.starts_with("]::hashdata(") || made && (low[..at].contains("new-object ") || rest.contains("]::new(")) {
                return true;
            }
        }
    }
    runs_a_hash(low, name, tools, script)
}

/// The shell's grammar, as far as a command's first word needs it: quotes, `$(...)`, backticks, `|`, `&&`, `;`.
fn runs_a_hash(low: &str, name: &str, tools: &[&str], script: bool) -> bool {
    let (b, size) = (low.as_bytes(), low.len());
    let two = |i: usize| b.get(i..i + 2).unwrap_or(b"");
    let mut inside: Vec<u8> = vec![];
    let (mut first, mut passing, mut openssl, mut piped, mut i) = (true, false, false, false, 0);
    while i < size {
        let (c, top) = (b[i], inside.last().copied());
        if two(i) == b"$(" || c == b'`' && top != Some(b'`') {
            inside.push(if c == b'$' { b')' } else { b'`' });
            (first, passing, openssl, piped) = (true, false, false, false);
            i += if c == b'$' { 2 } else { 1 };
        } else if top == Some(b'"') {
            if c == b'"' {
                inside.pop();
                first = false;
            }
            i += if c == b'\\' { 2 } else { 1 };
        } else if c == b'"' {
            inside.push(c);
            i += 1;
        } else if c == b'\\' {
            i += 2;
        } else if c == b'\'' {
            first = false;
            i = b[i + 1..].iter().position(|x| *x == b'\'').map_or(size, |n| i + n + 2);
        } else if c == b'`' || c == b')' && top == Some(b')') {
            inside.pop();
            (first, openssl) = (false, false);
            i += 1;
        } else if b";|&()\n".contains(&c) {
            (first, passing, openssl, piped) = (true, false, false, c == b'|' && two(i) != b"||");
            i += 1;
        } else if c == b'<' || c == b'>' {
            while i < size && b"<>&= \t".contains(&b[i]) {
                i += 1;
            }
            while i < size && !b" \t;|&()<>\"'`\n".contains(&b[i]) {
                i += 1;
            }
        } else if b" \t\r".contains(&c) {
            i += 1;
        } else if c == b'#' && (i == 0 || b" \t".contains(&b[i - 1])) {
            return false;
        } else {
            let mut end = i;
            while end < size && !b" \t\r;|&()<>\"'`\n".contains(&b[end]) && two(end) != b"$(" {
                end += 1;
            }
            let mut word = low.get(i..end).unwrap_or("");
            i = end.max(i + 1);
            if openssl && word.trim_start_matches('-') == name {
                return true;
            }
            if !first {
                continue;
            }
            if word.len() > 1 {
                word = word.trim_start_matches('@');
            }
            if word.is_empty() || is_in(BEFORE_A_COMMAND, word) {
                passing = matches!(word, "sudo" | "env" | "xargs");
                continue;
            }
            if passing && (word.starts_with('-') || word.bytes().all(|x| x.is_ascii_digit())) || word.bytes().skip(1).any(|x| x == b'=') {
                continue;
            }
            (first, passing) = (false, false);
            word = word.rsplit('/').next().unwrap_or("");
            let after = low.get(i..).unwrap_or("").trim_start_matches([' ', '\t']);
            let following = after.bytes().next();
            if tools.contains(&word) && !matches!(following, Some(b'(' | b'=')) && ![":=", "?=", "+="].iter().any(|x| after.starts_with(x))
                && !(following == Some(b')') && inside.is_empty())
                // md5sum() {, md5) in a `case`
                && (word != name || script && (piped || !matches!(following, None | Some(b';' | b'|' | b'&'))))
            {
                return true;
            }
            let options: Vec<&str> = until(low, i.min(size), &[';', '|', '&', ')']).split_whitespace().collect();
            let given = options.iter().position(|o| *o == "-a").map(|n| options.get(n + 1).copied().unwrap_or(""));
            if word == "openssl" {
                openssl = true;
            } else if word == "shasum" && name == "sha1" && given.is_none_or(|g| g == "1")
                && !options.iter().any(|o| o.strip_prefix("-a").is_some_and(|x| !matches!(x, "" | "1")) || o.starts_with("--algorithm"))
                || matches!(word, "digest" | "cksum") && given == Some(name)
            {
                return true;
            }
        }
    }
    false
}

/// `_calls_dotnet`: PowerShell's `[Namespace.Type]::Method(arguments)` whose type or arguments are of the family.
pub(crate) fn calls_dotnet(line: &str, family: &str) -> Option<&'static str> {
    // .NET types that only hold a key's numbers: made, but nothing is computed.
    let holds_numbers = |t: &str| t.ends_with("parameters") || t.ends_with("ecpoint");
    let mut holds = false;
    let (text, line, low) = one_byte(line);
    let b = line.as_bytes();
    if let Some(made) = low.find("new-object ").filter(|_| !family.is_empty()) {
        let start = low.trim_start_matches([' ', '\t']);
        if !start.starts_with("write-") && !start.starts_with("echo ") && hits_in(&text, &low, made, line.len(), family).iter().any(|h| *h >= 0) {
            if !low[made + 11..].split_whitespace().take(2).any(holds_numbers) {
                return Some("command"); // New-Object Namespace.Type 1024
            }
            holds = true;
        }
    }
    let mut from = 0;
    while let Some(at) = line.get(from..).and_then(|t| t.find("]::")).map(|i| i + from) {
        let mut end = at + 3;
        while end < b.len() && wordy(b[end]) {
            end += 1;
        }
        if end > at + 3 && b.get(end) == Some(&b'(') && !family.is_empty() {
            if let Some(start) = line[..at].rfind('[') {
                let close = line[end..].find(')').map_or(line.len(), |i| i + end);
                if hits_in(&text, &low, start, close, family).iter().any(|h| *h >= 0) {
                    if !line[at + 3..end].eq_ignore_ascii_case("new") || !holds_numbers(&line[..at].to_lowercase()) {
                        return Some("command");
                    }
                    holds = true;
                }
            }
        }
        from = end;
    }
    holds.then_some("creates")
}

/// `_NAME_PARTS` and `_NAME_WORDS`: the words the names of algorithms, groups, curves and cipher suites are made of. A word that holds one of
/// NAME_PARTS (`nistp384`, `NONEwithRSA`) or is one of NAME_WORDS belongs to such a name; any other is a word of somebody's own.
const NAME_PARTS: &[&str] = &[
    "aes", "agreement", "aimer", "algorithm", "anddes", "anon", "arcfour", "aria", "asymmetric", "bike", "bitrc", "blake", "blowfish", "brainpool",
    "camellia", "cert", "chacha", "cipher", "classic", "cmac", "composite", "compsig", "cose", "crypt", "ctidh", "curve", "default", "descbc",
    "desede", "deswrap", "dhpublicnumber", "diffie", "digest", "dilithium", "draft", "dsa", "ecdh", "ecdsa", "ecgdsa", "ecies", "eckcdsa", "ecmqv",
    "ecpublickey", "eddsa", "edwards", "elgamal", "elliptic", "ephem", "esdh", "exchange", "export", "faest", "falcon", "ffdhe", "format", "frodo",
    "gcmkw", "gcmsiv", "gmac", "gnutls", "gostr", "group", "haetae", "haraka", "hash", "hawk", "hellman", "hmac", "hqc", "hybrid", "jose", "kdf",
    "keccak", "kem", "kyber", "mayo", "mbedtls", "mceliece", "mgf", "mirath", "mldsa", "mlkem", "montgomery", "mqom", "nist", "ntru", "null",
    "oaep", "oakley", "openpgp", "padding", "pairing", "pkcs", "policy", "poly", "prehash", "prime", "rainbow", "ripemd", "robust", "rsa", "ryde",
    "salsa", "schnorr", "sdith", "secp", "sect", "seed", "serpent", "sha", "shake", "sign", "simple", "slhdsa", "smaug", "snova", "sntrup",
    "sphincs", "ssl", "strength", "symmetric", "tls", "tripledes", "twofish", "verificationkey", "webauthn", "whirlpool", "with", "xmss", "xwing",
];
const NAME_WORDS: &[&str] = &[
    "adh", "adss", "ae", "aead", "ah", "alg", "all", "altbn", "and", "ansi", "arc", "auth", "balanced", "bf", "bls", "bn", "box", "bp", "by", "calg",
    "cast", "cat", "cbc", "ccm", "cfb", "chinese", "ckd", "ckg", "ckk", "ckm", "cms", "cng", "cnt", "core", "cross", "csidh", "ctr", "cv", "cvc",
    "des", "des3", "det", "detached", "dh", "dhe", "dhu", "dhx", "dir", "direct", "dl", "dp", "drbg", "dss", "eax", "ec", "ecb", "ecc", "eccsi",
    "ecid", "ecp", "ecvrf", "ed", "ede", "edh", "enc", "es", "esb", "esk", "esn", "esp", "etm", "evp", "experimental", "ext", "external", "fast",
    "fernet", "fips", "fn", "frost", "frp", "fs", "gcm", "gex", "gf", "git", "gost", "gss", "high", "hkdf", "hpke", "hps", "hrss", "hs", "hsm",
    "hss", "iana", "ibs", "id", "idea", "idm", "ietf", "if", "ii", "iii", "ike", "imit", "info", "ip", "is", "iso", "iv", "kdhe", "ke", "kedh",
    "kex", "keyx", "kmac", "kt", "kw", "kwp", "legacy", "level", "lm", "lms", "low", "mac", "md", "medium", "mike", "miller", "ml", "modn", "modp",
    "mt", "mtc", "nid", "no", "none", "nr", "nsec", "ocb", "ofb", "oqs", "or", "ossl", "ots", "ov", "padded", "pbes", "pc", "pcf", "perk", "pgp",
    "ph", "pk", "pkc", "plain", "plus", "pnb", "pq", "prf", "ps", "psk", "pss", "pure", "qr", "raw", "rc", "res", "rfc", "ripe", "round", "rs",
    "rsdp", "rsdpg", "secg", "security", "sf", "short", "sidh", "sig", "sike", "siv", "sk", "skc", "slh", "sm", "small", "software", "sp", "spki",
    "srp", "ssh", "ssk", "stfl", "system", "tcg", "tiger", "tnb", "tpm", "triple", "umac", "uov", "wap", "wing", "wrap", "wsg", "xof", "xts",
];

fn is_own(word: &str) -> bool {
    word.len() > 1 && !is_in(NAME_WORDS, word) && !NAME_PARTS.iter().any(|part| word.contains(part))
}

/// The same bytes as qrp-mcp's data/official_names.json.
const OFFICIAL: &str = include_str!("../rules/official_names.json");

/// `_is_official`: whether the value is the constant of a standard or a vendor, with or without what it is a member of:
/// `kms.KeySpec.ECC_SECG_P256K1`, `gss-group1-sha1-toWM5Slw5Ew8Mqkay`.
fn is_official(item: &str) -> bool {
    static NAMES: std::sync::OnceLock<(std::collections::HashSet<String>, Vec<String>)> = std::sync::OnceLock::new();
    let (names, begun) = NAMES.get_or_init(|| {
        let table: Value = serde_json::from_str(OFFICIAL).expect("official_names.json");
        let all = table["sources"].as_array().unwrap().iter().flat_map(|s| s["names"].as_array().unwrap()).map(|n| n.as_str().unwrap().to_lowercase());
        let (open, whole): (Vec<String>, Vec<String>) = all.partition(|n| n.ends_with('*'));
        (whole.into_iter().collect(), open.into_iter().map(|n| n.trim_end_matches('*').to_string()).collect())
    });
    let last = item.rsplit('/').next().unwrap_or("").rsplit('.').next().unwrap_or("");
    names.contains(last) || begun.iter().any(|b| last.starts_with(b.as_str()))
}

/// `_is_a_name`: whether every word of the family in the value of this line stands inside a name that somebody chose:
/// `group: demo-mldsa-precheck`, `org.mldsa.demo`, or beside a piece that is put in (`${{ x }}-mldsa`).
fn is_a_name(low: &str, family: &str) -> bool {
    let given = [':', '='].iter().filter_map(|sep| low.find(*sep).filter(|at| *at > 0)).min().unwrap_or(0);
    let found: Vec<usize> = hits(low, low, 0, low.len(), family).into_iter().filter_map(|h| usize::try_from(h).ok()).collect();
    if found.first().is_none_or(|h| *h < given) {
        return false; // ppk = insist: the key itself names it
    }
    let b = low.as_bytes();
    let of_item = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-./@{}$".contains(&c);
    found.into_iter().all(|hit| {
        let (mut start, mut end) = (hit, hit);
        while start > given && of_item(b[start - 1]) {
            start -= 1;
        }
        while end < b.len() && of_item(b[end]) {
            end += 1;
        }
        let item = low[start..end].split('@').next().unwrap_or(""); // hmac-sha1-etm@openssh.com
        if b.get(end) == Some(&b'(') || hit >= start + item.len() || is_official(item) {
            return false;
        }
        ["}-", "}_", "}.", "}/", "-{", "_{", ".{", "/{", "-$", "_$", ".$", "/$"].iter().any(|x| item.contains(x))
            || item.split(|c: char| !c.is_ascii_lowercase()).any(is_own)
    })
}

/// `_workflow_label`: what a line of a GitHub workflow says that only labels it: `concurrency` and its `group` take any text, and so
/// does the `name` of the workflow or a job. By the key, not the words.
fn workflow_label(path: &str, lines: &[String], at: usize) -> Option<Said> {
    let (dir, file) = path.rsplit_once('/')?;
    let home = dir.strip_suffix("/workflows")?.rsplit('/').next()?;
    if !matches!(home, ".github" | ".gitea" | ".forgejo") || !file.strip_suffix(".yml").or(file.strip_suffix(".yaml")).is_some_and(|f| !f.is_empty()) {
        return None;
    }
    let (mut keys, mut column): (Vec<&str>, Option<usize>) = (vec![], None);
    for line in lines[..=at].iter().rev() {
        let bare = line.trim_start_matches([' ', '\t']);
        if bare.is_empty() || bare.starts_with('#') {
            continue;
        }
        let here = line.len() - bare.len();
        if column.is_none_or(|c| here < c) {
            let key = key_of(bare);
            if key.is_none() && column.is_some() {
                return None; // a step: `- name: x`
            }
            keys.insert(0, key.unwrap_or(""));
            column = Some(here);
            if here == 0 {
                break;
            }
        }
    }
    let inner = if keys.first() == Some(&"jobs") { keys.get(2..).unwrap_or(&[]) } else { &keys[..] };
    if inner.first() == Some(&"concurrency") {
        return Some(("not_established", "not_settled"));
    }
    (inner == ["name"]).then_some(("mention", "text"))
}

/// `_KEY`: the key a line of YAML begins with.
fn key_of(bare: &str) -> Option<&str> {
    let bare = bare.strip_prefix('{').map_or(bare, |b| b.trim_start_matches([' ', '\t']));
    let bare = bare.strip_prefix(['"', '\'']).unwrap_or(bare);
    let end = bare.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).filter(|e| *e > 0)?;
    let rest = bare[end..].strip_prefix(['"', '\'']).unwrap_or(&bare[end..]).trim_start_matches([' ', '\t']).strip_prefix(':')?;
    (rest.is_empty() || rest.starts_with([' ', '\t'])).then_some(&bare[..end])
}

/// A row of a file that is no source code: a setting, a command, a list of files.
fn of_setting(path: &str, ext: &str, line: &str, row: &Map<String, Value>) -> Said {
    let low = line.to_lowercase();
    let low = low.trim_matches(SPACES);
    let name = path.rsplit('/').next().unwrap_or("").to_lowercase();
    let kind = row.get("evidence_kind").and_then(Value::as_str);
    let starts = |s: &[&str]| s.iter().any(|x| low.starts_with(x));
    if COMMANDS.iter().any(|c| commanded(low, &c.to_ascii_lowercase())) && !starts(&["echo ", "#", "description", "help", "message("]) {
        return ("use", "command");
    }
    if (is_in(SCRIPT, ext) || matches!(ext, ".yml" | ".yaml" | ".mk" | ".am" | ".ac" | ".m4") || !name.contains('.')
        || ["makefile", "gnumakefile", "configure", "dockerfile", "containerfile"].iter().any(|s| name.starts_with(s)))
        && hashes_here(low, row.get("algorithm").and_then(Value::as_str).unwrap_or(""), is_in(SCRIPT, ext))
    {
        return ("use", "command");
    }
    if is_in(SCRIPT, ext) && only_file_names(low, row.get("algorithm").and_then(Value::as_str).unwrap_or("")) {
        return ("mention", "file_name");
    }
    if starts(&["ssh-", "ecdsa-sha2-", "sk-ssh-"]) && low.contains(" aaaa") || row.get("excerpt").and_then(Value::as_str).is_some_and(|e| e.starts_with("OpenPGP ")) {
        return ("use", "key_material");
    }
    if ext == ".zone" && line.split_whitespace().take(6).any(|w| matches!(w, "RRSIG" | "DNSKEY" | "CDNSKEY")) {
        return ("use", "key_material"); // a signature or a key that is published
    }
    for k in LOADS_FILE {
        if let Some(at) = low.find(k) {
            let b = low.as_bytes();
            if b.get(at + k.len()).is_some_and(|c| b" =:\t\"".contains(c)) && (at == 0 || !wordy(b[at - 1])) {
                return ("use", "setting");
            }
        }
    }
    if low.starts_with("config_") && low.find('=').is_some_and(|at| matches!(&low[at..], "=y" | "=m")) {
        return ("not_established", "build"); // built in: what calls it is not said here
    }
    if ["makefile", "gnumakefile"].iter().any(|s| name.starts_with(s)) || ext == ".mk" {
        if let Some((head, value)) = low.split_once('=')
            && !value.trim_matches([' ', '\t']).is_empty()
            && matches!(flat(head.trim_matches([' ', '\t', ':', '?', '+'])).as_str(), "scheme" | "kem" | "alg" | "algorithm" | "sigalg")
        {
            return ("not_established", "build"); // SCHEME = crypto_kem/ml-kem-512/m4fspeed: the scheme that is built
        }
    }
    if name == "cargo.toml" || low.starts_with("config_") && low.contains('=') || ["makefile", "cmakelists", "configure", "meson"].iter().any(|s| name.starts_with(s)) || matches!(ext, ".mk" | ".am" | ".cmake" | ".inc" | ".ac" | ".m4") {
        return ("mention", "build");
    }
    if matches!(ext, ".ps1" | ".psm1") {
        if let Some(called) = calls_dotnet(line, row.get("algorithm").and_then(Value::as_str).unwrap_or("")) {
            return (if called == "command" { "use" } else { "not_established" }, called);
        }
    }
    if is_in(SCRIPT, ext) {
        if line.contains(" == ") || line.contains(" = ") && line.contains('[') || low.starts_with("case ") || (low.ends_with(')') || low.ends_with(";;")) && !low.contains('(') || low.contains("-eq ") {
            return ("mention", "comparison");
        }
        if low.starts_with("if (") && low.contains("sizeof") {
            return ("mention", "comparison"); // a C program written by the script
        }
        if starts(&["echo ", "printf ", "log", "write-host"]) {
            return ("mention", "text");
        }
        return if kind == Some("call") { ("use", "command") } else { ("not_established", "not_settled") };
    }
    if matches!(ext, ".md" | ".rst" | ".adoc" | ".txt" | ".html" | ".xml") && kind != Some("declaration") {
        return ("not_established", "not_settled");
    }
    if low.contains("\"enum\"") || low.starts_with("enum:") {
        return ("mention", "table");
    }
    if matches!(ext, ".p12" | ".pfx" | ".jks" | ".jceks" | ".keystore" | ".der" | ".crl" | ".p7b" | ".cer" | ".crt") {
        return ("use", "key_material"); // what the store or the certificate itself is locked or signed with
    }
    if low.starts_with("-----begin ") || low.contains("opcfoundation.org/ua/securitypolicy#") {
        return ("use", if low.starts_with('-') { "key_material" } else { "setting" }); // OPC 10000-7: the URI names the policy that is offered
    }
    if crate::post::truthy(row.get("ike_group")) {
        return ("use", "setting"); // set dhgrp 20: read by the reader of that device's grammar
    }
    if is_a_name(low, row.get("algorithm").and_then(Value::as_str).unwrap_or("")) {
        let at = [':', '='].iter().filter_map(|sep| low.find(*sep).filter(|at| *at > 0)).min().unwrap_or(0);
        let key = flat(low[..at].trim_matches([' ', '\t', '"', '\'', '-']).rsplit('.').next().unwrap_or(""));
        let held = key == "name" && low.contains("alias/"); // the alias of a key that is held
        return if is_in(SHOWN, &key) && !held { ("mention", "text") } else { ("not_established", "not_settled") };
    }
    if matches!(ext, ".conf" | ".cfg" | ".cnf" | ".ovpn" | ".ini" | ".vhost") || !name.contains('.') {
        // `bind :443 ssl curves X25519MLKEM768`, `proxy_ssl_conf_command Groups X25519`: words and no sign between them.
        let family = row.get("algorithm").and_then(Value::as_str).unwrap_or("");
        let (text, line, low) = one_byte(line);
        let hit = hits_in(&text, &low, 0, line.len(), family).into_iter().filter(|h| *h >= 0).min().unwrap_or(0) as usize;
        let before = line.get(..hit).unwrap_or("").to_lowercase();
        let said: Vec<&str> = before.split_whitespace().collect();
        if said.first().is_some_and(|w| !w.starts_with(['#', ';', '/', '!']))
            && said.iter().any(|t| t.split(['_', '-']).any(|w| is_in(OPTION, w) || is_in(SETTING, w) || is_in(NAMED_LISTS, w)))
        {
            return ("use", "setting");
        }
    }
    // The first of them: Groups = X25519MLKEM768:X25519.
    let first = [':', '='].iter().filter_map(|sep| low.find(*sep).filter(|at| *at > 0)).min();
    if let Some(at) = first {
        let key = flat(low[..at].trim_matches([' ', '\t', '"', '\'', '-']).rsplit('.').next().unwrap_or(""));
        if key == "name" && low.contains("alias/") {
            return ("not_established", "not_settled"); // the alias of a key that is held
        }
        if is_in(SHOWN, &key) {
            return ("mention", "text");
        }
        if !low[at + 1..].trim_matches([' ', '\t', '"', '\'', ',', '[', '{']).is_empty()
            && !matches!(ext, ".groovy" | ".gradle" | ".sol" | ".vy" | ".move" | ".cairo" | ".circom")
            && (is_in(SETTING, &key) || split(&low[..at].replace(['_', '-'], " ")).iter().any(|w| is_in(SETTING, w)))
        {
            return ("use", "setting");
        }
        if key.ends_with("proposals") {
            return ("use", "setting"); // esp_proposals = aes128-sha256-modp3072
        }
        let value = low[at + 1..].trim_matches([' ', '\t', '"', '\'', ',', '[', '{']);
        if !value.is_empty() && (is_in(OPTION, &key) || is_in(CHOOSES, &key) || split(&low[..at].replace(['_', '-'], " ")).iter().any(|w| is_in(OPTION, w))) {
            return ("use", "setting");
        }
    }
    ("not_established", "not_settled")
}

/// `_only_file_names`: a hash named by the ending of files alone: `-Filter *.sha1`, `for f in *.md5; do`.
fn only_file_names(low: &str, family: &str) -> bool {
    if !["MD5", "SHA1", "MD4", "MD2"].contains(&family) {
        return false;
    }
    let (b, mut found) = (low.as_bytes(), false);
    for word in SPELLED.iter().filter(|(f, _)| *f == family).flat_map(|(_, words)| words.iter()) {
        for (at, _) in low.match_indices(word) {
            let after = b.get(at + word.len());
            if at < 2 || b[at - 1] != b'.' || !(wordy(b[at - 2]) || b"*})]?".contains(&b[at - 2])) || after.is_some_and(|c| wordy(*c) || *c == b'.') {
                return false;
            }
            found = true;
        }
    }
    found
}

fn category(name: &str) -> Option<Said> {
    Some(match name {
        "embedded_keys" | "weak_keys" => ("use", "key_material"),
        "tls_groups" | "ssh_kex" | "ike_proposals" | "static_rsa_kex" | "protocols" | "fips_provider" => ("use", "setting"),
        "dependencies" => ("mention", "declaration"),
        "library_support" => ("not_established", "not_settled"),
        _ => return None,
    })
}

fn rank(said: Said) -> (u8, bool) {
    (match said.0 { "use" => 0, "not_established" => 1, _ => 2 }, said.1 == "passed_on")
}

/// The one decision, by what the called functions do. A name that is no proof of a use is no proof of a
/// mention either: only a body that was read makes one of a row that its name called more.
fn decide(p: Option<&Places>, path: &str, ext: &str, lines: &[String], row: &Map<String, Value>) -> (Said, Names) {
    let Some(places) = p else { return by_place(p, path, ext, lines, row, true) };
    places.doubted.set(false);
    let (said, names) = by_place(p, path, ext, lines, row, true);
    if said.0 != "mention" || said.1 == "body_does_not_operate" || !places.doubted.get() {
        return (said, names);
    }
    places.by_name.set(true);
    let (by_name, _) = by_place(p, path, ext, lines, row, true);
    places.by_name.set(false);
    if by_name.0 == "mention" {
        return (said, names);
    }
    (("not_established", if by_name.0 != "use" { by_name.1 } else { "unknown_function" }), vec![])
}

/// A row of the hash and cipher section (`symuse`), whose name is already resolved to a library. A name that stands for a
/// value is read in its place, as a public-key name is.
fn of_symmetric(p: &Places, start: i64, end: i64, how: &str, row: &Map<String, Value>, names: &mut Names) -> Said {
    let mut said: Vec<(Said, Names)> = vec![];
    let field = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("");
    let places = |text: &str, word: &str| -> Vec<i64> {
        let (mut out, mut at) = (vec![], start as usize);
        while !word.is_empty() && let Some(i) = text.as_bytes().get(at..end as usize).and_then(|t| memchr::memmem::find(t, word.as_bytes())) {
            out.push((at + i) as i64);
            at += i + 1;
        }
        out
    };
    if how == "configured" {
        // "aes128-ctr", quoted whole
        for at in places(&p.low, &field("named").to_lowercase()) {
            if let Some((a, b)) = p.f.string_at(at as usize) {
                let mut given = vec![];
                let s = of_string(p, a, b, &mut given, at as usize);
                said.push((s, given));
            }
        }
    } else {
        let word = split(field("symbol")).last().copied().unwrap_or("");
        for at in places(&p.f.bare, word) {
            let to = at + word.len() as i64;
            if at > 0 && p.word(at - 1) || to >= p.len() || p.word(to) {
                continue;
            }
            let mut given = vec![];
            let chain = p.chain(at);
            let mut here = p.goes(chain.0, chain.1, None, 0);
            if here.0 != "use" {
                here = of_name(p, at, word, &mut given, row.get("in_test_code").and_then(Value::as_bool).unwrap_or(false));
            }
            if here.0 != "use" && given.iter().any(|n| called_here(p, &n.0)) {
                (here, given) = (("use", "callback"), vec![]); // digest = hashlib.sha256, then digest(data)
            }
            said.push((here, given));
        }
    }
    let Some(best) = said.iter().map(|s| s.0).min_by_key(|s| rank(*s).0) else { return ("not_established", "not_settled") };
    let given = said.into_iter().find(|s| rank(s.0).0 == rank(best).0).unwrap().1;
    if best.0 == "mention" && matches!(best.1, "constant" | "table" | "assigned" | "choices" | "passed_on") {
        let any = !given.is_empty();
        names.extend(given);
        if how == "selected" {
            return ("not_established", if any { best.1 } else { "function_value" }); // {"sha256": sha256}: the function itself, whoever calls it
        }
    }
    best
}

/// A call of the hash section whose name the file defines itself: the project's own code. Its body is read, as for a
/// public-key name: one that reaches a library or computes is a use, one that does neither is none.
fn of_own(p: &Places, start: i64, end: i64, row: &Map<String, Value>) -> Said {
    let word = split(row["symbol"].as_str().unwrap_or("")).last().copied().unwrap_or("");
    let (mut said, mut at): (BTreeSet<&str>, usize) = (BTreeSet::new(), start as usize);
    while !word.is_empty() && let Some(i) = p.f.bare.as_bytes().get(at..end as usize).and_then(|t| memchr::memmem::find(t, word.as_bytes())) {
        let (from, to) = ((at + i) as i64, (at + i + word.len()) as i64);
        at += i + 1;
        if from > 0 && p.word(from - 1) || to >= p.len() || p.word(to) {
            continue;
        }
        let (a, b) = p.chain(from);
        if p.word_before(a) == "new" {
            return ("use", "creates");
        }
        said.insert(p.tree.own(&p.segments(a, b), p.path, p.ext()));
    }
    if said.contains("use") || said.contains("own") {
        return ("use", "operation");
    }
    if said.len() == 1 && said.contains("idle") { ("mention", "body_does_not_operate") } else { ("not_established", "unknown_function") }
}

/// Whether the file calls what this name holds.
fn called_here(p: &Places, name: &str) -> bool {
    p.f.bare.match_indices(&format!("{name}(")).any(|(i, _)| !p.word(i as i64 - 1) && !is_in(FUNCTION_WORD, p.word_before(i as i64)))
}

/// What this row's words do on their line, and the names their value is given to.
fn by_place(p: Option<&Places>, path: &str, ext: &str, lines: &[String], row: &Map<String, Value>, closed: bool) -> (Said, Names) {
    let plain = |s: Said| (s, vec![]);
    let kind = row.get("evidence_kind").and_then(Value::as_str).filter(|_| closed);
    if crate::post::truthy(row.get("banned")) || kind == Some("ban") && p.is_none() {
        return plain(("mention", "ban"));
    }
    if kind == Some("ban") {
        let (said, _) = by_place(p, path, ext, lines, row, false);
        return plain((if said.0 == "use" { "not_established" } else { "mention" }, "ban"));
    }
    if row.contains_key("family_named_by") {
        return plain(("not_established", "not_settled")); // a call that runs, of a family only a comment or a name says
    }
    if kind == Some("comment") {
        return plain(("mention", "text"));
    }
    if crate::post::truthy(row.get("certificate")) {
        return plain(("use", "key_material"));
    }
    if kind == Some("import") {
        return plain(("mention", "declaration"));
    }
    let text = |k: &str| row.get(k).and_then(Value::as_str).unwrap_or("");
    if text("excerpt").starts_with("OpenPGP ") && text("excerpt").contains(" packet, algorithm ") {
        return plain(("use", "key_material")); // a key block, in whatever file it stands
    }
    if text("description").starts_with("WireGuard [") || text("description").contains(crate::keyuse::SETTING) {
        return plain(("use", "setting"));
    }
    // A row of the hash and cipher section.
    let how = row.get("how").and_then(Value::as_str).filter(|_| row.contains_key("symbol"));
    let own = how.is_some() && crate::post::truthy(row.get("defined_here"));
    if how == Some("call") && !own {
        return plain(("use", "operation"));
    }
    if how.is_some() && row["symbol"].as_str().is_some_and(|s| s.starts_with("setting ")) {
        return plain(("use", "setting"));
    }
    let Some(line) = row.get("line").and_then(Value::as_u64).map(|n| n as usize).filter(|n| *n > 0 && *n <= lines.len()) else {
        return plain(("not_established", "not_settled"));
    };
    // S4, M13 (0.63.0): proven by its import.
    if row.get("description").and_then(Value::as_str).is_some_and(|d| d.contains(crate::filecalls::CALLED) || d.contains("(a call into @noble/") || d.contains(crate::keyuse::DOCUMENTED) || d.contains(crate::noise::CALLED)) {
        return plain(("use", "operation"));
    }
    if how.is_some() && p.is_none() {
        return plain(("not_established", "not_settled"));
    }
    if !documented(ext).is_empty() && documented(ext).iter().any(|call| lines[line - 1].to_lowercase().contains(call)) {
        return plain(("use", "operation"));
    }
    let Some(p) = p else { return plain(workflow_label(path, lines, line - 1).unwrap_or_else(|| of_setting(path, ext, &lines[line - 1], row))) };
    let (start, end) = p.f.span(line - 1);
    let family = row.get("algorithm").and_then(Value::as_str).unwrap_or("");
    if family.is_empty() || end - start > LONGEST_LINE {
        return plain(("not_established", "not_settled"));
    }
    if own {
        return plain(of_own(p, start as i64, end as i64, row));
    }
    if let Some(how) = how {
        let mut names = vec![];
        let said = of_symmetric(p, start as i64, end as i64, how, row, &mut names);
        return (said, names);
    }
    let found = hits(&p.f.text, &p.low, start, end, family);
    if !found.is_empty() && found.iter().all(|h| *h < 0) {
        return plain(("mention", "wrong_family"));
    }
    // S2 (0.63.0): a call read through an alias is judged by that call, not by a word beside it.
    let description = row.get("description").and_then(Value::as_str).unwrap_or("");
    let alias = description.split_once("; read through the alias ").map_or("", |d| d.1).split(' ').next().unwrap_or("");
    if !alias.is_empty() && row.get("evidence_kind").and_then(Value::as_str) == Some("call") {
        let mut from = start;
        while let Some(i) = p.f.bare[from..end].find('(').map(|i| from + i) {
            if let Some((a, b)) = p.callee(i as i64) {
                if p.segments(a, b)[0] == alias && !matches!(p.does((a, b)), "accessor" | "free" | "cast" | "compare" | "log") && !p.defines(a, b, i as i64) {
                    return plain(match p.tree.of_own_package(&p.segments(a, b), path, ext) {
                        "idle" => ("mention", "body_does_not_operate"),
                        "open" => ("not_established", "unknown_function"),
                        _ => ("use", "operation"),
                    });
                }
            }
            from = i + 1;
        }
    }
    let in_test = row.get("in_test_code").and_then(Value::as_bool).unwrap_or(false);
    let mut said: Vec<(Said, Names)> = vec![];
    let mut done: BTreeSet<(i64, i64)> = BTreeSet::new();
    for at in found.into_iter().filter(|h| *h >= 0) {
        let mut names = vec![];
        let i = at as usize;
        if let Some((a, b)) = p.f.string_at(i) {
            if let Some(called) = in_lines(p, a, b, i) {
                said.push((called, names));
                continue;
            }
            if done.insert((a as i64, b as i64)) {
                let s = of_string(p, a, b, &mut names, at as usize);
                said.push((s, names));
            }
        } else if space(p.f.code.as_bytes()[i]) && !space(p.f.text.as_bytes()[i]) {
            if description.contains("; read through ") {
                continue; // the row is the call's, not the comment's
            }
            said.push((("mention", "text"), names));
        } else if done.insert(p.chain(at)) {
            let s = of_name(p, at, family, &mut names, in_test);
            said.push((s, names));
        }
    }
    let (from, to) = (start as i64, end as i64);
    if said.is_empty() {
        let strings: Vec<&(usize, usize)> = p.f.strings.iter().filter(|s| s.0 < end && s.1 > start).collect();
        if strings.iter().any(|(a, b)| b - a > 26) && strings.iter().filter(|(a, b)| b - a > 8).all(|(a, b)| random_text(&p.f.text[a + 1..b - 1])) {
            return plain(("mention", "text"));
        }
        let operates = p.calls(from, to).into_iter().any(|(c, at)| p.does(c) == "use" && !p.defines(c.0, c.1, at));
        return plain(if operates { ("use", "operation") } else { ("not_established", "not_settled") });
    }
    let best = said.iter().map(|s| s.0).min_by_key(|s| (rank(*s), !matches!(s.1, "assigned" | "choices"))).unwrap();
    if best.0 != "use" && !matches!(best.1, "declaration" | "test_name") {
        // fun sha1(key: K) = ...: a definition
        if let Some(said) = value_below(p, from, to, family, best.0, in_test).or_else(|| key_to_load(p, from, to, best)) {
            return plain(said);
        }
    }
    if best == ("not_established", "returned") && ext == ".go" && p.f.bare[start..end].contains("packet.PubKeyAlgo")
        && p.f.bare.contains("packet.Config{") && p.f.bare.contains("openpgp.NewEntity(")
    {
        return plain(("use", "option")); // Config.Algorithm: the algorithm of the key NewEntity makes
    }
    if best.0 != "mention" {
        return plain(best);
    }
    if is_in(ELSEWHERE, best.1) && p.operates_here(from, to) {
        return plain(("not_established", "operation_beside_the_name"));
    }
    if best == ("mention", "passed_on") && p.f.text[start..end].contains("-----BEGIN ")
        && p.f.text[start..end].trim_end_matches([' ', '\t', '\r', '\\', 'n', '+', '"', '\'', '`']).ends_with("-----")
    {
        return plain(("not_established", "operation_beside_the_name")); // rsaRoot = `-----BEGIN CERTIFICATE-----
    }
    (best, said.into_iter().filter(|s| matches!(s.0.1, "constant" | "table" | "assigned" | "choices")).flat_map(|s| s.1).collect())
}

/// `RsaKey k =` with its value on the next lines: the statement is read as if it stood on one line. None where the line
/// opens no such value, or the value says nothing more.
fn value_below(p: &Places, start: i64, end: i64, family: &str, verdict: &str, in_test: bool) -> Option<Said> {
    let mut last = p.before(end);
    while p.char(last) == b'\\' && last > start {
        last = p.before(last);
    }
    if last < start {
        return None;
    }
    let mut at = p.after(end);
    if p.char(last) == b'=' {
        if matches!(p.char(last - 1), b'=' | b'!' | b'<' | b'>') {
            return None;
        }
    } else {
        if p.char(at) != b'=' || matches!(p.char(at + 1), b'=' | b'>' | b'~') || matches!(p.char(last), b';' | b'{' | b'}') {
            return None;
        }
        at = p.after(at + 1);
    }
    let lines = p.js() || matches!(p.ext(), ".py" | ".go" | ".rb" | ".rake" | ".kt" | ".kts" | ".scala" | ".swift");
    let (mut i, stop) = (at, p.len().min(at + 1000));
    while i < stop && !matches!(p.char(i), b';' | b',' | b'{' | b')' | b']' | b'}') {
        if matches!(p.char(i), b'(' | b'[') {
            i = p.close(i);
        } else if p.char(i) == b'\n' && lines && !b"=,+|&.(?:\\".contains(&p.char(p.before(i))) && !b".?|&".contains(&p.char(p.after(i))) {
            break;
        }
        i += 1;
    }
    let stop = i.min(stop);
    for hit in hits(&p.f.text, &p.low, at.min(stop) as usize, stop as usize, family) {
        let i = hit as usize;
        if hit < 0 || space(p.f.code.as_bytes()[i]) && !space(p.f.text.as_bytes()[i]) {
            continue;
        }
        let mut opener = p.opener(hit);
        while opener >= at && p.char(opener) != b'{' {
            opener = p.opener(opener);
        }
        if opener >= at {
            continue; // in the body of a function that is the value
        }
        let said = match p.f.string_at(i) {
            Some((a, b)) => of_string(p, a, b, &mut vec![], i),
            None => of_name(p, hit, family, &mut vec![], in_test),
        };
        if said.0 == "use" {
            return Some(said);
        }
    }
    (verdict == "mention" && p.operates_here(at, stop)).then_some(("not_established", "operation_beside_the_name"))
}

/// `rsaSpec = new PKCS8EncodedKeySpec(der)`: an encoded key (java.security.spec), where the file shows that a key factory
/// loads it: in the same statement, or under its name in the same function.
fn key_to_load(p: &Places, start: i64, end: i64, said: Said) -> Option<Said> {
    if !matches!(said.1, "passed_on" | "constant" | "argument") || !matches!(p.ext(), ".java" | ".kt" | ".kts" | ".scala" | ".groovy") {
        return None;
    }
    let at = start + memchr::memmem::find(p.f.bare.as_bytes().get(start as usize..end as usize)?, b"KeySpec(")? as i64;
    let (made, mut names) = (p.chain(at), vec![]);
    if p.goes(made.0, p.close(at + 7) + 1, Some(&mut names), 0).0 == "use" {
        return Some(("use", "key_of_an_operation"));
    }
    let scope = p.scope(at);
    (scope.0 == "function" && names.iter().any(|n| read_as(p, &n.0, Some(scope)) == "use" && !given_twice(p, &n.0, scope))).then_some(("use", "key_of_an_operation"))
}

/// The families whose object works on what it is handed: a hash that runs, a cipher.
const RUNS: &[&str] = &["3DES", "DES", "MD2", "MD4", "MD5", "RC2", "RC4", "SHA1"];
const ENDED: &[&str] = &["base64", "base64digest", "compute", "decrypt", "digest", "dofinal", "encode", "encrypt", "final", "finalize", "hex", "hexdigest", "len", "length", "size", "sum", "tostring"];

/// A function whose name holds one of these makes the object of a hash; one of PHP's gives the finished value (php.net, `hash`).
const MAKERS: &[&str] = &["algorithm", "builder", "context", "create", "ctx", "digester", "engine", "factory", "get", "hasher", "init", "instance",
    "make", "new", "object", "open", "provider", "reader", "start", "state", "stream", "update", "writer"];
/// An object is made without `new`.
const TYPE_IS_CALLED: &[&str] = &[".kt", ".kts", ".py", ".rake", ".rb", ".rs", ".scala", ".swift"];

/// Whether the whole value is one call of a function named after the hash, with what it hashes: `md5(text)`,
/// `CryptoJS.MD5(text)`, `hash_file("md5", $path)`. hashlib.md5(data) gives an object, as a type does.
fn finished(p: &Places, value: i64, stop: i64, family: &str) -> bool {
    let value = if p.cut(value, value + 6) == "await " { p.after(value + 5) } else { value };
    let (a, b) = p.chain(value);
    let opener = p.after(b);
    if a != value || p.char(opener) != b'(' || p.after(p.close(opener) + 1) < p.before(stop) + 1 {
        return false;
    }
    if p.f.text[opener as usize + 1..(p.close(opener) as usize).max(opener as usize + 1)].trim_matches([' ', '\t', '\r', '\n']).is_empty() {
        return false;
    }
    let segments = p.segments(a, b);
    let last = segments[segments.len() - 1];
    let low = last.to_lowercase();
    if p.ext() == ".php" && matches!(low.as_str(), "hash" | "hash_file") {
        return true;
    }
    if any_in(&words_of(last), MAKERS) || segments.contains(&"hashlib") || is_in(TYPE_IS_CALLED, p.ext()) && capital(last) || p.ext() == ".py" && low == family.to_lowercase() {
        return false;
    }
    hits(last, &low, 0, last.len(), family).into_iter().any(|h| h >= 0)
}

/// `running` where this name was given, in the same function, the object of a hash or a cipher, not its result:
/// `sha1io = Writer(hashlib.sha1())`, then `save(sha1io)`. `finished` where it was given the result by a call that
/// could be taken for one that makes the object, or the empty string.
fn holds_a_running_one(p: &Places, name: &str, at: i64, family: &str) -> &'static str {
    if !is_in(RUNS, family) {
        return "";
    }
    let scope = p.scope(at);
    if scope.0 == "type" || given_twice(p, name, scope) {
        return "";
    }
    for (i, j) in p.stands(name, scope.1, at) {
        let n = p.after(j);
        let step = if p.cut(n, n + 2) == ":=" { 2 } else if p.char(n) == b'=' && !matches!(p.char(n + 1), b'=' | b'>' | b'~') { 1 } else { 0 };
        if step == 0 || p.char(i - 1) == b'.' {
            continue;
        }
        let value = p.after(n + step);
        let mut stop = value;
        while stop < at && !matches!(p.char(stop), b';' | b'\n' | b'{') {
            stop = if matches!(p.char(stop), b'(' | b'[') { p.close(stop) + 1 } else { stop + 1 };
        }
        if p.calls(value, stop).into_iter().any(|(c, _)| is_in(ENDED, &flat(p.last(c)))) {
            return "";
        }
        if !hits(&p.f.text, &p.low, value as usize, stop.min(p.len()).max(value) as usize, family).into_iter().any(|h| h >= 0 && makes_one(p, h, family)) {
            return "";
        }
        return if finished(p, value, stop, family) { "finished" } else { "running" };
    }
    ""
}

/// Whether the word at `at` is in a call that makes the object: `hashlib.sha1()`, `createHash('sha1')`.
fn makes_one(p: &Places, at: i64, family: &str) -> bool {
    if let Some((a, b)) = p.f.string_at(at as usize) {
        return of_string(p, a, b, &mut vec![], at as usize).0 == "use";
    }
    let name = p.chain(at);
    p.char(p.after(name.1)) == b'(' && (p.called(name) == "use" || of_name(p, at, family, &mut vec![], false).0 == "use")
}

/// Whether the name at `i` can be the constant: `scope` holds its definition, None where that is another file.
fn same(p: &Places, name: &str, i: i64, scope: Option<Scope>) -> bool {
    let member = p.char(i - 1) == b'.';
    let (kind, from, to) = scope.unwrap_or_default();
    if p.ext() == ".rs" && p.cut(i - 2, i) == "::" && capital(p.word_before(i - 2)) && kind != "type" {
        return p.word_before(i - 2) == "Self"; // NamedGroup::MLKEM768 is not the static MLKEM768
    }
    if kind == "function" {
        return from <= i && i <= to && !member;
    }
    if kind == "type" && p.ext() == ".py" {
        // a class's own name is read as self.name
        if !member {
            let here = p.scope(i);
            return (here.0, here.1) == (kind, from);
        }
        return from <= i && i <= to || split(p.cut(from, p.header_end(from))).get(1) == Some(&p.word_before(i - 1));
    }
    member || !p.hidden(name, i)
}

/// How a file reads this name: `use` in an operation, `option` in a setting, `not_established` in a
/// call it does not know, `compared` where it only chooses a branch, or nothing.
fn read_as(p: &Places, name: &str, scope: Option<Scope>) -> &'static str {
    read_at(p, name, scope).0
}

/// `read_as`, with the place of the use or the option.
pub(crate) fn read_at(p: &Places, name: &str, scope: Option<Scope>) -> (&'static str, Option<i64>) {
    let mut found = "";
    let (from, to) = scope.filter(|s| s.0 == "function").map_or((0, p.len()), |s| (s.1, s.2 + 1));
    for (i, j) in p.stands(name, from, to) {
        if !same(p, name, i, scope) {
            continue;
        }
        let (start, mut end) = p.chain(i);
        let member = p.cut(j + 1, p.chain(j + 1).1);
        if p.char(j) == b'.' && (is_in(ITERATES, member) || matches!(member, "get" | "at" | "first" | "last")) {
            found = "not_established";
            end = j;
        }
        let n = p.after(end);
        if p.char(n) == b'=' && !matches!(p.char(n + 1), b'=' | b'>') || p.char(n) == b'(' {
            continue;
        }
        if p.char(n) == b'[' {
            end = p.close(n) + 1;
        }
        let said = p.goes(start, end, None, 0);
        if said.0 == "use" && cpp(p.ext()) && p.char(p.before(start)) == b'&' {
            found = "not_established"; // sign(..., &size): filled by the call
        } else if said.0 == "use" {
            return (if said.1 == "option" { "option" } else { "use" }, Some(start));
        }
        let opener = p.opener(start);
        if found.is_empty() && said == ("mention", "comparison") && !matches!(p.word_before(i), "const" | "define") {
            found = "compared";
        }
        let looped = p.char(opener) == b'(' && p.callee(opener).is_some_and(|c| matches!(p.last(c), "for" | "foreach"));
        if said == ("not_established", "argument") || looped || matches!(p.word_before(start), "of" | "in" | "range") {
            found = "not_established";
        }
    }
    (found, None)
}

/// Whether the line stands in a branch of a `switch`: each branch gives the name its value for its own case.
fn in_switch(p: &Places, line: usize) -> bool {
    let mut opener = p.opener(p.f.span(line - 1).1 as i64 - 1);
    while opener >= 0 && p.char(opener) != b'{' {
        opener = p.opener(opener);
    }
    opener >= 0 && p.first_word(p.statement(opener)) == "switch"
}

/// Whether the file, or the function, gives this name more than one value.
fn given_twice(p: &Places, name: &str, scope: Scope) -> bool {
    let (from, to) = if scope.0 == "function" { (scope.1, scope.2) } else { (0, p.len()) };
    p.stands(name, from, p.len()).into_iter().filter(|(i, j)| {
        let n = p.after(*j);
        *i <= to && p.char(n) == b'=' && !matches!(p.char(n + 1), b'=' | b'>' | b'~')
    }).count() > 1
}

/// Whether the function reads the name anywhere but where it gives it a value.
fn read_again(p: &Places, name: &str, scope: Scope) -> bool {
    p.stands(name, scope.1, scope.2).into_iter().any(|(_, j)| {
        let n = p.after(j);
        !matches!(p.char(n), b'=' | b';') || p.cut(n, n + 2) == "=="
    })
}

/// How the row's own file reads the names its value is given to; whether a reader elsewhere settles nothing;
/// and whether another file can read them at all.
fn read_here(p: &Places, line: usize, names: &Names, known: &mut HashMap<(String, Scope), (&'static str, bool)>) -> (Vec<&'static str>, bool, bool) {
    let scope = p.scope(p.f.span(line - 1).1 as i64 - 1);
    let within = scope.0 == "function";
    let held = names.iter().any(|n| n.1);
    let said = names.iter().map(|(n, _)| {
        let (read, twice) = *known.entry((n.clone(), scope)).or_insert_with(|| {
            let read = read_as(p, n, Some(scope));
            (read, !read.is_empty() && given_twice(p, n, scope))
        });
        // An unknown reader settles nothing.
        let said = match read {
            "" if within && read_again(p, n, scope) => "not_established",
            "" => "",
            _ if twice && !(within && in_switch(p, line)) => "not_established",
            _ => read,
        };
        if held && !said.is_empty() { "not_established" } else { said }
    }).collect();
    // A class's own name that another file reads of some object: whose it is, is not shown.
    (said, held || scope.0 == "type" && names.iter().any(|n| n.0 != n.0.to_uppercase()), !within)
}

/// Whether the file gives this name a value of its own, `ALGORITHM = "ED25519"`: what it reads is that one, not the
/// constant of another file. Not `f(ALGORITHM=x)` and not a member of something, `a.ALGORITHM = x`.
fn gives(p: &Places, name: &str) -> bool {
    p.f.bare.match_indices(name).any(|(i, _)| {
        let (i, j) = (i as i64, (i + name.len()) as i64);
        let n = p.after(j);
        !p.word(i - 1) && p.char(i - 1) != b'.' && !p.word(j) && p.char(n) == b'=' && !matches!(p.char(n + 1), b'=' | b'>' | b'~')
            && (p.opener(i) < 0 || p.char(p.opener(i)) != b'(')
    })
}

/// Whether `a._` stands in the text as it is written: `a.ρ` is folded to it.
fn blank(text: &str) -> bool {
    text.match_indices("._").any(|(i, _)| {
        text.as_bytes()[i + 1..].iter().find(|b| **b != b'_').is_none_or(|b| !(b.is_ascii_alphanumeric() || *b >= 0x80))
    })
}

/// Whether the file reads this name of another module: `a.words`, where `a` begins with a small letter.
fn qualified(p: &Places, name: &str) -> bool {
    p.f.bare.match_indices(&format!(".{name}")).any(|(i, dotted)| {
        let (i, to) = (i as i64, (i + dotted.len()) as i64);
        let owner = p.word_before(i);
        !p.word(to) && p.char(to) != b'(' && p.word(i - 1) && owner.as_bytes().first().is_some_and(u8::is_ascii_lowercase) && !matches!(owner, "self" | "this")
            && p.char(p.after(to)) != b'='
    })
}

struct Wait {
    row: (String, usize),
    /// The row is a call or a setting, not a name alone.
    placed: bool,
    names: Names,
    reason: &'static str,
    /// A reader of the name settles nothing.
    weak: bool,
    /// Another file can read the name.
    beyond: bool,
}

/// What the reads of a constant's name say of it. An operation that reads a table takes one of its
/// names; only a setting (`algorithms=ALGS`) takes them all.
fn settle(reason: &'static str, said: &[&str], placed: bool) -> Option<Said> {
    if said.contains(&"option") || said.contains(&"use") && matches!(reason, "constant" | "assigned") {
        Some(("use", "constant_of_an_operation"))
    } else {
        // compared: the name chooses a branch
        said.iter().any(|s| !matches!(*s, "" | "compared") || *s == "compared" && reason == "constant" && placed).then_some(("not_established", reason))
    }
}

/// The same label on the rows of the hash and cipher section, after they are made; the counts beside them.
pub fn label_symmetric(section: &mut Value, files_read: &[String], files_skipped: &[String], root: &Path) {
    let mut rows = Map::from_iter([("symmetric".to_string(), section["places"].take())]);
    section["use_counts"] = label(&mut rows, files_read, files_skipped, root);
    section["places"] = rows["symmetric"].take();
}

/// `settle_by_symmetric`: the hash section has resolved the call to its library, so what it calls a use decides for
/// the core's row of the same line and algorithm that is not settled.
pub fn settle_by_symmetric(doc: &mut Value) {
    let mut computed: HashMap<(String, i64, String), Value> = HashMap::new();
    for r in doc["symmetric"]["places"].as_array().into_iter().flatten().filter(|r| r["use"] == "use") {
        let key = |name: &str| (r["path"].as_str().unwrap_or("").to_string(), r["line"].as_i64().unwrap_or(0), name.to_string());
        computed.insert(key(r["algorithm"].as_str().unwrap_or("")), r["use_reason"].clone());
        if r["mode"] == "ecb" {
            computed.insert(key("AES-ECB"), r["use_reason"].clone());
        }
    }
    let mut settled: Vec<String> = vec![];
    let mut names: Vec<Value> = vec![];
    for row in doc["evidence"]["source_code"].as_array_mut().into_iter().flatten().filter(|r| r["use"] == "not_established") {
        let key = (row["path"].as_str().unwrap_or("").to_string(), row["line"].as_i64().unwrap_or(0), row["algorithm"].as_str().unwrap_or("").to_string());
        if let Some(reason) = computed.get(&key) {
            settled.push(row["use_reason"].as_str().unwrap_or("").to_string());
            row["use"] = "use".into();
            row["use_reason"] = reason.clone();
            names.push(row["algorithm"].clone());
        }
    }
    for name in names {
        for f in doc["findings"].as_array_mut().into_iter().flatten().filter(|f| f["raw_value"] == name || f["algorithm_family"] == name) {
            for (k, by) in [("not_established", -1), ("use", 1)] {
                f["use_counts"][k] = (f["use_counts"][k].as_i64().unwrap() + by).into();
            }
        }
    }
    let counts = &mut doc["use_counts"];
    for was in settled {
        let reasons = counts["reasons"].as_object_mut().unwrap();
        let part = reasons["not_established"].as_object_mut().unwrap();
        let left = part[&was].as_i64().unwrap() - 1;
        if left == 0 {
            part.shift_remove(&was);
        } else {
            part[&was] = left.into();
        }
        if part.is_empty() {
            reasons.shift_remove("not_established");
        }
        for (k, by) in [("not_established", -1), ("use", 1)] {
            counts["occurrences"][k] = (counts["occurrences"][k].as_i64().unwrap() + by).into();
        }
    }
}

/// `_READ_BY_THE_RULE`: what the rule that made a row has read already, by a piece of its description.
const READ_BY_THE_RULE: [(&str, &str); 11] = [
    ("AWS ELB TLS policy ", "setting"),
    ("OPC UA SecurityPolicy ", "setting"),
    ("Hyperledger Fabric BCCSP ", "setting"),
    ("FortiOS additional key exchange id", "setting"),
    ("named by an age recipient", "key_material"),
    (" strong-name ", "key_material"),
    ("the P256VERIFY precompile", "operation"),
    ("(OpenZeppelin's ", "operation"),
    ("(Vyper's ", "operation"),
    ("(circomlib's ", "operation"),
    ("(a call into the VRF library ", "operation"),
];

/// `_by_its_rule`
fn by_its_rule(said: Said, row: &Map<String, Value>, lines: &[String], ext: &str) -> Said {
    if said.0 != "not_established" || !matches!(said.1, "not_settled" | "argument" | "unknown_function") {
        return said;
    }
    let description = row.get("description").and_then(Value::as_str).unwrap_or("");
    if let Some((_, reason)) = READ_BY_THE_RULE.iter().find(|(piece, _)| description.contains(piece)) {
        return ("use", reason);
    }
    let Some(at) = row.get("line").and_then(Value::as_u64).map(|n| n as usize).filter(|n| *n > 0 && *n <= lines.len()) else { return said };
    let excerpt = row.get("excerpt").and_then(Value::as_str).unwrap_or("");
    // { type: "public-key", alg: -257 }: what a WebAuthn server asks the authenticator for (PublicKeyCredentialParameters)
    if description.contains(" named by the COSE algorithm identifier ") && [lines[at - 1].as_str(), excerpt].iter().any(|t| t.contains("public-key"))
        && !["assert", "expect"].iter().any(|w| lines[at - 1].contains(w) || excerpt.contains(w)) // a call over lines
    {
        return ("use", "option");
    }
    if matches!(ext, ".yaml" | ".yml") && lines[at - 1].trim_start_matches([' ', '\t']).starts_with("- ") && chosen_in_a_list(lines, at - 1) {
        return ("use", "setting");
    }
    said
}

/// `_chosen_in_a_list`: whether the list this YAML item stands in is the value of a key that chooses: `cipher_suites:`.
fn chosen_in_a_list(lines: &[String], at: usize) -> bool {
    let of = |l: &str| l.len() - l.trim_start_matches([' ', '\t']).len();
    let indent = of(&lines[at]);
    for i in ((at + 1).saturating_sub(200)..at).rev() {
        let (line, here) = (lines[i].trim_matches([' ', '\t', '\r', '\n']), of(&lines[i]));
        if line.is_empty() || line.starts_with('#') || line.starts_with("- ") && here == indent || here > indent {
            continue;
        }
        let key = line.strip_prefix("- ").unwrap_or(line).trim_matches(['"', '\'', ' ']).to_lowercase();
        return key.ends_with(':') && split(&key.replace(['_', '-'], " ")).iter().any(|w| is_in(OPTION, w) || matches!(*w, "curves" | "groups" | "suites" | "sigalgs" | "macs"));
    }
    false
}

/// `_in_a_record`: whether the group or the TLS version stands in a row of a C table, `{NID_X25519, SSL_GROUP_X25519, "X25519"},`:
/// what is known of a group, not a list that is offered. The braces of a member's value, `.groups = {...}`, are no such row, nor
/// are those of an argument, `f(c, {...})`, or of a block, which holds a `;`.
fn in_a_record(p: &Places, row: &Map<String, Value>) -> bool {
    static VERSION: OnceLock<regex::Regex> = OnceLock::new();
    let (start, end) = p.f.span(row["line"].as_u64().unwrap() as usize - 1);
    let line = &p.f.bare[start..end];
    let at = match row.get("group").and_then(Value::as_str) {
        Some(group) => line.find(group),
        None => VERSION.get_or_init(|| regex::Regex::new(r"\bD?TLS1[A-Z0-9_]*_VERSION\b").unwrap()).find(line).map(|m| m.start()),
    };
    let opener = at.map_or(-1, |at| p.opener((start + at) as i64));
    opener >= 0 && p.char(opener) == b'{' && matches!(p.char(p.before(opener)), b'{' | b',') && p.char(p.opener(opener)) == b'{'
        && !p.f.bare.as_bytes()[opener as usize..p.f.closer(opener as usize)].contains(&b';')
}

/// Set `use` and `use_reason` on every located row, and give the counts.
/// `files_skipped` gives the component files (.vue and the like) that may read a constant.
pub fn label(evidence: &mut Map<String, Value>, files_read: &[String], files_skipped: &[String], root: &Path) -> Value {
    let mut by_file: Vec<(String, Vec<(String, usize)>)> = vec![];
    let mut index: HashMap<String, usize> = HashMap::new();
    for (cat, items) in evidence.iter() {
        for (i, item) in items.as_array().into_iter().flatten().enumerate() {
            if let Some(path) = item.get("path").and_then(Value::as_str) {
                let at = *index.entry(path.to_string()).or_insert_with(|| {
                    by_file.push((path.to_string(), vec![]));
                    by_file.len() - 1
                });
                by_file[at].1.push((cat.clone(), i));
            }
        }
    }
    let read = |path: &str| std::fs::read(root.join(path)).ok().map(|raw| crate::text::splitlines(&crate::text::decode_text(&raw)));
    let paths: Vec<String> = by_file.iter().map(|(p, _)| p.clone()).collect();
    let evidence_ref: &Map<String, Value> = evidence;
    let tree = Tree::new(files_read, root, verb);
    // By file: what each row says, the constants that wait, and how the file reads their names.
    type Answer = (Said, Names, (Vec<&'static str>, bool, bool));
    let answers: Vec<Vec<Answer>> = crate::each::par_map(&paths, |path| {
        let items = &by_file[index[path]].1;
        let ext = suffix_lower(path);
        let lines = items.iter().any(|(c, i)| matches!(c.as_str(), "source_code" | "iac" | "ci_pipeline") || c == "protocols" && cpp(&ext) || c == "symmetric" && (evidence_ref[c][*i]["how"] != "call" || crate::post::truthy(evidence_ref[c][*i].get("defined_here")))).then(|| read(path)).flatten();
        let p = lines.as_ref().filter(|_| label_code(&ext)).map(|l| Places::new(&l.join("\n"), &ext, path, &tree));
        let mut known = HashMap::new();
        items.iter().map(|(cat, i)| {
            let row = evidence_ref[cat][*i].as_object().unwrap();
            let kind = row.get("evidence_kind").and_then(Value::as_str);
            let (said, names) = match category(cat) {
                Some(_) if crate::post::truthy(row.get("banned")) || kind == Some("ban") => (("mention", "ban"), vec![]),
                Some(_) if kind == Some("comment") => (("mention", "text"), vec![]),
                Some(_) if matches!(cat.as_str(), "tls_groups" | "protocols") && cpp(&ext) && p.as_ref().is_some_and(|p| in_a_record(p, row)) => (("not_established", "table"), vec![]),
                Some(said) => (said, vec![]),
                None => {
                    let (said, names) = decide(p.as_ref(), path, &ext, lines.as_deref().unwrap_or(&[]), row);
                    (by_its_rule(said, row, lines.as_deref().unwrap_or(&[]), &ext), names)
                }
            };
            let reads = match (&p, row.get("line").and_then(Value::as_u64)) {
                (Some(p), Some(line)) if !names.is_empty() => read_here(p, line as usize, &names, &mut known),
                _ => Default::default(),
            };
            (said, names, reads)
        }).collect()
    });
    let mut said_of: HashMap<(String, usize), Said> = HashMap::new();
    let mut waits: Vec<Wait> = vec![];
    for ((_, items), answers) in by_file.iter().zip(answers) {
        for (row, (said, names, (reads, weak, beyond))) in items.iter().zip(answers) {
            let placed = evidence_ref[&row.0][row.1].get("evidence_kind").and_then(Value::as_str) != Some("identifier");
            let settled = if names.is_empty() { None } else { settle(said.1, &reads, placed) };
            let now = settled.unwrap_or(said);
            said_of.insert(row.clone(), now);
            if !names.is_empty() && now.0 != "use" {
                waits.push(Wait { row: row.clone(), placed, names, reason: now.1, weak, beyond });
            }
        }
    }
    let wanted: BTreeSet<&str> = waits.iter().filter(|w| w.beyond).flat_map(|w| &w.names).map(|n| n.0.as_str()).filter(|n| n.chars().count() >= 6).collect();
    let short: BTreeSet<&str> = waits.iter().filter(|w| w.beyond).flat_map(|w| &w.names).map(|n| n.0.as_str()).filter(|n| n.chars().count() < 6).collect();
    if !wanted.is_empty() || !short.is_empty() {
        let component = |p: &str| UNREAD_COMPONENTS.contains(&suffix_lower(p).as_str());
        let code: Vec<String> = files_read.iter().chain(files_skipped).filter(|p| label_code(&suffix_lower(p)) || component(p)).cloned().collect();
        let reads = crate::each::par_map(&code, |path| {
            let ext = suffix_lower(path);
            let Some(lines) = read(path) else { return vec![] };
            let text = lines.join("\n");
            if component(path) {
                // Its text shows who reads the name, not how.
                return split(&text).into_iter().filter_map(|w| wanted.get(w).map(|n| (*n, "not_established"))).collect();
            }
            let blank = blank(&text);
            let text = crate::declared::folded(&text);
            let here: Vec<&str> = wanted.iter().copied().filter(|n| memchr::memmem::find(text.as_bytes(), n.as_bytes()).is_some()).collect();
            let dotted: Vec<&str> = short.iter().copied().filter(|n| text.contains(&format!(".{n}")) && (blank || n.bytes().any(|b| b != b'_'))).collect();
            if here.is_empty() && dotted.is_empty() {
                return vec![];
            }
            let p = Places::new(&text, &ext, path, &tree);
            // for w in a.words: a short name, written with its module's
            let mut out: Vec<(&str, &'static str)> = dotted.into_iter().filter(|n| qualified(&p, n)).map(|n| (n, "not_established")).collect();
            out.extend(here.into_iter().filter(|n| !gives(&p, n)).map(|n| (n, read_as(&p, n, None))).map(|(n, s)| (n, if !matches!(s, "" | "compared") && n.chars().count() < 8 { "not_established" } else { s })).filter(|(_, s)| !s.is_empty()));
            out
        });
        let mut known: HashMap<&str, &'static str> = HashMap::new();
        for (n, s) in reads.into_iter().flatten() {
            let rank = |s: &str| ["", "compared", "not_established", "use", "option"].iter().position(|x| *x == s);
            if rank(s) > rank(known.get(n).copied().unwrap_or("")) {
                known.insert(n, s);
            }
        }
        for w in &waits {
            let said: Vec<&str> = w.names.iter().map(|n| known.get(n.0.as_str()).copied().unwrap_or("")).map(|s| if w.weak && !s.is_empty() { "not_established" } else { s }).collect();
            if let Some(now) = settle(w.reason, &said, w.placed) {
                said_of.insert(w.row.clone(), now);
            }
        }
    }
    // groups = ["..."], algorithm = "...": no reader found, the file does not settle it
    for said in said_of.values_mut() {
        match said.1 {
            "choices" => *said = ("not_established", "table"),
            "assigned" => *said = ("not_established", "field"),
            _ => {}
        }
    }
    // A function named after an operation of the family, in a file with no other line of it that is a use.
    for (_, items) in &by_file {
        let rows: Vec<&(String, usize)> = items.iter().filter(|(c, _)| c == "source_code").collect();
        let field = |r: &(String, usize), k: &str| evidence[&r.0][r.1].get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let used: BTreeSet<String> = rows.iter().filter(|r| said_of[**r].0 != "mention").map(|r| field(r, "algorithm")).collect();
        for r in rows {
            if said_of[r].1 == "declaration" && field(r, "evidence_kind") != "import" && !used.contains(&field(r, "algorithm")) {
                let excerpt = field(r, "excerpt");
                let words: Vec<String> = split(&excerpt).into_iter().flat_map(words_of).collect();
                if (any_in(&words, KEYED) || any_in(&words, &["generate", "keygen", "gen"])) && (excerpt.contains('{') || excerpt.trim_end().ends_with(':')) {
                    said_of.insert(r.clone(), ("not_established", "defines_an_operation"));
                }
            }
        }
    }
    let mut totals = [0u64; 3];
    let mut reasons: BTreeMap<&str, BTreeMap<&str, u64>> = BTreeMap::new();
    for (row, said) in &said_of {
        totals[rank(*said).0 as usize] += 1;
        if said.0 != "use" {
            *reasons.entry(said.0).or_default().entry(said.1).or_default() += 1;
        }
        if let Some(item) = evidence.get_mut(&row.0).and_then(|v| v.get_mut(row.1)).and_then(Value::as_object_mut) {
            item.insert("use".into(), json!(said.0));
            item.insert("use_reason".into(), json!(said.1));
        }
    }
    json!({"meaning": USE_MEANING, "occurrences": {"use": totals[0], "mention": totals[2], "not_established": totals[1]}, "reasons": reasons})
}

#[cfg(test)]
mod tests {
    use super::{Value, json};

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
