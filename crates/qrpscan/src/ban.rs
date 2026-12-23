//! A name that is being forbidden rather than used (`evidence_kind: ban`), as qrp-mcp 0.57.0's
//! `detectors._is_banned_here` decides it, with the state the rule loop keeps for it: a denial
//! block (`forbiddenAlgorithms:` with the names below it), a Python test whose docstring says the
//! thing is refused, and a `with pytest.raises(...)` block that names a key size.
//! The patterns are exported from qrp-mcp (`ban`).

use crate::pyre;
use fancy_regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

struct P {
    denial_words: Regex,
    algorithm_list_line: Regex,
    condition_opener: Regex,
    rejection_test: Regex,
    test_def: Regex,
    docstring_open: Regex,
    nested_def: Regex,
    rejection_with: Regex,
    switch_set_off: Regex,
    switch_echoed_off: Regex,
    disable_cmdlet: Regex,
    ssh_removal_list: Regex,
    kconfig_not_set: Regex,
    remove_define: Regex,
    negated_call: Regex,
    switch_name: Regex,
    switch_name_camel: Regex,
    entry_stops: Vec<char>,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let t = &crate::certificates::pki_tables()["ban"];
        let i = &crate::certificates::pki_tables()["identifiers"];
        let c = |v: &serde_json::Value| pyre::compile(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).unwrap();
        // re.match: anchored at the start.
        let m = |v: &serde_json::Value| pyre::compile(&format!("^(?:{})", v["pattern"].as_str().unwrap()), v["flags"].as_str().unwrap()).unwrap();
        P {
            denial_words: c(&t["denial_words"]),
            algorithm_list_line: c(&t["algorithm_list_line"]),
            condition_opener: m(&t["condition_opener"]),
            rejection_test: c(&t["rejection_test"]),
            test_def: m(&t["test_def"]),
            docstring_open: m(&t["docstring_open"]),
            nested_def: m(&t["nested_def"]),
            rejection_with: m(&t["rejection_with"]),
            switch_set_off: m(&t["switch_set_off"]),
            switch_echoed_off: m(&t["switch_echoed_off"]),
            disable_cmdlet: m(&t["disable_cmdlet"]),
            ssh_removal_list: m(&t["ssh_removal_list"]),
            kconfig_not_set: m(&t["kconfig_not_set"]),
            remove_define: m(&t["remove_define"]),
            negated_call: pyre::compile(&format!("^(?:{})", t["negated_call"].as_str().unwrap()), "").unwrap(),
            switch_name: c(&i["switch_name"]),
            switch_name_camel: c(&i["switch_name_camel"]),
            entry_stops: t["entry_stops"].as_str().unwrap().chars().collect(),
        }
    })
}

fn is(re: &Regex, s: &str) -> bool {
    re.is_match(s).unwrap_or(false)
}

/// `len(line) - len(line.lstrip())`, in characters.
pub fn indent(line: &str) -> usize {
    line.chars().count() - crate::text::py_lstrip(line).chars().count()
}

fn blank(line: &str) -> bool {
    crate::text::py_strip(line).is_empty()
}

pub fn rejection_test(code: &str) -> bool {
    is(&p().rejection_test, code)
}

/// `_rejection_tests`: indexes of the `def test...` lines whose docstring's first line has a
/// denial word.
pub fn rejection_tests(lines: &[String]) -> HashSet<usize> {
    let p = p();
    let mut out = HashSet::new();
    for i in 0..lines.len().saturating_sub(1) {
        let line = &lines[i];
        if !line.contains("def") || !is(&p.test_def, line) {
            continue;
        }
        let next = &lines[i + 1];
        if let Ok(Some(opened)) = p.docstring_open.captures(next) {
            let quote = opened.get(1).unwrap().as_str();
            let first = &next[opened.get(0).unwrap().end()..];
            let first = first.split(quote).next().unwrap_or("");
            if is(&p.denial_words, first) {
                out.insert(i);
            }
        }
    }
    out
}

/// `_helpers_in_rejection_tests`: {index: the test's indent} for the body lines of a def nested
/// in a rejection test.
pub fn helpers_in_rejection_tests(lines: &[String], tests: &HashSet<usize>) -> HashMap<usize, usize> {
    let mut out = HashMap::new();
    let mut sorted: Vec<&usize> = tests.iter().collect();
    sorted.sort();
    for &i in sorted {
        let test_indent = indent(&lines[i]);
        let mut helper: Option<usize> = None;
        for (j, text) in lines.iter().enumerate().skip(i + 1) {
            if blank(text) {
                continue;
            }
            let ind = indent(text);
            if ind <= test_indent {
                break;
            }
            if helper.is_some_and(|h| ind <= h) {
                helper = None;
            }
            if helper.is_none() {
                if is(&p().nested_def, text) {
                    helper = Some(ind);
                }
                continue;
            }
            out.insert(j, test_indent);
        }
    }
    out
}

/// `_rejection_blocks`: the `with pytest.raises(...):` lines whose block names a key size.
pub fn rejection_blocks(lines: &[String]) -> HashSet<usize> {
    let mut out = HashSet::new();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("aises") || !is(&p().rejection_with, line) {
            continue;
        }
        let ind = indent(line);
        for text in &lines[i + 1..] {
            if !blank(text) && indent(text) <= ind {
                break;
            }
            if ["RSA", "DSA", "DH"].iter().any(|f| crate::sizes::key_size_on_line(text, f).is_some()) {
                out.insert(i);
                break;
            }
        }
    }
    out
}

/// `_opens_a_denial_block`: `forbiddenAlgorithms:` on its own line, the names indented below.
pub fn opens_a_denial_block(line: &str) -> bool {
    let stripped = line.trim_end_matches(crate::text::is_py_space);
    [":", "= [", "=[", "{", "(", "["].iter().any(|e| stripped.ends_with(e)) && has_denial_word(stripped) && !is(&p().condition_opener, stripped)
}

/// `_has_denial_word`: a denial word that governs the line. Row 962 (qrp-mcp 0.59.1): one inside
/// the text of a log or error message (`wpa_printf(MSG_DEBUG, "Unsupported ML-KEM variant")`) or
/// of a sentence in a string describes a case and bans nothing. A rejection test's expected
/// message (`match='Unsupported ...'`) still governs.
pub fn has_denial_word(text: &str) -> bool {
    let found: Vec<usize> = p().denial_words.find_iter(text).filter_map(Result::ok).map(|m| m.start()).collect();
    if found.is_empty() {
        return false;
    }
    if !text.contains('"') && !text.contains('\'') && !text.contains('`') {
        return true;
    }
    use crate::detect::{in_spans, logged_spans, message_spans, prose_spans};
    let expected = message_spans(text);
    let said: Vec<(usize, usize)> = prose_spans(text)
        .into_iter()
        .chain(logged_spans(text))
        .filter(|span| !in_spans(span.0, &expected))
        .collect();
    found.iter().any(|&position| !in_spans(position, &said))
}

/// `_switched_off`: a switch set off names the algorithm it would turn on.
fn switched_off(code: &str, position: usize) -> bool {
    let p = p();
    if let Ok(Some(u)) = p.kconfig_not_set.captures(code) {
        if position < u.get(1).unwrap().end() {
            return true;
        }
    }
    if set_off_here(code, position) {
        return true;
    }
    let m = match p.switch_set_off.captures(code) {
        Ok(Some(m)) => m,
        _ => match p.switch_echoed_off.captures(code) {
            Ok(Some(m)) => m,
            _ => return false,
        },
    };
    let g1 = m.get(1).unwrap();
    if position >= g1.end() || !(is(&p.switch_name, g1.as_str()) || is(&p.switch_name_camel, g1.as_str())) {
        return false;
    }
    m.get(2).unwrap().as_str().to_lowercase() != "n" || g1.as_str().starts_with("CONFIG_")
}

/// The patterns batch 0.59.0 (qrp-mcp 2287f01, K1) added to the ban rules, as Python has them.
struct K1 {
    c_switch_off: Regex,
    c_switch_shape: Regex,
    cmake_off: Regex,
    map_false: Regex,
    any_no_define: Regex,
    any_no_flag: Regex,
    module_list_exclusion: Regex,
    off_literal: Regex,
    no_after_colon: Regex,
    shell_default: Regex,
    kconfig_help: Regex,
}

fn k1() -> &'static K1 {
    static S: OnceLock<K1> = OnceLock::new();
    S.get_or_init(|| {
        let c = |p: &str, f: &str| pyre::compile(p, f).unwrap();
        K1 {
            c_switch_off: c(r"^\s*#\s*(?:undef\s+([A-Za-z_]\w*)|define\s+([A-Za-z_]\w*)\s+\(*\s*0+[uUlL]*\s*\)*)\s*$", ""),
            c_switch_shape: c(r"^CONFIG_|(?:^|_)(?:C|ENABLED?|HAVE|WANT|USE|CONF|WITH|SUPPORT|ALG)(?:_|$)", ""),
            cmake_off: c(
                concat!(
                    r#"-D([A-Za-z_]\w*)(?::\w+)?=["']?(?:OFF|0|NO|FALSE)\b|"#,
                    r"\bset\s*\(\s*([A-Za-z_]\w*)\s+(?:OFF|FALSE|NO|0)\b|",
                    r#"\boption\s*\(\s*([A-Za-z_]\w*)\s+"[^"]*"\s*(?:(?:OFF|FALSE|NO|0)\s*)?\)|"#,
                    r#"\bcmake_dependent_option\s*\(\s*([A-Za-z_]\w*)\s+"[^"]*"\s+(?:OFF|FALSE|NO|0)\b"#
                ),
                "i",
            ),
            map_false: c(r#"(?:"([^"\n]*)"|'([^'\n]*)'|([A-Za-z_][\w.()\[\]-]*))\s*:\s*(?:false|False|FALSE)\b(?!\s*[|&.(\w])"#, ""),
            any_no_define: c(r"^\s*#\s*define\s+((?:[A-Za-z_]\w*_)?NO_\w+)(?:\s+(\S[^\n]*?))?\s*$", ""),
            any_no_flag: c(r#"-D((?:[A-Za-z_]\w*_)?NO_\w+)(?:=([^\s"',;)]*))?"#, ""),
            module_list_exclusion: c(r"--(?:disable|without)-modules=[\w,.+-]*", "i"),
            off_literal: c(r"^\(*\s*(?:0+[uUlL]*|OFF|FALSE|NO|N)\s*\)*$", "i"),
            no_after_colon: c(r"^NO-[\w-]", ""),
            shell_default: c(r"\$\{\w*:$", ""),
            kconfig_help: c(r"^\s*(?:help|---help---)\s*$", ""),
        }
    })
}

fn span(m: &fancy_regex::Captures<'_, str>, g: usize) -> Option<(usize, usize)> {
    m.get(g).map(|x| (x.start(), x.end()))
}

/// `_set_off_here` (batch 0.59.0 K1, rows 910, 874, 902, 703): a switch the line itself sets
/// off -- C `#undef X` / a switch-shaped `#define X 0`, CMake `-DX=OFF` / `set(X OFF)` /
/// `option(X "…" OFF)` / `cmake_dependent_option(X "…" OFF …)`, a map entry whose value is false.
fn set_off_here(code: &str, position: usize) -> bool {
    let k = k1();
    if code.contains('#') {
        if let Ok(Some(c)) = k.c_switch_off.captures(code) {
            if let Some((s, e)) = span(&c, 1) {
                return s <= position && position < e;
            }
            let (s, e) = span(&c, 2).unwrap();
            return s <= position && position < e && is(&k.c_switch_shape, c.get(2).unwrap().as_str());
        }
    }
    let low = code.to_lowercase();
    if code.contains('=') || low.contains("set") || low.contains("option") {
        for m in k.cmake_off.captures_iter(code).flatten() {
            let g = (1..5).find(|&i| m.get(i).is_some()).unwrap();
            let (s, e) = span(&m, g).unwrap();
            // A `-D` flag is one token; `set(` / `option(` is the statement, its doc string too.
            if s <= position && position < (if g == 1 { e } else { code.len() }) {
                return true;
            }
        }
    }
    if code.contains("alse") || code.contains("ALSE") {
        for m in k.map_false.captures_iter(code).flatten() {
            let g = (1..4).find(|&i| m.get(i).is_some()).unwrap();
            let (s, e) = span(&m, g).unwrap();
            // A quoted key with its quotes: a rule may match from the quote (`"HPKE-2"`).
            let quote = if g < 3 { 1 } else { 0 };
            if s.saturating_sub(quote) <= position && position < e + quote {
                return true;
            }
        }
    }
    false
}

/// `kconfig_help_lines`: 1-based numbers of the help-text lines of a Kconfig file (batch 0.59.0
/// K1; Linux Documentation/kbuild/kconfig-language.rst, "help text").
pub fn kconfig_help_lines(lines: &[String]) -> HashSet<usize> {
    let mut out = HashSet::new();
    let mut i = 0;
    while i < lines.len() {
        if !is(&k1().kconfig_help, &lines[i]) {
            i += 1;
            continue;
        }
        i += 1;
        let mut first: Option<usize> = None;
        while i < lines.len() {
            let text = expandtabs8(&lines[i]);
            if !crate::text::py_strip(&text).is_empty() {
                let ind = indent(&text);
                if first.is_none() {
                    first = Some(ind);
                }
                if ind < first.unwrap() || ind == 0 {
                    break;
                }
            }
            out.insert(i + 1);
            i += 1;
        }
    }
    out
}

/// `str.expandtabs(8)`
fn expandtabs8(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut col = 0;
    for c in s.chars() {
        match c {
            '\t' => {
                let n = 8 - col % 8;
                out.extend(std::iter::repeat_n(' ', n));
                col += n;
            }
            '\n' | '\r' => {
                out.push(c);
                col = 0;
            }
            _ => {
                out.push(c);
                col += 1;
            }
        }
    }
    out
}

/// `_kconfig_help_text`: a row on a Kconfig help line is documentation (`comment`), not a use.
pub fn kconfig_help_text(findings: &mut [crate::detect::Finding], lines: &[String], rel_path: &str) {
    if !rel_path.rsplit('/').next().unwrap_or("").starts_with("Kconfig") || findings.is_empty() {
        return;
    }
    let help = kconfig_help_lines(lines);
    for f in findings.iter_mut() {
        if help.contains(&f.line) && f.evidence_kind != "ban" {
            f.evidence_kind = "comment".into();
        }
    }
}

/// `_is_a_list_line`
fn is_a_list_line(line: &str) -> bool {
    is(&p().algorithm_list_line, line) || crate::assets::group_setting(line).is_some()
}

/// `_line_fact`: a question about a whole line, answered once per line and slot.
fn line_fact(slot: usize, text: &str, ask: impl Fn(&str) -> bool) -> bool {
    thread_local! {
        static LAST: std::cell::RefCell<[Option<(String, bool)>; 2]> = const { std::cell::RefCell::new([None, None]) };
    }
    LAST.with(|cell| {
        let mut memo = cell.borrow_mut();
        if let Some((t, v)) = &memo[slot] {
            if t == text {
                return *v;
            }
        }
        let v = ask(text);
        memo[slot] = Some((text.to_string(), v));
        v
    })
}

/// `_excluded_from_build` (row 788): a build option that leaves an algorithm out of the build
/// (Configure `no-<feature>`, `-DOPENSSL_NO_<feature>`, `#define OPENSSL_NO_<feature>`,
/// `--disable-<feature>` / `--without-<feature>`). The option is one token; the name inside it is
/// what it removes.
fn excluded_from_build(code: &str, position: usize) -> bool {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (build_exclusion, no_define) = R.get_or_init(|| {
        (
            pyre::compile(r"^(?:(?:no-|--(?:disable|without)-|-DOPENSSL_NO_)[\w-])", "i").unwrap(),
            pyre::compile(r"^(?:\s*#\s*define\s+(OPENSSL_NO_\w+))", "").unwrap(),
        )
    });
    if let Ok(Some(d)) = no_define.captures(code) {
        let g = d.get(1).unwrap();
        if g.start() <= position && position < g.end() {
            return true;
        }
    }
    // Rows 835, 852 (batch 0.59.0 K1): any library's `*_NO_<ALG>` macro defined to anything but
    // 0/OFF, as a `#define` or a `-D` flag, and a module of Botan's `--disable-modules=` list.
    let k = k1();
    if let Ok(Some(d)) = k.any_no_define.captures(code) {
        let g = d.get(1).unwrap();
        if g.start() <= position && position < g.end() && !d.get(2).is_some_and(|v| is(&k.off_literal, v.as_str())) {
            return true;
        }
    }
    if code.contains("NO_") {
        for flag in k.any_no_flag.captures_iter(code).flatten() {
            let g = flag.get(1).unwrap();
            if g.start() <= position && position < g.end() {
                return !flag.get(2).is_some_and(|v| is(&k.off_literal, v.as_str()));
            }
        }
    }
    if code.contains("modules=") {
        for listed in k.module_list_exclusion.find_iter(code).flatten() {
            if listed.start() <= position && position < listed.end() {
                return true;
            }
        }
    }
    let mut start = position.min(code.len());
    while !code.is_char_boundary(start) {
        start -= 1;
    }
    while let Some(c) = code[..start].chars().next_back() {
        if " \t\"'=,;([{".contains(c) {
            break;
        }
        start -= c.len_utf8();
    }
    if is(build_exclusion, &code[start..]) {
        return true;
    }
    // Row 658: a crypto-policies subpolicy, `DEFAULT:NO-SHA1`: the `:` opens the module.
    let end = position.min(code.len()).max(start);
    let mut end = end;
    while !code.is_char_boundary(end) {
        end -= 1;
    }
    match code[start..end].rfind(':') {
        Some(i) => is(&k.no_after_colon, &code[start + i + 1..]),
        None => false,
    }
}

/// `_is_banned_here`: whether the algorithm at this position is being forbidden.
pub fn is_banned_here(line: &str, position: usize, in_denial_block: bool, code: Option<&str>) -> bool {
    let p = p();
    let searchable = code.unwrap_or(line);
    if in_denial_block || line_fact(0, searchable, has_denial_word) {
        return true;
    }
    if switched_off(searchable, position) {
        return true;
    }
    if is(&p.disable_cmdlet, searchable) {
        return true;
    }
    if let Ok(Some(r)) = p.remove_define.captures(searchable) {
        if position < r.get(1).unwrap().end() {
            return true;
        }
    }
    if excluded_from_build(searchable, position) {
        return true;
    }
    if let Ok(Some(r)) = p.ssh_removal_list.find(searchable) {
        if position + 1 >= r.end() {
            return true;
        }
    }
    // The entry this position is in: struck out when it opens with - or !.
    let mut start = position.min(line.len());
    while !line.is_char_boundary(start) {
        start -= 1;
    }
    while let Some(c) = line[..start].chars().next_back() {
        if p.entry_stops.contains(&c) {
            break;
        }
        start -= c.len_utf8();
    }
    if is(&p.negated_call, &line[start..]) {
        return false;
    }
    // Row 857: an OpenSSL cipher string in code: a `!` that opens a string or follows a `:`
    // strikes the entry out, and a `-` after a `:` removes it. A shell default, `${T:-ed25519}`,
    // is the value, not a removal.
    if start > 0 {
        let here = line[start..].chars().next();
        let before = line[..start].chars().next_back();
        if (here == Some('!') && matches!(before, Some(':' | '"' | '\''))) || (here == Some('-') && before == Some(':') && !is(&k1().shell_default, &line[..start])) {
            return true;
        }
    }
    if !line_fact(1, line, is_a_list_line) {
        return false;
    }
    matches!(line[start..].chars().next(), Some('-' | '!'))
}

/// The rule loop's denial state, line by line.
pub struct Denial {
    indent: Option<usize>,
    calls: bool,
    rejection_tests: HashSet<usize>,
    helpers: HashMap<usize, usize>,
}

impl Denial {
    pub fn new(lines: &[String], docstring_ext: bool) -> Denial {
        let (docstring_tests, blocks) = if docstring_ext { (rejection_tests(lines), rejection_blocks(lines)) } else { (HashSet::new(), HashSet::new()) };
        let helpers = if docstring_tests.is_empty() { HashMap::new() } else { helpers_in_rejection_tests(lines, &docstring_tests) };
        let mut tests = docstring_tests;
        tests.extend(blocks);
        Denial { indent: None, calls: false, rejection_tests: tests, helpers }
    }

    /// Whether the line at `index` is governed by a denial block (and the state moved on).
    pub fn step(&mut self, index: usize, line: &str, code: &str, kind: &str) -> bool {
        let ind = indent(line);
        if self.indent.is_some_and(|d| !blank(line) && ind <= d) {
            self.indent = None;
        }
        let mut in_denial = self.indent.is_some() && (kind != "call" || self.calls);
        if opens_a_denial_block(code) {
            self.indent = Some(ind);
            self.calls = rejection_test(code);
        }
        if self.rejection_tests.contains(&index) {
            in_denial = true;
            self.indent = Some(ind);
            self.calls = true;
        }
        // helpers.get(index, -1) == denial_block_indent: a line not in a helper never matches.
        if in_denial && self.helpers.get(&index).is_some_and(|h| Some(*h) == self.indent) {
            in_denial = false;
        }
        in_denial
    }
}

/// `_ban_rule` (row 473): the rule that closed a `ban` row, in _is_banned_here's order.
pub fn ban_rule(line: &str, in_denial: bool) -> &'static str {
    static BANG: OnceLock<Regex> = OnceLock::new();
    let p = p();
    if in_denial || has_denial_word(line) {
        return "ban list";
    }
    let k = k1();
    if is(&p.switch_set_off, line) || is(&p.switch_echoed_off, line) || is(&k.c_switch_off, line) || is(&k.cmake_off, line) || is(&k.map_false, line) {
        return "switch off";
    }
    if is(&p.disable_cmdlet, line) || is(&p.ssh_removal_list, line) {
        return "removal list";
    }
    let bang = BANG.get_or_init(|| Regex::new(r#"(?:^|[\s,;:=(\[{"'])!\s*[A-Za-z0-9]"#).unwrap());
    if is(bang, line) { "ban list" } else { "removal list" }
}

#[cfg(test)]
mod tests_k1 {
    use super::*;

    fn banned(line: &str, word: &str) -> bool {
        is_banned_here(line, line.find(word).unwrap(), false, None)
    }

    #[test]
    fn a_switch_the_line_sets_off_is_a_ban() {
        assert!(banned("#undef MBEDTLS_LMS_C", "LMS"));
        assert!(banned("#define WOLF_CONF_KYBER 0", "KYBER"));
        assert!(!banned("#define CKK_RSA 0", "RSA"));
        assert!(banned("cmake -DOQS_ENABLE_SIG_CROSS=OFF ..", "CROSS"));
        assert!(banned(r#"option(L8W8JWT_ENABLE_EDDSA "Build with EdDSA" OFF)"#, "EdDSA"));
        assert!(banned(r#"{"TLS_RSA_WITH_ARIA_128_GCM_SHA256": False}"#, "RSA"));
        assert!(!banned(r#"{"TLS_RSA_WITH_ARIA_128_GCM_SHA256": True}"#, "RSA"));
        assert_eq!(ban_rule("#undef MBEDTLS_LMS_C", false), "switch off");
    }

    #[test]
    fn no_switches_and_module_lists() {
        assert!(banned("#define XMLSEC_NO_MLDSA 1", "MLDSA"));
        assert!(!banned("#define XMLSEC_NO_MLDSA 0", "MLDSA"));
        assert!(banned("add_definitions(-DXMLSEC_NO_MLDSA=1)", "MLDSA"));
        assert!(banned("./configure.py --disable-modules=pkcs11,tls,x509,xmss", "xmss"));
        assert!(banned("DEFAULT:NO-SHA1", "SHA1"));
    }

    #[test]
    fn a_cipher_string_strikes_out_and_a_shell_default_does_not() {
        assert!(banned(r#"SSL_CTX_set_cipher_list(c, "DEFAULT:!ECDH");"#, "ECDH"));
        assert!(!banned(r#"if (!SSL_CTX_set_cipher_list(c, "HIGH"))"#, "SSL_CTX"));
        assert!(!banned("T=${T:-ed25519}", "ed25519"));
    }

    #[test]
    fn kconfig_help_text() {
        let lines: Vec<String> = ["config X", "\tbool \"x\"", "\thelp", "\t  Falcon needs a larger stack", "", "config Y"].iter().map(|s| s.to_string()).collect();
        let help = kconfig_help_lines(&lines);
        assert!(help.contains(&4) && !help.contains(&6));
    }
}
