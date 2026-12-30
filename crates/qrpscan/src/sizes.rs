//! `detectors.key_size_on_line`: the RSA, DSA or DH key size a line names (only sizes a modulus
//! can have, registry._SIZES), and the rule loop's curve tables (DNSSEC_CURVES, PAIRING_CURVES).

use crate::certificates::pki_tables;
use crate::pyre::Regex;
use serde_json::Value;
use std::sync::OnceLock;

fn t() -> &'static Value {
    &pki_tables()["sizes"]
}

struct P {
    key_size: Regex,
    generic: Regex,
    modp: Regex,
    dh_named: Regex,
    cryptgenkey_hex: Regex,
    dkim: Regex,
    joins: regex::Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let c = |k: &str| crate::pyre::compile(t()[k]["pattern"].as_str().unwrap(), t()[k]["flags"].as_str().unwrap()).unwrap();
        P {
            key_size: c("key_size"),
            generic: c("key_size_generic"),
            modp: c("modp_group"),
            dh_named: c("dh_named_group"),
            cryptgenkey_hex: c("cryptgenkey_hex"),
            dkim: c("dkim_key"),
            joins: regex::Regex::new(r#"["']\s+["']"#).unwrap(),
        }
    })
}

/// `n in registry._SIZES`.
pub fn is_size(n: i64) -> bool {
    allowed(n)
}

fn allowed(n: i64) -> bool {
    t()["sizes"].as_array().unwrap().iter().any(|v| v.as_i64() == Some(n))
}

/// `fold_sizes` (S4, 0.63.0): the line with a size written `1 << 10`, `0x400` or `2 * 1024` as its
/// decimal value, where a key can have it; `every`: whatever the value is.
pub fn fold_sizes(line: &str, every: bool) -> std::borrow::Cow<'_, str> {
    if !line.contains("<<") && !line.contains('*') && !line.contains("0x") && !line.contains("0X") {
        return line.into();
    }
    static W: OnceLock<Regex> = OnceLock::new();
    let written = W.get_or_init(|| {
        crate::pyre::compile(r"(0[xX][0-9A-Fa-f]{1,4}|[0-9]{1,5})(?:([ \t]*<<[ \t]*[0-9]{1,2})(?![0-9])|((?:[ \t]*\*[ \t]*[0-9]{1,5})+))?", "").unwrap()
    });
    const BLANK: [char; 2] = [' ', '\t'];
    let (mut out, mut last) = (String::new(), 0);
    let mut from = 0;
    while let Some(at) = next_written(line, from) {
        let Ok(Some(m)) = written.captures_from_pos(line, at) else { break };
        let whole = m.get(0).unwrap();
        from = whole.end();
        let (first, shifted, times) = (&m[1], m.get(2), m.get(3));
        let hexadecimal = first.starts_with("0x") || first.starts_with("0X");
        if !(hexadecimal || shifted.is_some() || times.is_some()) {
            continue;
        }
        let mut value = if hexadecimal { u128::from_str_radix(&first[2..], 16).ok() } else { first.parse::<u128>().ok() };
        if let Some(s) = shifted {
            let by: u32 = s.as_str().trim_matches([' ', '\t', '<']).parse().unwrap_or(0);
            value = value.map(|v| v << by); // at most 17 bits by 99
        }
        for factor in times.map_or("", |t| t.as_str()).split('*').skip(1) {
            value = value.and_then(|v| v.checked_mul(factor.trim_matches(BLANK).parse().ok()?));
        }
        let Some(value) = value.filter(|v| *v <= 1 << 40) else { continue };
        let (before, after) = (line[..whole.start()].trim_end_matches(BLANK), line[whole.end()..].trim_start_matches(BLANK));
        let (previous, next) = (line[..whole.start()].chars().next_back(), line[whole.end()..].chars().next());
        if !every && !allowed(value as i64)
            || previous.is_some_and(|c| c.is_alphanumeric() || "_.$".contains(c))
            || next.is_some_and(|c| c.is_alphanumeric() || "_.".contains(c))
            || ["*", "/", "%", "+", "-", "<<", ">>", "&", "|", "^"].iter().any(|s| before.ends_with(s))
            || ["*", "/", "%", "+", "-", "<<", ">>"].iter().any(|s| after.starts_with(s)) && !after.starts_with("//") && !after.starts_with("/*")
        {
            continue;
        }
        out.push_str(&line[last..whole.start()]);
        out.push_str(&value.to_string());
        last = whole.end();
    }
    if last == 0 { line.into() } else { (out + &line[last..]).into() }
}

/// Where the next number starts, from `at`, that is hexadecimal or has a `<<` or a `*` after it. The
/// others are not folded: a minified file holds a hundred thousand of them on one line.
fn next_written(line: &str, mut at: usize) -> Option<usize> {
    let b = line.as_bytes();
    loop {
        at += b[at..].iter().position(u8::is_ascii_digit)?;
        if b[at] == b'0' && matches!(b.get(at + 1), Some(b'x' | b'X')) && b.get(at + 2).is_some_and(u8::is_ascii_hexdigit) {
            return Some(at);
        }
        let end = at + b[at..].iter().take(5).take_while(|c| c.is_ascii_digit()).count();
        let after = &b[end..];
        let after = &after[after.iter().take_while(|c| matches!(c, b' ' | b'\t')).count()..];
        if after.starts_with(b"<<") || after.starts_with(b"*") {
            return Some(at);
        }
        at = end;
    }
}

/// `key_size_on_line`
pub fn key_size_on_line(line: &str, family: &str) -> Option<i64> {
    let p = p();
    let lower = line.to_lowercase();
    if family == "DH" && lower.contains("modp") {
        let offered: Vec<i64> = p
            .modp
            .captures_iter(line)
            .filter_map(Result::ok)
            .filter_map(|c| c.get(1).and_then(|m| m.as_str().parse().ok()))
            .filter(|n| allowed(*n))
            .collect();
        if let Some(m) = offered.iter().min() {
            return Some(*m);
        }
    }
    if family == "DH" {
        let named: Vec<i64> = p
            .dh_named
            .captures_iter(line)
            .filter_map(Result::ok)
            .filter_map(|c| (1..c.len()).find_map(|i| c.get(i)).and_then(|m| m.as_str().parse().ok()))
            .collect();
        if let Some(m) = named.iter().min() {
            return Some(*m);
        }
    }
    if family == "RSA" && line.to_uppercase().contains("DKIM1") {
        let joined = p.joins.replace_all(line, "").into_owned();
        if let Ok(Some(c)) = p.dkim.captures(joined.as_str()) {
            let body = c.get(1).unwrap().as_str();
            let padded = format!("{body}{}", "=".repeat((4 - body.len() % 4) % 4));
            if let Some(der) = crate::der::b64decode(&padded) {
                if let Some(info) = crate::pki::load_der_public_key(&der) {
                    if info.algorithm == "RSA" {
                        if let Some(bits) = info.size.filter(|b| *b > 0) {
                            return Some(bits as i64);
                        }
                    }
                }
            }
        }
    }
    if family == "RSA" && line.contains("CryptGenKey") {
        if let Ok(Some(c)) = p.cryptgenkey_hex.captures(line) {
            let n = i64::from_str_radix(c.get(1).unwrap().as_str(), 16).unwrap_or(0);
            if allowed(n) {
                return Some(n);
            }
        }
    }
    // Every alternative of both patterns ends in a `\d{3,5}` group: a line without three
    // digits in a row (char::is_numeric holds every Unicode decimal digit) matches neither.
    let line = &*fold_sizes(line, false);
    if !three_digits(line) {
        return None;
    }
    let re = if family == "RSA" { &p.key_size } else { &p.generic };
    // S2 (0.63.0): two calls on one line are as weak as the smaller key.
    let mut sizes = vec![];
    'matches: for c in re.captures_iter(line).filter_map(Result::ok) {
        if family == "RSA" && digest_in_a_name(&c, line) {
            continue;
        }
        for i in 1..c.len() {
            if let Some(m) = c.get(i) {
                let s = m.as_str();
                if !s.is_empty() && s.chars().all(|ch| ch.is_ascii_digit()) {
                    if let Ok(n) = s.parse::<i64>() {
                        if allowed(n) {
                            sizes.push(n);
                            continue 'matches;
                        }
                    }
                }
            }
        }
    }
    sizes.into_iter().min()
}

fn three_digits(line: &str) -> bool {
    let mut run = 0;
    for ch in line.chars() {
        run = if ch.is_numeric() { run + 1 } else { 0 };
        if run == 3 {
            return true;
        }
    }
    false
}

/// `_digest_in_a_name`
fn digest_in_a_name(c: &fancy_regex::Captures<'_, str>, line: &str) -> bool {
    let number = c.name("named").or_else(|| c.name("named2")).map(|m| m.as_str());
    let Some(number) = number else { return false };
    let digest = t()["digest_lengths"].as_array().unwrap().iter().any(|v| v.as_str() == Some(number));
    if !digest || c.name("sep").map(|m| m.as_str()) == Some(":") {
        return false;
    }
    let start = c.get(0).unwrap().start();
    let before = line[..start].chars().next_back();
    before == Some('_') || before.is_some_and(|b| b.is_alphanumeric()) || line.to_lowercase().contains("sha")
}

/// The curve and size a DNSSEC (or MCUboot) rule's description names.
pub fn dnssec_curve(description: &str) -> Option<(String, i64)> {
    let e = t()["dnssec_curves"].get(description)?;
    Some((e[0].as_str()?.to_string(), e[1].as_i64()?))
}

pub fn pairing_curve(description: &str) -> Option<String> {
    t()["pairing_curves"].get(description).and_then(Value::as_str).map(str::to_string)
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = p();
}
