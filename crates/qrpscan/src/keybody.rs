//! Row 885: what stands after a private-key header (qrp-mcp's `certificates.key_body_follows`).
//! A header alone, or with `...` or a word after it, names a key and holds none.

use std::sync::OnceLock;

use regex::Regex;

use crate::certificates::literals;
use crate::text::py_strip;

/// A body and no block to parse.
pub const KEY_BLOCK_NOT_WHOLE: &str = "block_not_whole";

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).unwrap())
}

fn literal() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#""((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'"#)
}

/// `_CODE_THAT_JOINS.fullmatch(_LITERAL.sub("", text).strip())`
fn joins(text: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\A(?:[^=:#]*(?:[+.]=[^=:#]*)?)\z").is_match(py_strip(&literal().replace_all(text, "")))
}

/// `is_key_body`: base64 this long, starting so, is a private key's body or a piece of one.
pub fn is_key_body(body: &str) -> bool {
    let short = matches!(body.as_bytes(), [b'M', b'A'..=b'P', ..]);
    body.len() >= 40
        || ["MIG", "MIH", "MII", "b3Blbn"].iter().any(|s| body.starts_with(s))
        || (body.ends_with('=') && body.len() % 4 == 0)
        || (body.len() >= 16 && short && body.bytes().any(|c| c.is_ascii_lowercase()))
}

/// `_leading_base64`: the base64 these lines start with, and whether nothing else came.
pub fn leading_base64(text: &str) -> (String, bool) {
    static BREAK: OnceLock<Regex> = OnceLock::new();
    static FIELD: OnceLock<Regex> = OnceLock::new();
    static LINE: OnceLock<Regex> = OnceLock::new();
    let mut body = String::new();
    for line in re(&BREAK, r"\\+[nrt]").replace_all(text, "\n").split('\n') {
        let line = line.trim_matches([' ', '\t', '\r', '\\']);
        if line.is_empty() || (body.is_empty() && re(&FIELD, r"\A[A-Za-z][A-Za-z0-9-]*:[ \t]").is_match(line)) {
            continue;
        }
        let Some(m) = re(&LINE, r"\A[A-Za-z0-9+/]+={0,2}").find(line) else { return (body, false) };
        body += m.as_str();
        if m.end() != line.len() {
            return (body, false);
        }
    }
    (body, true)
}

/// `_KEY_START_AND_DOTS`
pub fn start_and_dots(line: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"MI[GHI][A-Za-z0-9+/]{0,12}\.\.\.").is_match(line)
}

/// `key_body_follows`: whether the header that ends at byte `at` of lines[index] has a body.
pub fn key_body_follows(lines: &[String], index: usize, at: usize) -> bool {
    static WHOLE: OnceLock<Regex> = OnceLock::new();
    let rest = &lines[index][at..];
    let cut = rest.find(['"', '\'', '`']);
    let mut text = rest.to_string();
    if let Some(cut) = cut {
        if !joins(&rest[cut + 1..]) {
            return is_key_body(&leading_base64(&rest[..cut]).0);
        }
        text = rest[..cut].to_string() + &literals(&rest[cut + 1..]).concat();
    }
    let (mut body, mut more) = leading_base64(&text);
    for line in lines.iter().skip(index + 1).take(199) {
        if !more || is_key_body(&body) {
            break;
        }
        let found = literals(line);
        let mut piece = line.clone();
        if !found.is_empty() {
            if !joins(line) {
                break;
            }
            piece = found.concat();
        } else if cut.is_some() && !py_strip(line).is_empty() && !re(&WHOLE, r"\A[A-Za-z0-9+/]+={0,2}\z").is_match(py_strip(line)) {
            break;
        }
        let (next, rest) = leading_base64(&piece);
        body += &next;
        more = rest;
    }
    is_key_body(&body)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    /// The inputs of tests/test_batch062_0885.py with Python's answers (tests/_cases_0885.py).
    #[test]
    fn r885_a_header_without_a_body_is_not_a_key() {
        let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/fixtures/row885.json")).unwrap();
        assert!(cases.len() > 30);
        let mut wrong = vec![];
        for case in &cases {
            let doc = crate::testtree::document(&case["files"]);
            let got = json!([doc["summary"], doc["evidence"]["embedded_keys"], doc["evidence"]["source_code"], doc["evidence"]["iac"]]);
            let want = json!([case["summary"], case["embedded_keys"], case["source_code"], case["iac"]]);
            if got != want {
                wrong.push(format!("{}\n got {got}\nwant {want}", case["name"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
