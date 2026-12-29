//! qrp-mcp's nesting.py (S5): how deeply a JSON or a property list may nest and still be decoded.
//! Both engines decode what nests up to LIMIT, which is what serde_json takes.

use serde_json::Value;

pub const LIMIT: usize = 127;

/// Whether the brackets of a JSON text, those in its strings aside, nest past LIMIT.
pub fn too_deep(text: &str) -> bool {
    let (mut depth, mut deepest) = (0i64, 0i64);
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'[' | b'{' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b']' | b'}' => depth -= 1,
            // To the string's end; one that nothing closes runs to the end of the text.
            b'"' => {
                while let Some(b) = bytes.next() {
                    match b {
                        b'\\' => {
                            bytes.next();
                        }
                        b'"' => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    deepest > LIMIT as i64
}

/// Whether a file whatever its name is a JSON text that nests past LIMIT: it begins as one of more
/// than one level does, not as `[section]`, `[[bin]]` or `{{ .Values.a }}`.
pub fn json_too_deep(text: &str) -> bool {
    const BLANK: [char; 4] = [' ', '\t', '\r', '\n'];
    let text = text.trim_start_matches(|c| c == '\u{feff}' || BLANK.contains(&c));
    let begins = if let Some(rest) = text.strip_prefix('[') {
        rest.trim_start_matches(|c| c == '[' || BLANK.contains(&c)).starts_with(|c: char| matches!(c, ']' | '{' | '"' | '-') || c.is_ascii_digit())
    } else if let Some(rest) = text.strip_prefix('{') {
        rest.trim_start_matches(BLANK).starts_with(['"', '}'])
    } else {
        false
    };
    begins && too_deep(text)
}

/// `json.loads` for the text of a scanned file.
pub fn loads(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_limit_is_the_json_readers() {
        for (n, deep) in [(127, false), (128, true)] {
            let text = format!("{}{}", "[".repeat(n), "]".repeat(n));
            assert_eq!((super::too_deep(&text), super::loads(&text).is_none()), (deep, deep), "{n}");
        }
        assert!(!super::too_deep(&format!("[\"{}\\\"{}\"]", "[".repeat(200), "{".repeat(200))));
        let deep = "[".repeat(200);
        for (begins, json) in [("[[", true), ("\u{feff} {\"a\": ", true), ("[section]\na = ", false), ("[[bin]]\na = ", false), ("{{ .Values.a }} ", false)] {
            assert_eq!(super::json_too_deep(&format!("{begins}{deep}1")), json, "{begins}");
        }
    }
}
