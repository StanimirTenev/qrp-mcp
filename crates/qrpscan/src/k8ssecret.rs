//! `k8ssecret.py` (M7, 0.63.0): the private keys in a Kubernetes Secret, whose `data` values are base64.
//! Neither the value nor what it decodes to is ever quoted.

use crate::certificates::{Row, material};
use crate::pyre::{Regex, compile};
use crate::text::{decode_text, take_chars};
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

const LONGEST: usize = 1 << 20;
const SHORTEST: usize = 40;
const BLANK: [char; 2] = [' ', '\t'];

struct P {
    kind: Regex,
    entry: Regex,
    block: Regex,
    empty_frame: Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let c = |r: &str| compile(r, "").unwrap();
        P {
            kind: c(r#"\A([ \t]*(?:-[ \t]+)?)["']?kind["']?[ \t]*:[ \t]*["']?Secret["']?[ \t]*(?:#.*)?\Z"#),
            entry: c(r#"\A([ \t]*(?:-[ \t]+)?)["']?([\w./-]+)["']?[ \t]*:(?:[ \t]+(.*))?\Z"#),
            block: c(r"\A[|>][-+0-9]{0,2}\Z"),
            // A placeholder: the frame of a key with nothing in it. No key, here as in a plain file.
            empty_frame: c(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t\n\r\f\v]*-----END "),
        }
    })
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(BLANK).len()
}

fn blank(line: &str) -> bool {
    line.trim_matches(BLANK).is_empty()
}

/// `_item`: a list item's first line, whose mapping begins at this column.
fn item(line: &str, column: usize) -> bool {
    let at = indent(line);
    line[at..].starts_with("- ") && at < column
}

/// `_values`: (line, key, value) of the `data` of each Secret, by indentation.
fn values(lines: &[&str]) -> Vec<(usize, String, String)> {
    let mut out = vec![];
    for (at, line) in lines.iter().enumerate() {
        if !line.contains("Secret") {
            continue;
        }
        let Ok(Some(m)) = p().kind.captures(line) else { continue };
        let column = m[1].len();
        let mut first = at;
        while first > 0 && !item(lines[first], column) {
            let above = lines[first - 1];
            if above.starts_with("---") || !blank(above) && indent(above) < column && !item(above, column) {
                break;
            }
            first -= 1;
        }
        let mut last = at + 1;
        while last < lines.len() && !lines[last].starts_with("---") && (blank(lines[last]) || indent(lines[last]) >= column) {
            last += 1;
        }
        let (mut n, mut inside) = (first, false);
        while n < last {
            let entry = p().entry.captures(lines[n]).ok().flatten();
            let number = n;
            n += 1;
            let Some(entry) = entry else { continue };
            let (deep, key) = (entry[1].len(), entry[2].to_string());
            let value = entry.get(3).map_or("", |v| v.as_str()).trim_matches(BLANK);
            if deep == column {
                inside = key == "data" && (value.is_empty() || value.starts_with('#'));
                continue;
            }
            if !inside || deep < column {
                continue;
            }
            let value = value.strip_prefix("!!binary").unwrap_or(value).trim_matches(BLANK);
            let value = if p().block.is_match(value).unwrap_or(false) {
                let mut parts = String::new();
                while n < last && (blank(lines[n]) || indent(lines[n]) > deep) {
                    parts.push_str(lines[n].trim_matches(BLANK));
                    n += 1;
                }
                parts
            } else {
                value.split(" #").next().unwrap_or("").trim_matches([' ', '\t', '"', '\'']).to_string()
            };
            out.push((number + 1, key, value));
        }
    }
    out
}

fn walk(node: &Value, lines: &[&str], out: &mut Vec<(usize, String, String)>) {
    match node {
        Value::Object(map) => {
            if map.get("kind").and_then(Value::as_str) == Some("Secret") {
                for (key, value) in map.get("data").and_then(Value::as_object).into_iter().flatten() {
                    if let Some(value) = value.as_str().filter(|v| v.chars().count() >= SHORTEST) {
                        let line = lines.iter().position(|l| l.contains(value)).map_or(1, |i| i + 1);
                        out.push((line, key.clone(), value.to_string()));
                    }
                }
            }
            map.values().for_each(|v| walk(v, lines, out));
        }
        Value::Array(items) => items.iter().for_each(|v| walk(v, lines, out)),
        _ => {}
    }
}

/// `scan`: (the keys, what is a key or a store and did not open).
pub fn scan(rel_path: &str, raw: &[u8]) -> (Vec<Row>, Vec<Value>) {
    let low = rel_path.to_lowercase();
    if memchr::memmem::find(raw, b"Secret").is_none() || ![".yaml", ".yml", ".json"].iter().any(|s| low.ends_with(s)) {
        return (vec![], vec![]);
    }
    let text = decode_text(raw);
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let doc = if low.ends_with(".json") { serde_json::from_str::<Value>(&text).ok() } else { None };
    let found = match doc {
        Some(doc) => {
            let mut out = vec![];
            walk(&doc, &lines, &mut out);
            out
        }
        None => values(&lines),
    };
    let (mut keys, mut problems) = (vec![], vec![]);
    for (line, name, value) in found {
        if value.len() < SHORTEST || value.len() > LONGEST {
            continue;
        }
        let Some(inner) = crate::der::b64decode_strict(value.as_bytes()) else { continue };
        let m = material(rel_path, &inner);
        let mut opened: Vec<Map<String, Value>> = m.keys.into_values().collect();
        if !m.pkcs12_key.is_empty() {
            opened.push(m.pkcs12_key);
        }
        for fields in opened {
            if fields.get("key_unread").and_then(Value::as_str) == Some("body_not_a_key") && p().empty_frame.is_match(&String::from_utf8_lossy(&inner)).unwrap_or(false) {
                continue;
            }
            let mut row = Map::new();
            row.insert("path".into(), json!(rel_path));
            row.insert("line".into(), json!(line));
            row.insert("type".into(), json!("private key in a Kubernetes Secret"));
            row.insert("name".into(), json!(take_chars(&name, 60)));
            row.insert(
                "description".into(),
                json!("private key material: a base64 value of a Kubernetes Secret's data (`name`) decodes to a private key; its value is not quoted"),
            );
            row.extend(fields);
            keys.push(row);
        }
        for mut problem in m.problems {
            if problem["reason"] != "not_parsed_as_certificate" {
                problem["line"] = json!(line);
                problems.push(problem);
            }
        }
    }
    (keys, problems)
}
