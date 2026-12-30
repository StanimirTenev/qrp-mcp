//! The scan's closing passes over the finished document, as qrp-mcp 0.57.0 runs them:
//! `suppression.py` (inline `qrp:ignore` markers, read while the file is read and applied
//! here), the CODEOWNERS owners (`detectors._attach_owners`, `scan._unowned`),
//! `confidence.py`, and the `--level` masking of `server._at_level`.

use crate::claim::claim;
use crate::pyre;
use crate::text::{decode_text, py_strip, splitlines};
use crate::pyre::Regex;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

// -- suppression.py ---------------------------------------------------------------------------

pub const SUPPRESSION_MEANING: &str =
    "suppressed by the owner in the code, with a reason: not in `evidence`, not dropped, and still in the inventory";

struct Sp {
    marker: Regex,
    opener: Regex,
    bare_opener: Regex,
    closer: Regex,
    field: Regex,
    temporary: Regex,
}

fn sp() -> &'static Sp {
    static S: OnceLock<Sp> = OnceLock::new();
    S.get_or_init(|| Sp {
        marker: pyre::compile(r"qrp:ignore(?P<next>-next-line)?(?![\w-])(?P<rest>.*?)(?=\*/|-->|$)", "").unwrap(),
        opener: pyre::compile(r"(#|//|/\*|<!--|--|;|%|\bREM\b)", "").unwrap(),
        // S1: a comment after code that held the marker and nothing else.
        bare_opener: pyre::compile(r"(?<=\S)\s*(?:(?P<block>/\*+!?|<!--+)|#+|//+!?|--+|;+|%+|\bREM\b)\s*$", "").unwrap(),
        closer: pyre::compile(r"\A\s*(?:\*+/|--+>)", "").unwrap(),
        field: pyre::compile(r"(?:^|\s)(?P<key>until|owner)=(?P<value>\S+)", "").unwrap(),
        temporary: pyre::compile(r"\b(temporar(?:y|ily)|for now|interim)\b", "i").unwrap(),
    })
}

fn normal(name: &str) -> String {
    name.chars().filter(|c| !(c.is_whitespace() || *c == '_' || *c == '-')).collect::<String>().to_uppercase()
}

/// `read_markers`: the markers in one file, and its lines with each marker blanked to spaces.
pub fn read_markers(rel_path: &str, lines: &[String]) -> (Vec<Map<String, Value>>, Vec<String>) {
    let p = sp();
    let mut markers = vec![];
    let mut out = lines.to_vec();
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        if !line.contains("qrp:ignore") {
            continue;
        }
        let Ok(Some(m)) = p.marker.captures(line) else { continue };
        let whole = m.get(0).unwrap();
        let before = &line[..whole.start()];
        if !(p.opener.is_match(before).unwrap_or(false) || crate::text::py_lstrip(before).starts_with('*')) {
            continue;
        }
        let rest = py_strip(m.name("rest").map(|x| x.as_str()).unwrap_or(""));
        let (family, reason) = match rest.find(' ') {
            Some(k) => (&rest[..k], &rest[k + 1..]),
            None => (rest, ""),
        };
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for f in p.field.captures_iter(reason).filter_map(Result::ok) {
            fields.insert(f["key"].to_string(), f["value"].to_string());
        }
        let reason = p.field.replace_all(reason, " ").split_whitespace().collect::<Vec<_>>().join(" ");
        let next = m.name("next").is_some();
        let mut mk = Map::new();
        mk.insert("path".into(), json!(rel_path));
        mk.insert("line".into(), json!(number));
        mk.insert("form".into(), json!(if next { "qrp:ignore-next-line" } else { "qrp:ignore" }));
        mk.insert("family".into(), json!(family));
        mk.insert("reason".into(), json!(reason));
        mk.insert("target_line".into(), json!(if next { number + 1 } else { number }));
        for k in ["until", "owner"] {
            if let Some(v) = fields.get(k) {
                mk.insert(k.into(), json!(v));
            }
        }
        markers.push(mk);
        let (mut start, mut end) = (whole.start(), whole.end());
        let closer = p.closer.captures(&line[end..]).ok().flatten().map(|c| end + c.get(0).unwrap().end());
        if let Ok(Some(o)) = p.bare_opener.captures(before) {
            // A block comment that goes on past the line keeps its opener.
            if closer.is_some() == o.name("block").is_some() {
                start = o.get(0).unwrap().start();
                end = closer.unwrap_or(end);
            }
        }
        // Spaces of the same length in characters, so columns do not move.
        let blanks = " ".repeat(line[start..end].chars().count());
        out[i] = format!("{}{}{}", &line[..start], blanks, &line[end..]);
    }
    (markers, out)
}

fn names(item: &Map<String, Value>, family_of: &BTreeMap<String, String>) -> Vec<String> {
    let mut names: Vec<String> = vec![];
    for key in ["algorithm", "family", "protocol"] {
        if let Some(v) = item.get(key).filter(|v| truthy(v)) {
            names.push(as_text(v));
        }
    }
    if let Some(Value::Array(fs)) = item.get("families") {
        names.extend(fs.iter().map(as_text));
    }
    if let Some(t) = item.get("type").filter(|v| truthy(v)) {
        let t = as_text(t);
        names.push(t.split_whitespace().next().unwrap_or("").to_string());
    }
    let extra: Vec<String> = names.iter().filter_map(|n| family_of.get(n).cloned()).collect();
    names.extend(extra);
    names.iter().map(|n| normal(n)).collect()
}

pub fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Today's date (UTC) as (y, m, d): `datetime.date.today()` for the `until=` check.
fn today() -> (i64, i64, i64) {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (y, m, d, ..) = crate::pki::from_epoch(secs);
    (y, m as i64, d as i64)
}

fn iso_date(s: &str) -> Option<(i64, i64, i64)> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !s.chars().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return None;
    }
    let (y, m, d) = (s[..4].parse().ok()?, s[5..7].parse().ok()?, s[8..].parse().ok()?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    (y >= 1 && (1..=12).contains(&m) && d >= 1 && d <= days[(m - 1) as usize]).then_some((y, m, d))
}

/// `suppression.apply`: move what a valid marker names out of `evidence`; the block.
pub fn apply_suppression(evidence: &mut Map<String, Value>, markers: &[Map<String, Value>], family_of: &BTreeMap<String, String>) -> Value {
    let mut suppressed: Map<String, Value> = Map::new();
    let mut not_applied: Vec<Value> = vec![];
    let mut flagged: Vec<Value> = vec![];
    let today = today();
    for marker in markers {
        let mut brief = Map::new();
        for k in ["path", "line", "form", "family", "until", "owner"] {
            if let Some(v) = marker.get(k) {
                brief.insert(k.into(), v.clone());
            }
        }
        let with_why = |why: String| {
            let mut b = brief.clone();
            b.insert("why".into(), json!(why));
            Value::Object(b)
        };
        let family = marker["family"].as_str().unwrap_or("");
        let reason = marker["reason"].as_str().unwrap_or("");
        let (path, target) = (&marker["path"], &marker["target_line"]);
        if family.is_empty() {
            not_applied.push(with_why("no family and no reason given".into()));
            continue;
        }
        if reason.is_empty() {
            not_applied.push(with_why("no reason given".into()));
            continue;
        }
        let wanted = normal(family);
        if let Some(until) = marker.get("until").and_then(Value::as_str) {
            let Some(day) = iso_date(until) else {
                not_applied.push(with_why(format!("until={until} is not a date (YYYY-MM-DD)")));
                continue;
            };
            if day < today {
                let there = evidence.values().filter_map(Value::as_array).flatten().filter_map(Value::as_object).any(|item| {
                    item.get("path") == Some(path) && item.get("line") == Some(target) && names(item, family_of).contains(&wanted)
                });
                not_applied.push(with_why(format!(
                    "expired on {until}{}",
                    if there { ": the occurrence is in evidence again".to_string() } else { format!("; no {family} occurrence on line {target}") }
                )));
                continue;
            }
        } else if sp().temporary.is_match(reason).unwrap_or(false) {
            flagged.push(with_why("the reason says it is temporary and gives no until= date: it cannot expire".into()));
        }
        let mut hit = false;
        for (kind, items) in evidence.iter_mut() {
            let Some(items) = items.as_array_mut() else { continue };
            let mut keep = vec![];
            for item in items.drain(..) {
                let matches = item.as_object().is_some_and(|o| {
                    o.get("path") == Some(path) && o.get("line") == Some(target) && names(o, family_of).contains(&wanted)
                });
                if matches {
                    let mut moved = item.as_object().unwrap().clone();
                    let mut s = Map::new();
                    s.insert("family".into(), json!(family));
                    s.insert("reason".into(), json!(reason));
                    s.insert("form".into(), marker["form"].clone());
                    s.insert("marker_line".into(), marker["line"].clone());
                    for k in ["until", "owner"] {
                        if let Some(v) = marker.get(k) {
                            s.insert(k.into(), v.clone());
                        }
                    }
                    moved.insert("suppression".into(), Value::Object(s));
                    suppressed.entry(kind.clone()).or_insert_with(|| json!([])).as_array_mut().unwrap().push(Value::Object(moved));
                    hit = true;
                } else {
                    keep.push(item);
                }
            }
            *items = keep;
        }
        if !hit {
            not_applied.push(with_why(format!("no {family} occurrence on line {target}")));
        }
    }
    let mut by_family: BTreeMap<String, i64> = BTreeMap::new();
    for items in suppressed.values() {
        for item in items.as_array().unwrap() {
            *by_family.entry(item["suppression"]["family"].as_str().unwrap_or("").to_string()).or_default() += 1;
        }
    }
    json!({
        "meaning": SUPPRESSION_MEANING,
        "count": by_family.values().sum::<i64>(),
        "by_family": by_family,
        "evidence": suppressed,
        "markers_not_applied": not_applied,
        "markers_flagged": flagged,
    })
}

/// `suppression.coverage_block`
pub fn suppression_coverage(block: &Value) -> Value {
    let mut items: Vec<Value> = vec![];
    let ev = block["evidence"].as_object().unwrap();
    let mut kinds: Vec<&String> = ev.keys().collect();
    kinds.sort();
    for kind in kinds {
        for i in ev[kind].as_array().unwrap() {
            let s = &i["suppression"];
            let mut m = Map::new();
            m.insert("path".into(), i["path"].clone());
            m.insert("line".into(), i["line"].clone());
            m.insert("evidence".into(), json!(kind));
            m.insert("family".into(), s["family"].clone());
            m.insert("reason".into(), s["reason"].clone());
            m.insert("form".into(), s["form"].clone());
            for k in ["until", "owner"] {
                if let Some(v) = s.get(k) {
                    m.insert(k.into(), v.clone());
                }
            }
            items.push(Value::Object(m));
        }
    }
    items.sort_by(|a, b| {
        (a["path"].as_str(), a["line"].as_i64(), a["evidence"].as_str()).cmp(&(b["path"].as_str(), b["line"].as_i64(), b["evidence"].as_str()))
    });
    let na = block["markers_not_applied"].as_array().unwrap();
    let fl = block["markers_flagged"].as_array().unwrap();
    json!({
        "meaning": block["meaning"],
        "count": block["count"],
        "by_family": block["by_family"],
        "items": items,
        "markers_not_applied": {"count": na.len(), "items": na},
        "markers_flagged": {"count": fl.len(), "items": fl},
    })
}

// -- CODEOWNERS ---------------------------------------------------------------------------------

/// `_codeowners_pattern`: gitignore's rules, as a regex over the path from the root.
fn codeowners_pattern(pattern: &str) -> regex::Regex {
    let directory = pattern.ends_with('/');
    let body = pattern.trim_matches('/');
    let anchored = pattern.starts_with('/') || body.contains('/');
    let mut out = String::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    let rest = |i: usize| chars[i..].iter().collect::<String>();
    while i < chars.len() {
        let r = rest(i);
        if r.starts_with("**/") {
            out.push_str("(?:.*/)?");
            i += 3;
        } else if r.starts_with("/**") && i + 3 == chars.len() {
            out.push_str("/.*");
            i += 3;
        } else if chars[i] == '*' {
            out.push_str("[^/]*");
            i += 1;
        } else if chars[i] == '?' {
            out.push_str("[^/]");
            i += 1;
        } else {
            out.push_str(&regex::escape(&chars[i].to_string()));
            i += 1;
        }
    }
    let last = body.rsplit('/').next().unwrap_or("");
    let tail = if directory { "/.*" } else if last.contains('*') || last.contains('?') { "" } else { "(?:/.*)?" };
    // Python's `.` does not match a newline and `$` also matches before a final one; paths
    // hold neither.
    regex::Regex::new(&format!("{}{out}{tail}$", if anchored { "^" } else { "^(?:.*/)?" })).unwrap()
}

/// The CODEOWNERS file the owners come from (the first location read), with its rules.
fn codeowners(root: &std::path::Path, files_read: &[String]) -> Option<(String, Vec<(regex::Regex, Vec<String>, String)>)> {
    let c = claim();
    let path = c.codeowners_locations.iter().find(|p| files_read.contains(p))?.clone();
    let raw = std::fs::read(root.join(&path)).ok()?;
    let mut rules = vec![];
    for (i, line) in splitlines(&decode_text(&raw)).iter().enumerate() {
        let text = py_strip(line.split(" #").next().unwrap_or(""));
        if text.is_empty() || text.starts_with('#') || text.starts_with('[') || text.starts_with("^[") {
            continue;
        }
        let mut parts = text.split(crate::text::is_py_space).filter(|s| !s.is_empty());
        let pattern = parts.next().unwrap();
        let owners: Vec<String> = parts.map(str::to_string).collect();
        rules.push((codeowners_pattern(pattern), owners, format!("{path}:{}", i + 1)));
    }
    Some((path, rules))
}

const OWNED: [&str; 11] = [
    "source_code", "ci_pipeline", "iac", "embedded_keys", "protocols", "dependencies", "tls_groups", "static_rsa_kex", "ssh_kex",
    "weak_keys", "ike_proposals",
];

/// `_attach_owners` on the evidence; the `codeowners` block (or null).
pub fn attach_owners(root: &std::path::Path, files_read: &[String], evidence: &mut Map<String, Value>) -> Value {
    use crate::detect::OWNER_MARK;
    let found = codeowners(root, files_read);
    for (cat, items) in evidence.iter_mut() {
        let Some(items) = items.as_array_mut() else { continue };
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            let mut owner = match (&found, item.get("path").and_then(Value::as_str)) {
                (Some((_, rules)), Some(p)) if OWNED.contains(&cat.as_str()) => rules
                    .iter()
                    .rev()
                    .find(|r| r.0.is_match(p))
                    .filter(|r| !r.1.is_empty())
                    .map(|r| (json!(r.1), json!(r.2))),
                _ => None,
            };
            if item.contains_key(OWNER_MARK) {
                // The owners take the mark's place: the keys after it were added later.
                let old = std::mem::take(item);
                for (k, v) in old {
                    if k == OWNER_MARK {
                        if let Some((owners, source)) = owner.take() {
                            item.insert("owners".into(), owners);
                            item.insert("owners_source".into(), source);
                        }
                    } else {
                        item.insert(k, v);
                    }
                }
            } else if let Some((owners, source)) = owner {
                item.insert("owners".into(), owners);
                item.insert("owners_source".into(), source);
            }
        }
    }
    let Some((path, _)) = found else { return Value::Null };
    json!({"path": path, "meaning": "owners on evidence items are this file's last matching line for the item's path: an assumption, not a fact"})
}

/// `scan._unowned`
pub fn unowned(block: &mut Value, evidence: &mut Map<String, Value>) {
    let Some(path) = block.get("path").and_then(Value::as_str).map(str::to_string) else { return };
    let mut paths = std::collections::BTreeSet::new();
    let mut count = 0;
    for items in evidence.values_mut() {
        let Some(items) = items.as_array_mut() else { continue };
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            let Some(p) = item.get("path").and_then(Value::as_str).map(str::to_string) else { continue };
            if item.get("owners").is_some_and(truthy) || item.get("evidence_kind").and_then(Value::as_str) == Some("comment") {
                continue;
            }
            item.insert("unowned_by".into(), json!(path));
            paths.insert(p);
            count += 1;
        }
    }
    block["unowned"] = json!({
        "count": count, "paths": paths,
        "meaning": format!("occurrences in paths no line of {path} gives an owner: detected, and nobody named for them"),
    });
}

// -- confidence.py ----------------------------------------------------------------------------

const LEVELS: [&str; 3] = ["high", "medium", "low"];
const CONFIDENCE_MEANING: &str = "how sure the scan is of an occurrence, from what the line is (call, parsed material or setting > declaration or reference > import, signature type or declared package) and whether the family was read whole or inferred; comments and bans are low and are not uses";
const INFERRED: [(&str, &str); 5] = [
    ("named as a component of", "family read from a piece of an identifier"),
    ("named in a compound name", "family read from a piece of an identifier"),
    ("observed in the file; the file was not decoded", "object identifier in a file the scan did not decode"),
    ("read here with getProperty", "joined through a properties file"),
    ("; read through ", "resolved through an indirection"),
];
const FALLBACK: &str = "named as the default of getProperty";
const SETTINGS: [&str; 4] = ["tls_groups", "ssh_kex", "static_rsa_kex", "ike_proposals"];

/// `confidence._NAMED_IN`: what a row marked `comment` stands in, where it is no comment.
fn named_in(rule: &str) -> Option<&'static str> {
    match rule {
        "template" => Some("template of a file that is not known to run as written"),
        "display_text" => Some("text written for a person"),
        "word_list" => Some("list of words"),
        "name_of_a_text" => Some("name of a text that names no algorithm"),
        "place_code" => Some("code in a table of short codes that are no algorithm"),
        "number" => Some("digits of a hexadecimal number"),
        _ => None,
    }
}

fn down(level: &str) -> &'static str {
    let i = LEVELS.iter().position(|l| *l == level).unwrap_or(0);
    LEVELS[(i + 1).min(2)]
}

/// `confidence._is_config`
pub fn is_config(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("").to_lowercase();
    match name.rsplit_once('.') {
        None => true,
        Some((_, ext)) => !claim().source_ext.contains(&format!(".{ext}")),
    }
}

/// `confidence.assess`
pub fn assess(category: &str, item: &Map<String, Value>) -> (String, String) {
    let kind = item.get("evidence_kind").and_then(Value::as_str);
    // qrp-mcp 0.61.0 (batch item 5): `str(kind) if kind else ...` -- a row made without an
    // evidence_kind (IaC key rows, the `ppk =` row) no longer reads "None".
    let kind_text = match item.get("evidence_kind") {
        Some(v) if truthy(v) => as_text(v),
        _ => "how the row was found is not recorded".to_string(),
    };
    if kind == Some("comment") {
        if let Some(place) = item.get("not_a_use_rule").and_then(Value::as_str).and_then(named_in) {
            return ("low".into(), format!("{place}: named, not used"));
        }
    }
    if let Some(k @ ("comment" | "ban")) = kind {
        return ("low".into(), format!("{k}: named, not used"));
    }
    // Row 1031.
    if item.get("use").is_some_and(|v| v == "mention") && item.get("use_reason").is_some_and(|v| v == "text") {
        return ("low".into(), "text in quotes: named, not used".into());
    }
    if category == "embedded_keys" {
        if item.get("key_unread").is_some_and(|v| v == crate::keybody::KEY_BLOCK_NOT_WHOLE) {
            return ("medium".into(), "key header and base64 after it seen, no whole block put together".into());
        }
        if item.get("key_unread").is_some_and(truthy) {
            return ("medium".into(), "key block seen, its key not read".into());
        }
        return ("high".into(), "key material parsed".into());
    }
    if category == "weak_keys" {
        return ("high".into(), "computed from the parsed key".into());
    }
    if SETTINGS.contains(&category) {
        return ("high".into(), "value of a setting the scan parsed".into());
    }
    if category == "protocols" {
        let d = item.get("description").map(as_text).unwrap_or_else(|| "None".into());
        if d.contains("is named here") {
            return ("medium".into(), "protocol version named by a constant, not set".into());
        }
        return ("high".into(), "protocol version set by a setting the scan parsed".into());
    }
    if category == "dependencies" {
        return ("low".into(), "package declared; the family is what it implements, not observed".into());
    }
    if category != "source_code" && category != "iac" {
        return ("medium".into(), format!("{category} evidence"));
    }
    if item.get("certificate").is_some_and(truthy) {
        return ("high".into(), "certificate parsed".into());
    }
    let path = item.get("path").map(as_text).unwrap_or_default();
    let excerpt = item.get("excerpt").map(as_text).unwrap_or_default();
    static GO_SIG: OnceLock<regex::Regex> = OnceLock::new();
    let go_sig = GO_SIG.get_or_init(|| regex::Regex::new(r"^\s*func\b").unwrap());
    let (level, basis): (&str, String) = match kind {
        Some("call") => ("high", "call".into()),
        Some("identifier") => return ("low".into(), "identifier carrying the family, in a file with other crypto".into()),
        Some("registry_name") => ("medium", "registry name".into()),
        Some("import") => return ("low".into(), "import: the module is named, not used".into()),
        Some("reference") if path.ends_with(".go") && go_sig.is_match(&excerpt) => {
            return ("low".into(), "type in a function signature".into());
        }
        Some("declaration") if category == "iac" => ("high", "infrastructure setting".into()),
        Some("declaration") if is_config(&path) => ("high", "configuration value".into()),
        Some(k @ ("declaration" | "reference" | "default")) => ("medium", format!("{k} in code")),
        _ => ("medium", kind_text),
    };
    let description = item.get("description").map(as_text).unwrap_or_else(|| "".into());
    if description.contains(FALLBACK) {
        return ("low".into(), format!("{basis}; the fallback of a property lookup no properties file sets"));
    }
    for (marker, why) in INFERRED {
        if description.contains(marker) {
            return (down(level).into(), format!("{basis}; {why}"));
        }
    }
    if item.get("named_in_a_path").is_some_and(truthy) {
        return (down(level).into(), format!("{basis}; family read from the name of a file the line loads, not from the file"));
    }
    (level.into(), basis)
}

/// `confidence.annotate`
pub fn annotate(evidence: &mut Map<String, Value>) {
    for (category, items) in evidence.iter_mut() {
        let Some(items) = items.as_array_mut() else { continue };
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            if item.contains_key("path") {
                let (level, basis) = assess(category, item);
                item.insert("confidence".into(), json!(level));
                item.insert("confidence_basis".into(), json!(basis));
            }
        }
    }
}

/// `confidence.coverage_block`
pub fn confidence_coverage(evidence: &Map<String, Value>) -> Value {
    let mut counts: BTreeMap<&str, i64> = LEVELS.iter().map(|l| (*l, 0)).collect();
    for items in evidence.values().filter_map(Value::as_array) {
        for item in items.iter().filter_map(Value::as_object) {
            let kind = item.get("evidence_kind").and_then(Value::as_str);
            if let Some(level) = item.get("confidence").and_then(Value::as_str) {
                if let Some(n) = counts.get_mut(level) {
                    if kind != Some("comment") && kind != Some("ban") {
                        *n += 1;
                    }
                }
            }
        }
    }
    json!({
        "meaning": CONFIDENCE_MEANING,
        "occurrences": {"high": counts["high"], "medium": counts["medium"], "low": counts["low"]},
        "precision_by_level": {
            "measured_on": "Cryben (authors' ground truth, location mode) + OWASP Benchmark 1.2 crypto/hash with benchmark.properties",
            "date": "2026-10-25",
            "note": "both corpora were used to choose the mapping: a regression figure, not a blind one",
            "levels": {
                "high": {"cryben": "60/60", "owasp": "348/348", "precision": "1.000"},
                "medium": {"cryben": "2/3", "owasp": "73/73", "precision": "0.987"},
                "low": {"cryben": "7/13", "owasp": "0/0", "precision": "0.538"},
            },
            "limits": "small medium and low buckets on Cryben (3 and 13 rows); OWASP is Java only and separates nothing (every graded row right); Cryben's truth does not label Go signature lines, which decides part of low",
        },
    })
}

// -- server._at_level ---------------------------------------------------------------------------

/// `str.isalnum` for one character: a letter (L*) or a number (N*).
fn isalnum(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    static R: OnceLock<regex::Regex> = OnceLock::new();
    let r = R.get_or_init(|| regex::Regex::new(r"^[\p{L}\p{N}]$").unwrap());
    let mut b = [0u8; 4];
    r.is_match(c.encode_utf8(&mut b))
}

/// `server._mask_excerpt`: every letter and digit starred, except the spellings of the family.
pub fn mask_excerpt(excerpt: &str, algorithm: &str) -> String {
    if excerpt.is_empty() {
        return String::new();
    }
    let mut keep_bytes: Vec<(usize, usize)> = vec![];
    if !algorithm.is_empty() {
        // One pattern per family name, compiled once.
        thread_local! {
            static CACHE: std::cell::RefCell<std::collections::HashMap<String, Regex>> = std::cell::RefCell::new(std::collections::HashMap::new());
        }
        let re = CACHE.with(|c| c.borrow_mut().entry(algorithm.to_string()).or_insert_with(|| pyre::compile(&fancy_regex_escape(algorithm), "i").unwrap()).clone());
        for m in re.find_iter(excerpt).filter_map(Result::ok) {
            keep_bytes.push((m.start(), m.end()));
        }
    }
    excerpt
        .char_indices()
        .map(|(i, c)| if keep_bytes.iter().any(|&(s, e)| s <= i && i < e) || !isalnum(c) { c } else { '*' })
        .collect()
}

fn fancy_regex_escape(s: &str) -> String {
    regex::escape(s)
}

/// Every occurrence the result quotes, as `_evidence_lists` yields them, visited in place.
fn each_quoted(doc: &mut Value, mut f: impl FnMut(&mut Map<String, Value>)) {
    let mut visit_list = |v: Option<&mut Value>, f: &mut dyn FnMut(&mut Map<String, Value>)| {
        if let Some(Value::Array(items)) = v {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                f(item);
            }
        }
    };
    if let Some(Value::Object(ev)) = doc.get_mut("evidence") {
        for items in ev.values_mut() {
            visit_list(Some(items), &mut f);
        }
    }
    if let Some(Value::Object(ev)) = doc.pointer_mut("/suppressed/evidence") {
        for items in ev.values_mut() {
            visit_list(Some(items), &mut f);
        }
    }
    visit_list(doc.pointer_mut("/chosen_outside_files/places"), &mut f);
    visit_list(doc.get_mut("layer_disagreements"), &mut f);
    visit_list(doc.pointer_mut("/randomness/calls"), &mut f);
    visit_list(doc.pointer_mut("/randomness/places"), &mut f);
}

/// `server._at_level` for the fields this port produces: `excerpt_level`, then below `full`
/// the owners and the other quoted fields (`_mask_owners`), and at `masked` every excerpt.
pub fn at_level(doc: &mut Value, level: &str) {
    doc["excerpt_level"] = json!(level);
    if level != "full" {
        mask_owners(doc);
    }
    match level {
        "trimmed" => each_quoted(doc, |item| {
            // `del item["excerpt"]`: the other keys keep their order (remove is a swap-remove
            // under preserve_order and moved the last key into the excerpt's place).
            item.shift_remove("excerpt");
            // Row 991 (qrp-mcp 0.61.0): the directive's text goes, its line stays.
            if let Some(g) = item.get("build_gate").filter(|v| truthy(v)).map(as_text) {
                item.insert("build_gate".into(), json!(format!("{}:", g.split(':').next().unwrap_or(""))));
            }
        }),
        "masked" => each_quoted(doc, |item| {
            if let Some(e) = item.get("excerpt").filter(|v| truthy(v)).map(as_text) {
                let alg = item.get("algorithm").filter(|v| truthy(v)).map(as_text).unwrap_or_default();
                item.insert("excerpt".into(), json!(mask_excerpt(&e, &alg)));
            }
            // Row 991 (qrp-mcp 0.61.0): `line: directive`, the directive masked as a line.
            if let Some(g) = item.get("build_gate").filter(|v| truthy(v)).map(as_text) {
                let (line, text) = g.split_once(": ").unwrap_or((g.as_str(), ""));
                item.insert("build_gate".into(), json!(format!("{line}: {}", mask_excerpt(text, ""))));
            }
        }),
        _ => {}
    }
}

fn mask_owners(doc: &mut Value) {
    // Row 513: a place's `read_from` and `setting`, except where they are the scanner's own words.
    if let Some(Value::Array(places)) = doc.pointer_mut("/chosen_outside_files/places") {
        for place in places.iter_mut().filter_map(Value::as_object_mut) {
            let kind = place.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
            if ["remote_signing", "remote_timestamp", "go_setting"].contains(&kind.as_str()) {
                continue;
            }
            if let Some(v) = place.get("read_from").filter(|v| truthy(v)).map(as_text) {
                place.insert("read_from".into(), json!(mask_excerpt(&v, "")));
            }
            if kind != "certificate_reference" {
                if let Some(v) = place.get("setting").filter(|v| truthy(v)).map(as_text) {
                    place.insert("setting".into(), json!(mask_excerpt(&v, "")));
                }
            }
        }
    }
    // Row 490: a listener's server names; row 200: a certificate loaded from outside the files read.
    if let Some(Value::Array(places)) = doc.pointer_mut("/tls_listeners/places") {
        for place in places.iter_mut() {
            if let Some(Value::Array(names)) = place.get_mut("server_name") {
                for n in names.iter_mut() {
                    *n = json!(mask_excerpt(&as_text(n), ""));
                }
            }
        }
    }
    // Row 517: a trust store's path that is not a file read (row 556: Android's system and user stores stay).
    if let Some(Value::Array(places)) = doc.pointer_mut("/trust_stores/places") {
        for place in places.iter_mut() {
            let file = place.get("file").and_then(Value::as_str).unwrap_or("").to_string();
            let android = (file == "system" || file == "user") && place.get("setting").map(as_text).unwrap_or_default().starts_with("certificates src");
            if android {
                continue;
            }
            if !file.is_empty() && !place.get("file_read").is_some_and(truthy) {
                place["file"] = json!(mask_excerpt(&file, ""));
            }
        }
    }
    if let Some(Value::Array(places)) = doc.pointer_mut("/tls_termination/authentication_not_read/places") {
        for place in places.iter_mut() {
            let f = as_text(&place["file"]);
            place["file"] = json!(mask_excerpt(&f, ""));
        }
    }
    static URL: OnceLock<regex::Regex> = OnceLock::new();
    let url = URL.get_or_init(|| regex::Regex::new(r"(\b[A-Za-z][A-Za-z0-9+.-]*://|\bfile:)(.+)$").unwrap());
    each_quoted(doc, |item| {
        if let Some(Value::Array(owners)) = item.get_mut("owners") {
            if !owners.is_empty() {
                for o in owners.iter_mut() {
                    *o = json!(mask_excerpt(&as_text(o), ""));
                }
            }
        }
    });
    each_quoted(doc, |item| {
        if let Some(Value::Object(w)) = item.get_mut("wraps") {
            let n = w.get("name").map(as_text).unwrap_or_else(|| "None".into());
            w.insert("name".into(), json!(mask_excerpt(&n, "")));
        }
    });
    each_quoted(doc, |item| {
        if let Some(Value::String(r)) = item.get("requested") {
            let masked = url.replace(r, |c: &regex::Captures| format!("{}{}", &c[1], mask_excerpt(&c[2], ""))).into_owned();
            item.insert("requested".into(), json!(masked));
        }
    });
    each_quoted(doc, |item| {
        for field in ["signing_key", "recipient_key"] {
            if let Some(Value::Object(key)) = item.get_mut(field) {
                if key.get("path").is_some_and(truthy) && !key.get("in_tree").is_some_and(truthy) {
                    let p = as_text(&key["path"]);
                    key.insert("path".into(), json!(mask_key_path(&p)));
                }
            }
        }
    });
    if let Some(Value::Array(items)) = doc.pointer_mut("/evidence/embedded_keys") {
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            if let Some(n) = item.get("name").filter(|v| truthy(v)).map(as_text) {
                item.insert("name".into(), json!(mask_excerpt(&n, "")));
            }
        }
    }
    if let Some(Value::Array(items)) = doc.pointer_mut("/evidence/protocols") {
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            if item.get("basis").and_then(Value::as_str) == Some("system_crypto_policy") {
                let p = item.get("policy").filter(|v| truthy(v)).map(as_text).unwrap_or_default();
                item.insert("policy".into(), json!(mask_excerpt(&p, "")));
                let subs: Vec<Value> = item
                    .get("subpolicies")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().map(|x| json!(mask_excerpt(&as_text(x), ""))).collect())
                    .unwrap_or_default();
                item.insert("subpolicies".into(), json!(subs));
            }
        }
    }
    mask_adaptive(doc);
}

/// Stage 3 (NAHODKA 18.11, review B2): a lead's target that is not a file read, a setting that is
/// source text, a contradiction's file; where_to_look built again from the masked sections.
fn mask_adaptive(doc: &mut Value) {
    let mut had_leads = false;
    if let Some(Value::Array(items)) = doc.pointer_mut("/chosen_outside_files/leads/items") {
        had_leads = true;
        for lead in items.iter_mut() {
            let status = lead["status"].as_str().unwrap_or("").to_string();
            if status != "followed" && status != "followed_from_parent" {
                let t = as_text(&lead["target"]);
                lead["target"] = json!(mask_excerpt(&t, ""));
            }
            if !crate::adaptive::fixed_setting(lead) {
                let s = as_text(&lead["setting"]);
                lead["setting"] = json!(mask_excerpt(&s, ""));
            }
        }
    }
    if let Some(Value::Array(items)) = doc.pointer_mut("/angles/contradictions") {
        for c in items.iter_mut() {
            if c.get("file").is_some_and(truthy) {
                let file = as_text(&c["file"]);
                let masked = mask_excerpt(&file, "");
                let statement = as_text(&c["statement"]).replacen(&format!(" names {file}, "), &format!(" names {masked}, "), 1);
                c["statement"] = json!(statement);
                c["file"] = json!(masked);
            }
        }
    }
    if had_leads && doc.get("where_to_look").is_some_and(Value::is_object) {
        let leads = doc["chosen_outside_files"]["leads"].clone();
        doc["where_to_look"] = crate::adaptive::where_to_look(&doc["ecosystems"], &doc["angles"], &leads, doc);
    }
}

/// `server._mask_key_path`
fn mask_key_path(path: &str) -> String {
    static WHOLE: OnceLock<regex::Regex> = OnceLock::new();
    static SCHEME: OnceLock<regex::Regex> = OnceLock::new();
    // detectors._WHOLE_VARIABLE (with `$(VAR)`, row 912)
    let whole = WHOLE.get_or_init(|| regex::Regex::new(&pyre::translate(r"^(?:\$\d+|\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\}|\$\([A-Za-z_]\w*\)|%[A-Za-z_]\w*%)$", "")).unwrap());
    if whole.is_match(path) {
        return path.to_string();
    }
    let scheme = SCHEME.get_or_init(|| regex::Regex::new(r"^([A-Za-z][A-Za-z0-9+.-]*:(?://)?)(.*)$").unwrap());
    if let Some(c) = scheme.captures(path) {
        return format!("{}{}", &c[1], mask_excerpt(&c[2], ""));
    }
    mask_excerpt(path, "")
}

// -- coverage.corpus, coverage.claims ------------------------------------------------------------

fn coverage_text() -> &'static Value {
    &crate::certificates::pki_tables()["coverage_text"]
}

/// `coverage._git_command` + run: git with the scanned repository's program hooks disarmed.
/// Err when git could not be started; Ok((exit code, stdout)).
fn run_git(root: &std::path::Path, args: &[&str]) -> Result<(i32, String), ()> {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("--no-pager");
    for key in coverage_text()["disarmed"].as_array().unwrap() {
        cmd.arg("-c").arg(key.as_str().unwrap());
    }
    cmd.arg("--no-optional-locks").arg("-C").arg(root).args(args);
    for (k, v) in [("GIT_TERMINAL_PROMPT", "0"), ("GIT_OPTIONAL_LOCKS", "0"), ("GIT_PAGER", "cat"), ("PAGER", "cat"), ("GIT_NO_LAZY_FETCH", "1"), ("GIT_ALLOW_PROTOCOL", "")] {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashes from a GUI host (the tray)
    }
    let out = cmd.output().map_err(|_| ())?;
    Ok((out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned()))
}

fn absent(reason: &str) -> Value {
    json!({"pinned": false, "reason": reason, "meaning": coverage_text()["pin_absent"][reason]})
}

type Pin = (std::path::PathBuf, std::thread::JoinHandle<Value>);

fn pins() -> &'static std::sync::Mutex<Option<Pin>> {
    static P: OnceLock<std::sync::Mutex<Option<Pin>>> = OnceLock::new();
    P.get_or_init(|| std::sync::Mutex::new(None))
}

/// `coverage.start_git_pin`: the git questions started beside the reading (qrp-mcp runs its
/// `git status` the same way); `finish_git_pin` waits for the answer.
pub fn start_git_pin(root: &std::path::Path) {
    let owned = root.to_path_buf();
    let handle = std::thread::spawn(move || git_pin(&owned));
    *pins().lock().unwrap() = Some((root.to_path_buf(), handle));
}

pub fn finish_git_pin(root: &std::path::Path) -> Value {
    let started = pins().lock().unwrap().take();
    match started {
        Some((at, handle)) if at == root => handle.join().unwrap_or_else(|_| git_pin(root)),
        _ => git_pin(root),
    }
}

/// `coverage._a_filter_applies` (row 1084): a tracked file passes through a clean filter of any configuration, which
/// `git status` would run. True where git could not say.
fn a_filter_applies(root: &std::path::Path) -> bool {
    let named = match run_git(root, &["config", "--includes", "--name-only", "--get-regexp", r"^filter\..*\.(clean|process)$"]) {
        Ok((1, out)) if out.trim().is_empty() => return false,
        Ok((0, out)) => out,
        _ => return true,
    };
    let drivers: std::collections::BTreeSet<&str> = named.lines().filter_map(|k| k.strip_prefix("filter.")?.rsplit_once('.').map(|x| x.0)).collect();
    let specs: Vec<String> = drivers.iter().map(|name| format!(":(attr:filter={name})")).collect();
    let mut args = vec!["ls-files", "--"];
    args.extend(specs.iter().map(String::as_str));
    !matches!(run_git(root, &args), Ok((0, out)) if out.trim().is_empty())
}

/// `coverage._git_pin`: the commit under the path, or which absence.
pub fn git_pin(root: &std::path::Path) -> Value {
    let mut reachable = true;
    let mut git = |args: &[&str]| -> Option<String> {
        match run_git(root, args) {
            Err(()) => {
                reachable = false;
                None
            }
            Ok((0, out)) => Some(out.trim().to_string()),
            Ok(_) => None,
        }
    };
    let Some(commit) = git(&["rev-parse", "HEAD"]).filter(|c| !c.is_empty()) else {
        return absent(if reachable { "not_a_repository" } else { "vcs_unavailable" });
    };
    if git(&["ls-files", "--", "."]).is_none_or(|o| o.is_empty()) {
        return absent("not_tracked");
    }
    // `_repository_names_programs`: true where git could not say.
    let keys = coverage_text()["repo_program_keys"].as_str().unwrap();
    let scopes: Vec<&str> = coverage_text()["repo_scopes"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let runs_programs = match run_git(root, &["config", "--includes", "--show-scope", "--get-regexp", keys]) {
        Err(()) => true,
        Ok((1, out)) if out.trim().is_empty() => false,
        Ok((0, out)) => out.lines().any(|l| scopes.contains(&l.split('\t').next().unwrap_or(""))),
        Ok(_) => true,
    };
    let mut pin = Map::new();
    pin.insert("pinned".into(), json!(true));
    pin.insert("kind".into(), json!("git"));
    pin.insert("commit".into(), json!(commit));
    let committed_at = git(&["log", "-1", "--no-show-signature", "--format=%cI"]);
    pin.insert("committed_at".into(), json!(committed_at));
    if runs_programs {
        pin.insert("dirty".into(), Value::Null);
        pin.insert("dirty_not_checked".into(), json!("the repository configures external programs (filters or hooks); status was not run on it"));
    } else if a_filter_applies(root) {
        pin.insert("dirty".into(), Value::Null);
        pin.insert("dirty_not_checked".into(), json!("tracked files pass through a filter of your git configuration (as Git LFS does); status would run it, and it may write into .git, so status was not run"));
    } else {
        let status = git(&["status", "--porcelain", "--ignore-submodules=dirty", "--", "."]);
        pin.insert("dirty".into(), json!(status.is_some_and(|s| !s.is_empty())));
    }
    let shallow = git(&["rev-parse", "--is-shallow-repository"]).as_deref() == Some("true");
    pin.insert("shallow".into(), json!(shallow));
    Value::Object(pin)
}

/// `coverage._claims(None)`
pub fn claims() -> Value {
    let t = coverage_text();
    json!({
        "axis": "reached",
        "meaning": t["axes"]["reached"],
        "second_axis_not_claimed": t["axes"]["answered"],
        "out_of_scope_by_design": t["out_of_scope_by_design"],
        "control": {"held": false, "reason": "none_held", "meaning": t["control_absent"]["none_held"]},
        "self_seeded_control": t["not_run"],
    })
}

/// The SHA-256 of "\n".join(sorted(content_parts)), as `corpus_digest`.
pub fn content_digest(parts: &[String]) -> String {
    let mut p = parts.to_vec();
    p.sort();
    format!("sha256:{}", crate::pki::sha256_hex(p.join("\n").as_bytes()))
}

/// Row 749 (`corpus_digest_crlf_as_lf`): the same over the parts, each file read's digest replaced
/// by its digest with CRLF folded to LF (`_folded_part`).
pub fn content_digest_crlf_as_lf(parts: &[String], digests: &[(String, String, String)]) -> String {
    let by: std::collections::HashMap<&str, (&str, &str)> = digests.iter().map(|(p, d, l)| (p.as_str(), (d.as_str(), l.as_str()))).collect();
    let folded: Vec<String> = parts
        .iter()
        .map(|part| {
            let (rel, value) = part.split_once('\0').unwrap_or((part.as_str(), ""));
            match by.get(rel) {
                Some((raw, lf)) if *raw == value && part.contains('\0') => format!("{rel}\0{lf}"),
                _ => part.clone(),
            }
        })
        .collect();
    content_digest(&folded)
}

// -- assets.tls_termination ---------------------------------------------------------------------

/// `assets.tls_termination`: where the tree configures TLS (None where nowhere), each evidence
/// item at such a place marked with the setting note.
pub fn tls_termination(evidence: &mut Map<String, Value>) -> Value {
    let t = &crate::certificates::pki_tables()["tls_termination"];
    let comment_start: Vec<&str> = t["comment_start"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let note = t["setting_note"].clone();
    let mut places: std::collections::BTreeSet<(String, i64, &'static str)> = std::collections::BTreeSet::new();
    let mut marks: Vec<(String, usize)> = vec![];
    let place = |i: &Map<String, Value>| (i.get("path").map(as_text).unwrap_or_default(), i.get("line").and_then(Value::as_i64).unwrap_or(0));
    if let Some(items) = evidence.get("protocols").and_then(Value::as_array) {
        for (k, a) in items.iter().enumerate().filter_map(|(k, a)| a.as_object().map(|o| (k, o))) {
            if a.get("basis").and_then(Value::as_str) == Some("configured_verification") {
                continue;
            }
            let excerpt = a.get("excerpt").and_then(Value::as_str).unwrap_or("");
            if a.get("protocol").and_then(Value::as_str) == Some("tls") && !comment_start.iter().any(|c| crate::text::py_lstrip(excerpt).starts_with(c)) {
                let basis = if a.get("basis").and_then(Value::as_str) == Some("configured_listener") { "configured_listener" } else { "configured_protocol" };
                let (p, n) = place(a);
                places.insert((p, n, basis));
                marks.push(("protocols".into(), k));
            }
        }
    }
    for cat in ["source_code", "ci_pipeline", "iac"] {
        let Some(items) = evidence.get(cat).and_then(Value::as_array) else { continue };
        for (k, item) in items.iter().enumerate().filter_map(|(k, a)| a.as_object().map(|o| (k, o))) {
            if item.get("evidence_kind").and_then(Value::as_str) == Some("comment") {
                continue;
            }
            let excerpt = item.get("excerpt").and_then(Value::as_str).unwrap_or("");
            let (p, n) = place(item);
            if crate::assets::group_setting(excerpt).is_some() {
                places.insert((p, n, "configured_group"));
                marks.push((cat.into(), k));
            } else if crate::suites::cipher_setting(excerpt) {
                places.insert((p, n, "configured_cipher_suite"));
                marks.push((cat.into(), k));
            }
        }
    }
    for (cat, basis) in [("tls_groups", "configured_group"), ("static_rsa_kex", "configured_cipher_suite")] {
        let Some(items) = evidence.get(cat).and_then(Value::as_array) else { continue };
        for (k, item) in items.iter().enumerate().filter_map(|(k, a)| a.as_object().map(|o| (k, o))) {
            let (p, n) = place(item);
            places.insert((p, n, basis));
            marks.push((cat.into(), k));
        }
    }
    if places.is_empty() {
        return Value::Null;
    }
    for (cat, k) in marks {
        evidence[&cat][k]["tls_termination"] = note.clone();
    }
    json!({
        "statement": t["statement"],
        "configured_in": places.into_iter().map(|(p, n, b)| json!({"path": p, "line": n, "basis": b})).collect::<Vec<_>>(),
    })
}
