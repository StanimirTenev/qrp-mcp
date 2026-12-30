//! `narrowed.py`: a row that says `use` must be a use of the algorithm it names (W16). A helper of a copied-in library, a
//! table of methods, a prototype, a stored name, a file's name and the digits of a number are lowered, each with its own
//! reason; no row is raised and none disappears. A port function by function, over the same table.

use crate::declared::LONGEST_LINE;
use crate::kept;
use crate::notuse::{Places, cpp, hits, label_code, verb, words_of};
use crate::unseen::{COVERED_BY, count, wordy};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

type Said = (&'static str, &'static str);
/// Behind which row the use of its constant stands: the file, the line, from 0, the constant's name and the line's text.
pub(crate) type Move = (String, usize, String, String);
type Read<'a> = dyn Fn(&str) -> Option<Vec<String>> + Sync + 'a;

const PUBLIC_KEY: [&str; 16] = ["RSA", "DSA", "ECDSA", "ECDH", "EC", "DH", "Ed25519", "Ed448", "EdDSA", "X25519", "X448", "ML-KEM", "ML-DSA", "SLH-DSA", "Falcon", "FN-DSA"];
const OF_A_LIBRARY: [&str; 5] = ["library_arithmetic", "library_bytes", "another_algorithm", "method_table", "extra_data"];
const JSON: [&str; 8] = ["stringify", "dumps", "json_encode", "writeValueAsString", "toJson", "to_json", "encodeToString", "Marshal"];
const SIGNS: [&str; 7] = ["sign", "signer", "signed", "signature", "encrypt", "mac", "hmac"];
const STORES: [&str; 14] = ["add", "append", "save", "store", "put", "insert", "upsert", "remove", "delete", "find", "lookup", "match", "compare", "filter"];
const MAKES: [&str; 13] = ["generate", "gen", "create", "make", "new", "import", "sign", "verify", "derive", "issue", "key", "keys", "keygen"];
const SETTINGS: [&str; 4] = ["settings", "options", "config", "configuration"];
const NAMES: [&str; 10] = ["name", "names", "alias", "aliases", "nid", "nids", "oid", "oids", "label", "labels"];
const SOURCE: [&str; 25] = [".rb", ".py", ".go", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs",
    ".php", ".swift", ".scala", ".m", ".sol", ".ex", ".pl"];
const SETTINGS_OF_TOOLS: [&str; 10] = [".yml", ".yaml", ".toml", ".json", ".ini", ".cfg", ".properties", ".xml", ".conf", ""];

struct Table {
    libraries: Vec<(String, HashSet<String>)>,
    helpers: HashSet<String>,
    curves: Vec<String>,
    tables: Vec<String>,
    methods: HashSet<String>,
    words: HashMap<String, HashSet<String>>,
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| {
        let t: Value = serde_json::from_str(include_str!("../rules/crypto_libraries.json")).unwrap();
        let list = |v: &Value| -> Vec<String> { v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect() };
        let set = |v: &Value| -> HashSet<String> { list(v).into_iter().collect() };
        let all = t["libraries"].as_array().unwrap();
        Table {
            libraries: all.iter().flat_map(|x| list(&x["prefixes"]).into_iter().map(|p| (p, set(&x["operations"]))).collect::<Vec<_>>()).collect(),
            helpers: all.iter().flat_map(|x| list(&x["helpers"])).collect(),
            curves: list(&t["named_after_a_curve"]),
            tables: list(&t["method_tables"]),
            methods: set(&t["methods"]),
            words: t["words"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), set(v))).collect(),
        }
    })
}

/// What a function of a library does by its name: `operation`, a reason, or nothing.
fn of_name(name: &str, ext: &str) -> &'static str {
    let t = table();
    if cpp(ext) {
        if t.tables.iter().any(|p| name.starts_with(p.as_str())) || t.methods.contains(name) {
            return "method_table";
        }
        if name.contains("_ex_data") || name.contains("_ex_new_index") {
            return "extra_data";
        }
        if t.helpers.contains(name) {
            return "library_bytes";
        }
    }
    let mut found: Option<&(String, HashSet<String>)> = None;
    for x in t.libraries.iter().filter(|x| name.starts_with(x.0.as_str())) {
        if found.is_none_or(|f| x.0.len() > f.0.len()) {
            found = Some(x);
        }
    }
    let within = |words: &[String], kind: &str| words.iter().any(|w| t.words[kind].contains(w));
    let rest = match found {
        None if !cpp(ext) => return "",
        None if t.curves.iter().any(|p| name.starts_with(p.as_str())) => name,
        None => {
            let words = words_of(name);
            return if words.last().is_some_and(|w| matches!(w.as_str(), "method" | "methods" | "meth")) && !within(&words, "operates") { "method_table" } else { "" };
        }
        Some((prefix, operations)) => {
            let rest = &name[prefix.len()..];
            if operations.contains(rest) || operations.contains(name) || operations.contains(name.split_once('_').map_or(name, |x| x.1)) {
                return "operation";
            }
            rest
        }
    };
    let said = words_of(rest);
    let plain: Vec<String> = said.iter().filter(|w| !t.words["hash"].contains(*w)).map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()).to_string()).collect();
    if within(&plain, "field") {
        "library_arithmetic"
    } else if within(&said, "operates") && !said.iter().any(|w| w == "rfc6979" || w == "prf") {
        "operation"
    } else if within(&said, "hash") {
        "another_algorithm"
    } else if within(&said, "bytes") && found.is_some() {
        "library_bytes"
    } else if within(&said, "arithmetic") || within(&plain, "arithmetic") {
        "library_arithmetic"
    } else {
        ""
    }
}

/// The reason, where every call on the line that does anything is a helper.
fn of_a_library(p: &Places, start: i64, end: i64) -> &'static str {
    let mut reason = "";
    for (called, opener) in p.calls(start, end) {
        let segments = p.segments(called.0, called.1);
        let name = segments[segments.len() - 1];
        let said = of_name(name, p.ext());
        if OF_A_LIBRARY.contains(&said) {
            if said == "method_table" && p.char(p.after(p.close(opener) + 1)) == b'(' {
                return ""; // `RSA_meth_get_priv_enc(m)(...)` calls what it gets
            }
            if reason.is_empty() && !p.defines(called.0, called.1, opener) {
                reason = said;
            }
        } else if said == "operation" || name != name.to_uppercase() && verb(&segments, p.ext()) == "use" {
            return "";
        }
    }
    reason
}

/// The names of the calls this position stands in, the nearest first.
fn around(p: &Places, at: i64) -> Vec<String> {
    let (mut out, mut opener) = (vec![], p.opener(at));
    while opener >= 0 {
        if p.char(opener) == b'(' {
            if let Some(called) = p.callee(opener) {
                out.push(p.last(called).to_string());
            }
        } else if p.char(opener) == b'{' && p.block(opener) != "literal" {
            break;
        }
        opener = p.opener(opener);
    }
    out
}

fn at_byte(text: &str, at: i64) -> u8 {
    if at < 0 { 0 } else { text.as_bytes().get(at as usize).copied().unwrap_or(0) }
}

/// Whether this is a letter, a digit or `_`: not `$`.
fn letter(c: u8) -> bool {
    wordy(c) && c != b'$'
}

/// Where the line writes this key, `alg:`, `"alg":`, `'alg' =>`.
fn key_at(p: &Places, start: usize, end: usize, key: &str) -> Option<i64> {
    let text = &p.f.text;
    let mut from = start;
    while let Some(at) = text[from..end].find(key).map(|i| i + from) {
        let mut n = at + key.len();
        if at == start || !letter(text.as_bytes()[at - 1]) {
            if matches!(at_byte(text, n as i64), b'\'' | b'"') {
                n += 1;
            }
            while n < end && matches!(text.as_bytes()[n], b' ' | b'\t') {
                n += 1;
            }
            if at_byte(text, n as i64) == b':' || text[n..].starts_with("=>") {
                return Some(at as i64);
            }
        }
        from = at + 1;
    }
    None
}

/// Whether the file calls anything that signs.
fn signs(p: &Places) -> bool {
    let b = p.f.bare.as_bytes();
    p.f.bare.match_indices('(').any(|(at, _)| {
        let mut i = at;
        while i > 0 && letter(b[i - 1]) {
            i -= 1;
        }
        i < at && words_of(&p.f.bare[i..at]).iter().any(|w| SIGNS.contains(&w.as_str()))
    })
}

/// Where `word` stands as the name of a text that begins on this line.
fn heredoc(line: &str, word: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = line[from..].find("<<").map(|i| i + from) {
        let mut i = at + 2;
        while i < line.len() && b"<~-'\" ".contains(&line.as_bytes()[i]) {
            i += 1;
        }
        if line[i..].starts_with(word) && !letter(at_byte(line, (i + word.len()) as i64)) {
            return Some(i);
        }
        from = at + 2;
    }
    None
}

/// `<<~DH_KEY` and the line that ends it: the word is where the text begins and ends.
fn ends_a_text(p: &Places, line: usize, start: usize, end: usize, family: &str) -> bool {
    let text = &p.f.text;
    let word = text[start..end].trim_matches([' ', '\t', '\r', ';', ',', ')']);
    if !word.is_empty() && word.bytes().all(letter) {
        return (line.saturating_sub(499)..line).rev().any(|n| {
            let (a, b) = p.f.span(n);
            heredoc(&text[a..b], word).is_some()
        });
    }
    let found = hits(text, &p.low, start, end, family);
    !found.is_empty() && found.iter().all(|h| {
        if *h < 0 {
            return false;
        }
        let (mut a, mut b) = (*h as usize, *h as usize);
        while a > start && letter(text.as_bytes()[a - 1]) {
            a -= 1;
        }
        while b < end && letter(text.as_bytes()[b]) {
            b += 1;
        }
        heredoc(&text[start..end], &text[a..b]) == Some(a - start)
    })
}

/// `IRsaOptions Rsa => new DefaultRsaOptions(...)`: the property hands on the settings and does nothing with them.
fn returns_settings(p: &Places, start: i64, end: i64) -> bool {
    let mut found = false;
    for ((a, b), _) in p.calls(start, end) {
        let segments = p.segments(a, b);
        if p.word_before(a) == "new" {
            let before = p.before(p.before(a) - 2);
            let returned = p.cut(before - 1, before + 1) == "=>" || p.word_before(before + 1) == "return";
            if !returned || !words_of(segments[segments.len() - 1]).last().is_some_and(|w| SETTINGS.contains(&w.as_str())) {
                return false;
            }
            found = true;
        } else if verb(&segments, p.ext()) == "use" {
            return false;
        }
    }
    found
}

/// `EC::CurveNames[group]`: every word of the family names the table of names that is read.
fn looked_up(p: &Places, start: usize, end: usize, family: &str) -> bool {
    let found: Vec<i64> = hits(&p.f.text, &p.low, start, end, family).into_iter().filter(|h| *h >= 0).collect();
    !found.is_empty() && found.iter().all(|h| {
        if p.f.string_at(*h as usize).is_some() {
            return false;
        }
        let name = p.chain(*h);
        let last = p.last(name);
        p.char(name.1) == b'[' && last.as_bytes().first().is_some_and(u8::is_ascii_uppercase) && words_of(last).iter().any(|w| NAMES.contains(&w.as_str()))
    })
}

/// A certificate in a test that is a field of a record, or a piece of a longer text, and that no call takes.
fn kept_in_a_test(p: &Places, start: usize, end: usize) -> Option<Said> {
    let text = &p.f.text;
    let at = text[start..end].find("-----BEGIN ")? + start;
    let first = p.f.string_at(at).map(|s| s.0).or_else(|| text[start..at].rfind(['"', '\'']).map(|q| q + start)).unwrap_or(at);
    let before = &text[first..at];
    let i = p.before(first as i64);
    let said = if !before.trim_matches(['"', '\'', '`', '<', '~', '-', '\n', '\r', ' ', '\t']).is_empty() && !before.contains('\n') {
        "test_data"
    } else if p.char(i) == b':' || p.cut(i - 1, i + 1) == "=>" {
        "field"
    } else {
        return None;
    };
    (!handed_on(p, first as i64)).then_some(("not_established", said))
}

/// `text = "..."` and `callback(text)`: the text, or the record it is in, stands in a call, or its name does, in this file.
fn handed_on(p: &Places, first: i64) -> bool {
    if !around(p, first).is_empty() {
        return true;
    }
    let (mut first, mut opener) = (first, p.opener(first));
    while opener >= 0 && (p.char(opener) == b'[' || p.char(opener) == b'{' && p.block(opener) == "literal") {
        (first, opener) = (opener, p.opener(opener));
    }
    let i = p.before(first);
    let name = if p.char(i) == b'=' { p.word_before(i).to_string() } else { String::new() };
    !name.is_empty()
        && p.f.bare.match_indices(name.as_str()).any(|(at, _)| {
            let at = at as i64;
            !letter(p.char(at - 1)) && !letter(p.char(at + name.len() as i64)) && !around(p, at).is_empty()
        })
}

fn text_of<'v>(row: &'v Value, key: &str) -> &'v str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

fn of_code(p: &Places, row: &Value, line: usize) -> Option<Said> {
    let (start, end) = p.f.span(line);
    let (family, reason, test) = (text_of(row, "algorithm"), text_of(row, "use_reason"), row["in_test_code"] == true);
    if PUBLIC_KEY.contains(&family) || family == "Schnorr" {
        let said = of_a_library(p, start as i64, end as i64);
        if !said.is_empty() {
            return Some(("mention", said));
        }
    }
    if matches!(reason, "constant_of_an_operation" | "consumer_not_seen") && looked_up(p, start, end, family) {
        return Some(("mention", "lookup"));
    }
    if row["use"] != "use" {
        return None;
    }
    if crate::post::truthy(row.get("certificate")) {
        return if test { kept_in_a_test(p, start, end) } else { None }.or_else(|| kept::of_code(p, row, line));
    }
    if reason == "option" {
        if let Some(at) = key_at(p, start, end, "alg")
            && around(p, at).iter().any(|name| JSON.contains(&name.as_str()))
            && !signs(p)
        {
            return Some((if test { "mention" } else { "not_established" }, "unsigned_token"));
        }
        for key in ["keyType", "key_type"] {
            if let Some(name) = key_at(p, start, end, key).and_then(|at| around(p, at).into_iter().next()) {
                let words = words_of(&name);
                let any = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
                if (any(&STORES) || any(&["record"])) && !any(&MAKES) && !any(&["keypair"]) {
                    return Some(("mention", "stored"));
                }
            }
        }
    }
    if matches!(p.ext(), ".rb" | ".rake" | ".php") && ends_a_text(p, line, start, end, family) {
        return Some(("mention", "text"));
    }
    if matches!(p.ext(), ".cs" | ".java" | ".kt" | ".ts") && reason == "creates" && returns_settings(p, start as i64, end as i64) {
        return Some(("mention", "settings_object"));
    }
    if PUBLIC_KEY.contains(&family) { kept::of_code(p, row, line) } else { None }
}

/// Whether the line names the family in the path of a source file alone: `- 'src/hash/sha1_block.rb'`.
fn is_file_name(line: &str, family: &str) -> bool {
    let line: String = line.chars().map(|c| if c.is_ascii() { c } else { '\u{1}' }).collect();
    let b = line.as_bytes();
    let found: Vec<i64> = hits(&line, &line.to_ascii_lowercase(), 0, line.len(), family).into_iter().filter(|h| *h >= 0).collect();
    !found.is_empty() && found.iter().all(|h| {
        let (mut from, mut to) = (*h as usize, *h as usize);
        while from > 0 && !b" \t\"',:=[]{}<>".contains(&b[from - 1]) {
            from -= 1;
        }
        while to < b.len() && !b" \t\"',:=[]{}<>\r\n".contains(&b[to]) {
            to += 1;
        }
        let path = line[from..to].replace("\\.", ".");
        let path = path.trim_end_matches(['$', ')']);
        let low = path.to_ascii_lowercase();
        path.contains('/') && (SOURCE.iter().any(|s| low.ends_with(s)) || low.ends_with(".lua") || path.contains('*'))
    })
}

/// Lower the rows that are no use of their family, and count `use_counts` again.
pub fn label(evidence: &mut Map<String, Value>, counts: &mut Value, root: &Path) {
    let read = |path: &str| std::fs::read(root.join(path)).ok().map(|raw| crate::text::splitlines(&crate::text::decode_text(&raw)));
    let lowered = lower(evidence, &read);
    if lowered.is_empty() {
        return;
    }
    let mut of_library: Vec<(String, usize)> = vec![];
    let mut moves = vec![];
    for (category, i, said, there) in lowered {
        let row = &mut evidence[&category][i];
        row["use"] = json!(said.0);
        row["use_reason"] = json!(said.1);
        if let Some(there) = there {
            moves.push((if category == "iac" { "iac" } else { "source_code" }, i, there));
        }
        if OF_A_LIBRARY.contains(&said.1) {
            of_library.push((category, i));
        }
    }
    moves.sort_by_key(|m| (m.0, m.1));
    to_their_uses(evidence, moves, &mut of_library);
    // Not lost: a family with no other row that is a use or open stays open.
    let open: BTreeSet<String> = evidence.values().filter_map(Value::as_array).flatten().filter(|r| matches!(text_of(r, "use"), "use" | "not_established")).map(|r| text_of(r, "algorithm").to_string()).collect();
    for (category, i) in of_library {
        let row = &mut evidence[&category][i];
        let family = text_of(row, "algorithm");
        if !open.contains(family) && !COVERED_BY.iter().any(|(k, by)| *k == family && by.iter().any(|f| open.contains(*f))) {
            row["use"] = json!("not_established");
        }
    }
    count(evidence, counts);
}

/// The line that hands the constant to an operation is the use: its own row, or one more behind the constant's.
pub(crate) fn to_their_uses(evidence: &mut Map<String, Value>, moves: Vec<(&str, usize, Move)>, others: &mut [(String, usize)]) {
    for category in ["source_code", "iac", "ssh_kex", "tls_groups", "embedded_keys"] {
        let Some(rows) = evidence.get_mut(category).and_then(Value::as_array_mut) else { continue };
        let mut more = 0;
        for (_, i, (path, line, name, text)) in moves.iter().filter(|m| m.0 == category) {
            let mut new = rows[i + more].clone();
            rows[i + more]["used_at"] = json!(format!("{path}:{}", line + 1));
            let same = |r: &Value| r["path"] == json!(path) && r["algorithm"] == new["algorithm"] && r["line"] == json!(line + 1) && !matches!(text_of(r, "evidence_kind"), "comment" | "ban");
            let there: Vec<usize> = rows.iter().enumerate().filter(|(_, r)| same(r)).map(|(n, _)| n).collect();
            let row = match there.first() {
                Some(_) if there.iter().any(|n| rows[*n]["use"] == "use") => continue,
                Some(first) => &mut rows[*first],
                None => {
                    let other = new["path"] != json!(path);
                    new.as_object_mut().unwrap().retain(|k, _| k != "operation" && k != "used_at" && !k.starts_with("certificate") && !(other && k.starts_with("owners")));
                    new["path"] = json!(path);
                    new["line"] = json!(line + 1);
                    new["excerpt"] = json!(text);
                    let own = crate::post::role_and_operation(&new); // of its own line, not of the constant's
                    new["description"] = json!(format!("{}; read through the constant {name}", text_of(&new, "description")));
                    new.as_object_mut().unwrap().extend(own);
                    more += 1;
                    rows.insert(i + more, new);
                    others.iter_mut().filter(|o| o.0 == category && o.1 >= i + more).for_each(|o| o.1 += 1);
                    &mut rows[i + more]
                }
            };
            row["use"] = json!("use");
            row["use_reason"] = json!("constant_of_an_operation");
        }
    }
}

fn lower(evidence: &Map<String, Value>, read: &Read) -> Vec<(String, usize, Said, Option<Move>)> {
    let mut by_file: HashMap<String, Vec<(String, usize)>> = HashMap::new();
    for category in ["source_code", "iac"] {
        for (i, row) in evidence.get(category).and_then(Value::as_array).into_iter().flatten().enumerate() {
            if matches!(text_of(row, "use"), "use" | "not_established") && !text_of(row, "algorithm").is_empty() && row["line"].is_i64() {
                by_file.entry(text_of(row, "path").to_string()).or_default().push((category.to_string(), i));
            }
        }
    }
    let mut paths: Vec<String> = by_file.keys().cloned().collect();
    paths.sort();
    let answers = crate::text::par_map(&paths, |path| {
        let Some(lines) = read(path) else { return vec![] };
        let ext = crate::preproc::suffix_lower(path);
        let tree = crate::bodies::Tree::new(&[], Path::new(""), verb);
        let mut file: Option<Places> = None;
        let mut out = vec![];
        for (category, i) in &by_file[path] {
            let row = &evidence[category][*i];
            let Some(line) = row["line"].as_i64().filter(|n| *n > 0 && *n as usize <= lines.len()).map(|n| n as usize - 1) else { continue };
            if lines[line].chars().count() > LONGEST_LINE {
                continue;
            }
            if !label_code(&ext) {
                if SETTINGS_OF_TOOLS.contains(&ext.as_str()) && matches!(text_of(row, "use_reason"), "not_settled" | "setting") && is_file_name(&lines[line], text_of(row, "algorithm")) {
                    out.push((category.clone(), *i, ("mention", "file_name"), None));
                } else if row["use"] == "use" && (PUBLIC_KEY.contains(&text_of(row, "algorithm")) || crate::post::truthy(row.get("certificate")))
                    && let Some(said) = kept::of_data(path, &ext, &lines, line, row)
                {
                    out.push((category.clone(), *i, said, None));
                }
                continue;
            }
            let p = file.get_or_insert_with(|| {
                let p = Places::new(&lines.join("\n"), &ext, path, &tree);
                p.by_name.set(true); // the tree is not asked
                p
            });
            let said = of_code(p, row, line);
            if matches!(said, None | Some(("not_established", "key_material"))) && row["use"] == "use" && PUBLIC_KEY.contains(&text_of(row, "algorithm"))
                && let Some((there, name)) = kept::moved(p, row, line)
            {
                let text = lines[there].trim().chars().take(200).collect();
                out.push((category.clone(), *i, ("mention", "constant"), Some((path.to_string(), there, name, text))));
            } else if let Some(said) = said {
                out.push((category.clone(), *i, said, None));
            }
        }
        out
    });
    answers.into_iter().flatten().collect()
}

/// `uint32_t arc4random(void);` and the body of it are no call: the rows of the hash and cipher section.
pub fn declarations(section: &mut Value, root: &Path) {
    let tree = crate::bodies::Tree::new(&[], Path::new(""), verb);
    let mut by_file: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, row) in section["places"].as_array().into_iter().flatten().enumerate() {
        if row["use"] == "use" && row["how"] == "call" && row["line"].is_i64() && cpp(&crate::preproc::suffix_lower(text_of(row, "path"))) {
            by_file.entry(text_of(row, "path").to_string()).or_default().push(i);
        }
    }
    let mut found = vec![];
    for (path, rows) in &by_file {
        let Ok(raw) = std::fs::read(root.join(path)) else { continue };
        let ext = crate::preproc::suffix_lower(path);
        let p = Places::new(&crate::text::splitlines(&crate::text::decode_text(&raw)).join("\n"), &ext, path, &tree);
        for i in rows {
            let row = &section["places"][*i];
            let line = row["line"].as_i64().unwrap();
            if line < 1 || line as usize > p.f.starts.len() {
                continue;
            }
            let (start, end) = p.f.span(line as usize - 1);
            if end - start > LONGEST_LINE {
                continue;
            }
            let said: Vec<bool> = p.calls(start as i64, end as i64).into_iter().filter(|(name, _)| p.last(*name) == text_of(row, "symbol")).map(|(name, opener)| p.defines(name.0, name.1, opener) && !p.member(name.0)).collect();
            if !said.is_empty() && said.iter().all(|x| *x) {
                found.push(*i);
            }
        }
    }
    if found.is_empty() {
        return;
    }
    for i in found {
        section["places"][i]["use"] = json!("mention");
        section["places"][i]["use_reason"] = json!("declaration");
    }
    let rows = Map::from_iter([("symmetric".to_string(), section["places"].take())]);
    count(&rows, &mut section["use_counts"]);
    section["places"] = rows.into_iter().next().unwrap().1;
}

/// Whether the letters at `at` are digits of a hexadecimal number: `ed448c02` between others, `0xed25519a`, a digest.
fn is_number(line: &str, at: usize, name: &str) -> bool {
    let b = line.as_bytes();
    let (mut from, mut to) = (at, at + name.len());
    while from > 0 && letter(b[from - 1]) {
        from -= 1;
    }
    while to < b.len() && letter(b[to]) {
        to += 1;
    }
    let run = &b[from..to];
    if run.starts_with(b"0x") || run.starts_with(b"0X") {
        return run[2..].iter().all(|c| c.is_ascii_hexdigit() || b"_uUlL".contains(c));
    }
    if run.len() == name.len() || !run.iter().all(u8::is_ascii_hexdigit) || run.iter().any(u8::is_ascii_lowercase) && run.iter().any(u8::is_ascii_uppercase) {
        return false;
    }
    let (before, after) = (from.checked_sub(1).map_or(0, |i| b[i]), b.get(to).copied().unwrap_or(0));
    if before == b'#' || from >= 2 && &b[from - 2..from] == b"\\x" || run.len() >= 16 || after == b'-' && run.len() == 8 {
        return true;
    }
    let (mut others, mut i) = (0, 0);
    while i < b.len() {
        if !letter(b[i]) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && letter(b[j]) {
            j += 1;
        }
        let word = &b[i..j];
        others += (i != from && word.len() >= 5 && word.iter().all(u8::is_ascii_hexdigit) && word.iter().any(u8::is_ascii_digit)) as usize;
        i = j;
    }
    let alone = (from == 0 || b"'\"` ".contains(&before)) && (to == b.len() || b"'\"`\r".contains(&after));
    others >= 2 || alone && b[from..at].iter().chain(&b[at + name.len()..to]).any(u8::is_ascii_digit)
}

/// Take a family out of a line that spells it only inside hexadecimal numbers.
pub fn numbers(rows: &mut [crate::detect::Finding], root: &Path) {
    let mut texts: HashMap<String, Option<Vec<String>>> = HashMap::new();
    for row in rows {
        let name = match row.algorithm.as_str() {
            "Ed25519" => "ed25519",
            "Ed448" => "ed448",
            _ => continue,
        };
        if matches!(row.evidence_kind.as_str(), "comment" | "ban") {
            continue;
        }
        let lines = texts.entry(row.path.clone()).or_insert_with_key(|path| std::fs::read(root.join(path)).ok().map(|raw| crate::text::splitlines(&crate::text::decode_text(&raw))));
        let Some(line) = lines.as_ref().and_then(|l| l.get(row.line.wrapping_sub(1))).filter(|l| l.chars().count() <= LONGEST_LINE) else { continue };
        let low = line.to_ascii_lowercase();
        let (mut from, mut found, mut all) = (0, false, true);
        while let Some(at) = low[from..].find(name).map(|i| i + from) {
            found = true;
            all &= is_number(line, at, name);
            from = at + 1;
        }
        if found && all && !low.contains("eddsa") {
            row.set_kind("comment");
            row.extra.insert("not_a_use_rule".into(), json!("number"));
        }
    }
}
