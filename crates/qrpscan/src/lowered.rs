//! `lowered.py`: four places where a row said `use` and the line shows that this algorithm does nothing there (W26, W28): a
//! name in the key, the message or the data of a call whose algorithm another argument chooses, DES
//! beside triple DES, an empty structure or a context of libsecp256k1, a command line in a text that nothing runs. It only
//! lowers. A port function by function; the reasons are written there.

use crate::declared::LONGEST_LINE;
use crate::notuse::{CONTROL, ERRORS, ITERATES, Places, SCRIPT, any_in, assigns, hits, is_in, label_code, split, verb, words_of, wordy};
use crate::proven::REASON;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

/// Every `typedef struct` of the library's headers.
const STRUCTURES: &[&str] = &["secp256k1_context", "secp256k1_ecdsa_recoverable_signature", "secp256k1_ecdsa_signature", "secp256k1_keypair",
    "secp256k1_musig_aggnonce", "secp256k1_musig_keyagg_cache", "secp256k1_musig_partial_sig", "secp256k1_musig_pubnonce",
    "secp256k1_musig_secnonce", "secp256k1_musig_session", "secp256k1_pubkey", "secp256k1_schnorrsig_extraparams", "secp256k1_scratch_space",
    "secp256k1_xonly_pubkey"];
const CONTEXTS: &[&str] = &["secp256k1_context_create", "secp256k1_context_preallocated_create"];
/// Words of a call that runs a command line.
const RUNS: &[&str] = &["arg", "args", "bash", "call", "check_output", "cmd", "combinedoutput", "command", "commands", "eval", "exe", "exec", "execute", "executes",
    "getoutput", "getstatusoutput", "gpg", "invoke", "keytool", "launch", "openssl", "passthru", "popen", "powershell", "proc_open", "process",
    "pwsh", "run", "runner", "runs", "sh", "shell", "spawn", "ssh", "subprocess", "sudo", "system", "zsh"];
/// Calls whose value still holds the text.
const CARRIES: &[&str] = &["add", "append", "array", "arrayof", "arrays", "aslist", "box", "bytes", "concat", "dedent", "echo", "extend", "f",
    "fields", "format", "from", "into", "join", "list", "listof", "of", "ok", "push", "quote", "replace", "shlex", "some", "split", "splitn",
    "sprintf", "str", "string", "strings", "strip", "to_string", "tostring", "trim", "trimindent", "trimmargin", "vec"];
const BINDS: &[&str] = &["const", "let", "val", "var"];
const LOOP: &[&str] = &["as", "auto", "const", "each", "final", "for", "foreach", "in", "let", "mut", "of", "range", "str", "string", "val", "var"];
const ADDS: &[&str] = &["add", "append", "extend", "push"];
/// Statements without brackets that say or ask something.
const SAYS: &[&str] = &["assert", "case", "die", "echo", "elif", "elsif", "fail", "if", "panic", "print", "puts", "raise", "throw", "unless", "warn", "when", "while"];
/// What a row says of a name that is handed to a call.
const AS_ARGUMENT: &[&str] = &["argument", "argument_of_an_operation", "key_of_an_operation", "not_settled", "option"];
const DEEP: usize = 4;
const AT_MOST: usize = 200;
const BLANK: [char; 4] = [' ', '\t', '\r', '\n'];

fn tokens(p: &Places, start: i64, end: i64) -> Vec<(i64, i64)> {
    let (mut out, mut i) = (vec![], start);
    while i < end {
        let mut j = i;
        while j < end && wordy(p.char(j)) {
            j += 1;
        }
        if j > i {
            out.push((i, j));
        }
        i = j + 1;
    }
    out
}

/// `DES_ecb3_encrypt`, `DES_ede3_cbc_encrypt`, `DES_ede2_cbc_encrypt`.
fn is_triple(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let rest = low.strip_prefix('_').unwrap_or(&low);
    ["des_ecb3_", "des_ede2_", "des_ede3_"]
        .iter()
        .find_map(|k| rest.strip_prefix(k))
        .is_some_and(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

/// Whether every word of DES on this line belongs to a call of triple DES that has its own row.
fn of_triple(p: &Places, start: i64, end: i64, threes: &HashSet<i64>) -> bool {
    let mut found = false;
    for (a, b) in tokens(p, start, end) {
        let name = p.cut(a, b);
        if !name.to_ascii_lowercase().split('_').any(|w| w == "des") {
            continue;
        }
        let called = p.char(p.after(b)) == b'(';
        let mut at = -1;
        if is_triple(name) && called {
            at = a;
        } else if called {
            return false;
        } else {
            let mut opener = p.opener(a);
            while opener >= 0 && at < 0 && p.char(opener) == b'(' {
                if let Some(c) = p.callee(opener).filter(|c| is_triple(p.last(*c))) {
                    at = c.0;
                }
                opener = p.opener(opener);
            }
        }
        if at < 0 || !threes.contains(&(p.f.line_of(at as usize) as i64 + 1)) {
            return false;
        }
        found = true;
    }
    found
}

/// Whether the line only makes a context or a structure without a value.
fn empty_secp(p: &Places, start: i64, end: i64) -> bool {
    let mut found = false;
    for (a, b) in tokens(p, start, end) {
        let name = p.cut(a, b);
        let low = name.to_lowercase();
        if !["secp256k1", "ecdsa", "schnorr"].iter().any(|s| low.contains(s)) {
            continue;
        }
        let mut n = p.after(b);
        if is_in(CONTEXTS, name) {
            found = true;
        } else if is_in(STRUCTURES, name) {
            if p.cut(n, n + 5) == "::new" {
                n = p.after(n + 5);
            }
            if matches!(p.char(n), b'(' | b'{') {
                if !p.cut(n + 1, p.close(n)).trim_matches(BLANK).is_empty() {
                    return false;
                }
                found = true;
            }
        } else if matches!(p.char(n), b'(' | b'.' | b'-') || p.cut(n, n + 2) == "::" {
            return false; // something else of the library, or of an object named after it
        }
    }
    found
}

fn is_run(p: &Places, called: (i64, i64)) -> bool {
    let last = p.last(called);
    let segments = p.segments(called.0, called.1);
    let of_net = matches!(segments[..], [.., a, b] if a.eq_ignore_ascii_case("process") && b.eq_ignore_ascii_case("start")); // .NET
    any_in(&words_of(last), RUNS) || is_in(RUNS, &last.to_lowercase()) || of_net
}

/// What the brackets around a value do with it: `runs`, `text`, `on` (the value goes further out), `stop` or `unknown`.
fn kind(p: &Places, at: i64, opener: i64) -> &'static str {
    match p.char(opener) {
        b'[' => return "on",
        b'{' if p.block(opener) != "literal" => return "stop",
        b'{' => return if p.key(opener, at).is_empty() { "on" } else { "unknown" },
        _ => {}
    }
    let Some(called) = p.callee(opener) else { return "on" };
    let last = p.last(called);
    let low = last.to_lowercase();
    if is_in(CONTROL, &low) || is_in(BINDS, &low) {
        return "stop";
    }
    if is_in(CARRIES, &low) {
        return "on";
    }
    let does = p.does(called);
    if matches!(does, "log" | "compare") || any_in(&words_of(last), ERRORS) || p.ext() == ".go" && matches!(p.cut(called.0, called.1), "t.Run" | "b.Run") {
        return "text";
    }
    if is_run(p, called) {
        "runs"
    } else if does == "test" {
        "text"
    } else {
        "unknown"
    }
}

/// The names a value that starts here is given to: by an assignment, or by the loop that goes over it.
fn bound_to(p: &Places, at: i64) -> Vec<String> {
    let statement = p.statement(at);
    if matches!(p.first_word(statement), "for" | "foreach") {
        let mut stop = statement;
        while !matches!(p.char(stop), b'{' | b'\n' | 0) {
            stop += 1;
        }
        let names: BTreeSet<&str> = split(p.cut(statement, stop)).into_iter().filter(|w| !is_in(LOOP, &w.to_lowercase()) && !w.as_bytes()[0].is_ascii_digit()).collect();
        return names.into_iter().map(str::to_string).collect();
    }
    let head = p.cut(statement, at);
    let Some(equals) = assigns(head) else { return vec![] };
    let mut left = head[..equals].trim_end_matches([' ', '\t', '\r', '\n', ':', '+', '.', '?', '|']);
    if let Some(colon) = left.find(':')
        && !left[colon..].starts_with("::")
    {
        left = &left[..colon]; // msg: str = ..., let make: &str = ...
    }
    split(left).last().map(|w| w.to_string()).into_iter().collect()
}

/// The name of the function that returns what stands here: `def key_cmd():`, `func keyCmd() string {`.
fn given_back(p: &Places, at: i64) -> Option<String> {
    let (what, start, _) = p.scope(at);
    if what != "function" {
        return None;
    }
    let (begin, end) = if p.ext() == ".py" { (start, p.header_end(start)) } else { (p.statement(p.before(start)), start) };
    (begin..end).filter(|i| p.char(*i) == b'(').map(|i| p.word_before(i)).find(|w| !matches!(*w, "" | "func" | "function" | "fn" | "def" | "fun")).map(str::to_string)
}

/// Where the value that starts at `at` goes: `runs`, `unknown` or `text`.
fn sent(p: &Places, at: i64, seen: &mut HashSet<String>, depth: usize) -> &'static str {
    let (mut at, mut onto) = (at, vec![]);
    for _ in 0..16 {
        if is_in(RUNS, &p.word_before(at).to_lowercase()) {
            return "runs"; // system "openssl ...": a call without brackets
        }
        let opener = p.opener(at);
        if opener < 0 {
            break;
        }
        match kind(p, at, opener) {
            "stop" => break,
            "on" => {}
            said => return said,
        }
        let called = if p.char(opener) == b'(' { p.callee(opener) } else { None };
        at = called.map_or(opener, |c| c.0);
        if let Some(c) = called
            && let [.., of, last] = p.segments(c.0, c.1)[..]
            && is_in(ADDS, &last.to_lowercase())
        {
            onto = vec![of.to_string()]; // cmds.append("openssl ..."): read on where the list is read
        }
    }
    let head = p.cut(p.statement(at), at);
    if assigns(head).is_some_and(|equals| {
        let left = head[..equals].trim_end_matches(BLANK).to_lowercase();
        left.ends_with(".arguments") || left.ends_with(".args") // ProcessStartInfo.Arguments, Process.arguments of Foundation, Cmd.Args of Go
    }) {
        return "runs";
    }
    let mut best = "text";
    onto.extend(bound_to(p, at));
    let first = p.first_word(p.statement(at));
    if first == "return" || onto.is_empty() && depth == 0 && !is_in(SAYS, &first.to_lowercase()) {
        best = "unknown"; // the last value of a function in Rust and Ruby too
        onto.extend(given_back(p, at));
    }
    if depth < DEEP {
        for name in onto {
            if seen.insert(name.clone()) {
                match of_variable(p, &name, seen, depth + 1) {
                    "runs" => return "runs",
                    "unknown" => best = "unknown",
                    _ => {}
                }
            }
        }
    }
    best
}

/// Whether the name that ends before `n` gets its value here: `cmd = `, `cmd := `, `cmd: str = `, `hint string = `.
fn is_given(p: &Places, mut n: i64) -> bool {
    while wordy(p.char(n)) || matches!(p.char(n), b' ' | b'\t' | b':' | b'&' | b'<' | b'>' | b'[' | b']' | b'*' | b'\'' | b'?' | b'|') {
        n += 1;
    }
    p.char(n) == b'=' && !matches!(p.char(n + 1), b'=' | b'>' | b'~') && !matches!(p.char(n - 1), b'<' | b'>' | b'!')
}

/// What the places of the file that read this variable do with it, in the code and between the marks of a string.
fn of_variable(p: &Places, name: &str, seen: &mut HashSet<String>, depth: usize) -> &'static str {
    let text = p.f.text.as_bytes();
    let (mut best, mut count, mut read) = ("text", 0, false);
    for i in memchr::memmem::find_iter(text, name.as_bytes()) {
        if count >= AT_MOST {
            break;
        }
        let j = i + name.len();
        if i > 0 && wordy(text[i - 1]) || text.get(j).is_some_and(|c| wordy(*c)) {
            continue;
        }
        let mut said = "";
        if let Some((a, b)) = p.f.string_at(i) {
            if name.starts_with('$') || matches!(text[i - 1], b'$' | b'{') {
                said = of_a_string(p, a, b, seen, depth);
                read = true;
            }
        } else if p.cut(i as i64, j as i64) == name {
            count += 1;
            let (start, end) = p.chain(i as i64);
            let (last, n, member) = (p.last((start, end)), p.after(end), end > j as i64);
            let step = is_given(p, n);
            read |= !step;
            if p.char(n) == b'(' && member && is_run(p, (start, end)) {
                said = "runs"; // cmd.execute()
            } else if p.char(n) == b'(' && member && is_in(ITERATES, last) {
                // steps.forEach(s => execSync(s))
                said = if p.calls(n + 1, p.close(n)).into_iter().any(|(c, _)| is_run(p, c)) { "runs" } else { "unknown" };
            } else if !step {
                said = sent(p, start, seen, depth);
            }
        }
        match said {
            "runs" => return "runs",
            "unknown" => best = "unknown",
            _ => {}
        }
    }
    if read { best } else { "unknown" }
}

fn of_a_string(p: &Places, a: usize, b: usize, seen: &mut HashSet<String>, depth: usize) -> &'static str {
    let value = &p.f.text[a..b];
    let head: String = value.chars().take(12).collect();
    if value.trim_start_matches(|c| "rbfuRBFU@$#\"'`".contains(c)).starts_with('!') && head.contains("#!") {
        return "runs"; // the text of a script
    }
    if value.starts_with('`') && (matches!(p.ext(), ".rb" | ".rake" | ".php" | ".pl" | ".pm") || a > 0 && p.f.text.as_bytes()[a - 1] == b'$') {
        return "runs"; // `openssl ...` of Ruby and PHP, $`...` of zx
    }
    let mut n = p.after(b as i64);
    while p.char(n) == b'.' {
        let method = p.after(n + 1);
        let mut end = method;
        while wordy(p.char(end)) {
            end += 1;
        }
        let opener = p.after(end);
        if p.char(opener) != b'(' {
            break;
        }
        if end > method && is_run(p, (method, end)) {
            return "runs"; // "openssl ...".execute()
        }
        n = p.after(p.close(opener) + 1);
    }
    sent(p, a as i64, seen, depth)
}

/// The label of a command line that nothing runs, or None.
fn of_command(p: &Places, start: usize, end: usize, family: &str) -> Option<(&'static str, &'static str)> {
    let found: Vec<usize> = hits(&p.f.text, &p.low, start, end, family).into_iter().filter(|h| *h >= 0).map(|h| h as usize).collect();
    let strings: BTreeSet<(usize, usize)> = if found.is_empty() {
        p.f.strings.iter().copied().filter(|s| s.0 < end && s.1 > start).collect()
    } else {
        found.iter().filter_map(|h| p.f.string_at(*h)).collect()
    };
    if strings.is_empty() || found.iter().any(|h| p.f.string_at(*h).is_none() && !matches!(p.f.code.as_bytes()[*h], b' ' | b'\t')) {
        return None;
    }
    let said: Vec<&str> = strings.into_iter().map(|(a, b)| of_a_string(p, a, b, &mut HashSet::new(), 0)).collect();
    if said.contains(&"runs") {
        return None;
    }
    Some(if said.contains(&"unknown") { ("not_established", REASON) } else { ("mention", "text") })
}

fn text_of<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap_or("")
}

/// Whether the row says of a name that it is handed to a call.
fn handed_on(category: &str, row: &Value) -> bool {
    category == "source_code" && is_in(AS_ARGUMENT, text_of(row, "use_reason")) && row["use"] != "mention" && row["line"].is_i64()
        && !text_of(row, "description").contains("; read through ")
}

/// Whether every word of the family on the line stands in a string that is a key, a message or data.
fn is_data(text: &str, low: &str, data: &[(usize, usize)], start: usize, end: usize, family: &str) -> bool {
    let found: Vec<usize> = hits(text, low, start, end, family).into_iter().filter_map(|h| usize::try_from(h).ok()).collect();
    !found.is_empty() && found.iter().all(|h| data.iter().any(|(a, b)| a <= h && h < b))
}

/// Whether a member of a JSON object names the hash of a Git object whose id is another member of that object.
fn is_recorded_id(lines: &[String], line: usize) -> bool {
    static M: OnceLock<[Regex; 4]> = OnceLock::new();
    let [pair, git, hash, its_id] = M.get_or_init(|| {
        [r#"\A[ \t]*"([^"\\]*)"[ \t]*:[ \t]*"([^"\\]*)"[ \t]*,?[ \t\r]*\z"#, r"(?:\A|[^a-z])git[_. -]?(blob|commit|tree|tag|object)", r"\A(?:git[_-]?)?sha-?(1|256)\z",
            r"\A(?:[_. -]?(?:object|id|hash))*[_. -]?(?:algorithm|algo|hash|type|format)\z"] // not `git_commit_signature_hash`
            .map(|p| Regex::new(p).unwrap())
    });
    let member = |low: &str| pair.captures(low).unwrap().map(|m| (m[1].to_string(), m[2].to_string()));
    let object = |key: &str| git.captures(key).unwrap().map(|m| m[1].to_string());
    let Some((key, value)) = member(&lines[line].to_lowercase()) else { return false };
    let (Some(of), Some(by)) = (object(&key), hash.captures(value.as_str()).unwrap()) else { return false };
    let after = git.find(&key).unwrap().unwrap().end();
    if !its_id.is_match(&key[after..]).unwrap() {
        return false;
    }
    let size = if &by[1] == "1" { 40 } else { 64 };
    for step in [-1i64, 1] {
        let (mut k, mut depth) = (line as i64 + step, 0i64);
        while k >= 0 && (k as usize) < lines.len() && (k - line as i64).abs() <= 60 {
            let low = lines[k as usize].to_lowercase();
            if let Some((key, value)) = member(&low).filter(|_| depth == 0) {
                if object(&key).as_ref() == Some(&of) && value.len() == size && value.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
                    return true;
                }
            } else {
                depth += low.chars().map(|c| match c { '{' | '[' => 1, '}' | ']' => -1, _ => 0 }).sum::<i64>() * step;
                if depth < 0 {
                    break;
                }
            }
            k += step;
        }
    }
    false
}

pub fn label(evidence: &mut Map<String, Value>, counts: &mut Value, root: &Path) {
    let mut threes: HashMap<(&str, &str), HashSet<i64>> = HashMap::new();
    let in_use = |row: &Value| row["use"] == "use" && row["line"].is_i64() && row["path"].is_string();
    for (category, items) in evidence.iter() {
        for row in items.as_array().into_iter().flatten().filter(|r| in_use(r) && r["algorithm"] == "3DES") {
            threes.entry((category, text_of(row, "path"))).or_default().insert(row["line"].as_i64().unwrap());
        }
    }
    let mut by_file: HashMap<String, Vec<(&str, usize)>> = HashMap::new();
    for (category, items) in evidence.iter() {
        for (i, row) in items.as_array().into_iter().flatten().enumerate().filter(|(_, r)| in_use(r) || handed_on(category, r)) {
            let (path, family) = (text_of(row, "path"), text_of(row, "algorithm"));
            let ext = crate::preproc::suffix_lower(path);
            let asked = row["use_reason"] == "command" || matches!(family, "ECDSA" | "Schnorr") || family == "DES" && threes.contains_key(&(category.as_str(), path));
            if handed_on(category, row) || in_use(row) && row["use_reason"] == "setting" && ext == ".json" || asked && label_code(&ext) && ext != ".json" && !is_in(SCRIPT, &ext) {
                by_file.entry(path.to_string()).or_default().push((category, i));
            }
        }
    }
    let mut paths: Vec<String> = by_file.keys().cloned().collect();
    paths.sort();
    let answers = crate::text::par_map(&paths, |path| {
        let mut out = vec![];
        let Ok(raw) = std::fs::read(root.join(path)) else { return out };
        let lines = crate::text::splitlines(&crate::text::decode_text(&raw));
        let ext = crate::preproc::suffix_lower(path);
        let tree = crate::bodies::Tree::new(&[], Path::new(""), verb);
        let mut file: Option<Places> = None;
        // The text, in small letters, where each line begins, and the strings that are data.
        let mut data: Option<(String, String, Vec<usize>, Vec<(usize, usize)>)> = None;
        for (category, i) in &by_file[path] {
            let row = &evidence[*category][*i];
            let (line, family, command) = (row["line"].as_i64().unwrap() - 1, text_of(row, "algorithm"), row["use_reason"] == "command");
            if handed_on(category, row) {
                let (text, low, starts, spans) = data.get_or_insert_with(|| {
                    let text = crate::symuse::ascii(&lines.join("\n"));
                    let mut starts = vec![0];
                    starts.extend(lines.iter().scan(0, |at, x| {
                        *at += x.chars().count() + 1;
                        Some(*at)
                    }));
                    let spans = crate::symuse::data_strings(path, &text);
                    (text.clone(), text.to_ascii_lowercase(), starts, spans)
                });
                let n = usize::try_from(line).unwrap_or(usize::MAX);
                if !spans.is_empty() && n < starts.len() - 1 && is_data(text, low, spans, starts[n], starts[n + 1] - 1, family) {
                    out.push((category.to_string(), *i, "mention", "text"));
                    continue;
                }
            }
            if in_use(row) && row["use_reason"] == "setting" && ext == ".json" {
                let n = usize::try_from(line).unwrap_or(usize::MAX);
                if lines.get(n).is_some_and(|x| x.chars().count() <= LONGEST_LINE) && is_recorded_id(&lines, n) {
                    out.push((category.to_string(), *i, "mention", "recorded_id"));
                }
                continue;
            }
            let asked = command || matches!(family, "ECDSA" | "Schnorr") || family == "DES" && threes.contains_key(&(*category, path.as_str()));
            if row["use"] != "use" || !asked || !label_code(&ext) || ext == ".json" || is_in(SCRIPT, &ext) {
                continue;
            }
            let Some(there) = usize::try_from(line).ok().and_then(|n| lines.get(n)) else { continue };
            if there.chars().count() > LONGEST_LINE || !command && family != "DES" && !there.contains("secp256k1_") {
                continue;
            }
            let p = file.get_or_insert_with(|| {
                let p = Places::new(&lines.join("\n"), &ext, path, &tree);
                p.by_name.set(true); // the tree is not asked
                p
            });
            let (start, end) = p.f.span(line as usize);
            let less = if command {
                of_command(p, start, end, family)
            } else if family == "DES" {
                of_triple(p, start as i64, end as i64, &threes[&(*category, path.as_str())]).then_some(("mention", "wrong_family"))
            } else {
                empty_secp(p, start as i64, end as i64).then_some(("mention", "type"))
            };
            if let Some((label, reason)) = less {
                out.push((category.to_string(), *i, label, reason));
            }
        }
        out
    });
    let answers: Vec<_> = answers.into_iter().flatten().collect();
    if answers.is_empty() {
        return;
    }
    for (category, i, label, reason) in answers {
        let row = evidence[&category][i].as_object_mut().unwrap();
        row.insert("use".into(), json!(label));
        row.insert("use_reason".into(), json!(reason));
        row.shift_remove("use_shown_by");
    }
    crate::unseen::count(evidence, counts);
}

/// The same on the rows of the hash and cipher section.
pub fn label_symmetric(section: &mut Value, root: &Path) {
    let mut rows = Map::from_iter([("symmetric".to_string(), section["places"].take())]);
    label(&mut rows, &mut section["use_counts"], root);
    section["places"] = rows.into_iter().next().unwrap().1;
}
