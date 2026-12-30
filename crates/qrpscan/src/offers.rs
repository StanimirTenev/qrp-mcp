//! `offers.py`: a list of defaults is a setting. An SSH algorithm list or a TLS group list kept in the code is followed,
//! through the names it is given, to the option or the call that takes it; the row is then a use with the reason
//! `offered`. A list that is compared, printed, searched, refused or expected by a test arrives nowhere and keeps its
//! row. A port function by function, on the file folded to ASCII; the tables say in Python where each name is documented.

use crate::declared::{File, JS, LONGEST_LINE};
use crate::preproc::suffix_lower;
use crate::unseen::{C, code, language, words, wordy};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::OnceLock;

pub const REASON: &str = "offered";
/// Names between the list and what takes it.
const HOPS: usize = 6;
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
const TABS: [char; 2] = [' ', '\t'];
const SSH_NAMES: [&str; 26] = ["mlkem", "sntrup", "curve25519-sha", "curve448-sha", "ecdh-sha2-", "ecdh-nistp", "diffie-hellman-group", "ssh-ed25519", "ssh-ed448",
    "ssh-rsa", "ssh-dss", "ssh-mldsa", "ecdsa-sha2-", "rsa-sha2-", "sk-ssh-", "sk-ecdsa-", "aes128-", "aes192-", "aes256-", "chacha20-poly1305@",
    "3des-", "blowfish-", "arcfour", "cast128-", "hmac-", "umac-"];
const GROUP_PREFIX: [&str; 4] = ["ssl_group_", "ssl_curve_", "mbedtls_ssl_iana_tls_group_", "nid_"];
const SSH2: [&str; 4] = ["kex", "serverHostKey", "cipher", "hmac"];
const NET_SSH: [&str; 4] = ["kex", "host_key", "encryption", "hmac"];
const REFUSES: &str = "refuse refused refuses disable disabled disallow disallowed deny denied denylist block blocked blocklist blacklist forbid forbidden \
ban banned reject rejected weak insecure deprecated remove removed exclude excluded unsupported obsolete vulnerable broken without skip skipped ignore \
ignored policy policies audit expect expected expects expectation";
const LOOKS: &str = "is has have include includes contain contains match matches test equal equals compare strcmp strncmp strcasecmp strncasecmp memcmp \
strstr index find search assert check verify parse lookup get print printf println sprintf snprintf fprintf log warn error info debug trace puts echo \
describe it format len length sizeof count panic throw raise";
const ADDS: [&str; 9] = ["push", "unshift", "append", "prepend", "add", "addall", "extend", "insert", "concat"];
const KEEPS: &str = "join filter map slice concat freeze split clone to_vec as_ref iter into dup copy encode tostring to_string as_str tolist toarray to_a \
values c_str data begin stream reject select";
const CONTROL: [&str; 17] = ["if", "while", "for", "foreach", "switch", "elif", "elsif", "unless", "until", "catch", "case", "when", "match", "with", "else", "do", "try"];
const DEFAULT: [&str; 9] = ["default", "defaults", "preferred", "preference", "preferences", "supported", "offered", "proposal", "myproposal"];
const HANDSHAKE: [&str; 11] = ["kex", "hostkey", "hostkeys", "cipher", "ciphers", "encryption", "mac", "macs", "hmac", "proposal", "myproposal"];
/// RFC 4253 4.2, the identification string.
const IDENTIFIES: &str = "SSH-2.0-";

/// How a family is spelled in such a name; a family that is not here is not asked.
fn spelled(family: &str) -> &'static [&'static str] {
    match family {
        "ML-KEM" => &["mlkem", "kyber"],
        "Kyber" => &["kyber"],
        "NTRU" => &["ntru"],
        "X25519" => &["25519"],
        "X448" => &["448"],
        "DH" => &["diffie", "ffdhe"],
        "ECDH" => &["ecdh", "nistp", "p256", "p384", "p521", "secp", "p-", "prime", "brainpool", "sect"],
        "ECDSA" => &["ecdsa"],
        "Ed25519" => &["ed25519"],
        "Ed448" => &["ed448"],
        "RSA" => &["rsa"],
        "DSA" => &["dss"],
        "ML-DSA" => &["mldsa"],
        _ => &[""],
    }
}

type Taken = (&'static str, &'static [&'static str]);

fn ssh_keys(ext: &str) -> &'static [Taken] {
    match ext {
        ".go" => &[("/ssh", &["KeyExchanges", "HostKeyAlgorithms", "PublicKeyAuthAlgorithms", "Ciphers", "MACs"])],
        ".py" => &[
            ("asyncssh", &["kex_algs", "encryption_algs", "mac_algs", "server_host_key_algs", "signature_algs"]),
            ("paramiko", &["_preferred_kex", "_preferred_keys", "_preferred_pubkeys", "_preferred_ciphers", "_preferred_macs"]),
            ("get_security_options", &["kex", "key_types", "ciphers", "digests"]),
        ],
        _ => &[],
    }
}

fn tls_keys(ext: &str) -> &'static [&'static str] {
    match ext {
        ".go" => &["CurvePreferences"],
        ".rb" => &["ecdh_curves"],
        e if JS.contains(&e) => &["ecdhCurve", "DEFAULT_ECDH_CURVE"],
        _ => &[],
    }
}

/// The call that takes a list, and the words one of which its brackets must hold as well.
fn calls(kind: Kind, name: &str) -> Option<&'static [&'static str]> {
    if kind == Kind::Ssh {
        return Some(match name {
            "ssh_options_set" => &["SSH_OPTIONS_KEY_EXCHANGE", "SSH_OPTIONS_HOSTKEYS", "SSH_OPTIONS_CIPHERS_C_S", "SSH_OPTIONS_CIPHERS_S_C",
                "SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES", "SSH_OPTIONS_HMAC_C_S", "SSH_OPTIONS_HMAC_S_C"],
            "ssh_bind_options_set" => &["SSH_BIND_OPTIONS_KEY_EXCHANGE", "SSH_BIND_OPTIONS_HOSTKEY_ALGORITHMS", "SSH_BIND_OPTIONS_CIPHERS_C_S",
                "SSH_BIND_OPTIONS_CIPHERS_S_C", "SSH_BIND_OPTIONS_PUBKEY_ACCEPTED_KEY_TYPES"],
            "libssh2_session_method_pref" | "setPreferredAlgorithms" => &[],
            "setConfig" => &["kex", "server_host_key", "cipher.c2s", "cipher.s2c", "mac.c2s", "mac.s2c", "PubkeyAcceptedAlgorithms"],
            _ => return None,
        });
    }
    Some(match name {
        "SSL_CTX_set1_groups_list" | "SSL_set1_groups_list" | "SSL_CTX_set1_curves_list" | "SSL_set1_curves_list" | "SSL_CTX_set1_groups" | "SSL_set1_groups"
        | "SSL_CTX_set1_group_ids" | "SSL_set1_group_ids" | "wolfSSL_CTX_set1_groups_list" | "wolfSSL_set1_groups_list" | "wolfSSL_CTX_set_groups"
        | "wolfSSL_set_groups" | "tls_config_set_ecdhecurves" | "mbedtls_ssl_conf_groups" | "set_groups_list" | "set_curves_list" | "set_groups"
        | "set_ecdh_curve" | "setNamedGroups" => &[],
        "curl_easy_setopt" | "curl_setopt" | "setopt" => &["CURLOPT_SSL_EC_CURVES", "SSL_EC_CURVES"],
        "SSL_CONF_cmd" => &["Groups", "Curves", "-groups", "-curves"],
        "setProperty" => &["jdk.tls.namedGroups"],
        _ => return None,
    })
}

/// A row, (path, line, algorithm) -> what takes its list: the file, the line from 0 and the name it is read through.
pub type Where = HashMap<(String, usize, String), (String, usize, String)>;

/// Whether an SSH or a TLS library documents this call as taking what is offered.
pub(crate) fn is_a_setter(name: &str) -> bool {
    calls(Kind::Ssh, name).is_some() || calls(Kind::Tls, name).is_some()
}

fn said(list: &'static str, word: &str) -> bool {
    static SETS: OnceLock<HashMap<&'static str, HashSet<&'static str>>> = OnceLock::new();
    SETS.get_or_init(|| [REFUSES, LOOKS, KEEPS].into_iter().map(|l| (l, l.split(' ').collect())).collect())[list].contains(word)
}

fn refuses(name: &str) -> bool {
    parts(name).iter().any(|w| said(REFUSES, w))
}

fn control(word: &str) -> bool {
    CONTROL.contains(&word)
}

/// `_parts`: the words of a name, lower case.
pub(crate) fn parts(name: &str) -> Vec<String> {
    let c: Vec<char> = name.chars().collect();
    let (mut out, mut word) = (vec![], String::new());
    for (i, &x) in c.iter().enumerate() {
        if !x.is_alphanumeric() {
            out.push(std::mem::take(&mut word));
            continue;
        }
        if x.is_uppercase() && !word.is_empty() && (!c[i - 1].is_uppercase() || c.get(i + 1).is_some_and(|n| n.is_lowercase())) {
            out.push(std::mem::take(&mut word));
        }
        word.extend(x.to_lowercase());
    }
    out.push(word);
    out.retain(|w| !w.is_empty());
    out
}

/// `_tokens`: each run of the characters algorithm names are written with, and where it begins.
pub(crate) fn tokens(text: &str) -> Vec<(&str, usize)> {
    let (mut out, mut at) = (vec![], None);
    for (i, c) in text.bytes().enumerate() {
        if c.is_ascii_alphanumeric() || b"@._-".contains(&c) {
            at.get_or_insert(i);
        } else if let Some(a) = at.take() {
            out.push((&text[a..i], a));
        }
    }
    if let Some(a) = at {
        out.push((&text[a..], a));
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Ssh,
    Tls,
}

fn hybrids() -> &'static (HashSet<String>, HashSet<String>) {
    static H: OnceLock<(HashSet<String>, HashSet<String>)> = OnceLock::new();
    H.get_or_init(|| {
        let names: HashSet<String> = crate::tlsnames::t2c()["hybrids"].as_object().unwrap().keys().cloned().collect();
        let keys = names.iter().map(|n| n.replace(['-', '_'], "")).collect();
        (names, keys)
    })
}

/// `_kind`
pub(crate) fn kind(token: &str) -> Option<Kind> {
    let low = token.to_lowercase();
    if token.starts_with("ssh.KeyExchange") || low == token && token.contains('-') && SSH_NAMES.iter().any(|n| low.starts_with(n)) {
        return Some(Kind::Ssh);
    }
    let mut low = low.rsplit('.').next().unwrap_or("");
    for prefix in GROUP_PREFIX {
        low = low.strip_prefix(prefix).unwrap_or(low);
    }
    let key = low.replace(['-', '_'], "");
    let (names, keys) = hybrids();
    (names.contains(low) || keys.contains(&key) || matches!(key.as_str(), "mlkem512" | "mlkem768" | "mlkem1024") || crate::assets::classical_group(&key).is_some()).then_some(Kind::Tls)
}

/// Python's `str.split()` on text folded to ASCII.
pub(crate) fn fields(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_ascii_whitespace() || matches!(c, '\x0b' | '\x1c'..='\x1f')).filter(|w| !w.is_empty()).collect()
}

/// The name of a call without what owns it.
fn last_of(name: &str) -> String {
    name.replace("::", ".").replace("->", ".").trim_end_matches(['!', '?']).rsplit('.').next().unwrap_or("").to_string()
}

fn last_word(text: &str) -> Option<&str> {
    words(text).last().map(|w| w.0)
}

/// Where a value is on its way: its file, its place, the keys it stands under and the names it was given.
#[derive(Clone)]
struct At {
    path: String,
    at: usize,
    keys: Vec<String>,
    names: Vec<String>,
    /// The function the last name is local to.
    within: Option<(usize, usize)>,
}

impl At {
    fn named(&self, at: usize, keys: &[String], name: &str) -> At {
        At { path: self.path.clone(), at, keys: keys.to_vec(), names: self.names.iter().cloned().chain([name.to_string()]).collect(), within: None }
    }
}

struct Given {
    name: String,
    function: bool,
    abroad: bool,
    to: At,
}

enum Climbed {
    Taken,
    Given(Option<Given>),
}

type Known = Rc<File<'static>>;

struct Flow<'a> {
    root: &'a Path,
    texts: HashMap<String, Option<Rc<str>>>,
    files: HashMap<String, Option<Known>>,
    paths: Vec<String>,
    known: HashMap<(String, usize, Kind), Option<(String, usize, String)>>,
    holds: HashMap<(String, String), Rc<Vec<String>>>,
    speaks: Option<bool>,
}

/// The suffix as a string that lives as long as the program: there are few.
fn lasting(ext: String) -> &'static str {
    static ALL: OnceLock<std::sync::Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut all = ALL.get_or_init(Default::default).lock().unwrap();
    match all.get(ext.as_str()) {
        Some(e) => e,
        None => {
            let e: &'static str = Box::leak(ext.into_boxed_str());
            all.insert(e);
            e
        }
    }
}

pub(crate) fn text_of(root: &Path, path: &str) -> Option<String> {
    std::fs::read(root.join(path)).ok().map(|raw| crate::text::splitlines(&crate::text::decode_text(&raw)).join("\n"))
}

pub(crate) fn file_of(text: &str, path: &str) -> File<'static> {
    File::new(text, lasting(suffix_lower(path)))
}

/// What stands before this place, two characters of it.
fn two(b: &[u8], at: usize) -> &[u8] {
    if at < 2 { &[] } else { &b[at - 2..at] }
}

fn starts(rest: &str, with: &[&str]) -> bool {
    with.iter().any(|w| rest.starts_with(w))
}

fn blank(c: u8) -> bool {
    b" \t\r\n".contains(&c)
}

/// `back`: where the piece of code that `at` stands in begins: after a comma in brackets, at the statement in a block.
fn back(f: &File, at: usize, block: bool) -> usize {
    let b = f.bare.as_bytes();
    let mut i = at as isize - 1;
    while i >= 0 && at as isize - i < 2000 {
        match b[i as usize] {
            c @ (b')' | b']' | b'}') => {
                if block && c == b'}' {
                    return i as usize + 1;
                }
                let mut depth = 1;
                while i > 0 && depth > 0 {
                    i -= 1;
                    depth += matches!(b[i as usize], b')' | b']' | b'}') as i32 - matches!(b[i as usize], b'(' | b'[' | b'{') as i32;
                }
            }
            b'(' | b'[' | b'{' | b';' => return i as usize + 1,
            b',' if !block => return i as usize + 1,
            b'\n' if block => {
                let before = f.bare[..i as usize].trim_end_matches(SPACE);
                if !(before.ends_with(['=', ',', '(', '\\', '&', '|', '+', '?']) || before.ends_with("=>")) {
                    return i as usize + 1;
                }
            }
            _ => {}
        }
        i -= 1;
    }
    (i + 1) as usize
}

/// `literal`: whether this `{` opens a value and not a block.
fn literal(f: &File, opener: usize) -> bool {
    let b = f.bare.as_bytes();
    let Some(i) = (0..opener).rev().find(|i| !blank(b[*i])) else { return false };
    match b[i] {
        b'>' => matches!(f.suffix, ".rb" | ".rake" | ".php"),
        b'=' | b':' | b'(' | b',' | b'[' | b'{' | b']' | b'?' | b'|' | b'&' => true,
        c if wordy(c) => {
            let all = fields(&f.bare[back(f, i + 1, true)..i + 1]);
            if f.suffix == ".go" {
                return i + 1 == opener;
            }
            let Some(last) = all.last() else { return false };
            *last == "return"
                || all.contains(&"new")
                || f.suffix == ".rs"
                    && last.starts_with(|c: char| c.is_ascii_uppercase())
                    && !all.iter().any(|w| ["impl", "struct", "enum", "trait", "for", "if", "match", "fn", "union", "mod"].contains(w))
        }
        _ => false,
    }
}

/// `callee`: the name in front of a bracket, with what owns it, and where that begins.
fn callee<'f>(f: &'f File, opener: usize) -> (&'f str, usize) {
    let b = f.bare.as_bytes();
    let mut end = opener;
    while end > 0 && matches!(b[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let mut at = end;
    while at > 0 && (wordy(b[at - 1]) || b".:!?".contains(&b[at - 1]) || two(b, at) == b"->" || b[at - 1] == b'-' && b.get(at) == Some(&b'>')) {
        at -= 1;
    }
    while at < end && b".:!?->".contains(&b[at]) {
        at += 1;
    }
    (&f.bare[at..end], at)
}

fn owned(all: Vec<(&str, usize, usize)>) -> Vec<String> {
    all.into_iter().map(|w| w.0.to_string()).collect()
}

/// `function`: the function this place is in: its name (or "") and its parameters.
fn function(f: &File, at: usize) -> Option<(String, Vec<String>)> {
    if matches!(f.suffix, ".py" | ".rb" | ".rake") {
        let mut line = f.line_of(at);
        let (start, end) = f.span(line);
        let mut indent = end - start - f.bare[start..end].trim_start_matches(TABS).len();
        while line > 0 && indent > 0 {
            line -= 1;
            let (start, end) = f.span(line);
            let text = &f.bare[start..end];
            let body = text.trim_start_matches(TABS);
            if body.trim_matches([' ', '\t', '\r']).is_empty() || text.len() - body.len() >= indent {
                continue;
            }
            indent = text.len() - body.len();
            let parted = body.replace(['(', ':'], " ");
            let mut all = &fields(&parted)[..];
            if all.first() == Some(&"async") {
                all = &all[1..];
            }
            if all.len() > 1 && all[0] == "def" {
                return Some((all[1].strip_prefix("self.").unwrap_or(all[1]).to_string(), owned(words(body))));
            }
            if matches!(all.first(), Some(&"class" | &"module")) {
                return None;
            }
        }
        return None;
    }
    let mut opener = f.opener(at);
    while let Some(o) = opener {
        if let Some(said) = heads(f, o) {
            return Some(said);
        }
        opener = f.opener(o);
    }
    None
}

/// `heads`: the name and the parameters of the function whose body this bracket opens.
fn heads(f: &File, o: usize) -> Option<(String, Vec<String>)> {
    if f.bare.as_bytes()[o] != b'{' || literal(f, o) {
        return None;
    }
    let head = f.bare[..o].rfind([';', '}', '{']).map_or(0, |i| i + 1);
    let text = &f.bare[head..o];
    if text.contains("=>") {
        let (name, given) = text.split_once('=').unwrap();
        return Some((last_word(name).unwrap_or("").to_string(), owned(words(given))));
    }
    let first = fields(text.split('(').next().unwrap());
    let (given, last) = (text.rfind(')')?, first.last()?);
    if control(last) || control(first[0]) || last.ends_with('}') {
        return None;
    }
    let open_at = f.opener(head + given)?;
    let name = callee(f, open_at).0.replace("::", ".");
    Some((name.rsplit('.').next().unwrap().to_string(), owned(words(&f.bare[open_at..head + given]))))
}

/// `scope`: from where to where the outermost function around this place goes.
fn scope(f: &File, at: usize) -> Option<(usize, usize)> {
    if !matches!(f.suffix, ".py" | ".rb" | ".rake") {
        let (mut out, mut opener) = (None, f.opener(at));
        while let Some(o) = opener {
            if heads(f, o).is_some() {
                out = Some((o, f.closer(o)));
            }
            opener = f.opener(o);
        }
        return out;
    }
    // A line's indent and its code.
    let read = |line: usize| {
        let (start, end) = f.span(line);
        let body = f.bare[start..end].trim_start_matches(TABS);
        (end - start - body.len(), body)
    };
    let empty = |body: &str| body.trim_matches([' ', '\t', '\r']).is_empty();
    let (mut line, mut at_def) = (f.line_of(at), None);
    let mut indent = read(line).0;
    while line > 0 && indent > 0 {
        line -= 1;
        let (deep, body) = read(line);
        if empty(body) || deep >= indent {
            continue;
        }
        indent = deep;
        let all = fields(body);
        if matches!(all[0], "class" | "module") {
            break;
        }
        if all[0] == "def" || all.starts_with(&["async", "def"]) {
            at_def = Some((line, indent));
        }
    }
    let (first, indent) = at_def?;
    let stop = (first + 1..f.starts.len()).find(|l| {
        let (deep, body) = read(*l);
        !empty(body) && deep <= indent && !body.starts_with(')')
    });
    Some((f.starts[first], f.span(stop.unwrap_or(f.starts.len()) - 1).1))
}

/// `local`: the function a name given here is known in, or None where the file knows it outside any function.
fn local(f: &File, at: usize, name: &str) -> Option<(usize, usize)> {
    let outside = |p: &usize| f.opener(*p).is_none_or(|o| f.bare.as_bytes()[o] != b'(') && scope(f, *p).is_none();
    if f.places(name).iter().any(outside) { None } else { scope(f, at) }
}

/// `defined`: whether a name there is one that is being defined.
fn defined(f: &File, begins: usize) -> bool {
    matches!(fields(&f.bare[begins.saturating_sub(12)..begins]).last(), Some(&"def" | &"func" | &"function" | &"fn" | &"fun"))
}

/// `sign`: where the `=`, `:` or `=>` stands that gives this piece its name.
fn sign(f: &File, head: &str, start: usize) -> Option<usize> {
    let (b, mut found, mut i) = (head.as_bytes(), None, 0);
    while i < b.len() {
        let (before, after) = (i.checked_sub(1).map(|j| b[j]), b.get(i + 1).copied());
        match b[i] {
            b'(' | b'[' | b'{' => i = b.len().min(f.closer(start + i) - start),
            b'=' if after != Some(b'=') && !matches!(before, Some(b'=' | b'!' | b'<' | b'>')) => {
                return Some(if matches!(before, Some(b':' | b'+' | b'|' | b'?')) { i - 1 } else { i });
            }
            b':' if after != Some(b':') && before != Some(b':') && after != Some(b'=') && found.is_none() && !head[..i].trim_matches(SPACE).is_empty() => found = Some(i),
            _ => {}
        }
        i += 1;
    }
    found
}

/// `named`: the name in front of that sign.
fn named(f: &File, start: usize, end: usize) -> String {
    let (raw, mut bare) = (f.text[start..end].trim_end_matches(SPACE), f.bare[start..end].trim_end_matches(SPACE).to_string());
    if raw.len() > 1 && raw.ends_with(['\'', '"']) {
        let quote = raw.as_bytes()[raw.len() - 1] as char;
        let from = raw[..raw.len() - 1].rfind(quote).unwrap_or(0) + 1;
        return raw.get(from..raw.len() - 1).unwrap_or("").to_string();
    }
    if matches!(f.suffix, ".rs" | ".py" | ".ts" | ".tsx" | ".mts" | ".cts" | ".kt" | ".kts" | ".swift" | ".scala") {
        let typed = bare.trim_start_matches([' ', '\t', ':']).replace("::", "..");
        if let Some((name, _)) = typed.split_once(':') {
            bare = name.to_string();
        }
    }
    if f.suffix == ".go" && starts(bare.trim_start_matches(SPACE), &["var ", "const "]) {
        return words(&bare).get(1).map_or("", |w| w.0).to_string();
    }
    if bare.ends_with(']') && bare.contains('[') {
        let inside = &raw[raw.rfind('[').map_or(0, |i| i + 1)..];
        if let Some(w) = words(inside).first().filter(|w| !w.0.bytes().all(|c| c.is_ascii_digit()) && inside.starts_with([':', '\'', '"'])) {
            return w.0.to_string();
        }
        bare.truncate(bare.rfind('[').unwrap());
    }
    last_word(&bare).unwrap_or("").trim_start_matches('$').to_string()
}

fn window(text: &str, at: usize) -> &str {
    text[at.min(text.len())..text.len().min(at + 60)].trim_start_matches(TABS)
}

impl<'a> Flow<'a> {
    fn text(&mut self, path: &str) -> Option<Rc<str>> {
        if !self.texts.contains_key(path) {
            self.texts.insert(path.to_string(), text_of(self.root, path).map(Rc::from));
        }
        self.texts[path].clone()
    }

    fn file(&mut self, path: &str) -> Option<Known> {
        if !self.files.contains_key(path) {
            let f = self.text(path).map(|t| Rc::new(file_of(&t, path)));
            self.files.insert(path.to_string(), f);
        }
        self.files[path].clone()
    }

    /// The files of the language that hold this text.
    fn with_word(&mut self, word: &str, lang: &str) -> Rc<Vec<String>> {
        let key = (word.to_string(), lang.to_string());
        if let Some(held) = self.holds.get(&key) {
            return held.clone();
        }
        let paths: Vec<String> = self.paths.iter().filter(|p| language(&suffix_lower(p)) == lang).cloned().collect();
        let held = Rc::new(paths.into_iter().filter(|p| self.text(p).is_some_and(|t| t.contains(word))).collect::<Vec<_>>());
        self.holds.insert(key, held.clone());
        held
    }

    fn speaks_ssh(&mut self) -> bool {
        if self.speaks.is_none() {
            let paths = self.paths.clone();
            self.speaks = Some(paths.iter().any(|p| self.text(p).is_some_and(|t| t.contains(IDENTIFIES))));
        }
        self.speaks.unwrap()
    }

    fn key_takes(&mut self, f: &File, key: &str, keys: &[String], kind: Kind, at: usize) -> bool {
        if kind == Kind::Tls {
            return tls_keys(f.suffix).contains(&key);
        }
        if JS.contains(&f.suffix) {
            return key == "algorithms" && keys.iter().any(|k| SSH2.contains(&k.as_str())) && !self.with_word("ssh", "js").is_empty();
        }
        if matches!(f.suffix, ".rb" | ".rake") {
            let from = f.opener(at).filter(|o| f.bare.as_bytes()[*o] == b'(').unwrap_or(at);
            let said = &f.bare[back(f, from, true)..at];
            return NET_SSH.contains(&key) && ["Net::SSH.start", "Net::SCP.", "Net::SFTP."].iter().any(|w| said.contains(w));
        }
        ssh_keys(f.suffix).iter().any(|(needs, taken)| f.text.contains(needs) && taken.contains(&key))
    }

    /// `climb`: whether the value here is taken, and otherwise the name it is given.
    fn climb(&mut self, v: &At, kind: Kind) -> Climbed {
        const NOTHING: Climbed = Climbed::Given(None);
        let Some(f) = self.file(&v.path) else { return NOTHING };
        let f = &*f;
        let b = f.bare.as_bytes();
        let (mut at, mut keys) = (v.at, v.keys.clone());
        loop {
            let opener = f.opener(at);
            let bracket = opener.map_or(0, |o| b[o]);
            let block = opener.is_none_or(|o| b[o] == b'{' && !literal(f, o));
            let start = back(f, at, block);
            let mut head = &f.bare[start..at];
            if ["==", "!=", "~="].iter().any(|s| head.contains(s)) || starts(head.trim_start_matches(SPACE), &["import ", "from ", "use "]) {
                return NOTHING;
            }
            let mut gives_back = false;
            if (JS.contains(&f.suffix) || matches!(f.suffix, ".cs" | ".scala"))
                && let Some(i) = head.rfind("=>")
            {
                (head, gives_back) = (&head[..i], true);
            }
            if !matches!(f.suffix, ".rb" | ".rake")
                && let Some(i) = head.find('?')
            {
                head = &head[..i];
            }
            let all: Vec<&str> = words(head).into_iter().map(|w| w.0).collect();
            if block && matches!(all.first(), Some(&"if" | &"elif" | &"while" | &"switch" | &"for" | &"assert" | &"throw" | &"raise")) && !head.contains('=') {
                return NOTHING;
            }
            if C.contains(&f.suffix) && head.trim_start_matches(TABS).starts_with('#') && all.len() > 1 && all[0] == "define" {
                return Climbed::Given(Some(Given { name: all[1].to_string(), function: false, abroad: true, to: v.named(start, &keys, all[1]) }));
            }
            let sign = sign(f, head, start);
            let key = sign.map(|s| named(f, start, start + s)).unwrap_or_default();
            if key.is_empty() && (gives_back || all.last() == Some(&"return") || block && matches!(f.suffix, ".rb" | ".rs") && head.trim_matches(SPACE).is_empty()) {
                if !block && !gives_back {
                    return NOTHING;
                }
                return Climbed::Given(function(f, at).filter(|a| !a.0.is_empty()).map(|(name, _)| Given { to: v.named(at, &keys, &name), name, function: true, abroad: true }));
            }
            let key_empty = key.is_empty();
            if !key_empty {
                let s = sign.unwrap();
                if refuses(&key) {
                    return NOTHING;
                }
                if self.key_takes(f, &key, &keys, kind, start + s) {
                    return Climbed::Taken;
                }
                if block {
                    let around = function(f, at);
                    if around.as_ref().is_some_and(|(name, given)| calls(kind, name).is_some_and(<[_]>::is_empty) && given.contains(&key)) {
                        return Climbed::Taken; // the setter itself gives its default
                    }
                    let entry = head[..s].trim_end_matches(SPACE).rsplit_once('[').is_some_and(|(owner, inside)| inside.ends_with(']') && last_word(owner) != Some(key.as_str()));
                    let member = entry || [".", "->"].iter().any(|mark| head.contains(&format!("{mark}{key}")));
                    let mut to = v.named(start, &keys, &key);
                    if around.is_some() && !member && !head.contains(&format!("@{key}")) {
                        to.within = local(f, start, &key);
                    }
                    return Climbed::Given(Some(Given { to, name: key, function: gives_back, abroad: around.is_none() || member }));
                }
                keys.push(key);
            } else if block {
                return NOTHING;
            }
            let Some(o) = opener else { return NOTHING };
            match bracket {
                b'(' => {
                    let (name, begins) = callee(f, o);
                    let last = last_of(name);
                    if control(&last) || defined(f, begins) {
                        return NOTHING;
                    }
                    if !matches!(last.as_str(), "" | "w" | "return") {
                        if calls(kind, &last).is_some_and(|needs| needs.is_empty() || tokens(&f.text[o + 1..f.closer(o).max(o + 1)]).iter().any(|t| needs.contains(&t.0))) {
                            return Climbed::Taken;
                        }
                        if ADDS.contains(&last.to_lowercase().as_str()) && name.contains('.') {
                            let owners = name.replace("::", ".");
                            let owner = owners.rsplit('.').nth(1).unwrap_or("");
                            return Climbed::Given((!owner.is_empty()).then(|| Given { name: owner.to_string(), function: false, abroad: true, to: v.named(begins, &keys, owner) }));
                        }
                        if parts(&last).iter().any(|w| said(LOOKS, w) || said(REFUSES, w)) {
                            return NOTHING;
                        }
                    }
                    at = if last == "return" { o } else { begins };
                }
                b'[' => {
                    if o > 0 && (wordy(b[o - 1]) || matches!(b[o - 1], b')' | b']')) && !matches!(two(b, o), b"%w" | b"%i")
                        && !matches!(fields(&f.bare[o.saturating_sub(6)..o]).last(), Some(&"return" | &"in"))
                    {
                        return NOTHING; // table[NAME]
                    }
                    at = o;
                }
                _ => {
                    if key_empty && (C.contains(&f.suffix) || f.suffix == ".go") && f.bare[..o].trim_end_matches(SPACE).ends_with(['{', ',']) {
                        return NOTHING; // { { GROUP, 1 } }: a record, not a list
                    }
                    at = o;
                }
            }
            if at == 0 {
                return NOTHING;
            }
        }
    }

    /// `reads`: the places of this file where the name gives its value: where the expression it is in begins.
    fn reads(&mut self, path: &str, name: &str, function: bool, keys: &[String]) -> Vec<usize> {
        let Some(f) = self.file(path) else { return vec![] };
        let b = f.bare.as_bytes();
        let mut out = vec![];
        for &at in f.places(name).iter().chain(f.places(&format!("${name}"))) {
            let end = at + name.len() + (b[at] == b'$' && !name.starts_with('$')) as usize;
            let line = f.span(f.line_of(at));
            if line.1 - line.0 > LONGEST_LINE || defined(&f, at) {
                continue;
            }
            let mut rest = window(&f.bare, end);
            if function {
                if !rest.starts_with('(') {
                    continue;
                }
                let opener = end + f.bare[end..].find('(').unwrap();
                rest = window(&f.bare, f.closer(opener) + 1);
                if starts(rest, &["{", "\n{"]) {
                    continue; // its definition in C
                }
            } else if rest.starts_with('(') {
                continue;
            }
            if starts(rest, &["==", "!=", "in ", "[] =", "[]="]) || starts(rest, &["=", ":=", "+="]) && !rest.starts_with("=>") {
                continue;
            }
            if rest.starts_with('[') {
                let close = f.closer(end + f.bare[end..].find('[').unwrap());
                let inside = &f.text[end..close];
                if inside.contains(['\'', '"', ':']) && !keys.is_empty() && words(inside).first().is_some_and(|w| !keys.iter().any(|k| k == w.0)) {
                    continue;
                }
            }
            if let Some(mark) = [".", "?.", "->", "&."].iter().find(|m| rest.starts_with(**m) && !rest.starts_with("..")) {
                let all = words(&rest[mark.len()..]);
                let member = all.first().map_or("", |w| w.0);
                if !keys.iter().any(|k| k == member) && !said(KEEPS, &member.to_lowercase()) {
                    continue;
                }
            }
            let mut begins = at;
            while begins > 0 && (wordy(b[begins - 1]) || b".:".contains(&b[begins - 1]) || two(b, begins) == b"->" || b[begins - 1] == b'-' && b.get(begins) == Some(&b'>')) {
                begins -= 1;
            }
            while begins < at && !wordy(b[begins]) {
                begins += 1;
            }
            out.push(begins);
        }
        out
    }

    /// `arrives`: whether the list this place is in is handed to something that takes it.
    fn arrives(&mut self, path: &str, at: usize, kind: Kind) -> Option<(String, usize, String)> {
        let f = self.file(path)?;
        let b = f.bare.as_bytes();
        let around = f.string_at(at);
        let begins = around.map_or(at, |s| s.0);
        let opener = f.opener(begins);
        let list = opener.filter(|o| around.is_none() && matches!(b[*o], b'[' | b'(' | b'{') && f.line_of(*o) != 0);
        let key = (path.to_string(), list.unwrap_or(begins), kind);
        if let Some(known) = self.known.get(&key) {
            return known.clone();
        }
        if around.is_some_and(|s| f.next_char(s.1) == Some(b':')) && opener.is_some_and(|o| b[o] == b'{') {
            return None; // { 'curve25519-sha256': Curve }
        }
        let mut waits = vec![At { path: path.to_string(), at: begins, keys: vec![], names: vec![], within: None }];
        let mut seen: HashSet<(String, String, bool, Option<(usize, usize)>)> = HashSet::new();
        let mut found = None;
        'hops: for _ in 0..HOPS {
            let mut nexts: Vec<At> = vec![];
            for v in &waits {
                let Given { name, function, abroad, to } = match self.climb(v, kind) {
                    Climbed::Taken => {
                        found = Some((v.path.clone(), v.at, v.names.first().cloned().unwrap_or_default()));
                        break 'hops;
                    }
                    Climbed::Given(None) => continue,
                    Climbed::Given(Some(given)) => given,
                };
                if name.is_empty() || refuses(&name) || !seen.insert((to.path.clone(), name.clone(), function, to.within)) {
                    continue;
                }
                let mut asked = vec![to.path.clone()];
                if abroad && name.len() > 4 {
                    let ext = suffix_lower(&to.path);
                    asked.extend(self.with_word(&name, language(&ext)).iter().filter(|p| **p != to.path).cloned());
                }
                for p in asked {
                    nexts.extend(self.reads(&p, &name, function, &to.keys).into_iter().filter(|a| to.within.is_none_or(|w| w.0 <= *a && *a < w.1)).map(|at| At { path: p.clone(), at, keys: to.keys.clone(), names: to.names.clone(), within: None }));
                }
                if kind == Kind::Ssh && !nexts.is_empty()
                    && let Some(i) = self.own_default(&to, &nexts)
                {
                    found = Some((nexts[i].path.clone(), nexts[i].at, to.names.first().cloned().unwrap_or_default()));
                    break 'hops;
                }
            }
            if nexts.is_empty() {
                break;
            }
            nexts.truncate(200);
            waits = nexts;
        }
        self.known.insert(key, found.clone());
        found
    }

    /// `own_default`: the program's own handshake: the names say that it is a default and what of, and the code reads it.
    fn own_default(&mut self, to: &At, readers: &[At]) -> Option<usize> {
        let names = || to.names.iter().chain(&to.keys);
        let all: Vec<String> = names().flat_map(|n| parts(n)).collect();
        let has = |set: &[&str]| all.iter().any(|w| set.contains(&w.as_str()));
        if all.iter().any(|w| said(REFUSES, w))
            || !has(&DEFAULT)
            || !(has(&HANDSHAKE)
                || names().any(|n| {
                    let flat = n.replace(['_', '-'], "").to_lowercase();
                    flat.contains("hostkey") || flat.contains("keyexchange")
                }))
        {
            return None;
        }
        let reader = readers.iter().position(|r| self.takes_on(r));
        reader.filter(|_| self.speaks_ssh())
    }

    /// `takes_on`: whether the name is read there for its value, and not compared, printed or searched.
    fn takes_on(&mut self, v: &At) -> bool {
        let Some(f) = self.file(&v.path) else { return false };
        let b = f.bare.as_bytes();
        let mut opener = f.opener(v.at);
        let block = opener.is_none_or(|o| b[o] == b'{' && !literal(&f, o));
        let head = &f.bare[back(&f, v.at, block)..v.at];
        if block && !(head.contains('=') && !head.contains("==") || fields(head).last() == Some(&"return")) {
            return false;
        }
        while let Some(o) = opener.filter(|o| matches!(b[*o], b'(' | b'[')) {
            if parts(callee(&f, o).0).iter().any(|w| said(LOOKS, w) || said(REFUSES, w)) {
                return false;
            }
            opener = f.opener(o);
        }
        true
    }
}

fn s<'r>(row: &'r Value, key: &str) -> &'r str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

/// `label`: make a use of each row that stands in a list handed on as a default; the algorithms it did so for.
pub fn label(evidence: &mut Map<String, Value>, files_read: &[String], root: &Path) -> (BTreeSet<String>, Where) {
    let in_test = |p: &str| crate::claim::claim().in_test_code(p);
    let (mut out, mut whose) = (BTreeSet::new(), Where::new());
    let Some(rows) = evidence.get_mut("source_code").and_then(Value::as_array_mut) else { return (out, whose) };
    let mut paths: Vec<String> = files_read.iter().filter(|p| code(&suffix_lower(p)) && !in_test(p)).cloned().collect();
    paths.sort();
    let mut flow = Flow { root, texts: HashMap::new(), files: HashMap::new(), paths, known: HashMap::new(), holds: HashMap::new(), speaks: None };
    let truthy = |row: &Value, key: &str| crate::post::truthy(row.get(key));
    let mut last: (String, Vec<usize>) = Default::default(); // a file's rows stand together: where its lines begin
    for row in rows {
        let (path, family) = (s(row, "path").to_string(), s(row, "algorithm").to_string());
        let Some(line) = row.get("line").and_then(Value::as_u64).filter(|l| *l > 0) else { continue };
        let asked = s(row, "use") != "use"; // a constant of an operation: only what takes it
        if !asked && s(row, "use_reason") != "constant_of_an_operation" || matches!(s(row, "evidence_kind"), "comment" | "ban") || truthy(row, "banned") || s(row, "build_state") == "off"
            || truthy(row, "in_test_code") || !code(&suffix_lower(&path)) || in_test(&path)
        {
            continue;
        }
        let Some(text) = flow.text(&path) else { continue };
        if last.0 != path {
            last = (path.clone(), std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect());
        }
        let Some(&from) = last.1.get(line as usize - 1) else { continue };
        let here = &text[from..last.1.get(line as usize).map_or(text.len(), |next| next - 1)];
        if here.len() > LONGEST_LINE && here.chars().count() > LONGEST_LINE {
            continue;
        }
        if !tokens(here).iter().any(|t| kind(t.0).is_some()) {
            continue;
        }
        let Some(f) = flow.file(&path) else { continue };
        let (start, end) = f.span(line as usize - 1);
        for (token, at) in tokens(&f.code[start..end]) {
            let low = token.to_lowercase();
            if let Some(k) = kind(token)
                && spelled(&family).iter().any(|w| low.contains(w))
                && let Some((file, there, name)) = flow.arrives(&path, start + at, k)
            {
                if asked {
                    row["use"] = json!("use");
                    row["use_reason"] = json!(REASON);
                    out.insert(family.clone());
                }
                let there = flow.file(&file).map_or(0, |f| f.line_of(there));
                whose.insert((path, line as usize, family), (file, there, name));
                break;
            }
        }
    }
    (out, whose)
}
