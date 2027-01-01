//! `kept.py`: a name that is kept, described or shown is no use of a public key (W20). `narrowed` asks this module last,
//! of the rows of a public-key family that still say `use`; it only lowers. A port function by function: the reasons are
//! told there. `moved` finds the line that hands a constant to an operation.

use crate::notuse::{KEYED, Places, Scope, flat, hits, of_name, of_string, read_at, space, split, words_of, wordy};
use serde_json::Value;

type Said = (&'static str, &'static str);

const STORE: [&str; 5] = ["store", "save", "persist", "put", "insert"];
const DATA: [&str; 12] = [".json", ".yaml", ".yml", ".xml", ".toml", ".txt", ".properties", ".resx", ".strings", ".arb", ".po", ".snap"];
const EXPECTED: [&str; 6] = ["expected", "golden", "snapshot", "snapshots", "cassette", "cassettes"];
const METADATA: [&str; 5] = ["_alg_values_supported", "_signing_alg", "_response_alg", "_encryption_alg", "_object_alg"];
const MESSAGES: [&str; 4] = ["serverkeyexchange", "clientkeyexchange", "serverhello", "clienthello"];
const FILLS: [&str; 6] = ["create", "set", "write", "read", "parse", "process"];
const JSON: [&str; 8] = ["stringify", "dumps", "json_encode", "writevalueasstring", "tojson", "to_json", "encodetostring", "marshal"];
const LOADS: [&str; 9] = ["load", "loads", "parse", "decode", "read", "import", "append", "verify", "check"];
const ELEMENTS: [&str; 4] = ["encryptionmethod", "signingmethod", "signaturemethod", "digestmethod"];
const SAYS: [&str; 6] = ["die", "fail", "error", "warn", "skip", "abort"];
const MODIFIERS: [&str; 9] = ["public", "private", "internal", "package", "open", "fileprivate", "convenience", "required", "override"];
const REFUSED: [&str; 5] = ["wanterr", "expectederr", "expecterr", "shouldfail", "shoulderr"];
const WANTED: [&str; 4] = ["want", "wanted", "expect", "expected"];
const TAP: [&str; 7] = ["like(", "unlike(", "is(", "isnt(", "ok(", "is_deeply(", "cmp_ok("];
const SPACES: [char; 4] = [' ', '\t', '\r', '\n'];

fn text_of<'v>(row: &'v Value, key: &str) -> &'v str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The string literal around a position, as the code's own positions.
fn string_at(p: &Places, at: i64) -> Option<(i64, i64)> {
    if at < 0 { None } else { p.f.string_at(at as usize).map(|s| (s.0 as i64, s.1 as i64)) }
}

/// Where code or a string of the line spells the family; not a comment.
fn places(p: &Places, start: usize, end: usize, family: &str) -> Vec<i64> {
    let (code, text) = (p.f.code.as_bytes(), p.f.text.as_bytes());
    hits(&p.f.text, &p.low, start, end, family).into_iter().filter(|h| *h >= 0 && (!space(code[*h as usize]) || space(text[*h as usize]))).collect()
}

/// Where the literal of this bracket begins: at its type, `Jwk { ... }`.
fn made_at(p: &Places, opener: i64) -> i64 {
    let at = p.before(opener);
    if p.char(opener) == b'{' && wordy(p.char(at)) { p.chain(at).0 } else { opener }
}

/// Whether the literal itself has this key.
fn holds(p: &Places, opener: i64, key: &str) -> bool {
    let close = p.close(opener);
    p.pieces(opener).iter().any(|piece| {
        let head = piece.split(':').next().unwrap_or("").split('=').next().unwrap_or("");
        split(head).first().is_some_and(|w| flat(w) == key)
    }) || p.f.strings.iter().map(|s| (s.0 as i64, s.1 as i64)).any(|(a, b)| {
        opener < a && a < close && b - a >= 2 && p.opener(a) == opener && flat(&p.f.text[a as usize + 1..b as usize - 1]) == key && matches!(p.char(p.after(b)), b':' | b'=')
    })
}

/// The text that holds a certificate, a PGP block or an SSH key.
fn key_text(p: &Places, start: usize, end: usize) -> Option<(i64, i64)> {
    let text = &p.f.text;
    let at = ["-----BEGIN ", " AAAA", "LS0tLS1CRUdJTi"].iter().find_map(|w| text[start..end].find(w))? + start; // the last: in base64
    if let Some(string) = string_at(p, at as i64) {
        return Some(string);
    }
    if text[start..at].ends_with("@\"")
        && let Some(close) = text[at..].find('"')
    {
        return Some((at as i64 - 2, (at + close + 1) as i64)); // @"-----BEGIN over several lines (C#)
    }
    // A text that begins with `<<~EOF` further up (Ruby, PHP), which the reader of strings does not know.
    let n = p.f.line_of(at);
    for k in (n.saturating_sub(499)..n).rev() {
        let (a, b) = p.f.span(k);
        if let Some(i) = text[a..b].find("<<").map(|i| i + a)
            && text.as_bytes().get(i + 2).is_some_and(|c| b"<~-'\"_".contains(c) || c.is_ascii_uppercase())
        {
            return Some((i as i64, b as i64));
        }
    }
    None
}

/// A use where the text itself is given to an operation. A bare public key says `use` only where the file loads it (W14).
fn held_text(p: &Places, start: usize, end: usize) -> Option<Said> {
    let Some((a, b)) = key_text(p, start, end) else {
        let line = p.f.bare[start..end].trim_end_matches(SPACES);
        return (line.ends_with('{') && p.char(p.before((start + line.len() - 1) as i64)) == b'=').then_some(("not_established", "key_material")); // unsigned char CERT[] = {
    };
    (!p.f.text[start..end].contains("PUBLIC KEY-----") && p.goes(a, b, None, 0).0 != "use").then_some(("not_established", "key_material"))
}

/// `return ['alg' => 'RS256', 'kid' => $id];`, `merge(['kty' => 'RSA', 'alg' => 'RS256', ...])`: a header or a public JWK whose reader is elsewhere.
fn php_array(p: &Places, opener: i64, key: &str) -> Option<Said> {
    if key != "alg" || p.ext() != ".php" || php_holds(p, opener, "d") {
        return None;
    }
    let open = Some(("not_established", "field"));
    if p.word_before(opener) == "return" {
        return open;
    }
    let around = p.opener(opener);
    if around < 0 || p.char(around) != b'(' {
        return None;
    }
    let called = p.callee(around)?;
    let words = words_of(p.last(called));
    if !php_holds(p, opener, "kty") || words.iter().any(|w| LOADS.contains(&w.as_str()) || matches!(w.as_str(), "jwk" | "key" | "create")) { None } else { open }
}

fn strings(p: &Places, opener: i64) -> Vec<(i64, i64)> {
    let close = p.close(opener);
    p.f.strings.iter().map(|s| (s.0 as i64, s.1 as i64)).filter(|(a, b)| opener < *a && *a < close && b - a >= 2 && p.opener(*a) == opener).collect()
}

fn php_holds(p: &Places, opener: i64, key: &str) -> bool {
    strings(p, opener).into_iter().any(|(a, b)| p.f.text[a as usize + 1..b as usize - 1] == *key && p.char(p.after(b)) == b'=' && p.char(p.after(b) + 1) == b'>')
}

/// The word at `at` is the value of a member that describes a key.
fn described(p: &Places, at: i64) -> Option<Said> {
    let a = string_at(p, at).map_or_else(|| p.chain(at).0, |s| s.0);
    let opener = p.opener(a);
    if opener >= 0 && flat(&p.key(opener, a)) == "sigalg" && strings(p, opener).into_iter().any(|(x, y)| flat(&p.f.text[x as usize + 1..y as usize - 1]) == "signature") {
        return Some(("not_established", "field")); // a signed message of SAML (Bindings, 3.4.4.1), who checks it is elsewhere
    }
    if opener >= 0 && p.char(opener) == b'[' {
        return php_array(p, opener, &flat(&p.key(opener, a)));
    }
    if opener < 0 || p.char(opener) != b'{' || p.block(opener) != "literal" {
        return None;
    }
    let key = flat(&p.key(opener, a));
    if !matches!(key.as_str(), "kty" | "crv" | "keytype" | "alg" | "algorithm") {
        return None;
    }
    let made = made_at(p, opener);
    let name = if made < opener { flat(p.last(p.chain(made))) } else { String::new() };
    let jwk = name.ends_with("jwk") || name.ends_with("jsonwebkey");
    if matches!(key.as_str(), "alg" | "algorithm") && !jwk && !(key == "alg" && holds(p, opener, "kty")) || holds(p, opener, "d") || holds(p, opener, "priv") {
        return None;
    }
    let start = if p.word_before(made) == "new" { p.chain(p.before(made)).0 } else { made };
    if p.goes(start, p.close(opener) + 1, None, 0).0 == "use" {
        return None;
    }
    Some((if jwk || matches!(key.as_str(), "kty" | "crv") { "mention" } else { "not_established" }, "field"))
}

/// `new EncryptionMethod(Uri::fromString(...))`: an element of XML Encryption, XML Signature or the metadata of SAML. In a test of
/// Go, `&acmpca.DescribeCertificateAuthorityOutput{...}`: what an operation of the AWS SDK answers.
fn of_a_document(p: &Places, at: i64, test: bool) -> Option<Said> {
    let said = Some(("not_established", "field"));
    let mut opener = p.opener(at);
    for _ in 0..2 {
        if opener < 0 || p.char(opener) != b'(' {
            break;
        }
        let Some(called) = p.callee(opener) else { break };
        if ELEMENTS.contains(&flat(p.last(called)).as_str()) && p.word_before(called.0) == "new" {
            return said;
        }
        opener = p.opener(opener);
    }
    while test && p.ext() == ".go" && opener >= 0 && p.char(opener) == b'{' && p.block(opener) == "literal" {
        let made = made_at(p, opener);
        if made < opener && p.last(p.chain(made)).ends_with("Output") {
            return said;
        }
        opener = p.opener(opener);
    }
    None
}

/// `public init(key: P256.Signing.PrivateKey) {` of Swift.
fn declares(p: &Places, start: usize, end: usize, found: &[i64]) -> bool {
    let line = p.f.bare[start..end].trim_matches(SPACES);
    p.ext() == ".swift"
        && line.ends_with('{')
        && !line.contains('=')
        && p.f.bare[start..end].find("init(").is_some_and(|at| split(&p.f.bare[start..start + at]).iter().all(|w| MODIFIERS.contains(w)) && found.iter().all(|h| *h > (start + at) as i64))
}

/// `new RsaJsonWebKey()`, `new ECPoint { ... }`: numbers of a key put in an object.
fn made_empty(p: &Places, at: i64) -> bool {
    let (a, b) = p.chain(at);
    let name = flat(p.last((a, b)));
    let n = p.after(b);
    (p.char(n) == b'{' || p.char(n) == b'(' && p.after(n + 1) == p.close(n)) && p.word_before(a) == "new" && ["jsonwebkey", "jwk", "ecpoint"].iter().any(|s| name.ends_with(s))
}

/// Whether a test names the value as what it expects, or the case around it expects an error.
fn wanted(p: &Places, at: i64) -> bool {
    let mut opener = p.opener(at);
    while opener >= 0 {
        if p.char(opener) == b'{' {
            if p.block(opener) != "literal" {
                return false;
            }
            for piece in p.pieces(opener) {
                if let Some((key, value)) = piece.split_once(':')
                    && REFUSED.iter().any(|r| flat(key.trim_matches(SPACES)).starts_with(r))
                    && !matches!(value.trim_matches(SPACES), "nil" | "null" | "false" | "None" | "undefined" | "")
                {
                    return true;
                }
            }
            let mut i = p.before(made_at(p, opener));
            while matches!(p.char(i), b'&' | b'*' | b']' | b'[') {
                i = p.before(i);
            }
            if p.char(i) == b'=' {
                i -= (p.char(i - 1) == b':') as i64;
                if words_of(p.word_before(i)).first().is_some_and(|w| WANTED.contains(&w.as_str())) {
                    return true;
                }
            }
        }
        opener = p.opener(opener);
    }
    false
}

/// What a call named after the algorithm does, where its name says that it keeps the key or fills a message.
fn of_call(p: &Places, name: (i64, i64), family: &str) -> Option<Said> {
    let segments = p.segments(name.0, name.1);
    let last = segments[segments.len() - 1];
    let words = words_of(last);
    let first = words.first()?.as_str();
    if hits(last, &last.to_ascii_lowercase(), 0, last.len(), family).is_empty() {
        return None;
    }
    if STORE.contains(&first) && !words.iter().any(|w| KEYED.contains(&w.as_str()) || w == "generate" || w == "create") {
        return Some(("mention", "stored"));
    }
    if segments.len() > 1 && FILLS.contains(&first) && MESSAGES.iter().any(|m| flat(segments[segments.len() - 2]).ends_with(m)) {
        return Some(("mention", "field"));
    }
    None
}

/// Whether no other call of the line operates.
fn alone(p: &Places, start: usize, end: usize, a: i64) -> bool {
    p.f.bare[start..end].match_indices('(').all(|(at, _)| p.callee((start + at) as i64).is_none_or(|called| called.0 == a || p.does(called) != "use"))
}

/// What the call around does with the name it is given.
fn passed(p: &Places, at: i64, string: bool) -> Option<Said> {
    let opener = p.opener(at);
    if opener < 0 || p.char(opener) != b'(' {
        return None;
    }
    let last = p.last(p.callee(opener)?);
    let words = words_of(last);
    if string && words.iter().any(|w| w == "log" || w == "history") && !words.iter().any(|w| KEYED.contains(&w.as_str())) {
        return Some(("mention", "text"));
    }
    let name = p.chain(at);
    if last == "update" && !string && p.ext() == ".py" && p.segments(name.0, name.1).len() > 1 {
        return Some(("not_established", "table")); // include.update(CipherSuite.dheDsaSuites)
    }
    None
}

fn wrong(p: &Places, found: &[i64], family: &str) -> bool {
    if found.is_empty() {
        return false;
    }
    if family == "X25519" {
        return found.iter().all(|h| {
            let mut a = *h as usize;
            while a > 0 && wordy(p.f.text.as_bytes()[a - 1]) {
                a -= 1;
            }
            let before = p.low[a..*h as usize].replace('_', "");
            before.ends_with("eddsa") || before.ends_with("ed25519")
        });
    }
    family == "DH"
        && p.low.contains("25519")
        && !["modp", "ffdhe", "openssl/dh", "dhparam", "diffie"].iter().any(|w| p.low.contains(w))
        && found.iter().all(|h| {
            let words = words_of(p.last(p.chain(*h)));
            string_at(p, *h).is_none() && words.len() > 1 && words[words.len() - 1] == "dh"
        })
}

pub(crate) fn of_code(p: &Places, row: &Value, line: usize) -> Option<Said> {
    let (start, end) = p.f.span(line);
    let (family, reason, test) = (text_of(row, "algorithm"), text_of(row, "use_reason"), row["in_test_code"] == true);
    if reason == "key_material" {
        return held_text(p, start, end);
    }
    let found = places(p, start, end, family);
    if wrong(p, &found, family) {
        return Some(("mention", "wrong_family"));
    }
    if declares(p, start, end, &found) {
        return Some(("mention", "declaration"));
    }
    // Each word of the line must say so: what stands beside it may be the use.
    let mut said: Option<Said> = None;
    let mut filled = -1;
    let lower = |s: &str| s.as_bytes().first().is_some_and(u8::is_ascii_lowercase);
    for h in found {
        let string = string_at(p, h);
        let (a, b) = string.unwrap_or_else(|| p.chain(h));
        if filled >= 0 && p.opener(a) == filled {
            continue; // createECDH(ECCurveType.named_curve, ...): a part of the message
        }
        let mut now: Option<Said> = None;
        if test && reason == "option" && wanted(p, h) {
            now = Some(("mention", "comparison"));
        } else if matches!(reason, "option" | "creates") {
            now = described(p, h).or_else(|| (string.is_none() && made_empty(p, h)).then_some(("mention", "field")));
        }
        if now.is_none() && matches!(reason, "option" | "creates" | "argument_of_an_operation") {
            now = of_a_document(p, a, test);
        }
        if now.is_none() && string.is_none() {
            let next = p.after(b);
            let parts = p.segments(a, b);
            let (n, last) = (parts.len(), parts[parts.len() - 1]);
            if p.char(next) == b'(' {
                if alone(p, start, end, a) {
                    now = of_call(p, (a, b), family);
                    filled = if now.is_some() { next } else { -1 };
                    if now.is_none() && p.ext() == ".rs" && n > 1 && ["signature", "sig"].iter().any(|s| parts[n - 2].to_ascii_lowercase().ends_with(s)) && (last.starts_with("from_") || last.starts_with("try_from")) {
                        now = Some(("mention", "library_bytes"));
                    }
                } else {
                    filled = -1;
                }
            } else if reason == "constant_of_an_operation" {
                let read = p.char(p.before(a)) == b'=' && n > 1 && lower(parts[0]) && lower(last);
                if read && (matches!(p.char(next), b';' | 0) || p.ext() == ".py" && p.f.line_of(next as usize) != line) {
                    now = Some(("mention", "field"));
                } else if p.char(p.before(a)) == b'=' && p.char(next) == b';' && p.first_word(start as i64) == "case" && p.f.bare.get(p.after(next + 1) as usize..).is_some_and(|rest| rest.starts_with("break")) {
                    now = Some(("not_established", "table")); // case 0x0401: algorithm = SIGN_RSA_SHA256; break;
                } else if p.char(next) == b'=' {
                    continue; // ecdhYc = message.ecdh_Yc: the name it is given to
                }
            }
        }
        if now.is_none() && reason == "argument_of_an_operation" {
            now = passed(p, h, string.is_some());
        }
        if now.is_none() && reason == "constant_of_an_operation" {
            let opener = p.opener(a);
            let next = p.char(p.after(b));
            if opener >= 0 && p.char(opener) == b'{' && p.block(opener) == "literal" && matches!(next, b',' | b'}') && string_at(p, p.before(p.before(a))).is_some()
                && p.scope(h).0 == "function" && string.is_none()
            {
                now = Some(("not_established", "table"));
            } else if string.is_some() && next == b':' {
                continue; // the key of the entry, 'rsa'
            }
        }
        if now.is_none() && reason == "option" && string.is_some() {
            let opener = p.opener(a);
            if opener >= 0 && p.char(opener) == b'{' && matches!(flat(&p.key(opener, a)).as_str(), "algorithm" | "signaturealgorithm") {
                let around = p.opener(opener);
                if around >= 0 && p.char(around) == b'(' && p.callee(around).is_some_and(|c| JSON.contains(&p.last(c).to_ascii_lowercase().as_str())) {
                    now = Some(("not_established", "field")); // what is written of a signature made elsewhere
                }
            }
        }
        let now = now?;
        said = if said.is_none() || now.0 == "not_established" { Some(now) } else { said };
    }
    said
}

/// The line, from 0, that hands the constant to an operation, and its name, where the row is the constant's or the key
/// text's. A list of several, `"X25519MLKEM768:X25519"`, is a setting and stays the use (W17).
pub(crate) fn moved(p: &Places, row: &Value, line: usize) -> Option<(usize, String)> {
    let (start, end) = p.f.span(line);
    if text_of(row, "use_reason") == "key_material" {
        let (a, b) = key_text(p, start, end)?;
        let mut given = vec![];
        let opener = p.opener(a);
        let member = if opener >= 0 && p.char(opener) == b'{' { flat(&p.key(opener, a)) } else { String::new() };
        let said = p.goes(a, b, Some(&mut given), 0);
        if said == ("mention", "constant") && given.is_empty() && let Some((name, ..)) = p.f.declares(p.f.line_of(a as usize)) {
            given.push((name.to_string(), false)); // kCommonNamePEM, KEY_USAGE: words that hold no algorithm, but here a key
        }
        return if said.0 == "use" { None } else { taken(p, given, p.scope(a), line, |p, x| loads(p, x) && same_member(p, x, &member)) };
    }
    if text_of(row, "use_reason") != "constant_of_an_operation" {
        return None;
    }
    let scope: Scope = p.scope(end as i64 - 1);
    if scope.0 == "function" {
        return None;
    }
    let family = text_of(row, "algorithm");
    for h in places(p, start, end, family) {
        let mut names = vec![];
        let string = string_at(p, h);
        let opener = p.opener(string.map_or(h, |s| s.0));
        if string.is_some_and(|(a, b)| p.f.text[a as usize..b as usize].contains([':', ',']))
            || opener >= 0 && p.cut(opener, p.close(opener)).contains(',') && (p.char(opener) == b'[' || p.char(opener) == b'{' && p.block(opener) == "literal")
        {
            return None;
        }
        match string {
            Some((a, b)) => of_string(p, a as usize, b as usize, &mut names, h as usize),
            None => of_name(p, h, family, &mut names, row["in_test_code"] == true),
        };
        if let Some(there) = taken(p, names, scope, line, |_, _| true) {
            return Some(there);
        }
    }
    None
}

/// `certificateFromPem(data.root)` loads what stands under `root` of `data`, not under another key.
fn same_member(p: &Places, at: i64, member: &str) -> bool {
    let name = p.chain(at);
    let names = p.segments(name.0, name.1);
    member.is_empty() || names.len() < 2 || names.into_iter().any(|n| flat(n) == member)
}

/// Whether a call around says that it loads a key: `pem.Decode([]byte(root))`, `Certificate.new(TEXT)`; not `write_file(root)`.
fn loads(p: &Places, at: i64) -> bool {
    let mut opener = p.opener(at);
    while opener >= 0 && p.char(opener) == b'(' {
        let words: Vec<Vec<String>> = p.callee(opener).map(|c| p.segments(c.0, c.1).into_iter().map(words_of).collect()).unwrap_or_default();
        if let Some((last, owner)) = words.split_last()
            && (last.first().is_some_and(|w| w == "openssl") || ["mem", "buf"].iter().all(|w| last.iter().any(|x| x == w)) || last.iter().any(|w| LOADS.contains(&w.as_str())) || ["create", "key"].iter().all(|w| last.iter().any(|x| x == w)) || last.ends_with(&["from".into(), "pem".into()]) || last.ends_with(&["from".into(), "der".into()]) || *last == ["new"] && owner.iter().flatten().any(|w| matches!(w.as_str(), "certificate" | "rsa" | "ec" | "key")))
        {
            return true;
        }
        opener = p.opener(opener);
    }
    false
}

/// The first other line where an operation takes one of the names.
fn taken(p: &Places, names: Vec<(String, bool)>, scope: Scope, line: usize, wanted: impl Fn(&Places, i64) -> bool) -> Option<(usize, String)> {
    names.into_iter().filter(|n| !n.1).find_map(|(name, _)| match read_at(p, &name, Some(scope)) {
        ("use" | "option", Some(at)) => Some((p.f.line_of(at as usize), name)).filter(|x| x.0 != line && wanted(p, at)),
        _ => None,
    })
}

/// The key, flat but for `_`, and the value of `"key": "value"`, `key = value`.
fn value(line: &str) -> (String, &str) {
    let Some(at) = [line.find(':'), line.find('=')].into_iter().flatten().filter(|i| *i > 0).min() else { return (String::new(), line) };
    (line[..at].trim_matches([' ', '\t', '"', '\'', '-', '{', '[', '<']).to_lowercase(), line[at + 1..].trim_matches([' ', '\t', '\r', '\n', '"', '\'', ',', ';']))
}

/// Whether the value is written for a person: words of a language, not names of algorithms.
fn sentence(value: &str) -> bool {
    if value.chars().filter(|c| *c > '\u{bf}' && c.is_alphabetic()).count() >= 4 {
        return true;
    }
    value.split([' ', '\t']).map(|w| w.trim_matches(['.', ',', ':', ';', '\'', '"', '(', ')', '!', '?'])).filter(|w| w.len() > 1 && w.bytes().all(|c| c.is_ascii_lowercase())).count() >= 5
}

/// Whether a statement of a shell script names the family only in the message of `die`, `fail`, `skip`.
fn message(lines: &[String], at: usize, family: &str) -> bool {
    let named = |line: &str| -> Vec<usize> { hits(line, &line.to_ascii_lowercase(), 0, line.len(), family).into_iter().filter(|h| *h >= 0).map(|h| h as usize).collect() };
    // "$TOOL" ecparam -name secp384r1 -genkey \
    if lines[..at].iter().rev().take_while(|l| l.trim_end().ends_with('\\')).any(|l| !named(l).is_empty()) {
        return false;
    }
    let (line, found) = (&lines[at], named(&lines[at]));
    !found.is_empty()
        && found.iter().all(|h| {
            let said = &line[..*h];
            said.matches('"').count() % 2 == 1 && said.rfind('"').and_then(|q| line[..q].split_whitespace().last()).is_some_and(|w| SAYS.contains(&w))
        })
}

/// Whether the object around the line has the member `kty` (RFC 7517, section 4.1).
fn in_a_jwk(lines: &[String], line: usize) -> bool {
    for step in [-1i64, 1] {
        let (mut k, mut depth) = (line as i64, 0i64);
        while k >= 0 && (k as usize) < lines.len() && (k - line as i64).abs() < 60 {
            let text = &lines[k as usize];
            if depth == 0 && text.contains("\"kty\"") {
                return true;
            }
            if k != line as i64 || !text.contains('{') {
                depth += (text.matches('}').count() as i64 - text.matches('{').count() as i64) * -step;
                if depth < 0 {
                    break;
                }
            }
            k += step;
        }
    }
    false
}

pub(crate) fn of_data(path: &str, ext: &str, lines: &[String], line: usize, row: &Value) -> Option<Said> {
    let (reason, text) = (text_of(row, "use_reason"), &lines[line]);
    if matches!(ext, ".sh" | ".bash" | ".ksh" | ".zsh") && reason == "command" && message(lines, line, text_of(row, "algorithm")) {
        return Some(("mention", "text")); // || die "the list (ML-DSA) failed"
    }
    let low = text.to_lowercase();
    let low = low.trim_matches(SPACES);
    if ext == ".t" && reason == "setting" && TAP.iter().any(|t| low.starts_with(t)) {
        return Some(("mention", "comparison")); // Test::More
    }
    if !DATA.contains(&ext) || !matches!(reason, "setting" | "key_material") {
        return None;
    }
    if matches!(ext, ".yml" | ".yaml") && lines.iter().take(5).any(|x| x.starts_with("http_interactions:")) {
        return Some(("mention", "recorded_message"));
    }
    let test = row["in_test_code"] == true;
    if test && path.to_lowercase().split('/').any(|part| split(&part.replace(['_', '-'], " ")).iter().any(|w| EXPECTED.contains(w))) {
        return Some(("mention", "expected_output"));
    }
    if test && ext == ".json" && reason == "key_material" && low.contains("-----begin ") {
        return Some(("not_established", "key_material")); // a list of signed messages with the certificate of each
    }
    if reason != "setting" {
        return None;
    }
    let (key, value) = value(low);
    if sentence(value) {
        return Some(("mention", "text"));
    }
    if test && ext == ".json" {
        if METADATA.iter().any(|m| key.ends_with(m)) {
            return Some(("mention", "message_document"));
        }
        if matches!(key.as_str(), "kty" | "crv" | "alg") && in_a_jwk(lines, line) {
            return Some(("not_established", "key_material"));
        }
        if matches!(key.as_str(), "alg" | "sigalg") {
            return Some(("not_established", "field")); // RFC 7515, section 4.1.1: the header of a message the test reads
        }
    }
    None
}
