//! `handed.py`: a name of an algorithm handed to the operation that takes it. `#define DIGEST EVP_sha1()`
//! is no use, and `EVP_Digest(.., DIGEST, NULL)` is one that names no algorithm: `rows` gives the second
//! line a row that says where the value came from, `label` says that such rows, and names in a documented
//! operation's own brackets, are a use. A port function by function, on the file folded to ASCII.

use crate::declared::{File, LONGEST_LINE};
use crate::detect::Finding;
use crate::preproc::suffix_lower;
use crate::text::{py_strip, take_chars};
use crate::certificates::PUBLIC_KEY_IN_CODE;
use crate::unseen::{C, REASON, code, enumeration, flat, language, material, table, wordy, words};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// (language, the owner's name or "" for any, the functions): `OPERATIONS`.
const OPERATIONS: &[(&str, &str, &[&str])] = &[
    ("c", "", &[
            "EC_GROUP_new_by_curve_name", "EC_KEY_new_by_curve_name", "EVP_BytesToKey", "EVP_CIPHER_fetch", "EVP_CipherInit",
            "EVP_CipherInit_ex", "EVP_CipherInit_ex2", "EVP_DecryptInit", "EVP_DecryptInit_ex", "EVP_DecryptInit_ex2",
            "EVP_Digest", "EVP_DigestInit", "EVP_DigestInit_ex", "EVP_DigestInit_ex2", "EVP_DigestSignInit",
            "EVP_DigestSignInit_ex", "EVP_DigestVerifyInit", "EVP_DigestVerifyInit_ex", "EVP_EncryptInit", "EVP_EncryptInit_ex",
            "EVP_EncryptInit_ex2", "EVP_KDF_fetch", "EVP_KEM_fetch", "EVP_KEYEXCH_fetch", "EVP_KEYMGMT_fetch", "EVP_MAC_fetch",
            "EVP_MD_fetch", "EVP_OpenInit", "EVP_PKEY_CTX_new_from_name", "EVP_PKEY_CTX_new_id",
            "EVP_PKEY_CTX_set_ec_paramgen_curve_nid", "EVP_PKEY_CTX_set_hkdf_md", "EVP_PKEY_CTX_set_rsa_mgf1_md",
            "EVP_PKEY_CTX_set_rsa_oaep_md", "EVP_PKEY_CTX_set_signature_md", "EVP_PKEY_Q_keygen", "EVP_PKEY_new_raw_private_key",
            "EVP_PKEY_new_raw_public_key", "EVP_Q_digest", "EVP_SIGNATURE_fetch", "EVP_SealInit", "EVP_SignInit",
            "EVP_SignInit_ex", "EVP_VerifyInit", "EVP_VerifyInit_ex", "EVP_get_cipherbyname", "EVP_get_cipherbynid",
            "EVP_get_digestbyname", "EVP_get_digestbynid", "HMAC", "HMAC_Init_ex", "OQS_KEM_new", "OQS_SIG_new",
            "PKCS5_PBKDF2_HMAC", "RSA_sign", "RSA_verify", "SSL_CTX_set1_curves", "SSL_CTX_set1_curves_list",
            "SSL_CTX_set1_groups", "SSL_CTX_set1_groups_list", "SSL_CTX_set1_sigalgs_list", "SSL_set1_curves",
            "SSL_set1_curves_list", "SSL_set1_groups", "SSL_set1_groups_list", "SSL_set1_sigalgs_list", "X509_CRL_sign",
            "X509_REQ_sign", "X509_sign", "mbedtls_cipher_info_from_string", "mbedtls_cipher_info_from_type",
            "mbedtls_ecp_group_load", "mbedtls_md_info_from_string", "mbedtls_md_info_from_type", "mbedtls_pk_info_from_type",
            "mbedtls_pk_sign", "mbedtls_pk_verify", "mbedtls_pkcs5_pbkdf2_hmac_ext", "mbedtls_rsa_pkcs1_sign",
            "mbedtls_rsa_pkcs1_verify", "wolfSSL_CTX_UseSupportedCurve", "wolfSSL_CTX_set1_curves_list", "wolfSSL_CTX_set1_groups", "wolfSSL_CTX_set1_groups_list",
            "wolfSSL_CTX_set1_sigalgs_list", "wolfSSL_set1_curves_list", "wolfSSL_set1_groups", "wolfSSL_set1_groups_list",
            "wolfSSL_set1_sigalgs_list", "wolfSSL_CTX_set_groups", "wolfSSL_UseKeyShare",
            "wolfSSL_UseSupportedCurve", "wolfSSL_set_groups", "SSL_CTX_set1_group_ids", "SSL_set1_group_ids",
            "psa_set_key_algorithm", "psa_set_key_type", "psa_sign_message", "psa_verify_message", "psa_sign_hash", "psa_verify_hash",
            "psa_asymmetric_encrypt", "psa_asymmetric_decrypt", "psa_raw_key_agreement", "psa_key_derivation_key_agreement",
            "psa_hash_compute", "psa_hash_compare", "psa_hash_setup",
        ]),
    ("java", "", &["getInstance", "NamedParameterSpec"]),
    (".py", "jwt", &["decode", "encode"]),
    (".py", "jws", &["sign", "verify"]),
    (".py", "hashlib", &["new", "pbkdf2_hmac"]),
    (".py", "hmac", &["digest", "new"]),
    (".py", "oqs", &["KeyEncapsulation", "Signature"]),
    (".rb", "JWT", &["decode", "encode"]),
    (".rb", "Digest", &["new"]),
    (".rb", "Cipher", &["new"]),
    (".rb", "HMAC", &["digest", "hexdigest", "new"]),
    (".rb", "PKey", &["generate_key"]),
    (".rs", "Header", &["new"]),
    (".rs", "Validation", &["new"]),
    (".go", "jwt", &["GetSigningMethod", "New", "NewWithClaims"]),
    ("js", "jwt", &["sign", "verify"]),
    ("js", "", &[
            "createCipheriv", "createDecipheriv", "createECDH", "createHash", "createHmac", "createSign", "createVerify",
            "generateKeyPairSync",
        ]),
];
/// The operations that take a list of groups, and so all that an array of them holds.
const TAKES_LIST: &[&str] = &[
    "SSL_CTX_set1_groups", "SSL_set1_groups", "SSL_CTX_set1_group_ids", "SSL_set1_group_ids", "SSL_CTX_set1_curves", "SSL_set1_curves",
    "wolfSSL_CTX_set_groups", "wolfSSL_set_groups", "wolfSSL_CTX_set1_groups", "wolfSSL_set1_groups",
];
/// What such a list cannot hold.
const NO_GROUP: [&str; 2] = ["RSA", "DSA"];
const CALLED: &[&str] = &["Box", "GenerateSharedSecret", "Open", "OpenAnonymous", "Precompute", "PrivateKey", "Seal", "SealAnonymous", "SealedBox", "SigningKey", "Sum", "VerifyKey", "as_diffie_hellman", "diffie_hellman", "random", "random_from_rng", "shared_key", "to_diffie_hellman", "x25519", "x448"];
const MEASURES: &[&str] = &["bits", "bytes", "count", "iterations", "len", "length", "max", "min", "num", "offset", "rounds", "size", "sizes"];
const CARRIED: [&str; 3] = ["curve", "key_size", "parameter_set"];
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
const BLANK: [char; 2] = [' ', '\t'];

/// What is asked of a row's line: a key's string, a library's call, a name in an operation's brackets.
enum Asked {
    Operation,
    Documented,
    Key,
    Library,
    Name,
}

type Lines = Vec<String>;

struct Source {
    lines: Lines,
    text: String,
    ext: String,
}

/// java-jwt's static methods that make the signer and verifier.
fn java_jwt(word: &str) -> &'static str {
    match word {
        "RSA256" | "RSA384" | "RSA512" => "RSA",
        "ECDSA256" | "ECDSA384" | "ECDSA512" => "ECDSA",
        _ => "",
    }
}

fn after<'a>(f: &'a File, at: usize) -> &'a str {
    let to = f.bare.len().min(at + 40);
    f.bare[at..to].trim_start_matches(SPACE)
}

/// (the owner's name, the function's) of the call this `(` opens; empty for a bracket or a cast.
fn callee<'a>(f: &'a File, opener: usize) -> (&'a str, &'a str) {
    let b = f.bare.as_bytes();
    let back = |mut i: usize| {
        while i > 0 && wordy(b[i - 1]) {
            i -= 1;
        }
        i
    };
    let end = f.bare[..opener].trim_end_matches(SPACE).len();
    let start = back(end);
    let name = &f.bare[start..end];
    let at = f.bare[..start].trim_end_matches(['.', ':', '>', '-']).len();
    if !matches!(&f.bare[at..start], "." | "::" | "->") {
        return ("", name);
    }
    (&f.bare[back(at)..at], name)
}

/// The `(` of the documented operation whose argument stands here.
fn operation(f: &File, position: usize, language: &str) -> Option<usize> {
    let mut opener = f.opener(position);
    while let Some(o) = opener {
        if f.byte(o) == b'(' {
            let (owner, name) = callee(f, o);
            if !matches!(name, "" | "return" | "if" | "sizeof") {
                let known = OPERATIONS.iter().any(|(l, of, names)| *l == language && (of.is_empty() || *of == owner) && names.contains(&name));
                return (known && (language != ".rs" || f.bare.contains("jsonwebtoken"))).then_some(o);
            }
        }
        opener = f.opener(o);
    }
    None
}

/// (start, end) of each word of the code that is this name; `conf.cipher` also as `conf->cipher`.
fn places(f: &File, name: &str) -> Vec<(usize, usize)> {
    let Some((owner, field)) = name.split_once('.') else { return f.places(name).iter().map(|i| (*i, i + name.len())).collect() };
    let (b, spelled) = (f.bare.as_bytes(), [name.to_string(), format!("{owner}->{field}")]);
    let mut out = vec![];
    for i in f.places(owner) {
        for one in &spelled {
            let j = i + one.len();
            if b[*i..].starts_with(one.as_bytes()) && !b.get(j).is_some_and(|c| wordy(*c)) {
                out.push((*i, j));
            }
        }
    }
    out
}

/// Whether the family is the value's, and not only the name's: `RSA_KEY = load()` says nothing.
fn value_names(value: &str, name: &str, family: &str) -> bool {
    let (text, family_flat) = (value.trim_matches([' ', '\t', '\r', '\n', ';', ',']), flat(family));
    if text.trim_matches(|c: char| "0123456789xXuUlL()".contains(c)).is_empty() {
        return false;
    }
    if !flat(name).contains(&family_flat) || flat(text).contains(&family_flat) {
        return true;
    }
    let word = text.trim_start_matches(['"', '\'']);
    let jose: &[&str] = match family {
        "RSA" => &["RS", "PS"],
        "ECDSA" => &["ES"],
        _ => &[],
    };
    jose.iter().any(|p| word.strip_prefix(p).is_some_and(|r| ["256", "384", "512"].iter().any(|n| r.starts_with(n))))
}

/// (what the line defines, the name it is read by): ("macro", "DIGEST"), ("field", "conf.cipher").
fn defined(f: &File, line: usize, family: &str) -> Option<(&'static str, String)> {
    let (start, end) = f.span(line);
    let first = end - f.bare[start..end].trim_start_matches(BLANK).len();
    let head = f.bare.as_bytes().get(first).copied().filter(|_| first < end);
    if let Some((name, _, to)) = f.declares(line) {
        // A list or a record holds several values: which one an operation takes is not settled here.
        let value = f.code[to.min(end)..end].trim_start_matches([' ', '\t', '=']);
        if value.starts_with(['{', '[']) || name.to_lowercase().split(['_', '-']).any(|w| MEASURES.contains(&w)) || !value_names(value, name, family) {
            return None;
        }
        if head == Some(b'#') {
            return Some(("macro", name.to_string()));
        }
        let fixed = name != name.to_lowercase() || words(&f.bare[first..to.max(first)]).iter().any(|w| matches!(w.0, "const" | "static" | "final"));
        return Some((if fixed { "constant" } else { "variable" }, name.to_string()));
    }
    if C.contains(&f.suffix) && head == Some(b'.') {
        // .cipher = EVP_des_ede3_cbc,
        let all = words(&f.bare[first..end]);
        let (owner, opener) = (table(f, first)?, f.opener(first)?);
        let &(field, _, to) = all.first()?;
        if f.opener(opener).is_none() && f.bare[first + to..end].trim_start_matches(BLANK).starts_with('=') {
            return Some(("field", format!("{owner}.{field}")));
        }
    }
    None
}

/// The C array of plain values this line declares or is a part of, and the line that names it.
fn array(f: &File, line: usize) -> Option<(String, usize)> {
    if !C.contains(&f.suffix) {
        return None;
    }
    let (start, end) = f.span(line);
    let (opener, (name, own, _)) = if let Some(given) = f.declares(line) {
        (end - f.bare[given.2.min(end)..end].trim_start_matches(BLANK).len(), given)
    } else {
        let first = end - f.bare[start..end].trim_start_matches(BLANK).len();
        let opener = f.opener(first)?;
        let equals = f.bare[..opener].trim_end_matches(SPACE).len().checked_sub(1).filter(|e| f.byte(*e) == b'=')?;
        (opener, f.declares(f.line_of(equals)).filter(|g| g.2 == equals + 1)?)
    };
    if f.bare.as_bytes().get(opener) != Some(&b'{') || f.bare[opener + 1..f.closer(opener).max(opener + 1)].contains(['{', '=']) {
        return None;
    }
    Some((name.to_string(), f.line_of(own)))
}

/// Where a name defined on this line is known: strictly after the first position, before the second.
fn scope(f: &File, line: usize) -> (i64, i64) {
    let (start, end) = f.span(line);
    let all = f.bare.len() as i64;
    if !matches!(f.suffix, ".py" | ".rb" | ".rake") {
        let mut opener = f.opener(start);
        while let Some(o) = opener {
            if f.byte(o) == b'{' {
                return (o as i64, f.closer(o) as i64);
            }
            opener = f.opener(o);
        }
        return (-1, all);
    }
    if !f.bare[start..end].starts_with(BLANK) {
        return (-1, all);
    }
    (start as i64, f.starts.get(f.dedent(line)).map_or(all, |a| *a as i64))
}

/// Whether the file gives the name one value.
fn given_once(f: &File, kind: &str, name: &str) -> bool {
    let mut times = 0;
    for (start, end) in places(f, name) {
        if times > 1 {
            return false;
        }
        let next = after(f, end);
        if kind == "field" {
            if next.starts_with('=') && !next.starts_with("==") {
                return false;
            }
            continue;
        }
        if f.declares(f.line_of(start)).is_some_and(|g| g.1 == start) {
            times += 1;
            continue;
        }
        let assigned = next.starts_with('=') && !["==", "=>", "=~"].iter().any(|p| next.starts_with(p));
        times += usize::from(assigned && operation(f, start, language(f.suffix)).is_none());
    }
    kind == "field" || times == 1
}

/// (the enum, the entry) where the line is an entry of a Java enum with a value: `WEAK("MD5")`.
fn entry(f: &File, line: usize) -> Option<(String, String)> {
    if f.suffix != ".java" {
        return None;
    }
    let (start, end) = f.span(line);
    let first = end - f.bare[start..end].trim_start_matches(BLANK).len();
    let (name, _) = enumeration(f, first).filter(|e| !e.0.is_empty())?;
    let all = words(&f.bare[first..end]);
    let &(word, _, to) = all.first()?;
    (f.bare.as_bytes().get(first + to) == Some(&b'(')).then(|| (name, word.to_string()))
}

/// The positions of the names a `getInstance(` is given that are a field of this enum.
fn from_enum(f: &File, name: &str) -> Vec<usize> {
    let Some(head) = f.bare.find(&format!("enum {name}")) else { return vec![] };
    let Some(opener) = f.bare[head..].find('{').map(|i| i + head) else { return vec![] };
    let close = f.closer(opener);
    let fields: HashSet<&str> = words(&f.bare[opener..close])
        .into_iter()
        .filter(|w| f.bare[opener + w.2..close].trim_start_matches(SPACE).starts_with(';') && f.opener(opener + w.1) == Some(opener))
        .map(|w| w.0)
        .collect();
    let mut out = vec![];
    for (i, _) in f.bare.match_indices("getInstance(") {
        let opener = i + "getInstance".len();
        let given = f.bare[opener + 1..f.closer(opener).max(opener + 1)].split(',').next().unwrap_or("");
        if let Some(&(last, at, _)) = words(given).last() {
            let got = last.strip_prefix("get").filter(|r| !r.is_empty()).map(|r| r[..1].to_lowercase() + &r[1..]);
            if fields.contains(last) || got.is_some_and(|g| fields.contains(g.as_str())) {
                out.push(opener + 1 + at);
            }
        }
    }
    out
}

struct Rows<'a> {
    have: HashSet<(String, usize, String)>,
    out: Vec<Finding>,
    in_test: &'a dyn Fn(&str) -> bool,
}

impl Rows<'_> {
    fn add(&mut self, row: &Finding, f: &File, lines: &[String], path: &str, at: usize, what: &str) {
        let line = f.line_of(at);
        let (start, end) = f.span(line);
        if end - start > LONGEST_LINE || !self.have.insert((path.to_string(), line + 1, row.algorithm.clone())) {
            return;
        }
        let place = if path == row.path { format!("line {}", row.line) } else { format!("{}:{}", row.path, row.line) };
        let mut extra = Map::new();
        for k in CARRIED {
            if let Some(v) = row.extra.get(k).filter(|v| crate::post::truthy(Some(v))) {
                extra.insert(k.into(), v.clone());
            }
        }
        self.out.push(Finding {
            path: path.to_string(),
            line: line + 1,
            algorithm: row.algorithm.clone(),
            description: format!("{}; read through {what} ({place})", row.description),
            excerpt: take_chars(py_strip(&lines[line]), 200),
            evidence_kind: "call".into(),
            in_test_code: (self.in_test)(path),
            extra,
        });
    }
}

fn load(root: &Path, path: &str) -> Option<Source> {
    let raw = std::fs::read(root.join(path)).ok()?;
    let lines = crate::text::splitlines(&crate::text::decode_text(&raw));
    Some(Source { text: lines.join("\n"), lines, ext: suffix_lower(path) })
}

/// The rows of the operations a defined name is handed to.
pub fn rows(findings: &[Finding], files_read: &[String], root: &Path, in_test: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    let closed = |r: &Finding| matches!(r.evidence_kind.as_str(), "comment" | "ban");
    let mut to = Rows { have: findings.iter().filter(|r| !closed(r)).map(|r| (r.path.clone(), r.line, r.algorithm.clone())).collect(), out: vec![], in_test };
    // Each file's rows, in the order of the findings.
    let mut order: Vec<&str> = vec![];
    let mut sources: HashMap<&str, Option<Source>> = HashMap::new();
    let reads = |r: &&Finding| {
        let ext = suffix_lower(&r.path);
        code(&ext) && !closed(r) && r.evidence_kind != "identifier" && !crate::post::truthy(r.extra.get("banned")) && r.extra.get("build_state").and_then(Value::as_str) != Some("off")
            && OPERATIONS.iter().any(|o| o.0 == language(&ext))
    };
    for r in findings.iter().filter(reads) {
        if !sources.contains_key(r.path.as_str()) {
            sources.insert(&r.path, load(root, &r.path));
            order.push(&r.path);
        }
    }
    let files: HashMap<&str, File> = order.iter().filter_map(|p| sources[p].as_ref().map(|s| (*p, File::new(&s.text, &s.ext)))).collect();
    // A file may define one name on every line, and an enum may have as many entries: asked once.
    let mut once: HashMap<(&str, &str, String), bool> = HashMap::new();
    let mut given_to: HashMap<(&str, String), Vec<usize>> = HashMap::new();
    // (language, name) -> its definitions, in the order they are met.
    let mut names: Vec<(String, String)> = vec![];
    let mut definitions: HashMap<(String, String), Vec<(&Finding, &'static str)>> = HashMap::new();
    for row in findings.iter().filter(reads) {
        let Some(f) = files.get(row.path.as_str()) else { continue };
        let lines = &sources[row.path.as_str()].as_ref().unwrap().lines;
        if row.line == 0 || row.line > f.starts.len() {
            continue;
        }
        let line = row.line - 1;
        let (start, end) = f.span(line);
        if end - start > LONGEST_LINE {
            continue;
        }
        if let Some((of, name)) = entry(f, line) {
            // An entry nobody names is not known to reach the call.
            if places(f, &name).iter().any(|(a, _)| f.bare[..*a].strip_suffix('.').is_some_and(|h| h.ends_with(&of))) {
                for at in given_to.entry((&row.path, of.clone())).or_insert_with(|| from_enum(f, &of)) {
                    to.add(row, f, lines, &row.path, *at, &format!("the entry {name} of the enum {of}"));
                }
            }
            continue;
        }
        // An array is known where it is declared, not inside itself.
        let Some((kind, name, line)) = defined(f, line, &row.algorithm).map(|(k, n)| (k, n, line)).or_else(|| array(f, line).filter(|_| !NO_GROUP.contains(&row.algorithm.as_str())).map(|(n, l)| ("array", n, l))) else { continue };
        if !*once.entry((&row.path, kind, name.clone())).or_insert_with(|| given_once(f, kind, &name)) {
            continue;
        }
        let of = language(f.suffix);
        let (low, high) = if matches!(kind, "macro" | "field") { (-1, f.bare.len() as i64) } else { scope(f, line) };
        if matches!(kind, "macro" | "constant") && name != name.to_lowercase() && (kind == "macro" || low < 0 || matches!(f.suffix, ".java" | ".rb")) {
            let key = (of.to_string(), name.clone());
            definitions.entry(key.clone()).or_insert_with(|| { names.push(key); vec![] }).push((row, kind));
        }
        for (at, _) in places(f, &name) {
            if f.line_of(at) != line && low < at as i64 && (at as i64) < high && operation(f, at, of).is_some_and(|o| kind != "array" || TAKES_LIST.contains(&callee(f, o).1)) {
                to.add(row, f, lines, &row.path, at, &format!("the {kind} {name}"));
            }
        }
    }
    let one_place = |v: &Vec<(&Finding, &str)>| v.iter().map(|(r, _)| (&r.path, r.line)).collect::<HashSet<_>>().len() == 1;
    let wanted: Vec<&(String, String)> = names.iter().filter(|k| one_place(&definitions[*k]) && k.1.len() >= 4).collect();
    if wanted.is_empty() {
        return to.out;
    }
    // Another file: one that defines the name itself reads its own.
    let candidates: Vec<String> = files_read.iter().filter(|p| { let e = suffix_lower(p); code(&e) && wanted.iter().any(|k| k.0 == language(&e)) }).cloned().collect();
    // By file: (the name's number, position, whether it is defined there).
    let found: Vec<(Option<Source>, Vec<(usize, usize, bool)>)> = crate::each::par_map(&candidates, |path| {
        let Some(s) = load(root, path) else { return (None, vec![]) };
        let text = crate::declared::folded(&s.text);
        let mine: Vec<usize> = (0..wanted.len())
            .filter(|i| wanted[*i].0 == language(&s.ext) && definitions[wanted[*i]][0].0.path != *path && memchr::memmem::find(text.as_bytes(), wanted[*i].1.as_bytes()).is_some())
            .collect();
        if mine.is_empty() {
            return (None, vec![]);
        }
        let f = File::new(&s.text, &s.ext);
        let mut out = vec![];
        for i in mine {
            for (at, _) in places(&f, &wanted[i].1) {
                if f.declares(f.line_of(at)).is_some_and(|g| g.1 == at) {
                    out.push((i, at, true));
                } else if operation(&f, at, &wanted[i].0).is_some() {
                    out.push((i, at, false));
                }
            }
        }
        drop(f);
        (Some(s), out)
    });
    let again: HashSet<usize> = found.iter().flat_map(|x| &x.1).filter(|x| x.2).map(|x| x.0).collect();
    // The names in the order their first use is met, file by file.
    let mut uses: Vec<(usize, Vec<(usize, usize)>)> = vec![];
    let mut place: HashMap<usize, usize> = HashMap::new();
    let mut parsed: HashMap<usize, File> = HashMap::new();
    for (n, (_, places)) in found.iter().enumerate() {
        for &(i, at, defines) in places {
            if !defines {
                let k = *place.entry(i).or_insert(uses.len());
                if k == uses.len() {
                    uses.push((i, vec![]));
                }
                uses[k].1.push((n, at));
            }
        }
    }
    for (i, places) in uses.into_iter().filter(|u| !again.contains(&u.0)) {
        for (n, at) in places {
            let s = found[n].0.as_ref().unwrap();
            let f = parsed.entry(n).or_insert_with(|| File::new(&s.text, &s.ext));
            for (row, kind) in &definitions[wanted[i]] {
                to.add(row, f, &s.lines, &candidates[n], at, &format!("the {kind} {}", wanted[i].1));
            }
        }
    }
    to.out
}

/// Whether only a name of the code's own says the family: `createSign(rsaLabel)`. The libraries write their
/// types and constants with a capital.
fn own_name(said: &str) -> bool {
    said.split_once(" carried by the identifier ").is_some_and(|(_, name)| !name.starts_with(|c: char| c.is_ascii_uppercase()))
}

/// Set `use` on the rows `rows` made, and on those that name the algorithm in a documented operation's
/// own brackets.
pub fn label(evidence: &mut Map<String, Value>, root: &Path) {
    let Some(items) = evidence.get("source_code").and_then(Value::as_array) else { return };
    let of = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let mut now: Vec<(usize, &str)> = vec![];
    let mut asked: BTreeMap<String, Vec<(usize, Asked)>> = BTreeMap::new();
    for (i, row) in items.iter().enumerate() {
        let (kind, reason, said) = (of(row, "evidence_kind"), of(row, "use_reason"), of(row, "description"));
        let key = said.ends_with(PUBLIC_KEY_IN_CODE) || reason == "text" && of(row, "excerpt").contains(" AAAA") && code(&suffix_lower(&of(row, "path")));
        if of(row, "use") == "use" || matches!(kind.as_str(), "comment" | "ban") && !key || crate::post::truthy(row.get("banned")) {
            continue;
        }
        if said.contains("; read through the ") && said.ends_with(')') && kind == "call" {
            now.push((i, "constant_of_an_operation"));
            continue;
        }
        let path = of(row, "path");
        if key {
            asked.entry(path).or_default().push((i, Asked::Key));
            continue;
        }
        if crate::libcalls::reads_exact(&suffix_lower(&path)) && of(row, "build_state") != "off" {
            asked.entry(path.clone()).or_default().push((i, Asked::Operation));
        }
        if crate::plain::reads(&suffix_lower(&path)) && of(row, "build_state") != "off" && reason != "wrong_family" && !own_name(&said) {
            asked.entry(path.clone()).or_default().push((i, Asked::Documented));
        }
        let library = matches!(reason.as_str(), "not_settled" | "constant") && said.contains(" (a call into ");
        let ext = suffix_lower(&path);
        if library
            || matches!(language(&ext), "c" | "java")
                && matches!(reason.as_str(), "cast" | "argument" | "passed_on" | "type" | "unknown_function" | "lookup" | "not_settled" | "constant" | "accessor")
        {
            asked.entry(path).or_default().push((i, if library { Asked::Library } else { Asked::Name }));
        }
    }
    let paths: Vec<String> = asked.keys().cloned().collect();
    let answers = crate::each::par_map(&paths, |path| {
        let Some(s) = load(root, path) else { return vec![] };
        let f = File::new(&s.text, &s.ext);
        let java = language(&s.ext) == "java";
        let mut out: Vec<(usize, &str)> = vec![];
        let mut operations = None;
        let mut documented = None;
        for (i, asked) in &asked[path] {
            let (i, library) = (*i, matches!(asked, Asked::Library));
            let line = items[i]["line"].as_i64().unwrap_or(0) - 1;
            if matches!(asked, Asked::Operation) {
                // A documented operation of an object of the library.
                let here = operations.get_or_insert_with(|| crate::libcalls::operations(&s.text, &s.ext));
                if here.iter().any(|(n, lib, ..)| *n as i64 == line + 1 && lib.family == of(&items[i], "algorithm")) {
                    out.push((i, "operation"));
                }
                continue;
            }
            if matches!(asked, Asked::Documented) {
                let here = documented.get_or_insert_with(|| crate::plain::Uses::new(&s.text, &s.ext));
                if here.holds((line + 1).max(0) as usize, &of(&items[i], "algorithm")) {
                    out.push((i, "operation"));
                }
                continue;
            }
            if line < 0 || line as usize >= f.starts.len() {
                continue;
            }
            let (start, end) = f.span(line as usize);
            if end - start > LONGEST_LINE {
                continue;
            }
            if matches!(asked, Asked::Key) {
                // Who checks with the key is not on its line.
                if crate::plain::loaded(&f, &s.text, line as usize) {
                    out.push((i, "key_material"));
                } else if material(&f, line as usize) {
                    out.push((i, REASON));
                }
                continue;
            }
            let family = of(&items[i], "algorithm");
            let found = words(&f.bare[start..end]).into_iter().any(|(word, a, b)| {
                if library {
                    CALLED.contains(&word) && f.bare.as_bytes().get(start + b) == Some(&b'(')
                } else if java {
                    java_jwt(word) == family && f.bare[..start + a].ends_with("Algorithm.") && f.bare.contains("com.auth0.jwt")
                } else {
                    flat(word).contains(&flat(&family)) && operation(&f, start + a, "c").is_some()
                }
            });
            if found {
                out.push((i, if library || java { "operation" } else { "argument_of_an_operation" }));
            }
        }
        out
    });
    now.extend(answers.into_iter().flatten());
    let items = evidence.get_mut("source_code").and_then(Value::as_array_mut).unwrap();
    for (i, reason) in now {
        let row = items[i].as_object_mut().unwrap();
        row.insert("use".into(), json!(if reason == REASON { "not_established" } else { "use" }));
        row.insert("use_reason".into(), json!(reason));
    }
}

/// The inputs of tests/_cases_w5_uses.py with the Python engine's answers on them.
#[cfg(test)]
mod tests {
    #[test]
    fn w5_the_uses_are_python_s_answer() {
        crate::unseen::tests::same("w5uses", include_str!("../tests/fixtures/w5_uses.json"), 71);
    }
}
