//! `qrp_mcp.keycalls` (row 1018): key generation, loading and agreement in C, C#, Go and Java
//! that the line rules left out. The sources are in the Python module; the regular expressions
//! are the same, word for word.

use crate::detect::{FileCtx, Finding};
use crate::pyre;
use crate::statements::shown;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use serde_json::Map;
use std::collections::BTreeSet;
use std::sync::OnceLock;

macro_rules! re {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| pyre::compile($p, "").unwrap())
    }};
}

const FETCHED: &str = r#"\bEVP_(?:PKEY_Q_keygen|PKEY_CTX_new_from_name|KEYMGMT_fetch)\s*\([^"]*(?:"[^"]*"\s*,\s*)?"%s""#;

fn hit(r: &Regex, text: &str) -> bool {
    r.is_match(text).unwrap_or(false)
}

fn key_types(text: &str) -> BTreeSet<&'static str> {
    static T: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let named = |pattern: &str, name: &str| pyre::compile(&format!("{pattern}{}", FETCHED.replace("%s", name)), "").unwrap();
    T.get_or_init(|| {
        vec![
            ("ECDH", named(r"\bEVP_PKEY_EC\b|\bEVP_EC_gen\b|\bEC_KEY_new\w*|\bEVP_PKEY_(?:set1|assign|get0|get1)_EC_KEY\b|\bEVP_PKEY_CTX_set_ec(?:dh)?_\w+|", "EC")),
            ("X25519", named(r"\bEVP_PKEY_X25519\b|", "X25519")),
            ("X448", named(r"\bEVP_PKEY_X448\b|", "X448")),
            ("DH", named(r"\bEVP_PKEY_DHX?\b|\bEVP_PKEY_(?:set1|assign|get0|get1)_DH\b|\bEVP_PKEY_CTX_set_dh_\w+|", "DHX?")),
        ]
    })
    .iter()
    .filter(|(_, r)| hit(r, text))
    .map(|(f, _)| *f)
    .collect()
}

fn kdf(text: &str) -> bool {
    static K: OnceLock<Regex> = OnceLock::new();
    hit(
        K.get_or_init(|| {
            pyre::compile(
                &format!(
                    r"\bEVP_PKEY_(?:HKDF|TLS1_PRF|SCRYPT)\b|\bEVP_PKEY_CTX_(?:set1?|add1)_(?:hkdf|tls1_prf|scrypt)_\w+|{}",
                    FETCHED.replace("%s", "(?:HKDF|TLS1-PRF|SCRYPT)")
                ),
                "",
            )
            .unwrap()
        }),
        text,
    )
}

/// `_one_value_lists`
fn one_value_lists(code: &str) -> std::collections::HashMap<String, String> {
    let mut out: std::collections::HashMap<String, String> = Default::default();
    let hits = |p: String| pyre::compile(&p, "").unwrap().find_iter(code).filter_map(Result::ok).count();
    for m in re!(r#"\b(\w+)\s*(?:\[\s*\])?\s*(?::\s*[\w<>\[\] ]+)?=\s*(?:(?:new\s+String\s*\[\s*\]\s*)?\{|(?:List|Set|Arrays|Collections|ImmutableList|ImmutableSet)\s*\.\s*(?:of|asList|singletonList|singleton)\s*\(|(?:arrayOf|listOf|setOf|Array|List|Seq)\s*\()\s*("[^"\\]+")\s*,?\s*[)}]"#).captures_iter(code).filter_map(Result::ok) {
        let name = &m[1];
        if hits(format!(r"(?<!\w){name}\s*(?:\[\s*\w*\s*\])?\s*(?::\s*[\w<>\[\] ]+)?=(?!=)|(?<!\w){name}\s*\.\s*(?:add|set)\w*\s*\(")) == 1 {
            out.insert(name.to_string(), m[2].to_string());
        }
    }
    let loops: Vec<(String, String)> =
        re!(r#"\bfor\s*\(\s*(?:final\s+)?(?:String\s+|var\s+|val\s+)?(\w+)\s*(?::|\bin\b|<-)\s*(?:\w+\s*\.\s*)*?(\w+)\s*\)"#).captures_iter(code).filter_map(Result::ok).map(|m| (m[1].to_string(), m[2].to_string())).collect();
    let mut by_loop = vec![];
    for (name, _) in &loops {
        let over: BTreeSet<Option<&String>> = loops.iter().filter(|l| l.0 == *name).map(|l| out.get(&l.1)).collect();
        if let (1, Some(Some(value))) = (over.len(), over.first()) {
            if hits(format!(r"\bString\s+{name}\s*[=,);]|(?<!\w){name}\s*=(?!=)|(?<!\w){name}\s*:\s*String")) == 0 {
                by_loop.push((format!(" {name}"), value.to_string()));
            }
        }
    }
    out.extend(by_loop);
    out
}

pub fn read(findings: Vec<Finding>, ctx: &FileCtx, one_line: impl Fn(String) -> Vec<Finding>) -> Vec<Finding> {
    let (lines, ext) = (ctx.lines, ctx.ext);
    let mut found: Vec<(usize, String, String)> = vec![];
    let mut sizes: std::collections::HashMap<usize, serde_json::Value> = Default::default(); // by place in `found`
    match ext {
        ".c" | ".h" | ".cc" | ".cpp" | ".cxx" | ".hpp" | ".hh" => {
            if !lines.iter().any(|l| l.contains("EVP_PKEY_derive")) {
                return findings;
            }
            let derive = re!(r"\bEVP_PKEY_derive(_init(?:_ex)?|_set_peer(?:_ex)?)?\s*\(");
            let declares = re!(r"^\s*(?:extern\s+|static\s+|__owur\s+)*(?:int|size_t|void)\s+EVP_PKEY_derive");
            let code: Vec<String> = lines.iter().map(|l| shown(l, ext)).collect();
            let mut inside = vec![];
            let mut n = 0;
            for l in &code {
                inside.push(n);
                n += l.starts_with('}') as usize;
            }
            let whole = code.join("\n");
            for (n, line) in code.iter().enumerate() {
                let Some(m) = derive.captures(line).ok().flatten() else { continue };
                if hit(declares, line) {
                    continue;
                }
                let mut around = code.iter().zip(&inside).filter(|(_, f)| **f == inside[n]).map(|(l, _)| l.as_str()).collect::<Vec<_>>().join("\n");
                // A function that asks the key its type serves several.
                if hit(re!(r"[=!]=\s*EVP_PKEY_[A-Z]|\bEVP_PKEY_[A-Z]\w*\s*[=!]=|\bcase\s+EVP_PKEY_|\bEVP_PKEY_(?:is_a|(?:base_)?id|type|get_(?:base_)?id)\s*\("), &around) {
                    continue;
                }
                let (mut place, mut families) = ("the function", key_types(&around));
                if families.is_empty() {
                    place = "the file";
                    families = key_types(&whole);
                    around = whole.clone();
                }
                let peer = m.get(1).is_some_and(|g| g.as_str().starts_with("_set_peer"));
                if families.len() == 1 && (peer || !kdf(&around)) {
                    let family = families.into_iter().next().unwrap();
                    found.push((n + 1, family.into(), format!("{family}: EVP_PKEY_derive on the key type {place} names")));
                }
            }
        }
        ".cs" | ".vb" | ".ps1" | ".psm1" => {
            let by_name = re!(r#"\b(?:AsymmetricAlgorithm|CryptoConfig)\]?(?:\.|::)Create(?:FromName)?\s*\(\s*"(?:System\.Security\.Cryptography\.)?(RSA|DSA|ECDsa|ECDiffieHellman|ECDH)(?:CryptoServiceProvider|Cng|OpenSsl)?""#);
            let rsa = re!(r"\.\s*((?:Try)?(?:Import|Export)RSA(?:Private|Public)Key(?:Pem)?)\s*\(");
            let bc = re!(r#"\b(?:Generator|Agreement|Signer|Cipher)Utilities\s*\.\s*(GetKeyPairGenerator|GetBasicAgreement|GetRawAgreement|GetSigner|GetCipher)\s*\(\s*("[^"\\]+")"#);
            let alias = re!(r#"^\s*(?:global\s+)?(?:using|Imports)\s+(\w+)\s*=\s*(?:global::|Global\.)?System\.Security\.Cryptography\.((?:RSA|DSA|ECDsa|ECDiffieHellman)(?:Cng|OpenSsl|CryptoServiceProvider)?)\s*;?\s*$"#);
            let aliases: Vec<(String, String)> = if lines.iter().any(|l| l.contains("Security.Cryptography.")) {
                lines.iter().filter_map(|l| alias.captures(l.as_str()).ok().flatten()).map(|m| (m[1].to_string(), m[2].to_string())).collect()
            } else {
                vec![]
            };
            let class_of = |name: &str| aliases.iter().rev().find(|a| a.0 == name).unwrap().1.as_str();
            let named = (!aliases.is_empty()).then(|| {
                let names: Vec<&str> = aliases.iter().map(|a| a.0.as_str()).collect();
                pyre::compile(&format!(r"(?<![\w.])({})(?=\s*[.(])", names.join("|")), "").unwrap()
            });
            for (n, line) in lines.iter().enumerate() {
                if let Some(named) = &named {
                    let code = shown(line, ext);
                    // Not inside a string.
                    if let Some(m) = named.find_iter(code.as_str()).filter_map(Result::ok).find(|m| code[..m.start()].matches('"').count() % 2 == 0) {
                        let class = class_of(m.as_str());
                        for item in one_line(format!("{}{class}{}", &code[..m.start()], &code[m.end()..])) {
                            if item.evidence_kind == "call" {
                                if let Some(size) = item.extra.get("key_size") {
                                    sizes.insert(found.len(), size.clone());
                                }
                                found.push((n + 1, item.algorithm.clone(), format!("{}: System.Security.Cryptography.{class} under another name", item.algorithm)));
                            }
                        }
                    }
                }
                if !line.contains("Create") && !line.contains("RSA") && !line.contains("Utilities") {
                    continue;
                }
                let code: &str = &shown(line, ext);
                for m in by_name.captures_iter(code).filter_map(Result::ok) {
                    let family = match &m[1] {
                        "RSA" => "RSA",
                        "DSA" => "DSA",
                        "ECDsa" => "ECDSA",
                        _ => "ECDH",
                    };
                    found.push((n + 1, family.into(), format!("{family}: a .NET algorithm made by its name")));
                }
                for m in rsa.captures_iter(code).filter_map(Result::ok) {
                    found.push((n + 1, "RSA".into(), format!("RSA key: {}", &m[1])));
                }
                for m in bc.captures_iter(code).filter_map(Result::ok) {
                    let jca = match &m[1] {
                        "GetKeyPairGenerator" => "KeyPairGenerator",
                        "GetSigner" => "Signature",
                        "GetCipher" => "Cipher",
                        _ => "KeyAgreement",
                    };
                    for item in one_line(format!("{jca}.getInstance({});", &m[2])) {
                        if item.evidence_kind == "call" {
                            found.push((n + 1, item.algorithm.clone(), format!("{}: Bouncy Castle {}", item.algorithm, &m[1])));
                        }
                    }
                }
            }
        }
        ".go" => {
            let sec1 = re!(r"\bx509\.(Parse|Marshal)ECPrivateKey\s*\(");
            for (n, line) in lines.iter().enumerate().filter(|(_, l)| l.contains("ECPrivateKey")) {
                if let Some(m) = sec1.captures(shown(line, ext).as_str()).ok().flatten() {
                    found.push((n + 1, "ECDSA".into(), format!("ECDSA key: x509.{}ECPrivateKey's *ecdsa.PrivateKey", &m[1])));
                }
            }
        }
        ".java" | ".kt" | ".kts" | ".scala" => {
            let choice = re!(r#"\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher|KeyGenerator|AlgorithmParameterGenerator|AlgorithmParameters)\s*\.\s*getInstance\s*\([^?"]*\?\s*("[^"\\]+")\s*:\s*("[^"\\]+")"#);
            for (n, line) in lines.iter().enumerate().filter(|(_, l)| l.contains("getInstance") && l.contains('?')) {
                let code: &str = &shown(line, ext);
                let Some(m) = choice.captures(code).ok().flatten() else { continue };
                for i in 2..4 {
                    for item in one_line(format!("{}.getInstance({});", &m[1], &m[i])) {
                        if item.evidence_kind == "call" {
                            found.push((n + 1, item.algorithm.clone(), item.description.clone()));
                        }
                    }
                }
            }
            if lines.iter().any(|l| l.contains("getInstance")) {
                let code: Vec<String> = lines.iter().map(|l| shown(l, ext)).collect();
                let lists = one_value_lists(&code.join("\n"));
                for (n, line) in code.iter().enumerate().filter(|_| !lists.is_empty()) {
                    for m in re!(r#"\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher|KeyGenerator|AlgorithmParameterGenerator|AlgorithmParameters)\s*\.\s*getInstance\s*\(\s*(?:\w+\s*\.\s*)*?(\w+)(\s*(?:\[\s*\w+\s*\]|\(\s*\d+\s*\)|\.\s*(?:get\s*\(\s*\w+\s*\)|getFirst\s*\(\s*\)|first\s*\(\s*\)|iterator\s*\(\s*\)\s*\.\s*next\s*\(\s*\)|head\b)))?\s*[,)]"#).captures_iter(line.as_str()).filter_map(Result::ok) {
                        let name = if m.get(3).is_some() { m[2].to_string() } else { format!(" {}", &m[2]) };
                        let Some(value) = lists.get(&name) else { continue };
                        for item in one_line(format!("{}.getInstance({value});", &m[1])) {
                            if item.evidence_kind == "call" {
                                found.push((n + 1, item.algorithm.clone(), format!("{}; read through the constant {} of this file", item.description, &m[2])));
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    if found.is_empty() {
        return findings;
    }
    let mut out = findings;
    let mut added: Vec<Finding> = vec![];
    for (n, (line, family, said)) in found.into_iter().enumerate() {
        let held: Vec<usize> = (0..out.len()).filter(|&i| out[i].line == line && out[i].algorithm == family).collect();
        if held.iter().any(|&i| !matches!(out[i].evidence_kind.as_str(), "identifier" | "comment")) || added.iter().any(|a| a.line == line && a.algorithm == family) {
            continue;
        }
        let mut item = Finding {
            path: ctx.rel_path.to_string(),
            line,
            algorithm: family,
            description: said,
            excerpt: take_chars(py_strip(&lines[line - 1]), 200),
            evidence_kind: "call".into(),
            in_test_code: ctx.in_test_code,
            extra: Map::new(),
        };
        if let Some(size) = sizes.remove(&n) {
            item.extra.insert("key_size".into(), size);
        }
        match held.first() {
            Some(&i) => out[i] = item,
            None => added.push(item),
        }
    }
    out.extend(added);
    out.sort_by_key(|f| f.line);
    out
}
