//! qrp-mcp 0.60.0 `detectors.scan_source_file` passes the port did not carry, found by the
//! pytest-dirs harness (parity step 1, round 3). Each is named by its Python function and runs
//! where Python runs it (detect.rs calls them in `scan_source_file`'s order).

use crate::detect::{FileCtx, Finding};
use crate::pyre;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use fancy_regex::Captures;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;

macro_rules! re {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| pyre::compile($p, "").unwrap())
    }};
    ($p:expr, $f:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| pyre::compile($p, $f).unwrap())
    }};
}

fn hit(re: &Regex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

fn caps<'t>(re: &Regex, text: &'t str) -> Option<Captures<'t, str>> {
    re.captures(text).ok().flatten()
}

fn all_caps<'r, 't>(re: &'r Regex, text: &'t str) -> impl Iterator<Item = Captures<'t, str>> + use<'r, 't> {
    re.captures_iter(text).filter_map(Result::ok)
}

fn grp<'t>(c: &Captures<'t, str>, i: usize) -> Option<&'t str> {
    c.get(i).map(|m| m.as_str())
}

fn dyn_rx(pattern: &str) -> Regex {
    pyre::compile(pattern, "").unwrap()
}

/// `re.escape` for a name.
fn escape(name: &str) -> String {
    name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c.to_string() } else { format!("\\{c}") }).collect()
}

fn excerpt(line: &str) -> String {
    take_chars(py_strip(line), 200)
}

fn line_of<'a>(f: &Finding, lines: &'a [String]) -> &'a str {
    if f.line >= 1 && f.line <= lines.len() { lines[f.line - 1].as_str() } else { "" }
}

fn not_use(f: &Finding) -> bool {
    f.evidence_kind == "comment" || f.evidence_kind == "ban"
}

fn no_size(f: &Finding) -> bool {
    match f.extra.get("key_size") {
        None | Some(Value::Null) => true,
        Some(v) => v.as_str() == Some("undetermined"),
    }
}

fn has_curve(f: &Finding) -> bool {
    match f.extra.get("curve") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

fn is_decimal(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

/// A row built in qrp-mcp's key order: `pairs` holds every key in that order; the fixed fields
/// are kept on the Finding and stand in `extra` only as places.
fn row(ctx: &FileCtx, n: usize, family: &str, description: String, excerpt: String, kind: &str, order: &[&str], more: Vec<(&str, Value)>) -> Finding {
    let mut extra = Map::new();
    let mut more = more;
    for k in order {
        match *k {
            "path" | "line" | "algorithm" | "description" | "excerpt" | "evidence_kind" | "in_test_code" => {
                extra.insert((*k).into(), Value::Null);
            }
            other => {
                if let Some(i) = more.iter().position(|(m, _)| *m == other) {
                    let (_, v) = more.remove(i);
                    extra.insert(other.into(), v);
                }
            }
        }
    }
    for (k, v) in more {
        extra.insert(k.into(), v);
    }
    Finding {
        path: ctx.rel_path.to_string(),
        line: n,
        algorithm: family.to_string(),
        description,
        excerpt,
        evidence_kind: kind.to_string(),
        in_test_code: ctx.in_test_code,
        extra,
    }
}

const STD: &[&str] = &["path", "line", "algorithm", "description", "excerpt", "evidence_kind", "in_test_code"];

fn merged(mut findings: Vec<Finding>, added: Vec<Finding>) -> Vec<Finding> {
    if added.is_empty() {
        return findings;
    }
    findings.extend(added);
    findings.sort_by_key(|f| f.line);
    findings
}

// -- row 580: `_contract_function_names` --------------------------------------------------------

pub fn contract_function_names(findings: &mut [Finding], lines: &[String], ext: &str) {
    let mut hits: Vec<usize> = vec![];
    if ext == ".sol" {
        hits = (0..findings.len()).filter(|&i| findings[i].algorithm == "Kyber").collect();
    } else if ext == ".json" && !findings.is_empty() {
        let signature = re!(r#"^\s*(?:"(?:0x)?[0-9A-Fa-f]{8}"\s*:\s*)?"[A-Za-z_$][\w$]*\([\w\[\],() ]*\)"\s*,?\s*$"#);
        let abi_name = re!(r#"^\s*"name"\s*:\s*"[A-Za-z_$][\w$]*"\s*,?\s*$"#);
        let abi_file = re!(r#""stateMutability"|"type"\s*:\s*"(?:function|event|constructor)""#);
        let mut abi: Option<bool> = None;
        for (i, f) in findings.iter().enumerate() {
            let line = line_of(f, lines);
            if hit(signature, line) {
                hits.push(i);
                continue;
            }
            let a = *abi.get_or_insert_with(|| hit(abi_file, &lines.join("\n")));
            if a && (hit(abi_name, line) || hit(abi_file, line)) {
                hits.push(i);
            }
        }
    } else {
        return;
    }
    for i in hits {
        let f = &mut findings[i];
        if !["comment", "ban", "identifier"].contains(&f.evidence_kind.as_str()) {
            f.evidence_kind = "identifier".into();
            f.extra.insert("not_a_use_rule".into(), json!("contract function name"));
            f.extra.shift_remove("_kind_if_used");
        }
    }
}

// -- `_sodium_signatures` ----------------------------------------------------------------------

pub fn sodium_signatures(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    let header = re!(r#"^\s*#\s*include\s*[<"]sodium\.h[>"]"#, "m");
    if !hit(header, &lines.join("\n")) || findings.iter().any(|f| {
        // S2 (0.63.0): a post-quantum name in a comment, or a call of another library, says nothing of these three.
        crate::passes060::SIG.contains(&f.algorithm.as_str())
            && f.evidence_kind != "comment"
            && f.evidence_kind != "ban"
            && !f.excerpt.contains("crypto_sign")
            && !hit(re!(r"\b(?:OQS_|EVP_|MLDSA\d|mldsa_native|wc_)"), &f.excerpt)
    }) {
        return findings;
    }
    let call = re!(r"(?<![\w.>])crypto_sign(?:_keypair|_open)?\s*\(");
    let have: HashSet<usize> = findings.iter().filter(|f| f.algorithm == "Ed25519").map(|f| f.line).collect();
    let mut added = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let code = line.split("//").next().unwrap_or("");
        let s = line.trim_start();
        if !have.contains(&n) && hit(call, code) && !(s.starts_with("/*") || s.starts_with('*')) {
            added.push(row(ctx, n, "Ed25519", "Ed25519 usage (libsodium crypto_sign)".into(), excerpt(line), "call", STD, vec![]));
        }
    }
    merged(findings, added)
}

// -- row 535: `_vrf_calls` ---------------------------------------------------------------------

pub fn vrf_calls(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    let text = lines.join("\n");
    if !["coname/vrf", "go-ecvrf", "crypto/vrf/p256"].iter().any(|w| text.contains(w)) {
        return findings;
    }
    const LIBS: &[(&str, &str, &str, Option<&str>)] = &[
        ("github.com/yahoo/coname/vrf", "vrf", r"\b{pkg}\.(?:Prove|Verify|GenerateKey|Compute)\s*\(", None),
        ("github.com/ProtonMail/go-ecvrf/ecvrf", "ecvrf", r"\b{pkg}\.(?:GenerateKey|NewPrivateKey|NewPublicKey)\s*\(", Some(r"(?:Prove|Verify)")),
        ("github.com/google/keytransparency/core/crypto/vrf/p256", "p256", r"\b{pkg}\.GenerateKey\s*\(", Some(r"(?:Evaluate|ProofToHash)")),
    ];
    let mut calls: Vec<Regex> = vec![];
    let mut methods: Vec<&str> = vec![];
    let mut keys: BTreeSet<String> = BTreeSet::new();
    let mut imports: Vec<usize> = vec![];
    for (path, default, call, method) in LIBS {
        let imported = dyn_rx(&format!("(?m)^[ \\t]*(?:import[ \\t]+)?(?:(?!import\\b)(\\w+)[ \\t]+)?[\"`]{}[\"`]", regex_escape(path)));
        let Some(m) = caps(&imported, &text) else { continue };
        let pkg = grp(&m, 1).unwrap_or(default).to_string();
        let end = m.get(0).unwrap().end();
        imports.push(text[..end].matches('\n').count() + 1);
        let p = escape(&pkg);
        calls.push(dyn_rx(&call.replace("{pkg}", &p)));
        if let Some(method) = method {
            methods.push(method);
            for c in all_caps(&dyn_rx(&format!(r"\b((?:\w+\s*,\s*)*\w+)\s+\*?{p}\.(?:PrivateKey|PublicKey)\b")), &text) {
                keys.extend(c[1].split(',').map(|n| n.trim().to_string()));
            }
            for c in all_caps(&dyn_rx(&format!(r"((?:\w+\s*,\s*)*\w+)\s*:?=\s*{p}\.(?:GenerateKey|NewPrivateKey|NewPublicKey)\s*\(")), &text) {
                keys.extend(c[1].split(',').map(|n| n.trim().to_string()));
            }
        }
    }
    if imports.is_empty() {
        return findings;
    }
    keys.remove("_");
    let public = re!(r"\b(\w+)(?:\s*,\s*\w+)?\s*:?=\s*(\w+)\.Public\(\s*\)");
    while !keys.is_empty() {
        let derived: Vec<String> = all_caps(public, &text).filter(|c| keys.contains(&c[2]) && !keys.contains(&c[1])).map(|c| c[1].to_string()).collect();
        if derived.is_empty() {
            break;
        }
        keys.extend(derived);
    }
    if !methods.is_empty() && !keys.is_empty() {
        let k: Vec<String> = keys.iter().map(|k| escape(k)).collect();
        calls.push(dyn_rx(&format!(r"\b(?:{})\.(?:{})\b(?!\s*=[^=])", k.join("|"), methods.join("|"))));
    }
    // `{line: row}`: the last ECVRF row of a line.
    let mut rows: Vec<(usize, usize)> = vec![];
    for (i, f) in findings.iter().enumerate() {
        if f.algorithm == "ECVRF" {
            match rows.iter_mut().find(|(l, _)| *l == f.line) {
                Some(r) => r.1 = i,
                None => rows.push((f.line, i)),
            }
        }
    }
    let mut added = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let s = line.trim_start();
        if s.starts_with("//") || s.starts_with("/*") || s.starts_with('*') {
            continue;
        }
        let code = line.split("//").next().unwrap_or("");
        let kind = if imports.contains(&n) {
            "import"
        } else if calls.iter().any(|c| hit(c, code)) {
            "call"
        } else {
            continue;
        };
        if let Some(&(_, idx)) = rows.iter().find(|(l, _)| *l == n) {
            if kind == "call" {
                findings[idx].evidence_kind = "call".into();
            }
            continue;
        }
        let said = if kind == "import" { "ECVRF usage (the VRF library this file imports)" } else { "ECVRF usage (a call into the VRF library this file imports)" };
        added.push(row(ctx, n, "ECVRF", said.into(), excerpt(line), kind, STD, vec![]));
    }
    merged(findings, added)
}

/// `re.escape` of a whole string (an import path).
fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('\\');
            out.push(c);
        }
    }
    out
}

// -- rows 573/588: `_schnorr_not_ecdsa` ----------------------------------------------------------

pub fn schnorr_not_ecdsa(findings: Vec<Finding>, lines: &[String], rel_path: &str) -> Vec<Finding> {
    if !findings.iter().any(|f| f.algorithm == "ECDSA") {
        return findings;
    }
    let secp_c = re!(r#"\bsecp256k1_(?:schnorrsig_\w+|musig_\w+|keypair_\w+|keypair\b|xonly_pubkey\w*)|[<"]secp256k1_(?:schnorrsig|musig|extrakeys)\.h[>"]"#);
    let frost_re = re!(r"(?<![A-Za-z0-9])frost[-_](?:secp256k1(?:[-_]tr)?|p256|ristretto255|ed448)(?![A-Za-z0-9])");
    let named_re = re!(r"\b(?:Secp256K1Sha256(?:TR)?\b|frost_core::)"); // W23: RFC 9591 by the names of the call
    let ecdsa_word = re!(r"ecdsa|ecrecover", "i");
    let low = rel_path.to_lowercase();
    let c_file = [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"].iter().any(|e| low.ends_with(e));
    let mut schnorr_lines: HashSet<usize> = findings.iter().filter(|f| f.algorithm == "Schnorr").map(|f| f.line).collect();
    let elgamal = re!(r#"(?<![A-Za-z0-9])secp256k1_elgamal_\w|[<"]secp256k1_mpt\.h[>"]"#); // row 1106
    let mut elgamal_lines: HashSet<usize> = findings.iter().filter(|f| f.algorithm == "ElGamal").map(|f| f.line).collect();
    let mut out = vec![];
    for mut f in findings {
        let line = line_of(&f, lines).to_string();
        if f.algorithm == "ECDSA" && hit(elgamal, &line) && !hit(ecdsa_word, &line) {
            if elgamal_lines.insert(f.line) {
                f.algorithm = "ElGamal".into();
                f.description = "ElGamal over secp256k1 usage".into();
                f.extra.insert("curve".into(), json!("secp256k1"));
                f.extra.shift_remove("key_size");
                out.push(f);
            }
            continue;
        }
        let named = !schnorr_lines.contains(&f.line) && hit(named_re, &line);
        if f.algorithm == "ECDSA" && (named || hit(frost_re, &line) || (c_file && hit(secp_c, &line))) && !hit(ecdsa_word, &line) {
            if !schnorr_lines.contains(&f.line) {
                let frost = frost_re.find(&line).ok().flatten().map(|m| m.as_str().to_string());
                let curve = match &frost {
                    Some(s) if s.contains("secp256k1") => Some("secp256k1"),
                    None if !named => Some("secp256k1"),
                    _ if named && line.to_lowercase().contains("secp256k1") => Some("secp256k1"),
                    _ => None,
                };
                f.algorithm = "Schnorr".into();
                f.description = "Schnorr usage (BIP-340 / MuSig2 / FROST)".into();
                f.extra.shift_remove("curve");
                if let Some(c) = curve {
                    f.extra.insert("curve".into(), json!(c));
                }
                f.extra.shift_remove("key_size");
                schnorr_lines.insert(f.line);
                out.push(f);
            }
            continue;
        }
        out.push(f);
    }
    out
}

/// `_secp256k1_agreement_in_go` (row 1114): a multiplication of a point and an ECDH over secp256k1 are no signature.
pub fn secp256k1_agreement_in_go(findings: Vec<Finding>, lines: &[String]) -> Vec<Finding> {
    let mult = re!(r"\bS256\(\)\s*\.\s*Scalar(?:Base)?Mult\(");
    let shared = re!(r"\.\s*GenerateSharedSecret\(");
    let ecdsa_word = re!(r"ecdsa|ecrecover", "i");
    let held = |family: &str| findings.iter().filter(|f| f.algorithm == family).map(|f| f.line).collect::<HashSet<usize>>();
    let (ecdh, ec) = (held("ECDH"), held("EC"));
    let mut out = vec![];
    for mut f in findings {
        let line = line_of(&f, lines);
        if f.algorithm == "ECDSA" && !hit(ecdsa_word, line) {
            if ecdh.contains(&f.line) && hit(shared, line) {
                continue;
            }
            if hit(mult, line) {
                if ec.contains(&f.line) {
                    continue;
                }
                f.algorithm = "EC".into();
                f.description = "Elliptic curve usage".into();
                f.extra.insert("curve".into(), json!("secp256k1"));
            }
        }
        out.push(f);
    }
    out
}

// -- row 599: `_node_ec_keys` -------------------------------------------------------------------

pub fn node_ec_keys(findings: Vec<Finding>, lines: &[String]) -> Vec<Finding> {
    let text = lines.join("\n");
    let has_ecdh = text.contains("createECDH");
    if !(has_ecdh || text.contains("dsaEncoding")) {
        return findings;
    }
    let dsa_encoding = re!(r"\bdsaEncoding\b");
    let ec_key = re!(r#"\b(?:generateKeyPair(?:Sync)?|createECDH)\s*\(\s*(?:['"]ec['"]|['"](?:prime256v1|secp\w+)['"])"#);
    let dsa_key = re!(r#"\bgenerateKeyPair(?:Sync)?\s*\(\s*['"]dsa['"]"#);
    let bind = re!(r"\b(\w+)\s*=\s*(?:\w+\.)?createECDH\s*\(");
    let ec_keys = hit(ec_key, &text) && !hit(dsa_key, &text);
    let mut bound: BTreeSet<String> = BTreeSet::new();
    if has_ecdh && !text.contains("computeSecret") {
        for c in all_caps(bind, &text) {
            let v = c[1].to_string();
            if hit(&dyn_rx(&format!(r"\b{}\s*\.\s*(?:setPrivateKey|getPrivateKey)\s*\(", escape(&v))), &text) {
                bound.insert(v);
            }
        }
    }
    let bound_re = (!bound.is_empty()).then(|| dyn_rx(&format!(r"\b(?:{})\s*\.", bound.iter().map(|b| escape(b)).collect::<Vec<_>>().join("|"))));
    let dsa_word = re!(r"(?<![A-Za-z])dsa(?![A-Za-z])", "i");
    let same: Vec<(usize, String)> = findings.iter().map(|g| (g.line, g.algorithm.clone())).collect();
    let mut out = vec![];
    for mut f in findings {
        let line = line_of(&f, lines).to_string();
        let mut same_line: HashSet<&str> = same.iter().filter(|(l, _)| *l == f.line).map(|(_, a)| a.as_str()).collect();
        if f.algorithm == "DSA" && hit(dsa_encoding, &line) && !hit(dsa_word, &dsa_encoding.replace_all(&line, "")) {
            if ec_keys && !same_line.contains("ECDSA") {
                f.algorithm = "ECDSA".into();
                f.evidence_kind = "call".into();
                f.description = "ECDSA: crypto.sign with dsaEncoding (DSA and ECDSA only) and the file's keys are EC".into();
                f.extra.shift_remove("not_a_use_rule");
                out.push(f);
            }
            continue;
        }
        if f.algorithm == "ECDH" && bound_re.as_ref().is_some_and(|b| line.contains("createECDH") || hit(b, &line)) {
            if !same_line.contains("EC") {
                f.algorithm = "EC".into();
                f.description = "EC key pair made through createECDH (the file never calls computeSecret)".into();
                out.push(f);
                same_line.insert("EC");
            }
            continue;
        }
        out.push(f);
    }
    out
}

// -- row 577: `_pyspx_alias` --------------------------------------------------------------------

pub fn pyspx_alias(findings: &mut [Finding], lines: &[String]) {
    if !findings.iter().any(|f| f.algorithm == "SLH-DSA") {
        return;
    }
    let text = lines.join("\n");
    if !hit(re!(r"^[ \t]*(?:import|from)[ \t]+pyspx\b", "m"), &text) {
        return;
    }
    // S2 (0.63.0): the FIPS 205 word is asked of the row's own line.
    for f in findings.iter_mut().filter(|f| f.algorithm == "SLH-DSA" && f.line > 0 && f.line <= lines.len() && !hit(re!(r"slh[-_]?dsa", "i"), &lines[f.line - 1])) {
        f.algorithm = "SPHINCS+ round 3".into();
        f.description = "round-3 SPHINCS+ by a liboqs or Bouncy Castle name, not FIPS 205 SLH-DSA".into();
    }
}

// -- rows 562-566: `_evm_precompiles`, `_solidity_signatures` -----------------------------------

fn precompile(n: u128) -> Option<(&'static str, &'static str, String)> {
    let bls = |name: &str| ("Pairing", "BLS12-381", format!("the BLS12-381 precompile {name} (EIP-2537, {n:#04x})"));
    Some(match n {
        6 => ("Pairing", "BN254", "the BN254 ECADD precompile (EIP-196, 0x06)".into()),
        7 => ("Pairing", "BN254", "the BN254 ECMUL precompile (EIP-196, 0x07)".into()),
        8 => ("Pairing", "BN254", "the BN254 pairing check precompile (EIP-197, 0x08)".into()),
        10 => ("Pairing", "BLS12-381", "the KZG point evaluation precompile (EIP-4844, 0x0a)".into()),
        0x0b => bls("BLS12_G1ADD"),
        0x0c => bls("BLS12_G1MSM"),
        0x0d => bls("BLS12_G2ADD"),
        0x0e => bls("BLS12_G2MSM"),
        0x0f => bls("BLS12_PAIRING_CHECK"),
        0x10 => bls("BLS12_MAP_FP_TO_G1"),
        0x11 => bls("BLS12_MAP_FP2_TO_G2"),
        0x100 => ("ECDSA", "P-256", "the P256VERIFY precompile (RIP-7212, 0x100)".into()),
        _ => return None,
    })
}

pub fn evm_precompiles(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !lines.join("\n").contains("staticcall") {
        return findings;
    }
    let call = re!(r"\bstaticcall\(\s*(?:\w+\((?:[^()]|\([^()]*\))*\)|\w+)\s*,\s*(0x[0-9A-Fa-f]{1,40}|\d{1,3})\s*,|\baddress\(\s*(0x[0-9A-Fa-f]{1,40}|\d{1,3})\s*\)\s*\.\s*staticcall\b");
    let mut added: Vec<Finding> = vec![];
    let mut inside = false;
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let (spans, after) = crate::detect::comment_spans(line, ".sol", inside);
        let code = crate::detect::code_only(line, &spans);
        inside = after;
        for m in all_caps(call, &code) {
            let raw = grp(&m, 1).or(grp(&m, 2)).unwrap();
            let number = if raw.to_lowercase().starts_with("0x") { u128::from_str_radix(&raw[2..], 16).ok() } else { raw.parse().ok() };
            let Some((family, curve, said)) = number.and_then(precompile) else { continue };
            if findings.iter().chain(added.iter()).any(|f| f.line == n && f.algorithm == family) {
                continue;
            }
            added.push(row(ctx, n, family, format!("{family} usage ({said})"), excerpt(line), "call",
                &["path", "line", "algorithm", "description", "curve", "excerpt", "evidence_kind", "in_test_code"], vec![("curve", json!(curve))]));
        }
    }
    merged(findings, added)
}

pub fn solidity_signatures(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    let mut rules: Vec<(&Regex, &str, Option<&str>, &str)> = vec![
        (re!(r"\b(?:P256\.(?:verify|verifyNative|verifySolidity|recovery|isValidPublicKey)|WebAuthn\.(?:verify|tryDecodeAuth)|ERC7913P256Verifier|SignerP256|SignerWebAuthn)\b"),
            "ECDSA", Some("P-256"), "OpenZeppelin's P256 / WebAuthn (secp256r1)"),
        (re!(r"\b(?:RSA\.pkcs1Sha256|SignerRSA|ERC7913RSAVerifier)\b"), "RSA", None, "OpenZeppelin's RSA (PKCS#1 v1.5)"),
        (re!(r"\b(?:ECDSA\.(?:recover|tryRecover|recoverCalldata|tryRecoverCalldata)|SignatureChecker\.(?:isValidSignatureNow|isValidSignatureNowCalldata|isValidERC1271SignatureNow|areValidSignaturesNow)|SignerECDSA)\b"),
            "ECDSA", Some("secp256k1"), "OpenZeppelin's ECDSA / SignatureChecker (secp256k1)"),
    ];
    if hit(re!(r"\busing\s+ECDSA\s+for\b"), &lines.join("\n")) {
        rules.push((re!(r"\.\s*(?:recover|tryRecover|recoverCalldata|tryRecoverCalldata)\s*\("), "ECDSA", Some("secp256k1"), "OpenZeppelin's ECDSA through `using ECDSA for` (secp256k1)"));
    }
    let mut added: Vec<Finding> = vec![];
    let mut inside = false;
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let (spans, after) = crate::detect::comment_spans(line, ".sol", inside);
        inside = after;
        let code = crate::detect::code_only(line, &spans);
        if code.trim_start().starts_with("import ") {
            continue;
        }
        for (pattern, family, curve, said) in &rules {
            if !hit(pattern, &code) {
                continue;
            }
            let held = findings.iter_mut().chain(added.iter_mut()).find(|f| f.line == n && f.algorithm == *family);
            if let Some(held) = held {
                if held.evidence_kind != "ban" {
                    held.evidence_kind = "call".into();
                    held.extra.shift_remove("not_a_use_rule");
                }
                if let Some(c) = curve {
                    held.extra.insert("curve".into(), json!(c));
                }
                continue;
            }
            let more = curve.map(|c| vec![("curve", json!(c))]).unwrap_or_default();
            added.push(row(ctx, n, family, format!("{family} usage ({said})"), excerpt(line), "call", STD, more));
        }
    }
    merged(findings, added)
}

// -- row 567: `_vyper_curve_builtins` -----------------------------------------------------------

pub fn vyper_curve_builtins(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    let ec = re!(r"(?<![\w.])ec(?:add|mul)\s*\(");
    let mut added = vec![];
    let mut inside_doc = String::new();
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let was_doc = !inside_doc.is_empty();
        let (mut spans, _) = crate::detect::comment_spans(line, ".vy", false);
        let (doc, now) = crate::detect::docstring_spans(line, &inside_doc);
        inside_doc = now;
        spans.extend(doc);
        let code = crate::detect::code_only(line, &spans);
        if was_doc || !hit(ec, &code) {
            continue;
        }
        if findings.iter().any(|f| f.line == n && f.algorithm == "Pairing") {
            continue;
        }
        added.push(row(ctx, n, "Pairing", "Pairing usage (Vyper's ecadd / ecmul on Alt-BN128)".into(), excerpt(line), "call",
            &["path", "line", "algorithm", "curve", "description", "excerpt", "evidence_kind", "in_test_code"], vec![("curve", json!("BN254"))]));
    }
    merged(findings, added)
}

// -- row 590: `_circom_templates` ---------------------------------------------------------------

pub fn circom_templates(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    const EDDSA: &[&str] = &["EdDSAVerifier", "EdDSAMiMCVerifier", "EdDSAMiMCSpongeVerifier", "EdDSAPoseidonVerifier"];
    const EC: &[&str] = &["BabyAdd", "BabyDbl", "BabyCheck", "BabyPbk", "EscalarMul", "EscalarMulAny", "EscalarMulFix", "Edwards2Montgomery",
        "Montgomery2Edwards", "MontgomeryAdd", "MontgomeryDouble"];
    static T: OnceLock<Regex> = OnceLock::new();
    let template = T.get_or_init(|| {
        let mut names: Vec<&str> = EDDSA.iter().chain(EC.iter()).copied().collect();
        names.sort_by_key(|n| std::cmp::Reverse(n.len())); // stable, as Python's sorted(key=len, reverse=True)
        dyn_rx(&format!(r"(?<![\w.])({})\s*\(", names.join("|")))
    });
    let not_a_use = re!(r"^\s*(?:include|template|pragma)\b");
    let lines = ctx.lines;
    let mut called: Vec<(usize, String)> = vec![];
    let mut inside = false;
    for (i, line) in lines.iter().enumerate() {
        let (spans, after) = crate::detect::comment_spans(line, ".circom", inside);
        inside = after;
        let code = crate::detect::code_only(line, &spans);
        if hit(not_a_use, &code) {
            continue;
        }
        if let Some(m) = caps(template, &code) {
            called.push((i + 1, m[1].to_string()));
        }
    }
    let mut out: Vec<Finding> = findings.into_iter().filter(|f| !(called.iter().any(|(l, _)| *l == f.line) && f.evidence_kind != "comment")).collect();
    for (n, name) in called {
        let eddsa = EDDSA.contains(&name.as_str());
        let (family, said) = if eddsa {
            ("EdDSA", format!("EdDSA usage (circomlib's {name}: a signature check over Baby Jubjub)"))
        } else {
            ("EC", format!("EC usage (circomlib's {name}: arithmetic on Baby Jubjub)"))
        };
        let mut more = vec![("curve", json!("BabyJubJub"))];
        if eddsa {
            more.push(("role", json!("signature")));
            more.push(("operation", json!("verify")));
        }
        out.push(row(ctx, n, family, said, excerpt(&lines[n - 1]), "call",
            &["path", "line", "algorithm", "curve", "description", "excerpt", "evidence_kind", "in_test_code", "role", "operation"], more));
    }
    out.sort_by_key(|f| f.line);
    out
}

// -- row 484: `_android_keystore_spec` ----------------------------------------------------------

const NIST_CURVE: &str = r"(?<![A-Za-z0-9])(?:secp(256|384|521)r1|prime(256)v1|(?:nist)?[_-]?p-?(256|384|521))(?![0-9]|[Kk]1)|(?<![A-Za-z])ecp(256|384|521)(?![0-9]|bp)|(?:(?<=mlkem768)|(?<=mlkem1024))nistp(256|384|521)(?![0-9])";

pub fn android_keystore_spec(findings: &mut [Finding], lines: &[String]) {
    let builder = re!(r"\bKeyGenParameterSpec\.Builder\s*\(");
    let builders: Vec<usize> = (0..lines.len()).filter(|&i| hit(builder, &lines[i])).collect();
    if builders.len() != 1 {
        return;
    }
    let start = builders[0];
    let build = re!(r"\bbuild\s*\(\s*\)");
    let Some(end) = (start..(start + 20).min(lines.len())).find(|&i| hit(build, &lines[i])) else { return };
    let spec = lines[start..=end].join("\n");
    let purpose = re!(r"\bPURPOSE_(SIGN|VERIFY|ATTEST_KEY|AGREE_KEY|ENCRYPT|DECRYPT|WRAP_KEY)\b");
    let uses: BTreeSet<&str> = all_caps(purpose, &spec)
        .map(|c| match &c[1] {
            "SIGN" | "VERIFY" | "ATTEST_KEY" => "sign",
            "AGREE_KEY" => "key agreement",
            _ => "encrypt",
        })
        .collect();
    let mut curves: BTreeSet<String> = all_caps(re!(NIST_CURVE, "i"), &spec)
        .map(|c| format!("P-{}", (1..c.len()).find_map(|i| grp(&c, i)).unwrap()))
        .collect();
    let mut sizes: BTreeSet<i64> = all_caps(re!(r"\.setKeySize\s*\(\s*(\d+)\s*\)"), &spec).filter(|c| c[1].len() < 10).map(|c| c[1].parse().unwrap()).collect();
    let generator = re!(r#"\bgetInstance\([^)]*["']AndroidKeyStore["']\s*\)"#);
    let set_spec = re!(r"\.set(?:AlgorithmParameterSpec|KeySize)\s*\(");
    for f in findings.iter_mut() {
        let lo = f.line.saturating_sub(2);
        let hi = (f.line + 2).min(lines.len());
        let around = if lo < hi { lines[lo..hi].join("\n") } else { String::new() };
        if !(f.algorithm == "EC" || f.algorithm == "RSA") || not_use(f) || !hit(generator, &around) {
            continue;
        }
        if !uses.is_empty() && !f.extra.contains_key("key_use_in_block") {
            f.extra.insert("key_use_in_block".into(), json!(uses.iter().copied().collect::<Vec<_>>().join(" ")));
        }
        if f.algorithm == "RSA" && sizes.len() == 1 && no_size(f) && crate::sizes::is_size(*sizes.iter().next().unwrap()) {
            f.extra.insert("key_size".into(), json!(*sizes.iter().next().unwrap()));
        }
        if f.algorithm != "EC" || has_curve(f) {
            continue;
        }
        if curves.len() == 1 {
            let c = curves.pop_first().unwrap();
            f.extra.insert("curve".into(), json!(c));
        } else if curves.is_empty() && sizes.len() == 1 && [224, 256, 384, 521].contains(sizes.iter().next().unwrap()) {
            let s = sizes.pop_first().unwrap();
            f.extra.insert("curve".into(), json!(format!("P-{s}")));
        } else if !hit(set_spec, &spec) {
            f.extra.insert("curve".into(), json!("P-256"));
            f.extra.insert("key_size".into(), json!(256));
            f.extra.insert("curve_basis".into(), json!("default: no curve or key size in the KeyGenParameterSpec, and the Android Keystore's default EC key size is 256 bits (AOSP AndroidKeyStoreKeyPairGeneratorSpi.java, EC_DEFAULT_KEY_SIZE = 256); not written in the file"));
        }
    }
}

// -- row 371: `_dotnet_key_size_property` -------------------------------------------------------

pub fn dotnet_key_size_property(findings: &mut [Finding], lines: &[String]) {
    let prop = re!(r"\b([A-Za-z_]\w*)\.KeySize\s*=\s*(\d{3,5})\s*;");
    for (index, line) in lines.iter().enumerate() {
        if !line.contains("KeySize") {
            continue;
        }
        let line = crate::sizes::fold_sizes(line, false);
        let Some(m) = caps(prop, &line) else { continue };
        let size: i64 = m[2].parse().unwrap();
        if !crate::sizes::is_size(size) {
            continue;
        }
        let assigned = dyn_rx(&format!(r"\b{}\s*=(?!=)", escape(&m[1])));
        for f in findings.iter_mut() {
            let d = index as i64 + 1 - f.line as i64;
            if (f.algorithm == "RSA" || f.algorithm == "DSA") && 0 < d && d <= 10 && no_size(f) && !not_use(f) && hit(&assigned, line_of(f, lines)) {
                f.extra.insert("key_size".into(), json!(size));
            }
        }
    }
}

// -- `_cng_key_pair_size` ------------------------------------------------------------------------

pub fn cng_key_pair_size(findings: &mut [Finding], lines: &[String]) {
    let pair = re!(r"\bBCryptGenerateKeyPair\s*\([^,]*,[^,]*,\s*(\d{3,5})\s*,");
    let sizes: Vec<i64> = lines.iter().filter(|l| l.contains("BCryptGenerateKeyPair")).flat_map(|l| all_caps(pair, l).map(|c| c[1].parse::<i64>().unwrap()).collect::<Vec<_>>()).collect();
    let providers: usize = lines.iter().map(|l| l.matches("BCryptOpenAlgorithmProvider(").count()).sum();
    let macros: Vec<String> = ["RSA", "DSA", "DH"].iter().map(|f| format!("{f} named by its CNG algorithm identifier macro")).collect();
    let opened: Vec<usize> = (0..findings.len()).filter(|&i| macros.contains(&findings[i].description)).collect();
    if sizes.len() == 1 && opened.len() == 1 && providers == 1 && crate::sizes::is_size(sizes[0]) && !findings[opened[0]].extra.contains_key("key_size") {
        findings[opened[0]].extra.insert("key_size".into(), json!(sizes[0]));
    }
}

// -- rows 374, 375: `_powershell_statement_size` ------------------------------------------------

fn powershell_file(rel_path: &str) -> bool {
    let low = rel_path.to_lowercase();
    [".ps1", ".psm1", ".psd1"].iter().any(|e| low.ends_with(e))
}

pub fn powershell_statement_size(findings: &mut [Finding], lines: &[String], rel_path: &str) {
    if !powershell_file(rel_path) {
        return;
    }
    let splat = re!(r"^\s*KeyLength\s*=\s*(\d{3,5})\s*$", "i");
    for f in findings.iter_mut() {
        if !["RSA", "DSA", "DH"].contains(&f.algorithm.as_str()) || !no_size(f) || not_use(f) {
            continue;
        }
        let (mut first, mut last) = (f.line - 1, f.line - 1);
        while first > 0 && lines[first - 1].trim_end().ends_with('`') {
            first -= 1;
        }
        while last + 1 < lines.len() && lines[last].trim_end().ends_with('`') {
            last += 1;
        }
        let joined: Vec<&str> = lines[first..=last.min(lines.len() - 1)].iter().map(|l| l.trim_end().trim_end_matches('`')).collect();
        let mut size = crate::sizes::key_size_on_line(&joined.join(" "), &f.algorithm);
        if size.is_none() {
            let lo = f.line as i64 - 30;
            let start = (lo.max(-1) + 1..f.line as i64).rev().map(|i| i as usize).find(|&i| lines[i].contains("@{"));
            let end = start.and_then(|s| (s..(s + 30).min(lines.len())).find(|&i| py_strip(&lines[i]) == "}"));
            if let (Some(s), Some(e)) = (start, end) {
                if s <= f.line - 1 && f.line - 1 <= e {
                    let found: BTreeSet<i64> = lines[s..e].iter().filter_map(|l| caps(splat, l).map(|c| c[1].parse::<i64>().unwrap())).collect();
                    size = if found.len() == 1 { found.into_iter().next() } else { None };
                }
            }
        }
        if let Some(s) = size {
            if crate::sizes::is_size(s) {
                f.extra.insert("key_size".into(), json!(s));
            }
        }
    }
}

// -- row 400: `_psa_key_bits` -------------------------------------------------------------------

pub fn psa_key_bits(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !lines.iter().any(|l| l.contains("psa_set_key_bits")) {
        return findings;
    }
    let set_type = re!(r"\bpsa_set_key_type\s*\(\s*&?\s*([A-Za-z_]\w*)\s*,\s*PSA_KEY_TYPE_(RSA|ECC|DH)_(?:KEY_PAIR|PUBLIC_KEY)\b(?:\s*\(\s*(PSA_(?:ECC|DH)_FAMILY_\w+)\s*\))?");
    let set_bits = re!(r"\bpsa_set_key_bits\s*\(\s*&?\s*([A-Za-z_]\w*)\s*,\s*(?:\(\s*size_t\s*\)\s*)?(\w+)\s*\)");
    let mut types: Vec<(String, Vec<(usize, &str, Option<String>)>)> = vec![];
    let mut bits: Vec<(String, Vec<(usize, String)>)> = vec![];
    for (i, line) in lines.iter().enumerate() {
        for m in all_caps(set_type, line) {
            let fam = match &m[2] { "RSA" => "RSA", "ECC" => "EC", _ => "DH" };
            let v = (i + 1, fam, grp(&m, 3).map(str::to_string));
            match types.iter_mut().find(|(k, _)| *k == m[1]) {
                Some((_, l)) => l.push(v),
                None => types.push((m[1].to_string(), vec![v])),
            }
        }
        for m in all_caps(set_bits, line) {
            let v = (i + 1, m[2].to_string());
            match bits.iter_mut().find(|(k, _)| *k == m[1]) {
                Some((_, l)) => l.push(v),
                None => bits.push((m[1].to_string(), vec![v])),
            }
        }
    }
    let constants = crate::passes060::size_constants(lines);
    let mut added = vec![];
    for (name, set) in &bits {
        let Some((_, t)) = types.iter().find(|(k, _)| k == name) else { continue };
        if set.len() != 1 || t.len() != 1 {
            continue;
        }
        let ((line_no, value), (type_line, family, ecc_family)) = (&set[0], &t[0]);
        let size = if is_decimal(value) && value.len() < 10 { value.parse().ok() } else { constants.iter().find(|(k, _)| k == value).map(|(_, v)| *v) };
        let Some(size) = size else { continue };
        let ok = if *family == "EC" { crate::passes060::EC_FIELD_SIZES.contains(&size) } else { crate::sizes::is_size(size) };
        if !ok || findings.iter().any(|f| f.line == *line_no && f.algorithm == *family) {
            continue;
        }
        let mut more = vec![("key_size", json!(size))];
        if *family == "EC" && ecc_family.as_deref() == Some("PSA_ECC_FAMILY_SECP_R1") && [256, 384, 521].contains(&size) {
            more.push(("curve", json!(format!("P-{size}"))));
        }
        added.push(row(ctx, *line_no, family, format!("{family} key size set by psa_set_key_bits, for the key type psa_set_key_type gives at line {type_line}"),
            excerpt(&lines[line_no - 1]), "call", &["path", "line", "algorithm", "description", "excerpt", "evidence_kind", "key_size", "in_test_code", "curve"], more));
    }
    merged(findings, added)
}

// -- row 394: `_ossl_param_size` ----------------------------------------------------------------

pub fn ossl_param_size(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !lines.iter().any(|l| l.contains("OSSL_PARAM_construct_u")) {
        return findings;
    }
    let param = re!(r#"\bOSSL_PARAM_construct_u?int(?:32|64)?\s*\(\s*("bits"|OSSL_PKEY_PARAM_RSA_BITS|"pbits"|OSSL_PKEY_PARAM_FFC_PBITS)\s*,\s*&\s*([A-Za-z_]\w*)\s*\)"#);
    let ctx_family = re!(r#"\bEVP_PKEY_CTX_new_from_name\s*\([^,]*,\s*"(RSA|RSA-PSS|DSA|DH|DHX|EC)""#);
    let named: BTreeSet<String> = lines.iter().flat_map(|l| all_caps(ctx_family, l).map(|c| match &c[1] { "RSA-PSS" => "RSA".to_string(), "DHX" => "DH".to_string(), x => x.to_string() }).collect::<Vec<_>>()).collect();
    let constants = crate::passes060::size_constants(lines);
    let mut added = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        for m in all_caps(param, line) {
            let key = &m[1];
            let size = constants.iter().find(|(k, _)| *k == m[2]).map(|(_, v)| *v);
            let family: Option<String> = if key == "OSSL_PKEY_PARAM_RSA_BITS" {
                Some("RSA".into())
            } else if key == "\"bits\"" {
                (named.len() == 1 && named.contains("RSA")).then(|| "RSA".into())
            } else {
                let ffc: Vec<&String> = named.iter().filter(|x| *x == "DSA" || *x == "DH").collect();
                (ffc.len() == 1 && named.len() == 1).then(|| ffc[0].clone())
            };
            let (Some(family), Some(size)) = (family, size) else { continue };
            if !crate::sizes::is_size(size) {
                continue;
            }
            if let Some(r) = findings.iter_mut().find(|f| f.line == n && f.algorithm == family) {
                if no_size(r) {
                    r.extra.insert("key_size".into(), json!(size));
                }
                continue;
            }
            added.push(row(ctx, n, &family, format!("{family} key size given as the OpenSSL key generation parameter {key}"), excerpt(line), "call",
                &["path", "line", "algorithm", "description", "excerpt", "evidence_kind", "key_size", "in_test_code"], vec![("key_size", json!(size))]));
        }
    }
    merged(findings, added)
}

// -- row 400: `_wolfcrypt_ecc_bytes` ------------------------------------------------------------

pub fn wolfcrypt_ecc_bytes(findings: &mut [Finding], lines: &[String]) {
    let make = re!(r"\bwc_ecc_make_key(?:_ex)?\s*\(\s*[^,]*,\s*([A-Za-z_]\w*|\d+)\s*,");
    let text = OnceLock::new();
    for f in findings.iter_mut() {
        if f.algorithm != "EC" || !no_size(f) || not_use(f) || !(f.line >= 1 && f.line <= lines.len()) {
            continue;
        }
        let Some(m) = caps(make, &lines[f.line - 1]) else { continue };
        let mut value = m[1].to_string();
        if !is_decimal(&value) {
            let assign = dyn_rx(&format!(r"(?<![\w.]){}\s*=(?!=)\s*(\w+)", escape(&value)));
            let once: Vec<String> = lines.iter().flat_map(|l| all_caps(&assign, l).map(|c| c[1].to_string()).collect::<Vec<_>>()).collect();
            let t: &String = text.get_or_init(|| lines.join("\n"));
            value = if once.len() == 1 && !crate::passes060::changed_later(&value, t) { once[0].clone() } else { String::new() };
        }
        if is_decimal(&value) && value.len() < 10 {
            let bits = match value.parse::<i64>().unwrap() {
                20 => 160,
                24 => 192,
                28 => 224,
                32 => 256,
                48 => 384,
                66 => 521,
                _ => continue,
            };
            f.extra.insert("key_size".into(), json!(bits));
        }
    }
}

// -- sign/NET: `_dotnet_signing_receivers` ------------------------------------------------------

fn dotnet_file(rel_path: &str) -> bool {
    let low = rel_path.to_lowercase();
    low.ends_with(".cs") || low.ends_with(".vb")
}

fn dotnet_key_type(t: &str) -> &'static str {
    match t {
        "RSA" | "RSACng" | "RSACryptoServiceProvider" | "RSAOpenSsl" | "RSAPKCS1SignatureFormatter" | "RSAPKCS1SignatureDeformatter" => "RSA",
        "ECDsa" | "ECDsaCng" | "ECDsaOpenSsl" => "ECDSA",
        _ => "DSA",
    }
}

pub fn dotnet_signing_receivers(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !dotnet_file(ctx.rel_path) || !lines.iter().any(|l| l.contains("Sign") || l.contains("Verify") || l.contains("CertificateRequest")) {
        return findings;
    }
    static NAMED: OnceLock<Regex> = OnceLock::new();
    let named_re = NAMED.get_or_init(|| {
        let mut types = vec!["RSA", "RSACng", "RSACryptoServiceProvider", "RSAOpenSsl", "ECDsa", "ECDsaCng", "ECDsaOpenSsl", "DSA", "DSACng",
            "DSACryptoServiceProvider", "DSAOpenSsl", "RSAPKCS1SignatureFormatter", "RSAPKCS1SignatureDeformatter", "DSASignatureFormatter", "DSASignatureDeformatter"];
        types.sort_by_key(|t| std::cmp::Reverse(t.len()));
        let t = types.join("|");
        dyn_rx(&format!(r"\b({t})\??\s+([A-Za-z_]\w*)\s*(?=[,)=;]|$)|\b(?:var|Dim)\s+([A-Za-z_]\w*)\s*(?:As\s+New\s+|=\s*(?:new\s+)?)(?:System\.Security\.Cryptography\.)?({t})\s*(?:\.Create\s*)?\(|\b([A-Za-z_]\w*)\s*=\s*\w+\??\.Get(RSA|ECDsa|DSA)PrivateKey\s*\("))
    });
    let sign_call = re!(r"\b([A-Za-z_]\w*)!?\.(SignData|SignHash|VerifyData|VerifyHash|TrySignData|TrySignHash|CreateSignature|VerifySignature)\s*\(");
    let request = re!(r"\b(?:new\s+CertificateRequest|CertificateRequest\s+\w+\s*=\s*new)\s*\([^,]*,\s*([A-Za-z_]\w*)\s*,");
    let mut named: Vec<(String, BTreeSet<(&str, usize)>)> = vec![];
    for (i, line) in lines.iter().enumerate() {
        for m in all_caps(named_re, line) {
            let (name, family) = if let Some(t) = grp(&m, 1) {
                (m[2].to_string(), dotnet_key_type(t))
            } else if let Some(nm) = grp(&m, 3) {
                (nm.to_string(), dotnet_key_type(&m[4]))
            } else {
                (m[5].to_string(), match &m[6] { "RSA" => "RSA", "ECDsa" => "ECDSA", _ => "DSA" })
            };
            match named.iter_mut().find(|(k, _)| *k == name) {
                Some((_, s)) => {
                    s.insert((family, i + 1));
                }
                None => named.push((name, BTreeSet::from([(family, i + 1)]))),
            }
        }
    }
    let mut added: Vec<Finding> = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let mut calls: Vec<(String, String)> = all_caps(sign_call, line).map(|m| (m[1].to_string(), m[2].to_string())).collect();
        calls.extend(all_caps(request, line).map(|m| (m[1].to_string(), "CertificateRequest".to_string())));
        for (name, verb) in calls {
            let Some((_, set)) = named.iter().find(|(k, _)| *k == name) else { continue };
            let families: BTreeSet<&str> = set.iter().map(|(f, _)| *f).collect();
            if families.len() != 1 {
                continue;
            }
            let family = *families.iter().next().unwrap();
            let at = set.iter().map(|(_, k)| *k).min().unwrap();
            if let Some(r) = findings.iter_mut().chain(added.iter_mut()).find(|f| f.line == n && f.algorithm == family) {
                let role = r.extra.get("role");
                if family == "RSA" && (role.is_none() || role == Some(&Value::Null) || role.and_then(Value::as_str) == Some("undetermined")) {
                    r.extra.insert("role".into(), json!("signature"));
                }
                continue;
            }
            let what = if verb == "CertificateRequest" { "request signed with".to_string() } else { format!("{verb} on") };
            let more = if family == "RSA" { vec![("role", json!("signature"))] } else { vec![] };
            added.push(row(ctx, n, family, format!("{family} {what} the key {name}, of the type written at line {at}"), excerpt(line), "call", STD, more));
        }
    }
    merged(findings, added)
}

// -- row 381: `_dotnet_aes_ecb` -----------------------------------------------------------------

pub fn dotnet_aes_ecb(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !dotnet_file(ctx.rel_path) || !lines.iter().any(|l| l.contains("Ecb") || l.contains("ECB")) {
        return findings;
    }
    let named_re = re!(r"\b(?:Aes|AesManaged|AesCng|AesCryptoServiceProvider|Rijndael|RijndaelManaged)\??\s+([A-Za-z_]\w*)\s*(?=[,)=;]|$)|\b(?:var|Dim)\s+([A-Za-z_]\w*)\s*(?:As\s+New\s+|=\s*(?:new\s+)?)(?:System\.Security\.Cryptography\.)?(?:Aes|AesManaged|AesCng|AesCryptoServiceProvider|Rijndael|RijndaelManaged)\s*(?:\.Create\s*)?\(");
    let ecb = re!(r"\b([A-Za-z_]\w*)\.(?:Mode\s*=\s*(?:System\.Security\.Cryptography\.)?CipherMode\.ECB\b|(?:En|De)cryptEcb\s*\()");
    let names: HashSet<String> = lines.iter().flat_map(|l| all_caps(named_re, l).map(|m| grp(&m, 1).or(grp(&m, 2)).unwrap().to_string()).collect::<Vec<_>>()).collect();
    let mut added = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        if all_caps(ecb, line).any(|m| names.contains(&m[1])) && !findings.iter().any(|f| f.line == n && f.algorithm == "AES-ECB") {
            added.push(row(ctx, n, "AES-ECB", "AES in ECB mode (.NET CipherMode.ECB or EncryptEcb) on an AES object".into(), excerpt(line), "call", STD, vec![]));
        }
    }
    merged(findings, added)
}

// -- row 380: `_rfc2898_default_sha1` -----------------------------------------------------------

pub fn rfc2898_default_sha1(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !dotnet_file(ctx.rel_path) || !lines.iter().any(|l| l.contains("Rfc2898DeriveBytes")) {
        return findings;
    }
    let new = re!(r"\bnew\s+Rfc2898DeriveBytes\s*\(");
    let mut added: Vec<Finding> = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        for m in new.find_iter(line).filter_map(Result::ok) {
            let mut parts = vec![line[m.end()..].to_string()];
            parts.extend(lines[n.min(lines.len())..(n + 7).min(lines.len())].iter().cloned());
            let text = parts.join("\n");
            let (mut depth, mut args) = (1i64, String::new());
            for ch in text.chars() {
                depth += (ch == '(') as i64;
                depth -= (ch == ')') as i64;
                if depth == 0 {
                    break;
                }
                args.push(ch);
            }
            if depth != 0 || args.contains("HashAlgorithmName") || findings.iter().chain(added.iter()).any(|f| f.line == n && f.algorithm == "SHA1") {
                continue;
            }
            added.push(row(ctx, n, "SHA1", "SHA-1 as the default hash of Rfc2898DeriveBytes (no HashAlgorithmName given)".into(), excerpt(line), "call", STD, vec![]));
        }
    }
    merged(findings, added)
}

// -- row 379: `_powershell_continued_hash`, `_certreq_request_hash` -----------------------------

pub fn powershell_continued_hash(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !powershell_file(ctx.rel_path) {
        return findings;
    }
    let start = re!(r"\b(?:New-SelfSignedCertificate|Set-AuthenticodeSignature)\b", "i");
    let arg = re!(r#"(?:^|\s)-HashAlgorithm\s+["']?(sha-?1|md5)\b"#, "i");
    let mut added: Vec<Finding> = vec![];
    for (i, line) in lines.iter().enumerate() {
        if !hit(start, line) || !line.trim_end().ends_with('`') {
            continue;
        }
        let mut j = i;
        while j + 1 < lines.len() && lines[j].trim_end().ends_with('`') {
            j += 1;
            let family = caps(arg, &lines[j]).map(|m| if m[1].to_lowercase() == "md5" { "MD5" } else { "SHA1" });
            if let Some(family) = family {
                if !findings.iter().chain(added.iter()).any(|f| f.line == j + 1 && f.algorithm == family) {
                    added.push(row(ctx, j + 1, family, format!("{family} named as the digest of a Windows signing or hashing tool"), excerpt(&lines[j]), "reference", STD, vec![]));
                }
            }
        }
    }
    merged(findings, added)
}

pub fn certreq_request_hash(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !ctx.rel_path.to_lowercase().ends_with(".inf") {
        return findings;
    }
    let section_re = re!(r"^\s*\[([^\]]+)\]\s*$");
    let hash = re!(r#"^\s*HashAlgorithm\s*=\s*"?(sha-?1|md5|md4|md2)"?\s*(?:;.*)?$"#, "i");
    let mut added = vec![];
    let mut section: Option<String> = None;
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        if let Some(s) = caps(section_re, line) {
            section = Some(py_strip(&s[1]).to_lowercase());
            continue;
        }
        if section.as_deref() != Some("newrequest") {
            continue;
        }
        let Some(m) = caps(hash, line) else { continue };
        let family = match m[1].to_lowercase().as_str() {
            "sha1" | "sha-1" => "SHA1",
            "md5" => "MD5",
            "md4" => "MD4",
            _ => "MD2",
        };
        if !findings.iter().any(|f| f.line == n && f.algorithm == family) {
            added.push(row(ctx, n, family, format!("{family} as the hash of a certreq request ([NewRequest] HashAlgorithm)"), excerpt(line), "declaration", STD, vec![]));
        }
    }
    merged(findings, added)
}

// -- row 557: `_gpg_key_generation`; row 675: `_tool_key_generation` ----------------------------

fn same_family(family: &str) -> Vec<&str> {
    match family {
        "EC" | "ECDSA" | "ECDH" => vec!["EC", "ECDSA", "ECDH"],
        "Ed25519" => vec!["Ed25519", "EdDSA"],
        "Ed448" => vec!["Ed448", "EdDSA"],
        f => vec![f],
    }
}

/// The generated row (key order: ..., in_test_code, key_size, curve).
fn generated(ctx: &FileCtx, n: usize, family: &str, said: &str, line: &str, size: Option<i64>, curve: Option<&str>) -> Finding {
    let mut more = vec![];
    if let Some(s) = size.filter(|s| *s != 0) {
        more.push(("key_size", json!(s)));
    }
    if let Some(c) = curve.filter(|c| !c.is_empty()) {
        more.push(("curve", json!(c)));
    }
    row(ctx, n, family, format!("{family} as {said}"), excerpt(line), "declaration", STD, more)
}

fn give(f: &mut Finding, size: Option<i64>, curve: Option<&str>) {
    if let Some(s) = size.filter(|s| *s != 0) {
        if no_size(f) {
            f.extra.insert("key_size".into(), json!(s));
        }
    }
    if let Some(c) = curve.filter(|c| !c.is_empty()) {
        if !has_curve(f) {
            f.extra.insert("curve".into(), json!(c));
        }
    }
}

pub fn gpg_key_generation(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !lines.iter().any(|l| l.contains("gpg") || l.contains("-key-algo") || l.contains("ey-Type:")) {
        return findings;
    }
    let quick = re!(r#"\bgpg2?\b[^|;&\n]*?\s--quick-(?:gen(?:erate)?|add)-key\s+(?:"[^"]*"|'[^']*'|[^\s"']+)\s+["']?([A-Za-z][\w-]*)"#);
    let default_algo = re!(r#"(?:^|\s)(?:--)?default-new-key-algo\s+["']?([\w/,+-]+)"#);
    let batch_re = re!(r"^\s*(Key|Subkey)-(Type|Length|Curve):\s*(\S+)");
    // (line, family, size, curve, what, the Key-Curve line)
    struct Want {
        n: usize,
        family: String,
        size: Option<i64>,
        curve: Option<String>,
        said: String,
        curve_line: Option<usize>,
    }
    let mut wanted: Vec<Want> = vec![];
    let mut batch: Option<(String, Option<usize>)> = None;
    let parameter_file = lines.iter().any(|l| ["%commit", "Name-Real:", "Name-Email:", "--generate-key", "--gen-key"].iter().any(|w| l.contains(w)));
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let s = line.trim_start();
        if s.starts_with('#') || s.starts_with("//") {
            continue;
        }
        if let Some(m) = caps(quick, line) {
            if let Some((family, size, curve)) = crate::signkeys::gpg_algo(&m[1]) {
                wanted.push(Want { n, family, size, curve, said: "the algorithm of a gpg key generation (--quick-generate-key / --quick-add-key)".into(), curve_line: None });
            }
        }
        if let Some(m) = caps(default_algo, line) {
            for part in m[1].split('+') {
                if let Some((family, size, curve)) = crate::signkeys::gpg_algo(part.split('/').next().unwrap()) {
                    wanted.push(Want { n, family, size, curve, said: "the algorithm of gpg's new keys (--default-new-key-algo)".into(), curve_line: None });
                }
            }
        }
        if !parameter_file {
            continue;
        }
        let Some(m) = caps(batch_re, line) else { continue };
        let (which, field, value) = (m[1].to_string(), m[2].to_string(), m[3].to_lowercase());
        if field == "Type" {
            let family = match value.as_str() {
                "rsa" | "1" => Some("RSA"),
                "dsa" | "17" => Some("DSA"),
                "elg" | "elg-e" | "16" => Some("ElGamal"),
                "ecdsa" | "19" => Some("ECDSA"),
                "ecdh" | "18" => Some("ECDH"),
                "eddsa" | "22" => Some("EdDSA"),
                _ => None,
            };
            batch = Some((which.clone(), None));
            if let Some(family) = family {
                wanted.push(Want { n, family: family.into(), size: None, curve: None, said: format!("the {} type of a gpg key generation parameter file ({which}-Type)", which.to_lowercase()), curve_line: None });
                batch = Some((which, Some(wanted.len() - 1)));
            }
        } else if let Some((w, Some(idx))) = &batch {
            if *w != which {
                continue;
            }
            let r = &mut wanted[*idx];
            if field == "Length" && is_decimal(&value) && value.len() < 10 && (r.family == "RSA" || r.family == "DSA") {
                r.size = value.parse().ok();
            } else if field == "Curve" && ["ECDSA", "ECDH", "EdDSA"].contains(&r.family.as_str()) {
                if let Some((family, size, curve)) = crate::signkeys::gpg_curve(&value) {
                    r.size = size;
                    r.curve = curve;
                    if family != "EC" && family != "ECDSA" {
                        r.family = family;
                    }
                    r.curve_line = Some(n);
                }
            }
        }
    }
    const ECC: &[&str] = &["EC", "ECDSA", "ECDH", "EdDSA", "Ed25519", "Ed448", "X25519", "X448"];
    let mut replaced: HashSet<usize> = HashSet::new();
    for w in &wanted {
        if let Some(c) = w.curve_line {
            replaced.insert(w.n);
            replaced.insert(c);
        }
    }
    let any_replaced = !replaced.is_empty();
    let mut findings: Vec<Finding> = if any_replaced { findings.into_iter().filter(|f| !(replaced.contains(&f.line) && ECC.contains(&f.algorithm.as_str()))).collect() } else { findings };
    let mut added: Vec<Finding> = vec![];
    for w in &wanted {
        let fams = same_family(&w.family);
        let mut held = false;
        if w.curve_line.is_none() {
            for f in findings.iter_mut().filter(|f| f.line == w.n && fams.contains(&f.algorithm.as_str())) {
                give(f, w.size, w.curve.as_deref());
                held = true;
            }
        }
        if held || added.iter().any(|a| a.line == w.n && a.algorithm == w.family) {
            continue;
        }
        added.push(generated(ctx, w.n, &w.family, &w.said, &lines[w.n - 1], w.size, w.curve.as_deref()));
    }
    if added.is_empty() && !any_replaced {
        return findings;
    }
    findings.extend(added);
    findings.sort_by_key(|f| f.line);
    findings
}

pub fn tool_key_generation(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let lines = ctx.lines;
    if !lines.iter().any(|l| l.contains("keytool") || l.contains("generate-key-pair")) {
        return findings;
    }
    let mut added = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let s = line.trim_start();
        if s.starts_with('#') || s.starts_with("//") {
            continue;
        }
        let got = if let Some((family, size, curve, _, _)) = crate::signkeys::keytool_generation(line) {
            Some((family, size, curve, "the algorithm of a keytool key generation (-genkeypair -keyalg)"))
        } else if hit(crate::signkeys::rx("_COSIGN_GEN"), line) && crate::signkeys::cosign_generation(line).is_some() {
            Some(("ECDSA".to_string(), Some(256), Some("P-256".to_string()), "a cosign key generation (generate-key-pair: ECDSA P-256 by default)"))
        } else {
            None
        };
        let Some((family, size, curve, said)) = got else { continue };
        let fams = same_family(&family);
        let mut held = false;
        for f in findings.iter_mut().filter(|f| f.line == n && fams.contains(&f.algorithm.as_str())) {
            give(f, size, curve.as_deref());
            held = true;
        }
        if held {
            continue;
        }
        added.push(generated(ctx, n, &family, said, line, size, curve.as_deref()));
    }
    merged(findings, added)
}

// -- row 376: `_schannel_min_key_length` --------------------------------------------------------

pub fn schannel_min_key_length(findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    if !ctx.rel_path.to_lowercase().ends_with(".reg") {
        return findings;
    }
    let section = re!(r"^\s*\[");
    let kex = re!(r"\\SCHANNEL\\KeyExchangeAlgorithms\\(Diffie-Hellman|PKCS)\]\s*$", "i");
    let min = re!(r#"^\s*"ClientMinKeyBitLength"\s*=\s*dword:([0-9A-Fa-f]{8})\s*$"#);
    let mut added = vec![];
    let mut family: Option<&str> = None;
    for (i, line) in ctx.lines.iter().enumerate() {
        if hit(section, line) {
            family = caps(kex, line).map(|s| if s[1].to_lowercase() == "diffie-hellman" { "DH" } else { "RSA" });
            continue;
        }
        let Some(fam) = family else { continue };
        let Some(m) = caps(min, line) else { continue };
        let size = i64::from_str_radix(&m[1], 16).unwrap();
        if crate::sizes::is_size(size) {
            added.push(row(ctx, i + 1, fam, format!("{fam} minimum key length of the Schannel TLS client"), excerpt(line), "declaration",
                &["path", "line", "algorithm", "description", "excerpt", "evidence_kind", "key_size", "in_test_code"], vec![("key_size", json!(size))]));
        }
    }
    merged(findings, added)
}

// -- row 597: `_kzg_word_one_per_file` ----------------------------------------------------------

pub fn kzg_word_one_per_file(findings: Vec<Finding>) -> Vec<Finding> {
    const WORD: &str = "Pairing: a KZG polynomial commitment (pairing-checked)";
    let word: Vec<usize> = (0..findings.len()).filter(|&i| findings[i].algorithm == "Pairing" && findings[i].description == WORD).collect();
    if word.len() < 2 {
        return findings;
    }
    let mut findings = findings;
    let mut drop: HashSet<usize> = HashSet::new();
    for usage in [true, false] {
        let group: Vec<usize> = word
            .iter()
            .copied()
            .filter(|&i| {
                let f = &findings[i];
                let rule = f.extra.get("not_a_use_rule").is_some_and(|v| match v {
                    Value::Null => false,
                    Value::String(s) => !s.is_empty(),
                    Value::Bool(b) => *b,
                    _ => true,
                });
                (!["comment", "ban", "import"].contains(&f.evidence_kind.as_str()) && !rule) == usage
            })
            .collect();
        if group.len() < 2 {
            continue;
        }
        let first = *group.iter().min_by_key(|&&i| findings[i].line).unwrap();
        let lines: BTreeSet<usize> = group.iter().map(|&i| findings[i].line).collect();
        let f = &mut findings[first];
        f.extra.insert("same_name_lines".into(), json!(lines.iter().collect::<Vec<_>>()));
        f.extra.insert("same_name_count".into(), json!(lines.len()));
        drop.extend(group.into_iter().filter(|&i| i != first));
    }
    findings.into_iter().enumerate().filter(|(i, _)| !drop.contains(i)).map(|(_, f)| f).collect()
}

/// `PPK_CONFIG_ASSIGN`
pub fn ppk_config_assign(line: &str) -> bool {
    hit(re!(r"(?<![A-Za-z])ppk[ \t]*=", "i"), line)
}

// -- row 710: `_key_attributes`; `_kms_key_location` --------------------------------------------

fn statement_around(lines: &[String], index: usize) -> String {
    let open = re!(r"[\[{(]\s*$|=\s*\[");
    let close = re!(r"^(?:\s*[\]})]|.*;\s*$)");
    let mut start = index;
    while start > 0 && index - start < 12 && !hit(open, &lines[start]) {
        start -= 1;
    }
    let mut end = index;
    while end + 1 < lines.len() && end - index < 12 && !hit(close, &lines[end]) {
        end += 1;
    }
    lines[start..=end].join("\n")
}

pub fn key_attributes(lines: &[String], rows: &mut [Finding]) {
    let text = lines.join("\n");
    if !text.contains("kSecAttr") && !text.contains("KEY_ALGORITHM_") {
        return;
    }
    let apple_size = re!(r"\bkSecAttrKeySizeInBits\b[^:\n]*:\s*(?:NSNumber\(value:\s*)?(\d{3,4})\b|\(id\)kSecAttrKeySizeInBits\s*:\s*@\(?(\d{3,4})");
    let android_size = re!(r"\.setKeySize\(\s*(\d{3,4})\s*\)");
    let android_alg = re!(r"\bKeyProperties\.KEY_ALGORITHM_(EC|RSA)\b");
    let hardware: [(&Regex, &str); 2] = [(re!(r"\bkSecAttrTokenIDSecureEnclave\b"), "secure_enclave"), (re!(r"\.setIsStrongBoxBacked\(\s*true\s*\)"), "strongbox")];
    for row in rows.iter_mut() {
        if row.line == 0 || row.line > lines.len() || not_use(row) {
            continue;
        }
        let index = row.line - 1;
        let apple = row.description == "EC named by the Apple Security framework" || row.description == "RSA named by the Apple Security framework";
        let android = (row.algorithm == "EC" || row.algorithm == "RSA") && hit(android_alg, &lines[index]);
        if !(apple || android) {
            continue;
        }
        let around = if apple {
            statement_around(lines, index)
        } else {
            let following = lines[index..(index + 12).min(lines.len())].join("\n");
            following.split(".build()").next().unwrap().to_string()
        };
        let size = caps(if apple { apple_size } else { android_size }, &around);
        if let Some(m) = size {
            if !row.extra.get("key_size").is_some_and(|v| v.is_i64() || v.is_u64()) {
                let bits: i64 = (1..m.len()).find_map(|g| grp(&m, g)).unwrap().parse().unwrap();
                row.extra.insert("key_size".into(), json!(bits));
                if row.algorithm == "EC" && [256, 384, 521].contains(&bits) && !has_curve(row) {
                    row.extra.insert("curve".into(), json!(format!("P-{bits}")));
                }
            }
        }
        for (pattern, where_) in hardware {
            if hit(pattern, &around) {
                row.extra.insert("key_location".into(), json!(where_));
            }
        }
    }
}

pub fn kms_key_location(lines: &[String], rows: &mut [Finding]) {
    let text = lines.join("\n");
    let boto3 = text.contains("boto") && hit(re!(r#"\bclient\(\s*["']kms["']"#), &text);
    let azure = hit(re!(r"azure\.keyvault\.keys\.crypto|com\.azure\.security\.keyvault\.keys\.cryptography|Azure\.Security\.KeyVault\.Keys\.Cryptography"), &text);
    if !(boto3 || azure) {
        return;
    }
    let arg = re!(r#"\b(?:SigningAlgorithm|EncryptionAlgorithm|KeyAgreementAlgorithm|KeySpec)\s*=\s*["']"#);
    let en = re!(r"\b(?:SignatureAlgorithm|EncryptionAlgorithm|KeyWrapAlgorithm)\.\w");
    for row in rows.iter_mut() {
        let line = line_of(row, lines);
        if (boto3 && hit(arg, line)) || (azure && hit(en, line)) {
            row.extra.insert("key_location".into(), json!("kms"));
        }
    }
}

// -- `_property_settings`: a .properties line that sets an algorithm ---------------------------

/// `_algorithm_value`: the family a JCA-style value names.
pub fn algorithm_value(value: &str) -> Option<&'static str> {
    let v = py_strip(value).trim_matches(|c| c == '"' || c == '\'');
    let (head, rest) = v.split_once('/').unwrap_or((v, ""));
    let head = head.to_uppercase();
    if head == "AES" && rest.to_uppercase().starts_with("ECB") {
        return Some("AES-ECB");
    }
    Some(match head.as_str() {
        "MD5" => "MD5",
        "MD2" => "MD2",
        "MD4" => "MD4",
        "SHA1" | "SHA-1" | "SHA" => "SHA1",
        "DES" => "DES",
        "DESEDE" | "TRIPLEDES" | "3DES" => "3DES",
        "RC4" | "ARCFOUR" => "RC4",
        "RC2" => "RC2",
        "RSA" => "RSA",
        "DSA" => "DSA",
        "DH" | "DIFFIEHELLMAN" => "DH",
        "EC" => "EC",
        "ECDSA" => "ECDSA",
        "ECDH" => "ECDH",
        _ => return None,
    })
}

/// `property_assignments` on one line: (key, value, byte position of the value).
fn property_assignment(line: &str) -> Option<(String, String, usize)> {
    let s = line.trim_start();
    if s.starts_with('#') || s.starts_with('!') {
        return None;
    }
    let m = caps(re!(r"^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(\S+?)\s*$"), line)?;
    let value = m.get(2).unwrap();
    Some((m[1].to_string(), value.as_str().to_string(), value.start()))
}

/// `property_assignments`: (key, value, line) for every `key=value` of a .properties file.
pub fn property_assignments(lines: &[String]) -> Vec<(String, String, usize)> {
    lines.iter().enumerate().filter_map(|(i, l)| property_assignment(l).map(|(k, v, _)| (k, v, i + 1))).collect()
}

/// (family, byte position of the value, key) where this .properties line sets an algorithm.
pub fn property_settings(line: &str) -> Vec<(&'static str, usize, String)> {
    let Some((key, value, pos)) = property_assignment(line) else { return vec![] };
    match algorithm_value(&value) {
        Some(family) if hit(re!(r"(?i:alg|cipher|hash|digest|crypto|transformation|signature|key[._-]?type)"), &key) => vec![(family, pos, key)],
        _ => vec![],
    }
}

/// `getproperty_reads`: each `getProperty("key"[, "default"])` in code.
pub fn getproperty_reads(rel_path: &str, lines: &[String]) -> Vec<Map<String, Value>> {
    let comment = re!(r"^\s*(?:#|//|--(?!\s*\w+\s*=)|;|/\*|\*(?!/)|<!--|\.\.\s|%|\bREM\b)", "i");
    let get = re!(r#"\bgetProperty\s*\(\s*"([^"]+)"\s*(?:,\s*"([^"]*)"\s*)?\)"#);
    let mut out = vec![];
    for (i, text) in lines.iter().enumerate() {
        if !text.contains("getProperty") || hit(comment, text) {
            continue;
        }
        for m in all_caps(get, text) {
            let mut r = Map::new();
            r.insert("path".into(), json!(rel_path));
            r.insert("line".into(), json!(i + 1));
            r.insert("key".into(), json!(&m[1]));
            r.insert("default".into(), grp(&m, 2).map(|d| json!(d)).unwrap_or(Value::Null));
            r.insert("excerpt".into(), json!(excerpt(text)));
            r.insert("evidence_kind".into(), json!(crate::detect::evidence_kind(text, false, text)));
            out.push(r);
        }
    }
    out
}

/// `_join_properties`: a read whose key a .properties file in the tree sets gets that file's
/// algorithm; only a key no file sets runs on its default.
pub fn join_properties(r: &mut crate::scan::ScanResult) {
    let mut have: HashSet<(String, usize, String)> = r.source_findings.iter().map(|f| (f.path.clone(), f.line, f.algorithm.clone())).collect();
    let reads = std::mem::take(&mut r.property_reads);
    for read in &reads {
        let key = read["key"].as_str().unwrap();
        let entries = r.property_values.iter().find(|(k, _)| k == key).map(|(_, e)| e);
        let (family, said) = match entries {
            Some(entries) if !entries.is_empty() => {
                let values: HashSet<&String> = entries.iter().map(|(v, _, _)| v).collect();
                if values.len() != 1 {
                    continue;
                }
                let (value, at, line) = &entries[0];
                let family = algorithm_value(value);
                (family, format!("{} named by the property {key} ({at}:{line}), read here with getProperty", family.unwrap_or("None")))
            }
            _ => {
                let family = algorithm_value(read["default"].as_str().unwrap_or(""));
                (family, format!("{} named as the default of getProperty(\"{key}\"); no properties file in the tree sets {key}", family.unwrap_or("None")))
            }
        };
        let Some(family) = family else { continue };
        let (path, line) = (read["path"].as_str().unwrap().to_string(), read["line"].as_u64().unwrap() as usize);
        if !have.insert((path.clone(), line, family.to_string())) {
            continue;
        }
        let in_test = crate::claim::claim().in_test_code(&path);
        r.source_findings.push(Finding {
            path,
            line,
            algorithm: family.into(),
            description: said,
            excerpt: read["excerpt"].as_str().unwrap().to_string(),
            evidence_kind: read["evidence_kind"].as_str().unwrap().to_string(),
            in_test_code: in_test,
            extra: Map::new(),
        });
    }
    r.property_reads = reads;
}

// -- `scan_cose_algorithms` (rows 87, 141) ------------------------------------------------------

fn cose(n: i64) -> Option<(&'static str, String)> {
    let (f, name): (&str, &str) = match n {
        -7 => ("ECDSA", "ES256"),
        -9 => ("ECDSA", "ESP256"),
        -35 => ("ECDSA", "ES384"),
        -36 => ("ECDSA", "ES512"),
        -47 => ("ECDSA", "ES256K"),
        -51 => ("ECDSA", "ESP384"),
        -52 => ("ECDSA", "ESP512"),
        -8 => ("EdDSA", "EdDSA"),
        -19 => ("Ed25519", "Ed25519"),
        -53 => ("Ed448", "Ed448"),
        -37 => ("RSA", "PS256"),
        -38 => ("RSA", "PS384"),
        -39 => ("RSA", "PS512"),
        -257 => ("RSA", "RS256"),
        -258 => ("RSA", "RS384"),
        -259 => ("RSA", "RS512"),
        -48 => ("ML-DSA", "ML-DSA-44"),
        -49 => ("ML-DSA", "ML-DSA-65"),
        -50 => ("ML-DSA", "ML-DSA-87"),
        -65535 => ("RSA", "RS1"),
        -265 => ("ECDSA", "ESB256"),
        -266 => ("ECDSA", "ESB320"),
        -267 => ("ECDSA", "ESB384"),
        -268 => ("ECDSA", "ESB512"),
        -46 => ("HSS/LMS", "HSS-LMS"),
        -40 => ("RSA", "RSAES-OAEP"),
        -41 => ("RSA", "RSAES-OAEP w/ SHA-256"),
        -42 => ("RSA", "RSAES-OAEP w/ SHA-512"),
        -14 => ("SHA1", "SHA-1"),
        -34..=-25 => return Some(("ECDH", format!("ECDH ({n})"))),
        _ => return None,
    };
    Some((f, name.to_string()))
}

/// (family, byte position, name) for each COSE algorithm identifier on a COSE/WebAuthn line.
pub fn scan_cose_algorithms(line: &str) -> Vec<(&'static str, usize, String)> {
    let low = line.to_lowercase();
    if !["public-key", "pubkeycredparams", "cose"].iter().any(|w| low.contains(w)) || !hit(re!(r"public-key|pubKeyCredParams|\bcose", "i"), line) {
        return vec![];
    }
    let mut out = vec![];
    for m in all_caps(re!(r#"["']?\balg["']?\s*[:=]\s*(-\d{1,5})(?![0-9])"#), line) {
        let n: i64 = m[1].parse().unwrap();
        if let Some((family, name)) = cose(n) {
            out.push((family, m.get(0).unwrap().start(), format!("{name} ({})", &m[1])));
        }
    }
    out
}
