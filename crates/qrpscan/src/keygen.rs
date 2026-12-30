//! `detectors._python_key_generation` (keysize/Py): the size or curve a Python key-generation
//! call is given -- pyca, PyCryptodome, paramiko, pyOpenSSL, M2Crypto -- read from its
//! arguments over up to seven lines, a module-level constant resolved once.

use crate::detect::{FileCtx, Finding};
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use serde_json::{Map, json};
use std::collections::HashMap;
use std::sync::OnceLock;

struct Call {
    call: &'static str,
    family: &'static str,
    size_kw: Option<&'static str>,
    size_pos: Option<usize>,
    curve_kw: Option<&'static str>,
    curve_pos: Option<usize>,
    what: &'static str,
    needs: Option<&'static str>,
}

const CALLS: &[Call] = &[
    Call { call: r"\brsa\.generate_private_key", family: "RSA", size_kw: Some("key_size"), size_pos: Some(1), curve_kw: None, curve_pos: None, what: "pyca rsa.generate_private_key", needs: None },
    Call { call: r"\bdsa\.generate_(?:private_key|parameters)", family: "DSA", size_kw: Some("key_size"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "pyca dsa.generate_private_key/generate_parameters", needs: None },
    Call { call: r"\bdh\.generate_parameters", family: "DH", size_kw: Some("key_size"), size_pos: Some(1), curve_kw: None, curve_pos: None, what: "pyca dh.generate_parameters", needs: None },
    Call { call: r"\bec\.generate_private_key", family: "EC", size_kw: None, size_pos: None, curve_kw: Some("curve"), curve_pos: Some(0), what: "pyca ec.generate_private_key", needs: None },
    Call { call: r"\bec\.derive_private_key", family: "EC", size_kw: None, size_pos: None, curve_kw: Some("curve"), curve_pos: Some(1), what: "pyca ec.derive_private_key", needs: None },
    Call { call: r"(?<![\w.])RSA\.generate", family: "RSA", size_kw: Some("bits"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "PyCryptodome RSA.generate", needs: Some(r"(?:Crypto|Cryptodome)\.PublicKey\s+import\b[^\n]*\bRSA\b") },
    Call { call: r"(?<![\w.])DSA\.generate", family: "DSA", size_kw: Some("bits"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "PyCryptodome DSA.generate", needs: Some(r"(?:Crypto|Cryptodome)\.PublicKey\s+import\b[^\n]*\bDSA\b") },
    Call { call: r"(?<![\w.])ECC\.generate", family: "EC", size_kw: None, size_pos: None, curve_kw: Some("curve"), curve_pos: None, what: "PyCryptodome ECC.generate", needs: Some(r"(?:Crypto|Cryptodome)\.PublicKey\s+import\b[^\n]*\bECC\b") },
    Call { call: r"\bRSAKey\.generate", family: "RSA", size_kw: Some("bits"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "paramiko RSAKey.generate", needs: Some(r"\bparamiko\b") },
    Call { call: r"\bECDSAKey\.generate", family: "ECDSA", size_kw: Some("bits"), size_pos: None, curve_kw: Some("curve"), curve_pos: None, what: "paramiko ECDSAKey.generate", needs: Some(r"\bparamiko\b") },
    Call { call: r"\.generate_key(?=\s*\((?:[^)]*?)\bTYPE_RSA\b)", family: "RSA", size_kw: Some("bits"), size_pos: Some(1), curve_kw: None, curve_pos: None, what: "pyOpenSSL PKey.generate_key", needs: Some(r"\bOpenSSL\b") },
    Call { call: r"\.generate_key(?=\s*\((?:[^)]*?)\bTYPE_DSA\b)", family: "DSA", size_kw: Some("bits"), size_pos: Some(1), curve_kw: None, curve_pos: None, what: "pyOpenSSL PKey.generate_key", needs: Some(r"\bOpenSSL\b") },
    Call { call: r"(?<![\w.])(?<!def )(?:rsa\.(?:key\.)?)?newkeys(?=\s*\()", family: "RSA", size_kw: Some("nbits"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "python-rsa rsa.newkeys", needs: Some(r"(?m)^[ \t]*(?:import[ \t]+rsa\b|from[ \t]+rsa[ \t]+import\b)") },
    Call { call: r"\bRSA\.gen_key", family: "RSA", size_kw: Some("bits"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "M2Crypto RSA.gen_key", needs: Some(r"\bM2Crypto\b") },
    Call { call: r"\bDSA\.gen_params", family: "DSA", size_kw: Some("bits"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "M2Crypto DSA.gen_params", needs: Some(r"\bM2Crypto\b") },
    Call { call: r"\bDH\.gen_params", family: "DH", size_kw: Some("plen"), size_pos: Some(0), curve_kw: None, curve_pos: None, what: "M2Crypto DH.gen_params", needs: Some(r"\bM2Crypto\b") },
    Call { call: r"\bEC\.gen_params", family: "EC", size_kw: None, size_pos: None, curve_kw: Some("curve"), curve_pos: Some(0), what: "M2Crypto EC.gen_params", needs: Some(r"\bM2Crypto\b") },
];

const SIZES: [i64; 12] = [512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384];

fn py_curve(name: &str) -> Option<(&'static str, i64)> {
    Some(match name {
        "SECP192R1" | "NID_X9_62_prime192v1" => ("P-192", 192),
        "SECP224R1" | "NID_secp224r1" => ("P-224", 224),
        "SECP256R1" | "NID_X9_62_prime256v1" => ("P-256", 256),
        "SECP384R1" | "NID_secp384r1" => ("P-384", 384),
        "SECP521R1" | "NID_secp521r1" => ("P-521", 521),
        "SECP256K1" | "NID_secp256k1" => ("secp256k1", 256),
        "BrainpoolP256R1" => ("brainpoolP256r1", 256),
        "BrainpoolP320R1" => ("brainpoolP320r1", 320),
        "BrainpoolP384R1" => ("brainpoolP384r1", 384),
        "BrainpoolP512R1" => ("brainpoolP512r1", 512),
        _ => return None,
    })
}

fn pycryptodome_curve(name: &str) -> Option<(&'static str, i64)> {
    let n = name.to_lowercase();
    for (curve, size, names) in [
        ("P-192", 192, ["nist p-192", "p192", "p-192", "prime192v1", "secp192r1"]),
        ("P-224", 224, ["nist p-224", "p224", "p-224", "prime224v1", "secp224r1"]),
        ("P-256", 256, ["nist p-256", "p256", "p-256", "prime256v1", "secp256r1"]),
        ("P-384", 384, ["nist p-384", "p384", "p-384", "prime384v1", "secp384r1"]),
        ("P-521", 521, ["nist p-521", "p521", "p-521", "prime521v1", "secp521r1"]),
    ] {
        if names.contains(&n.as_str()) {
            return Some((curve, size));
        }
    }
    None
}

fn re(p: &str) -> Regex {
    crate::pyre::compile(p, "").unwrap()
}

struct P {
    calls: Vec<Regex>,
    needs: Vec<Option<Regex>>,
    literal_assign: Regex,
    def_params: Regex,
    pyca_bare: Regex,
    named_curve: Regex,
    gate: Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| P {
        calls: CALLS.iter().map(|c| re(c.call)).collect(),
        needs: CALLS.iter().map(|c| c.needs.map(re)).collect(),
        literal_assign: re(r"^([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*(.+?)\s*(?:#.*)?$"),
        def_params: re(r"^\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)"),
        pyca_bare: re(r"^\s*from\s+cryptography\.hazmat\.primitives\.asymmetric\.(rsa|dsa|dh|ec)\s+import\s+([^#\n]+)"),
        named_curve: re(r"\b(SECP\d+[RK]1|BrainpoolP\d+R1|NID_\w+)\b"),
        gate: re(r"generate|gen_key|gen_params|derive_private_key|newkeys"),
    })
}

/// `_py_call_arguments`
fn call_arguments(lines: &[String], index: usize, start: usize) -> Option<Vec<String>> {
    let mut text = lines[index][start..].to_string();
    for extra in lines.iter().skip(index + 1).take(6) {
        if text.matches('(').count() <= text.matches(')').count() && text.contains('(') {
            break;
        }
        text.push(' ');
        text.push_str(py_strip(extra));
    }
    let open = text.find('(')?;
    let (mut depth, mut args, mut current) = (0i32, vec![], String::new());
    for ch in text[open + 1..].chars() {
        if "([{".contains(ch) {
            depth += 1;
        } else if ")]}".contains(ch) {
            if depth == 0 {
                args.push(py_strip(&current).to_string());
                return Some(args.into_iter().filter(|a: &String| !a.is_empty()).collect());
            }
            depth -= 1;
        }
        if ch == ',' && depth == 0 {
            args.push(py_strip(&current).to_string());
            current.clear();
            continue;
        }
        current.push(ch);
    }
    None
}

/// `_py_argument`
fn argument(args: &[String], keyword: Option<&str>, position: Option<usize>) -> Option<String> {
    if let Some(k) = keyword {
        let kw = re(&format!(r"^{k}\s*=(?!=)\s*(.+)$"));
        for a in args {
            if let Ok(Some(c)) = kw.captures(a) {
                return Some(py_strip(c.get(1).unwrap().as_str()).to_string());
            }
        }
    }
    let named = re(r"^[A-Za-z_]\w*\s*=(?!=)");
    let positional: Vec<&String> = args.iter().filter(|a| !named.is_match(a).unwrap_or(false)).collect();
    position.and_then(|i| positional.get(i).map(|s| s.to_string()))
}

/// `_python_key_generation`
pub fn python_key_generation(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    if !ctx.rel_path.ends_with(".py") {
        return findings;
    }
    let lines = ctx.lines;
    let text = lines.join("\n");
    let p = p();
    if !p.gate.is_match(&text).unwrap_or(false) {
        return findings;
    }
    let mut assigned: HashMap<String, Option<String>> = HashMap::new();
    for line in lines {
        if let Ok(Some(m)) = p.literal_assign.captures(line) {
            let (name, value) = (m.get(1).unwrap().as_str().to_string(), m.get(2).unwrap().as_str().to_string());
            let keep = match assigned.get(&name) {
                None => Some(value.clone()),
                Some(Some(v)) if *v == value => Some(value.clone()),
                Some(_) => None,
            };
            assigned.insert(name, keep);
        }
    }
    for line in lines {
        if let Ok(Some(m)) = p.def_params.captures(line) {
            for param in m.get(1).unwrap().as_str().split(',') {
                let name = py_strip(param.split('=').next().unwrap().split(':').next().unwrap()).trim_start_matches('*').to_string();
                if assigned.contains_key(&name) {
                    assigned.insert(name, None);
                }
            }
        }
    }
    let ident = regex::Regex::new(r"^[A-Za-z_]\w*$").unwrap();
    let resolve = |v: Option<String>| -> Option<String> {
        match v {
            Some(v) if ident.is_match(&v) && assigned.contains_key(&v) => assigned[&v].clone(),
            other => other,
        }
    };
    // (regex, index into CALLS)
    let mut calls: Vec<(Regex, usize)> = vec![];
    for (i, c) in CALLS.iter().enumerate() {
        if p.needs[i].as_ref().is_none_or(|n| n.is_match(&text).unwrap_or(false)) {
            calls.push((p.calls[i].clone(), i));
        }
    }
    for line in lines {
        if let Ok(Some(m)) = p.pyca_bare.captures(line) {
            let module = m.get(1).unwrap().as_str();
            let names: Vec<String> = m
                .get(2)
                .unwrap()
                .as_str()
                .split(',')
                .map(|n| py_strip(n).split(" as ").last().unwrap().trim_matches(|c: char| c == '(' || c == ')' || c == ' ').to_string())
                .collect();
            for (i, c) in CALLS.iter().enumerate() {
                if !c.call.starts_with(&format!(r"\b{module}\.")) {
                    continue;
                }
                let bare = c.call.split_once('.').unwrap().1;
                let full = re(&format!(r"^(?:{bare})$"));
                if names.iter().any(|n| full.is_match(n).unwrap_or(false)) {
                    calls.push((re(&format!(r"(?<![\w.]){bare}")), i));
                }
            }
        }
    }
    let mut added: Vec<Finding> = vec![];
    let mut in_string = false;
    for (index, line) in lines.iter().enumerate() {
        let code = line.split('#').next().unwrap();
        let quoted = in_string || line.contains("\"\"\"") || line.contains("'''");
        if (line.matches("\"\"\"").count() + line.matches("'''").count()) % 2 == 1 {
            in_string = !in_string;
        }
        for (call, i) in &calls {
            let c = &CALLS[*i];
            let Ok(Some(m)) = call.find(code) else { continue };
            let Some(args) = call_arguments(lines, index, m.end()) else { continue };
            let mut size: Option<i64> = None;
            let mut curve: Option<(&str, i64)> = None;
            if c.size_kw.is_some() {
                if let Some(v) = resolve(argument(&args, c.size_kw, c.size_pos)) {
                    let v = crate::sizes::fold_sizes(&v, false);
                    if !v.is_empty() && v.chars().all(|ch| ch.is_ascii_digit()) {
                        let n: i64 = v.parse().unwrap_or(0);
                        if SIZES.contains(&n) || c.family == "EC" || c.family == "ECDSA" {
                            size = Some(n);
                        }
                    }
                }
            }
            if c.curve_kw.is_some() {
                if let Some(v) = resolve(argument(&args, c.curve_kw, c.curve_pos)) {
                    if !v.is_empty() {
                        curve = match p.named_curve.captures(&v) {
                            Ok(Some(n)) => py_curve(n.get(1).unwrap().as_str()),
                            _ => pycryptodome_curve(v.trim_matches(|ch| ch == '"' || ch == '\'')),
                        };
                    }
                }
            }
            let line_no = index + 1;
            if size.is_none() && curve.is_none() && findings.iter().any(|f| f.line == line_no && f.algorithm == c.family) {
                break;
            }
            let ec = |a: &str| a == "EC" || a == "ECDSA";
            let same = |f: &Finding| f.line == line_no && (f.algorithm == c.family || (ec(c.family) && ec(&f.algorithm)));
            let any_same = findings.iter().any(same);
            let pick = findings.iter().position(|f| same(f) && f.evidence_kind != "comment" && f.evidence_kind != "ban").map(|i| (false, i));
            if pick.is_none() && (any_same || quoted) {
                break;
            }
            let row: &mut Finding = match pick {
                Some((false, i)) => &mut findings[i],
                Some((true, i)) => &mut added[i],
                None => {
                    added.push(Finding {
                        path: ctx.rel_path.to_string(),
                        line: line_no,
                        algorithm: c.family.to_string(),
                        description: format!("{} key made by {}", c.family, c.what),
                        excerpt: take_chars(py_strip(line), 200),
                        evidence_kind: "call".into(),
                        in_test_code: ctx.in_test_code,
                        extra: Map::new(),
                    });
                    added.last_mut().unwrap()
                }
            };
            let has_curve = row.extra.get("curve").is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()));
            if let Some((name, bits)) = curve.filter(|_| !has_curve) {
                row.extra.insert("curve".into(), json!(name));
                row.extra.insert("key_size".into(), json!(bits));
            } else if let Some(s) = size {
                let unset = match row.extra.get("key_size") {
                    None | Some(serde_json::Value::Null) => true,
                    Some(serde_json::Value::String(x)) => x == "undetermined",
                    _ => false,
                };
                if unset {
                    row.extra.insert("key_size".into(), json!(s));
                }
            }
            break;
        }
    }
    if added.is_empty() {
        return findings;
    }
    findings.extend(added);
    findings.sort_by_key(|f| f.line);
    findings
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = p();
}
