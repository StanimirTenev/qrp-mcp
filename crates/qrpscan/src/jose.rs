//! `detectors._jose_unverified` (row 594): a JOSE token accepted or made with no verified
//! signature -- alg "none", verification switched off, or a decode without verification -- in
//! PyJWT / python-jose, jsonwebtoken / jws, jose by panva, Nimbus, jjwt and golang-jwt.

use crate::detect::{FileCtx, Finding};
use crate::pyre::{self, PyRe};
use crate::text::{py_lstrip, py_strip, take_chars};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

struct Pats {
    none_list: Regex,
    none_one: Regex,
    unverified: Regex,
    panva: Regex,
    js_imports_jose: Regex,
    imports_a_jose_library: Regex,
    guard: Regex,
    nimbus: Regex,
    jjwt: Regex,
    js_require_line: PyRe,
    jose_call: &'static str,
    setting_none: PyRe,
    context: Regex,
    js_import_binding: PyRe,
    js_require_binding: PyRe,
    py_module_alias: PyRe,
    py_from_jose: PyRe,
    py_from_names: PyRe,
    go_jwt_alias: PyRe,
    braces: Regex,
    as_or_colon: Regex,
    alias: Regex,
    unsigned_words: Regex,
    not_unsigned: Regex,
}

fn pats() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| {
        let c = |p: &str| pyre::compile(p, "").unwrap();
        let r = |p: &str, f: &str| PyRe::new(p, f).unwrap();
        Pats {
            none_list: c(r#"\balgorithms\s*[=:]\s*\[[^\]]*["']none["']"#),
            none_one: c(r#"\balgorithm\s*[=:]\s*["']none["']"#),
            unverified: c(concat!(
                r#"\boptions\s*=\s*\{[^}]*["']verify_signature["']\s*:\s*False\b|"#,
                r"\bget_unverified_claims\s*\(|",
                r"\bjwt\.(?:SigningMethodNone|UnsafeAllowNoneSignatureType)\b|\.ParseUnverified\s*\("
            )),
            panva: c(r"\bUnsecuredJWT\b|\bdecodeJwt\s*\("),
            js_imports_jose: c(r#"from\s+['"]jose(?:/[^'"]*)?['"]|require\(\s*['"]jose(?:/[^'"]*)?['"]\s*\)"#),
            imports_a_jose_library: pyre::compile(
                concat!(
                    r"^\s*(?:import|from)\s+(?:jwt|jose|jwcrypto|authlib|josepy)\b|",
                    r#"from\s+['"](?:jsonwebtoken|jose|jws|express-jwt)(?:/[^'"]*)?['"]|"#,
                    r#"require\(\s*['"](?:jsonwebtoken|jose|jws|express-jwt)(?:/[^'"]*)?['"]\s*\)"#
                ),
                "m",
            )
            .unwrap(),
            guard: c(concat!(
                r#"['"]none['"]|[:=]\s*['"]?none\b|verify_signature|[Uu]nverified|[Uu]nsecured|decodeJwt|"#,
                r#"PlainJWT|\.NONE\b|ClaimsJwt|ContentJwt|SigningMethodNone|AllowNone|jsonwebtoken|['"]jws['"]"#
            )),
            nimbus: c(r"\bAlgorithm\.NONE\b|\bPlainJWT\b"),
            jjwt: c(concat!(
                r"\.unsecured\(\s*\)|",
                r"\.parse(?:Unsecured(?:Claims|Content)|ClaimsJwt|ContentJwt)\s*\(|",
                r"\bJwts\.SIG\.NONE\b"
            )),
            js_require_line: r(r"(?:const|let|var)\s+[\w{}\s,:]+=\s*require\(", ""),
            jose_call: r"\b(?:jwt|jws|jose)\.(?:encode|decode|sign|verify)\s*\(",
            setting_none: r(r#"^\s*([\w.-]*?alg(?:orithm)?s?)\s*[:=]\s*["']?none["']?\s*(?:#.*)?$"#, "i"),
            context: pyre::compile(r"jwt|jws|jose|token|oidc|oauth", "i").unwrap(),
            js_import_binding: r(r#"^\s*import\s+(.+?)\s+from\s+['"](jsonwebtoken|jws)['"]"#, ""),
            js_require_binding: r(r#"^\s*(?:const|let|var)\s+(.+?)\s*=\s*require\(\s*['"](jsonwebtoken|jws)['"]\s*\)"#, ""),
            py_module_alias: r(r"^\s*import\s+(?:jwt|jose\.jwt|jose\.jws)\s+as\s+(\w+)", ""),
            py_from_jose: r(r"^\s*from\s+jose\s+import\s+(.+)", ""),
            py_from_names: r(r"^\s*from\s+(?:jwt|jose\.jwt|jose\.jws)\s+import\s+(.+)", ""),
            go_jwt_alias: r(r#"^\s*(?:import\s+)?([A-Za-z_]\w*)\s+"github\.com/(?:golang-jwt/jwt|dgrijalva/jwt-go)(?:/v\d+)?""#, ""),
            braces: c(r"\{([^}]*)\}"),
            as_or_colon: c(r"\s+as\s+|\s*:\s*"),
            alias: c(r"(?:\*\s*as\s+)?([A-Za-z_$][\w$]*)"),
            unsigned_words: c(r"NONE|None|Unsecured|unsecured|PlainJWT"),
            not_unsigned: c(r"verify_signature|decodeJwt|ParseUnverified"),
        }
    })
}

const UNSIGNED: &str = "an Unsecured JWS: the token is accepted or made with no signature (alg \"none\", RFC 7518 section 3.6), so anyone can make one this accepts";
const UNVERIFIED: &str = "a JWT read without verifying its signature, and no verification follows in the same block: what it claims is not authenticated, so anyone can forge it";

fn verified_after_text(line: usize) -> String {
    format!(
        "a JWT decoded at this line without verifying its signature; a verification follows in the same block at line {line} (verified_after), so this row does not say the token is accepted unverified -- only that this line reads it unverified"
    )
}

fn found(re: &Regex, s: &str) -> bool {
    re.is_match(s).unwrap_or(false)
}

/// The captures of a `re.match` at the start of `s`.
fn groups_at_start(re: &PyRe, s: &str) -> Option<Vec<Option<String>>> {
    let c = re.at_start.captures(s).ok()??;
    Some((0..c.len()).map(|i| c.get(i).map(|m| m.as_str().to_string())).collect())
}

/// `re.split(pattern, s)` (no groups in the pattern).
fn re_split(re: &Regex, s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut last = 0;
    for m in re.find_iter(s).filter_map(Result::ok) {
        out.push(s[last..m.start()].to_string());
        last = m.end();
    }
    out.push(s[last..].to_string());
    out
}

/// `_js_bindings`: (module alias -> library, local name -> (library, exported name)).
fn js_bindings(lines: &[String]) -> (BTreeMap<String, String>, BTreeMap<String, (String, String)>) {
    let p = pats();
    let mut modules = BTreeMap::new();
    let mut named = BTreeMap::new();
    for line in lines {
        let Some(g) = groups_at_start(&p.js_import_binding, line).or_else(|| groups_at_start(&p.js_require_binding, line)) else {
            continue;
        };
        let mut clause = py_strip(g[1].as_deref().unwrap_or("")).to_string();
        let lib = g[2].clone().unwrap_or_default();
        if let Ok(Some(b)) = p.braces.captures(&clause) {
            let inner = b.get(1).unwrap().as_str().to_string();
            let (s, e) = (b.get(0).unwrap().start(), b.get(0).unwrap().end());
            for part in inner.split(',') {
                let bits = re_split(&p.as_or_colon, py_strip(part));
                if !bits.is_empty() && !bits[0].is_empty() {
                    named.insert(bits.last().unwrap().clone(), (lib.clone(), bits[0].clone()));
                }
            }
            clause = format!("{}{}", &clause[..s], &clause[e..]);
        }
        let clause = clause.replace("type ", "");
        for c in p.alias.captures_iter(&clause).filter_map(Result::ok) {
            modules.insert(c.get(1).unwrap().as_str().to_string(), lib.clone());
        }
    }
    (modules, named)
}

/// `_alternation`: the names escaped and sorted, or a pattern that never matches.
fn alternation<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    let set: BTreeSet<&String> = names.into_iter().collect();
    if set.is_empty() {
        return r"(?!x)x".into();
    }
    set.iter().map(|n| regex::escape(n)).collect::<Vec<_>>().join("|")
}

fn indent_of(s: &str) -> usize {
    s.chars().count() - py_lstrip(s).chars().count()
}

/// `_verified_after`: the line, after line n and in its block, that verifies a token.
fn verified_after(lines: &[String], n: usize, verify: &Regex, python: bool) -> Option<usize> {
    let end = lines.len().min(n + 60);
    if python {
        let indent = indent_of(&lines[n - 1]);
        if indent == 0 {
            return None;
        }
        for k in n..end {
            let text = &lines[k];
            if !py_strip(text).is_empty() && indent_of(text) < indent {
                return None;
            }
            if found(verify, text) {
                return Some(k + 1);
            }
        }
        return None;
    }
    let bal = |t: &str| t.matches('{').count() as i64 - t.matches('}').count() as i64;
    let outer: i64 = lines[..n - 1].iter().map(|t| bal(t)).sum();
    let mut depth = bal(&lines[n - 1]);
    if outer + depth.min(0) <= 0 || crate::text::py_rstrip(&lines[n - 1]).ends_with('}') {
        return None;
    }
    for k in n..end {
        let text = &lines[k];
        if found(verify, text) {
            return Some(k + 1);
        }
        depth += bal(text);
        if depth < 0 {
            return None;
        }
    }
    None
}

/// `_jose_unverified`
pub fn jose_unverified(mut findings: Vec<Finding>, ctx: &FileCtx) -> Vec<Finding> {
    let p = pats();
    let lines = ctx.lines;
    let text = lines.join("\n");
    if !found(&p.guard, &text) {
        return findings;
    }
    let rel = ctx.rel_path;
    let jose_file = found(&p.imports_a_jose_library, &text);
    let js = [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"].iter().any(|e| rel.ends_with(e));
    let python = rel.ends_with(".py");
    let go = rel.ends_with(".go");
    let config = crate::tail::is_config(rel);
    let panva = js && found(&p.js_imports_jose, &text);
    let nimbus = text.contains("nimbusds");
    let jjwt = lines.iter().any(|l| l.contains("jsonwebtoken") || l.contains("Jwts")) && !js;
    let (modules, named) = if js { js_bindings(lines) } else { (BTreeMap::new(), BTreeMap::new()) };
    let mut py_modules: BTreeSet<String> = ["jwt", "jws"].iter().map(|s| s.to_string()).collect();
    let mut py_named: BTreeSet<String> = BTreeSet::new();
    let mut go_modules: BTreeSet<String> = ["jwt".to_string()].into();
    for line in lines {
        if python {
            if let Some(g) = groups_at_start(&p.py_module_alias, line) {
                py_modules.insert(g[1].clone().unwrap());
            }
            if let Some(g) = groups_at_start(&p.py_from_jose, line) {
                for part in g[1].as_deref().unwrap().split(',') {
                    let bits: Vec<&str> = part.split(" as ").collect();
                    if matches!(py_strip(bits[0]), "jwt" | "jws") {
                        py_modules.insert(py_strip(bits.last().unwrap()).to_string());
                    }
                }
            }
            if let Some(g) = groups_at_start(&p.py_from_names, line) {
                let s = g[1].as_deref().unwrap().replace(['(', ')'], " ");
                for part in s.split(',') {
                    let bits: Vec<&str> = part.split(" as ").collect();
                    if matches!(py_strip(bits[0]), "encode" | "decode" | "sign" | "verify") {
                        py_named.insert(py_strip(bits.last().unwrap()).to_string());
                    }
                }
            }
        }
        if go {
            if let Some(g) = groups_at_start(&p.go_jwt_alias, line) {
                go_modules.insert(g[1].clone().unwrap());
            }
        }
    }
    let c = |s: &str| pyre::compile(s, "").unwrap();
    let js_mods = alternation(modules.keys());
    let named_as = |what: &[&str]| -> Vec<String> {
        named.iter().filter(|(_, v)| what.contains(&v.1.as_str())).map(|(k, _)| k.clone()).collect()
    };
    let js_decode = c(&format!(
        r"(?<![\w.$])(?:{js_mods})\.decode\s*\(|(?<![\w.$])(?:{})\s*\(",
        alternation(&named_as(&["decode"]))
    ));
    let mut sign_verify = named_as(&["sign", "verify"]);
    sign_verify.extend(py_named.iter().cloned());
    let calls = c(&format!(
        r"{}|(?<![\w.$])(?:{js_mods}|{})\.(?:encode|decode|sign|verify|createSign)\s*\(|(?<![\w.$])(?:{})\s*\(",
        p.jose_call,
        alternation(&py_modules),
        alternation(&sign_verify)
    ));
    let jws_header_none = if modules.values().any(|v| v == "jws") { Some(c(r#"\balg\s*:\s*["']none["']"#)) } else { None };
    let go_none = c(&format!(r"(?<![\w.])(?:{})\.(?:SigningMethodNone|UnsafeAllowNoneSignatureType)\b", alternation(&go_modules)));
    let tail = if python {
        format!(r"(?<![\w.])(?:{})\.decode\s*\((?![^)]*verify_signature)[^)]*\balgorithms\s*=", alternation(&py_modules))
    } else {
        r"\.Parse(?:WithClaims)?\s*\(".to_string()
    };
    let verify = c(&format!(
        r"(?<![\w.$])(?:{js_mods})\.verify\s*\(|(?<![\w.$])(?:{})\s*\(|\b(?:jwtVerify|compactVerify|flattenedVerify)\s*\(|{tail}",
        alternation(&named_as(&["verify"]))
    ));
    let mut added = vec![];
    for (i, line) in lines.iter().enumerate() {
        let n = i + 1;
        let stripped = py_lstrip(line);
        if stripped.is_empty()
            || ["#", "//", "*", "/*", "import ", "from "].iter().any(|s| stripped.starts_with(s))
            || p.js_require_line.is_match(stripped)
        {
            continue;
        }
        let mut said: Option<String> = None;
        let mut decode = false;
        if (jose_file && (found(&p.none_list, line) || (found(&p.none_one, line) && found(&calls, line))))
            || jws_header_none.as_ref().is_some_and(|r| found(r, line) && found(&calls, line))
        {
            said = Some(UNSIGNED.into());
        } else if go && found(&go_none, line) {
            said = Some(UNSIGNED.into());
        } else if (found(&p.unverified, line) && (jose_file || go))
            || ((panva || line.contains("jose.")) && js && found(&p.panva, line))
            || (nimbus && found(&p.nimbus, line))
            || (jjwt && found(&p.jjwt, line))
        {
            if found(&p.unsigned_words, line) && !found(&p.not_unsigned, line) {
                said = Some(UNSIGNED.into());
            } else {
                said = Some(UNVERIFIED.into());
                decode = true;
            }
        } else if js && !(modules.is_empty() && named.is_empty()) && found(&js_decode, line) {
            said = Some(UNVERIFIED.into());
            decode = true;
        } else if config {
            if let Some(g) = groups_at_start(&p.setting_none, line) {
                if found(&p.context, g[1].as_deref().unwrap_or(""))
                    || (n.saturating_sub(4)..n - 1).any(|k| found(&p.context, &lines[k]))
                {
                    said = Some(UNSIGNED.into());
                }
            }
        }
        let Some(mut said) = said else { continue };
        // qrp-mcp's order: path, line, algorithm, excerpt, evidence_kind, in_test_code,
        // [verified_after], description (detectors.py 6558).
        let mut extra = Map::new();
        for k in ["path", "line", "algorithm", "excerpt", "evidence_kind", "in_test_code"] {
            extra.insert(k.into(), Value::Null);
        }
        if decode {
            if let Some(after) = verified_after(lines, n, &verify, python) {
                said = verified_after_text(after);
                extra.insert("verified_after".into(), json!(format!("{rel}:{after}")));
            }
        }
        let mut chars = said.chars();
        let description = match chars.next() {
            Some(f) => f.to_uppercase().collect::<String>() + chars.as_str(),
            None => String::new(),
        };
        extra.insert("description".into(), Value::Null);
        added.push(Finding {
            path: rel.to_string(),
            line: n,
            algorithm: "JWT-unverified".into(),
            description,
            excerpt: take_chars(py_strip(stripped), 200),
            evidence_kind: if config { "declaration" } else { "call" }.into(),
            in_test_code: ctx.in_test_code,
            extra,
        });
    }
    if added.is_empty() {
        return findings;
    }
    findings.extend(added);
    findings.sort_by_key(|f| f.line);
    findings
}
