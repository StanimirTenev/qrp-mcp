//! The per-line asset loop of `detectors._read_one` (qrp-mcp 0.57.0), the readers ported so
//! far: `assets.scan_protocols` and `assets.scan_security_level` (evidence.protocols). The loop
//! runs on every file read, before the file's type decides its reader. `upstream_hop` (the
//! `hop` fields of a proxy's onward TLS settings) is not ported yet.

use crate::certificates::pki_tables;
use crate::text::{py_lstrip, take_chars, py_strip};
use crate::pyre::Regex;
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

fn t() -> &'static Value {
    &pki_tables()["protocols"]
}

struct P {
    tls_version: Regex,
    tls_context: Regex,
    ssh_protocol: Regex,
    ssh_key_line: Regex,
    version_macro: Regex,
    method_function: Regex,
    ssl_protocol_all: Regex,
    bare: Regex,
    host_pattern_start: Regex,
    seclevel: Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let c = |k: &str| crate::pyre::compile(t()[k]["pattern"].as_str().unwrap(), t()[k]["flags"].as_str().unwrap()).unwrap();
        P {
            tls_version: c("tls_version"),
            tls_context: c("tls_context"),
            ssh_protocol: c("ssh_protocol"),
            ssh_key_line: c("ssh_key_line"),
            version_macro: c("version_macro"),
            method_function: c("method_function"),
            ssl_protocol_all: c("ssl_protocol_all"),
            bare: c("bare_tls_version_setting"),
            host_pattern_start: c("host_pattern_start"),
            seclevel: c("seclevel_setting"),
        }
    })
}

fn deprecated(name: &str) -> bool {
    t()["deprecated_tls"].as_array().unwrap().iter().any(|v| v == name)
}

/// `names_none_of`: none of the words in the lower-cased line (a non-ASCII line is never ruled out).
pub fn names_none_of(line: &str, words: &[&str]) -> bool {
    if !crate::text::lowers_plainly(line) {
        return false;
    }
    crate::text::with_low(line, |low| !words.iter().any(|w| low.contains(w)))
}

fn commented(line: &str) -> bool {
    let stripped = py_lstrip(line);
    let starts = t()["comment_start"].as_array().unwrap().iter().any(|c| stripped.starts_with(c.as_str().unwrap()));
    starts && !p().host_pattern_start.find(stripped).ok().flatten().is_some_and(|m| m.start() == 0)
}

fn tls(version: &str, banned: bool, description: String) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("protocol".into(), json!("tls"));
    m.insert("version".into(), json!(version));
    m.insert("banned".into(), json!(banned));
    m.insert("basis".into(), json!("configured_protocol"));
    m.insert("deprecated".into(), json!(deprecated(version)));
    m.insert("description".into(), json!(description));
    m
}

/// `_tls_version_name`
fn tls_version_name(groups: &[Option<String>], whole: &str) -> String {
    let minor = groups.iter().skip(1).flatten().find(|g| !g.is_empty()).cloned();
    if whole.to_uppercase().starts_with("SSLV") && !whole.starts_with("SslVersion::") {
        return format!("SSLv{}", minor.unwrap_or_else(|| "None".into()));
    }
    match minor.as_deref() {
        Some("Ssl3") | Some("SSL3") => "SSLv3".into(),
        None => "TLSv1.0".into(),
        Some(m) if m.chars().count() == 2 => format!("TLSv1.{}", m.chars().nth(1).unwrap()),
        Some(m) => format!("TLSv1.{m}"),
    }
}

/// `version_spans`: where scan_protocols finds a TLS version on the line (versionrole.rs).
pub fn version_spans(line: &str) -> std::collections::BTreeSet<(usize, usize)> {
    let p = p();
    [&p.version_macro, &p.method_function, &p.tls_version].iter().flat_map(|r| r.find_iter(line).filter_map(Result::ok).map(|m| (m.start(), m.end()))).collect()
}

/// `scan_protocols`
pub fn scan_protocols(line: &str) -> Vec<Map<String, Value>> {
    let words: Vec<&str> = t()["protocol_words"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
    if names_none_of(line, &words) || commented(line) {
        return vec![];
    }
    let p = p();
    let mut out = vec![];
    let mut seen: Vec<(String, bool)> = vec![];
    if let Ok(Some(b)) = p.bare.captures(line) {
        let minor = b.get(1).or(b.get(2)).map(|m| m.as_str()).unwrap_or("");
        let name = format!("TLSv1.{minor}");
        seen.push((name.clone(), false));
        out.push(tls(&name, false, format!("{name} is configured here. Which algorithms it negotiates is not stated by the version.")));
    }
    for m in p.version_macro.captures_iter(line).filter_map(Result::ok) {
        let raw = m.get(1).unwrap().as_str();
        let name = if raw.starts_with("SSL") {
            format!("SSLv{}", &raw[3..4])
        } else if raw.len() > 4 {
            format!("TLSv1.{}", &raw[5..6])
        } else {
            "TLSv1.0".into()
        };
        seen.push((name.clone(), false));
        out.push(tls(&name, false, format!("{name} is named here. Which algorithms it negotiates is not stated by the version.")));
    }
    for m in p.method_function.captures_iter(line).filter_map(Result::ok) {
        let raw = m.get(1).unwrap().as_str();
        let name = if raw == "SSLv3" {
            "SSLv3".into()
        } else {
            format!("TLSv1.{}", if raw.len() > 5 { &raw[6..7] } else { "0" })
        };
        if seen.contains(&(name.clone(), false)) {
            continue;
        }
        seen.push((name.clone(), false));
        out.push(tls(&name, false, format!("{name} only, by the method {}. Which algorithms it negotiates is not stated by the version.", m.get(0).unwrap().as_str())));
    }
    if p.tls_context.is_match(line).unwrap_or(false) {
        for c in p.tls_version.captures_iter(line).filter_map(Result::ok) {
            let groups: Vec<Option<String>> = (0..c.len()).map(|i| c.get(i).map(|g| g.as_str().to_string())).collect();
            let whole = c.get(0).unwrap();
            let name = tls_version_name(&groups, whole.as_str());
            let mut banned = whole.start() > 0 && matches!(line.as_bytes()[whole.start() - 1], b'-' | b'!');
            // Row 915: OpenSSL's `SSL_OP_NO_SSLv2` / `SSL_OP_NO_TLSv1_1` (and Python's
            // `ssl.OP_NO_TLSv1`) switch the version off; SSL_CTX_clear_options takes the switch away.
            if !banned && line[..whole.start()].ends_with("OP_NO_") && !line.contains("clear_options") {
                banned = true;
            }
            let key = (name.clone(), banned);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let description = if banned {
                format!("{name} is forbidden here.")
            } else {
                format!("{name} is configured here. Which algorithms it negotiates is not stated by the version.")
            };
            out.push(tls(&name, banned, description));
        }
        if p.ssl_protocol_all.find(line).ok().flatten().is_some_and(|m| m.start() == 0) {
            let removed: Vec<String> = seen.iter().filter(|(_, b)| *b).map(|(n, _)| n.clone()).collect();
            for v in t()["all_versions"].as_array().unwrap() {
                let name = v.as_str().unwrap().to_string();
                if removed.contains(&name) || seen.contains(&(name.clone(), false)) {
                    continue;
                }
                seen.push((name.clone(), false));
                let mut m = tls(&name, false, String::new());
                m.shift_remove("description");
                m.shift_remove("deprecated");
                m.insert("included_by".into(), json!("all"));
                m.insert("deprecated".into(), json!(deprecated(&name)));
                m.insert(
                    "description".into(),
                    json!(format!(
                        "{name} is enabled by `all` on this line (mod_ssl: all is +SSLv3 +TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3 with OpenSSL 1.0.1 and later; TLSv1.3 needs OpenSSL 1.1.1, and SSLv3 is absent from an OpenSSL built with no-ssl3). Whether the TLS library still allows it at run time is not stated by this line."
                    )),
                );
                out.push(m);
            }
        }
    }
    if p.ssh_key_line.is_match(line).unwrap_or(false) {
        out.push(ssh(None, false, "an SSH public key entry: the algorithm is named on the line, and SSH is how it is reached.".into()));
        return out;
    }
    if let Ok(Some(c)) = p.ssh_protocol.captures(line) {
        let version = c.get(1).map(|m| m.as_str().to_string());
        out.push(ssh(
            version.as_ref().map(|v| format!("SSHv{v}")),
            matches!(version.as_deref(), Some("1") | Some("1,2") | Some("2,1")),
            format!(
                "SSH transport is configured here{}; the algorithms it offers are the lines it names.",
                version.as_ref().map(|v| format!(" with protocol {v}")).unwrap_or_default()
            ),
        ));
    }
    out
}

fn ssh(version: Option<String>, deprecated: bool, description: String) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("protocol".into(), json!("ssh"));
    m.insert("version".into(), json!(version));
    m.insert("basis".into(), json!("configured_protocol"));
    m.insert("deprecated".into(), json!(deprecated));
    m.insert("description".into(), json!(description));
    m
}

/// `scan_security_level`
pub fn scan_security_level(line: &str) -> Vec<Map<String, Value>> {
    if !line.contains("SECLEVEL") && !line.contains("security_level") {
        return vec![];
    }
    if commented(line) {
        return vec![];
    }
    let mut out = vec![];
    for c in p().seclevel.captures_iter(line).filter_map(Result::ok) {
        let level: u32 = c.get(1).or(c.get(2)).unwrap().as_str().parse().unwrap();
        let says = t()["seclevel_says"][level.to_string()].as_str().unwrap();
        let mut m = Map::new();
        m.insert("protocol".into(), json!("tls"));
        m.insert("version".into(), Value::Null);
        m.insert("basis".into(), json!("security_level"));
        m.insert("security_level".into(), json!(level));
        m.insert("deprecated".into(), json!(false));
        // Row 789: the smallest RSA key the level accepts (0: no floor).
        let floor = crate::tlspolicy::seclevel_floor(level);
        m.insert("key_size_floor".into(), json!(floor));
        m.insert("weak_floor".into(), json!(floor < 2048));
        m.insert(
            "description".into(),
            json!(format!(
                "OpenSSL security level {level} is set here (SSL_CTX_set_security_level(3), OpenSSL 3.0: {says}). It bounds the key sizes the library accepts; it names no algorithm."
            )),
        );
        out.push(m);
    }
    out
}

/// The levels `SECLEVEL_SETTING.finditer` reads on a line (tlspolicy, row 789).
pub fn seclevel_levels(line: &str) -> Vec<u32> {
    p().seclevel
        .captures_iter(line)
        .filter_map(Result::ok)
        .map(|c| c.get(1).or(c.get(2)).unwrap().as_str().parse().unwrap())
        .collect()
}

/// The loop over a file's lines: protocol rows with path, line and excerpt.
pub fn line_assets(rel_path: &str, ext: &str, lines: &[String], prose: &std::collections::HashSet<usize>) -> Vec<Map<String, Value>> {
    let mut out = vec![];
    let mut code = None;
    for (i, line) in lines.iter().enumerate() {
        if prose.contains(&(i + 1)) {
            continue; // qrp-mcp 0.61.0: a docstring or block-comment line sets nothing
        }
        let hop = crate::listeners::upstream_hop(line); // row 159
        let mut named = scan_protocols(line);
        if named.iter().any(|a| a["protocol"] == "tls") && crate::versionrole::reads(ext) {
            // Row 1074: a comparison, a label, a table of names or a log sets no version.
            let file = code.get_or_insert_with(|| crate::declared::File::new(&lines.join("\n"), ext));
            if let Some(kept) = crate::versionrole::set_here(file, i, line) {
                named = scan_protocols(&kept);
            }
        }
        for mut a in named.into_iter().chain(scan_security_level(line)) {
            for (k, v) in hop.iter().flatten() {
                a.insert(k.clone(), v.clone());
            }
            a.insert("path".into(), json!(rel_path));
            a.insert("line".into(), json!(i + 1));
            a.insert("excerpt".into(), json!(take_chars(py_strip(line), 200)));
            out.push(a);
        }
        // `_policy_assets`: an AWS TLS policy named on the line, as a configured protocol.
        if !["#", ";", "//", "--", "/*", "*", "<!--"].iter().any(|p| line.trim_start().starts_with(p)) {
            let opc = crate::opcua::scan(line).into_iter().map(|(policy, _)| {
                let (_, status, said) = crate::opcua::describe(&policy);
                let mut m = Map::new();
                m.insert("protocol".into(), json!("opcua"));
                m.insert("version".into(), Value::Null);
                m.insert("security_policy".into(), json!(policy));
                m.insert("policy_status".into(), json!(status));
                m.insert("deprecated".into(), json!(status == "deprecated"));
                m.insert("basis".into(), json!("configured_protocol"));
                m.insert("description".into(), json!(said));
                m
            });
            let named = opc.chain(crate::aws_tls::scan(line).into_iter().map(|(p, _)| crate::aws_tls::asset(&p, false)));
            for mut a in named.chain(crate::aws_tls::unknown(line).iter().map(|p| crate::aws_tls::unknown_asset(p))) {
                a.insert("path".into(), json!(rel_path));
                a.insert("line".into(), json!(i + 1));
                a.insert("excerpt".into(), json!(take_chars(py_strip(line), 200)));
                out.push(a);
            }
        }
        // switches.scan: a setting that switches protection off, as a TLS place.
        for mut a in crate::cfgreaders::switches_scan(line).0 {
            a.insert("path".into(), json!(rel_path));
            a.insert("line".into(), json!(i + 1));
            a.insert("excerpt".into(), json!(take_chars(py_strip(line), 200)));
            out.push(a);
        }
    }
    out
}

// -- static RSA, TLS groups, SSH key exchange (evidence.static_rsa_kex, tls_groups, ssh_kex) ----

fn k() -> &'static Value {
    &pki_tables()["kex"]
}

struct K {
    static_rsa: Regex,
    group_token: Regex,
    group_constant: Regex,
    constant_definition: Regex,
    tls_group_setting: Regex,
    haproxy_line: Regex,
    haproxy_curves: Regex,
    nts_line: Regex,
    nts_curves: Regex,
    nts_value: Regex,
    ssh_kex_setting: Regex,
}

fn kp() -> &'static K {
    static S: OnceLock<K> = OnceLock::new();
    S.get_or_init(|| {
        let c = |n: &str| crate::pyre::compile(k()[n]["pattern"].as_str().unwrap(), k()[n]["flags"].as_str().unwrap()).unwrap();
        K {
            static_rsa: c("static_rsa"),
            group_token: c("group_token"),
            group_constant: c("group_constant"),
            constant_definition: c("constant_definition"),
            tls_group_setting: c("tls_group_setting"),
            haproxy_line: c("haproxy_line"),
            haproxy_curves: c("haproxy_curves"),
            nts_line: c("nts_line"),
            nts_curves: c("nts_curves"),
            nts_value: c("nts_value"),
            ssh_kex_setting: c("ssh_kex_setting"),
        }
    })
}

pub(crate) fn starts_comment(line: &str) -> bool {
    let stripped = py_lstrip(line);
    t()["comment_start"].as_array().unwrap().iter().any(|c| stripped.starts_with(c.as_str().unwrap()))
}

fn at_start(re: &Regex, s: &str) -> bool {
    re.find(s).ok().flatten().is_some_and(|m| m.start() == 0)
}

/// `_with_other_kex`: the bare `RSA` joined by `+` to another key exchange.
fn with_other_kex(line: &str, at: usize) -> bool {
    let start = [':', ',', ' ', '\'', '"'].iter().filter_map(|c| line[..at].rfind(*c)).max().map(|i| i + 1).unwrap_or(0);
    let ends: Vec<usize> = [':', ',', ' ', '\'', '"', ';'].iter().filter_map(|c| line[at..].find(*c).map(|i| i + at)).collect();
    let end = ends.into_iter().min().unwrap_or(line.len());
    let other = k()["other_kex"].as_array().unwrap();
    line[start..end].split('+').any(|part| other.iter().any(|o| o.as_str() == Some(part.to_uppercase().as_str())))
}

/// `static_rsa_positions`
pub fn static_rsa_positions(line: &str) -> Vec<(String, usize)> {
    if starts_comment(line) || !crate::suites::cipher_setting(line) {
        return vec![];
    }
    static COMMENT: OnceLock<regex::Regex> = OnceLock::new();
    let comment = COMMENT.get_or_init(|| regex::Regex::new(r"\s#").unwrap()).find(line).map(|m| m.start());
    let mut out = vec![];
    for c in kp().static_rsa.captures_iter(line).filter_map(Result::ok) {
        let m = c.get(1).unwrap();
        let (s, name) = (m.start(), m.as_str());
        if s > 0 && matches!(line.as_bytes()[s - 1], b'!' | b'-') {
            continue;
        }
        if name == "RSA" && comment.is_some_and(|c| s > c) {
            continue;
        }
        if name == "RSA" && with_other_kex(line, s) {
            continue;
        }
        out.push((name.to_string(), s));
    }
    out
}

/// `scan_static_rsa_kex`
pub fn scan_static_rsa_kex(line: &str) -> Vec<Map<String, Value>> {
    let mut suites: Vec<String> = vec![];
    for (suite, _) in static_rsa_positions(line) {
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    if suites.is_empty() {
        return vec![];
    }
    let mut m = Map::new();
    m.insert("family".into(), json!("RSA"));
    m.insert("key_exchange".into(), json!("RSA"));
    m.insert("suites".into(), json!(suites));
    m.insert("setting".into(), json!(crate::suites::cipher_setting_name(line)));
    m.insert("basis".into(), json!("configured_cipher_suite"));
    m.insert(
        "description".into(),
        json!(format!(
            "{}: RSA key exchange (static RSA). The session key is sent encrypted to the server's RSA key, so there is no forward secrecy and a recorded session opens to whoever later recovers that key, by a quantum computer included. Which suite a connection uses is chosen with the client and is not stated by this line.",
            suites.join(", ")
        )),
    );
    vec![m]
}

pub fn classical_group(key: &str) -> Option<String> {
    k()["classical_groups"].get(key).and_then(Value::as_str).map(str::to_string)
}

/// `_group_setting`: (start, end, text) of the group setting on this line.
pub fn group_setting(line: &str) -> Option<(usize, usize, String)> {
    if names_none_of(line, &["ecdh_curve", "ecdhcurve", "groups", "curves", "curvepreferences", "ecdh-curve", "curve_list"]) {
        return None;
    }
    let p = kp();
    let m = p.tls_group_setting.find(line).ok().flatten().or_else(|| {
        if at_start(&p.haproxy_line, line) { p.haproxy_curves.find(line).ok().flatten() } else { None }
    }).or_else(|| {
        let nts = p.nts_line.find(line).ok().flatten()?;
        p.nts_curves.find(nts.as_str()).ok().flatten()
    })?;
    Some((m.start(), m.end(), m.as_str().to_string()))
}

fn group_row(group: &str, family: &str, setting: &str, description: String) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("group".into(), json!(group));
    m.insert("family".into(), json!(family));
    m.insert("setting".into(), json!(setting));
    m.insert("offered".into(), json!("alone"));
    m.insert("basis".into(), json!("configured_group"));
    m.insert("description".into(), json!(description));
    m
}

/// nginx ends a directive with `;`: what a `#` begins after it is a comment (nginx.org, Beginner's Guide).
/// PostgreSQL ends it at the `#` (row 1173): `ssl_groups`, before 18 `ssl_ecdh_curve`. NTPsec ends it with the word (row 1172).
/// A `#` inside quotes begins none.
pub(crate) fn before_its_comment<'a>(line: &'a str, at: usize, setting: &str) -> &'a str {
    if setting == "tlsecdhcurves" {
        let value = kp().nts_value.find_from_pos(line, at).ok().flatten().filter(|m| m.start() == at);
        return &line[..value.map_or(at, |m| m.end())];
    }
    let directive = setting.trim_matches([' ', '\t', '-']).to_lowercase();
    if ["ssl_ecdh_curve", "ssl_groups", "ssl-default-bind-curves", "ssl-default-server-curves", "tls-groups", "ecdh-curve"].contains(&directive.as_str()) {
        let (b, mut i) = (line.as_bytes(), at);
        while i < b.len() {
            let blank = matches!(b[i], b' ' | b'\t' | b'\'' | b'"');
            if matches!(b[i], b'\'' | b'"') {
                i += memchr::memchr(b[i], &b[i + 1..]).map_or(0, |n| n + 1);
            }
            i += 1;
            if blank && b.get(i) == Some(&b'#') && b.get(i + 1) != Some(&b'{') {
                return &line[..i];
            }
        }
    }
    let end = line[at..].find(';').map(|i| i + at).filter(|e| line[e + 1..].trim_start_matches([' ', '\t']).starts_with('#'));
    &line[..end.unwrap_or(line.len())]
}

/// `scan_tls_groups`
pub fn scan_tls_groups(line: &str) -> Vec<Map<String, Value>> {
    if starts_comment(line) {
        return vec![];
    }
    let p = kp();
    let Some((_, end, text)) = group_setting(line) else {
        // group_constant needs one of its four literal prefixes; without them it finds nothing.
        const PREFIXES: [&str; 4] = ["MBEDTLS_SSL_IANA_TLS_GROUP_", "WOLFSSL_ECC_", "SSL_GROUP_", "kx_group::"];
        if !(line.contains('_') || line.contains("::"))
            || !PREFIXES.iter().any(|x| line.contains(x))
            || at_start(&p.constant_definition, line)
        {
            return vec![];
        }
        let mut out: Vec<Map<String, Value>> = vec![];
        for m in p.group_constant.captures_iter(line).filter_map(Result::ok) {
            let whole = m.get(0).unwrap().as_str();
            let Some(family) = classical_group(&m.get(1).unwrap().as_str().to_lowercase().replace('_', "")) else { continue };
            if out.iter().any(|g| g["group"] == whole) {
                continue;
            }
            out.push(group_row(
                whole,
                &family,
                "group constant",
                format!("{whole} is named here as a TLS group of its own, without a post-quantum half. What a connection negotiates is not stated by this line."),
            ));
        }
        return out;
    };
    let name = text.replace('=', " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: Vec<Map<String, Value>> = vec![];
    let mut seen: Vec<String> = vec![];
    let norm = |s: &str| s.to_lowercase().replace(['-', '_'], "");
    let line = before_its_comment(line, end, &text);
    let mut at = end;
    while let Ok(Some(tok)) = p.group_token.find_from_pos(line, at) {
        at = tok.end().max(at + 1);
        let (s, group) = (tok.start(), tok.as_str());
        if s > 0 && matches!(line.as_bytes()[s - 1], b'-' | b'!') {
            if line.as_bytes()[s - 1] == b'-' {
                let gone = norm(group);
                out.retain(|o| norm(o["group"].as_str().unwrap()) != gone);
                seen.retain(|x| *x != gone);
            }
            continue;
        }
        let key = norm(group);
        // Python's `line[max(0, s - 9):s].endswith(...)`: nine characters, and neither suffix is
        // longer, so the same as the whole line before `s` (a byte window could split a character).
        let before = &line[..s];
        if before.ends_with("ecdh.") || before.ends_with("elliptic.") {
            continue;
        }
        let Some(family) = classical_group(&key) else { continue };
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(group_row(
            group,
            &family,
            &name,
            format!("{group} is offered here as a group of its own, without a post-quantum half. What a connection negotiates is not stated by this line."),
        ));
    }
    out
}

/// `scan_ssh_kex`
pub fn scan_ssh_kex(line: &str) -> Vec<Map<String, Value>> {
    if starts_comment(line) || names_none_of(line, &["kexalgorithms"]) {
        return vec![];
    }
    let Ok(Some(c)) = kp().ssh_kex_setting.captures(line) else { return vec![] };
    let value = c.get(1).unwrap().as_str();
    if value.starts_with('-') {
        return vec![];
    }
    let relative = value.starts_with(['+', '^']);
    let mut out = vec![];
    let mut seen: Vec<String> = vec![];
    for name in value.trim_start_matches(['+', '^']).split(',') {
        let key = py_strip(name).to_lowercase();
        let Some(family) = k()["classical_ssh_kex"].get(&key).and_then(Value::as_str) else { continue };
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let n = py_strip(name);
        let mut m = Map::new();
        m.insert("group".into(), json!(n));
        m.insert("family".into(), json!(family));
        m.insert("setting".into(), json!("KexAlgorithms"));
        m.insert("offered".into(), json!("alone"));
        m.insert("basis".into(), json!("configured_kex"));
        m.insert(
            "description".into(),
            json!(format!(
                "{n} is offered here as a key exchange of its own, without a post-quantum half{}. Which one a connection uses is chosen with the client and is not stated by this line.",
                if relative { ", added to the default set this line does not name" } else { "" }
            )),
        );
        out.push(m);
    }
    out
}

/// The other readers of the per-line loop: (static_rsa_kex, tls_groups, ssh_kex, ike_proposals) rows.
pub fn line_kex(rel_path: &str, lines: &[String], in_test: bool, prose: &std::collections::HashSet<usize>) -> [Vec<Map<String, Value>>; 4] {
    let mut out: [Vec<Map<String, Value>>; 4] = [vec![], vec![], vec![], vec![]];
    for (i, line) in lines.iter().enumerate() {
        if prose.contains(&(i + 1)) {
            continue; // qrp-mcp 0.61.0: a docstring or block-comment line sets nothing
        }
        let hop = crate::listeners::upstream_hop(line); // row 159: on the static-RSA rows
        for (slot, rows) in [scan_static_rsa_kex(line), scan_tls_groups(line), scan_ssh_kex(line), crate::passes060::scan_ike_proposals(line)].into_iter().enumerate() {
            for mut r in rows {
                r.insert("path".into(), json!(rel_path));
                r.insert("line".into(), json!(i + 1));
                r.insert("in_test_code".into(), json!(in_test));
                if slot == 0 {
                    for (k, v) in hop.iter().flatten() {
                        r.insert(k.clone(), v.clone());
                    }
                }
                out[slot].push(r);
            }
        }
        // switches.scan's static-RSA rows (FortiOS ssl-static-key-ciphers enable).
        for mut r in crate::cfgreaders::switches_scan(line).1 {
            r.insert("path".into(), json!(rel_path));
            r.insert("line".into(), json!(i + 1));
            r.insert("in_test_code".into(), json!(in_test));
            out[0].push(r);
        }
    }
    out
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = p();
    let _ = kp();
}

/// `detectors._java_security_bans` (row 222): in a java.security file, every name on a
/// `jdk.tls.disabledAlgorithms` / `jdk.certpath.disabledAlgorithms` line (and its `\`
/// continuation lines) is a ban, and the TLS list's versions are rows with `banned: true`.
pub fn java_security_bans(found: &mut [crate::detect::Finding], lines: &[String]) -> Vec<Map<String, Value>> {
    static HEAD: OnceLock<Regex> = OnceLock::new();
    let head = HEAD.get_or_init(|| Regex::new(r"^\s*jdk\.(tls|certpath)\.disabledAlgorithms\s*[=:]").unwrap());
    let mut banned: Vec<(usize, String)> = vec![];
    let mut current: Option<String> = None;
    for (i, line) in lines.iter().enumerate() {
        if current.is_none() {
            current = head.captures(line).ok().flatten().map(|c| c.get(1).unwrap().as_str().to_string());
        }
        if let Some(kind) = &current {
            banned.push((i + 1, kind.clone()));
            if !line.trim_end().ends_with('\\') {
                current = None;
            }
        }
    }
    if banned.is_empty() {
        return vec![];
    }
    for f in found.iter_mut() {
        if banned.iter().any(|(n, _)| *n == f.line) && f.evidence_kind != "comment" {
            f.evidence_kind = "ban".into();
            f.extra.insert("not_a_use_rule".into(), json!("ban list"));
        }
    }
    let mut out = vec![];
    for (number, kind) in &banned {
        if kind != "tls" {
            continue;
        }
        let line = &lines[number - 1];
        for c in p().tls_version.captures_iter(line).filter_map(Result::ok) {
            let groups: Vec<Option<String>> = (0..c.len()).map(|i| c.get(i).map(|g| g.as_str().to_string())).collect();
            let name = tls_version_name(&groups, c.get(0).unwrap().as_str());
            let mut m = Map::new();
            m.insert("protocol".into(), json!("tls"));
            m.insert("version".into(), json!(name));
            m.insert("banned".into(), json!(true));
            m.insert("line".into(), json!(number));
            m.insert("basis".into(), json!("configured_protocol"));
            m.insert("deprecated".into(), json!(deprecated(&name)));
            m.insert("description".into(), json!(format!("{name} is disabled here (jdk.tls.disabledAlgorithms).")));
            out.push(m);
        }
    }
    out
}

/// `scan_hybrid_groups`: hybrid groups named in this line's TLS group setting.
pub fn scan_hybrid_groups(line: &str) -> Vec<String> {
    if starts_comment(line) {
        return vec![];
    }
    let Some((_, end, text)) = group_setting(line) else { return vec![] };
    const HYBRIDS: [&str; 9] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM512", "MLKEM512X25519", "curveSM2MLKEM768", "MLKEM1024X448", "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00"];
    let token = &kp().group_token;
    let line = before_its_comment(line, end, &text);
    let mut out: Vec<String> = vec![];
    let mut pos = end;
    while pos <= line.len() {
        let Ok(Some(m)) = token.find_from_pos(line, pos) else { break };
        pos = if m.end() > m.start() { m.end() } else { m.end() + line[m.end()..].chars().next().map_or(1, char::len_utf8) };
        if m.start() > 0 && matches!(line.as_bytes()[m.start() - 1], b'-' | b'!') {
            continue;
        }
        let low = m.as_str().to_lowercase();
        if let Some(name) = HYBRIDS.iter().find(|h| h.to_lowercase() == low) {
            if !out.iter().any(|o| o == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// `yaml_list_settings` (rows 339, 343): (line, `key: item`) for each item of a YAML block list
/// under a key that has no value of its own, so that the setting rules see the key beside it.
pub fn yaml_list_settings(lines: &[String]) -> Vec<(usize, String)> {
    static KEY: OnceLock<regex::Regex> = OnceLock::new();
    static ITEM: OnceLock<regex::Regex> = OnceLock::new();
    let key_re = KEY.get_or_init(|| regex::Regex::new(r"^(\s*)([A-Za-z_][\w.-]*)\s*:\s*(?:#.*)?$").unwrap());
    let item_re = ITEM.get_or_init(|| regex::Regex::new(r#"^(\s*)-\s+["']?([A-Za-z0-9_+.-]+)["']?\s*(?:#.*)?$"#).unwrap());
    let mut out = vec![];
    let mut key: Option<String> = None;
    let mut indent = 0;
    for (i, text) in lines.iter().enumerate() {
        if let Some(k) = &key {
            if let Some(item) = item_re.captures(text) {
                if item[1].chars().count() >= indent {
                    out.push((i + 1, format!("{k}: {}", &item[2])));
                    continue;
                }
            }
        }
        if let Some(head) = key_re.captures(text) {
            key = Some(head[2].to_string());
            indent = head[1].chars().count();
        } else if !py_strip(text).is_empty() && !py_lstrip(text).starts_with('#') {
            key = None;
        }
    }
    out
}
