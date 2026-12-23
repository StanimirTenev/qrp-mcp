//! qrp-mcp 0.60.0 `assets.scan_tls_listeners` and `nginx_statements`: HAProxy listeners that
//! terminate TLS with settings left to the defaults, backend connections whose certificate is
//! not verified (HAProxy, nginx, Caddy), and nginx's `ssl_verify_client`.

use crate::pyre;
use crate::text::{py_strip, take_chars};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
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

/// `line.split("#", 1)[0].split()`.
fn tokens(line: &str) -> Vec<&str> {
    line.split('#').next().unwrap().split_whitespace().collect()
}

/// `nginx_statements`: the statements one line of an nginx configuration holds.
pub fn nginx_statements(line: &str) -> Vec<String> {
    let text = line.split('#').next().unwrap();
    if text.matches(';').count() + text.matches('{').count() + text.matches('}').count() <= 1 {
        return vec![text.to_string()];
    }
    let mut out: Vec<String> = vec![];
    let mut start = 0;
    for (i, ch) in text.char_indices() {
        if !matches!(ch, ';' | '{' | '}') {
            continue;
        }
        if ch == '}' {
            out.push(text[start..i].to_string());
            out.push("}".into());
        } else {
            out.push(text[start..i + 1].to_string());
        }
        start = i + 1;
    }
    out.push(text[start..].to_string());
    out.into_iter().filter(|s| !s.trim().is_empty()).collect()
}

fn asset(rel_path: &str, n: usize, pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("path".into(), json!(rel_path));
    m.insert("line".into(), json!(n));
    for (k, v) in pairs {
        m.insert(k.into(), v);
    }
    m
}

pub fn scan_tls_listeners(rel_path: &str, lines: &[String]) -> Vec<Map<String, Value>> {
    let version_option = re!(r"(?<!\S)(?:ssl-min-ver|ssl-max-ver|force-(?:sslv3|tlsv1\d?)|no-(?:sslv3|tlsv1\d?))(?!\S)", "i");
    let bind = re!(r"^\s*bind\s+(?!ssl\s)");
    let server = re!(r"^\s*(?:server|default-server)\s");
    let verify_off = re!(r"^\s*((?:proxy|grpc|uwsgi)_ssl_verify)\s+off\s*;");
    let verify_set = re!(r"^\s*(proxy|grpc|uwsgi)_ssl_verify\s", "m");
    let upstream = re!(r"^\s*(?:(proxy)_pass\s+https://|(grpc)_pass\s+grpcs://|(uwsgi)_pass\s+suwsgi://|(proxy)_ssl\s+on\s*;)");
    let caddy = re!(r"^\s*tls_insecure_skip_verify\s*$");
    let verify_client = re!(r"^\s*ssl_verify_client\s+(on|off|optional|optional_no_ca)\s*;");
    let global_none = re!(r"^\s*ssl-server-verify\s+none(?:\s|$)");
    const KEYS: [&str; 4] = ["versions", "ciphers", "ciphersuites", "curves"];
    let said = |k: &str| match k {
        "versions" => "protocol versions",
        "ciphers" => "TLS 1.2 cipher list",
        "ciphersuites" => "TLS 1.3 cipher suites",
        _ => "groups",
    };
    let mut defaults = [false; 4];
    for text in lines {
        let words = tokens(text);
        if words.is_empty() {
            continue;
        }
        if words[0] == "ssl-default-bind-options" && hit(version_option, text) {
            defaults[0] = true;
        }
        for (i, key) in KEYS.iter().enumerate().skip(1) {
            if words[0] == format!("ssl-default-bind-{key}") {
                defaults[i] = true;
            }
        }
    }
    let statements: Vec<Vec<String>> = lines.iter().map(|t| if t.contains("ssl") || t.contains("_pass") { nginx_statements(t) } else { vec![t.clone()] }).collect();
    let joined: Vec<&str> = statements.iter().flatten().map(String::as_str).collect();
    let all = joined.join("\n");
    let set: HashSet<String> = verify_set.captures_iter(all.as_str()).filter_map(Result::ok).map(|c| c[1].to_string()).collect();
    let mut out = vec![];
    for (i, text) in lines.iter().enumerate() {
        let n = i + 1;
        let words = tokens(text);
        let excerpt = take_chars(py_strip(text), 200);
        if hit(bind, text) && words.contains(&"ssl") {
            let here = [hit(version_option, &words.join(" ")), words.contains(&"ciphers"), words.contains(&"ciphersuites"), words.contains(&"curves")];
            let absent: Vec<&str> = (0..4).filter(|&k| !(here[k] || defaults[k])).map(|k| said(KEYS[k])).collect();
            let mut description = "TLS is terminated here (HAProxy `bind ... ssl`).".to_string();
            if !absent.is_empty() {
                description += &format!(" Not set for this listener, on its line or in this file's ssl-default-bind-*: {}. There HAProxy's and the TLS library's defaults apply, and which they are depends on the versions that run, which the file does not say.", absent.join(", "));
                if absent.contains(&"protocol versions") {
                    description += " HAProxy 3.2's manual gives TLSv1.2 as the ssl-min-ver default.";
                }
            }
            out.push(asset(rel_path, n, vec![
                ("protocol", json!("tls")), ("version", Value::Null), ("basis", json!("configured_listener")), ("listener", json!("HAProxy bind")),
                ("library_defaults", json!(absent)), ("deprecated", json!(false)), ("excerpt", json!(excerpt)), ("description", json!(description)),
            ]));
        }
        let mut offs: Vec<(String, String)> = vec![];
        if hit(server, text) && words.contains(&"ssl") && !text.contains('{') {
            let at: Vec<usize> = words.iter().enumerate().filter(|(_, w)| **w == "verify").map(|(j, _)| j).collect();
            if let Some(&last) = at.last() {
                if last + 1 < words.len() && words[last + 1] == "none" {
                    offs.push(("verify none".into(), format!("HAProxy, on a {} line", words[0])));
                }
            }
        } else if hit(global_none, text) {
            offs.push(("ssl-server-verify none".into(), "HAProxy, for every server line that does not say verify required".into()));
        } else if hit(caddy, text) {
            offs.push(("tls_insecure_skip_verify".into(), "Caddy, a reverse_proxy transport".into()));
        } else {
            for st in &statements[i] {
                if let Ok(Some(m)) = verify_off.captures(st.as_str()) {
                    offs.push((format!("{} off", &m[1]), "nginx; off is also nginx's default".into()));
                } else if let Ok(Some(m)) = upstream.captures(st.as_str()) {
                    let module = (1..m.len()).find_map(|g| m.get(g)).unwrap().as_str().to_string();
                    if !set.contains(&module) {
                        offs.push((format!("{module}_ssl_verify not set"), format!("nginx's default is off, and the file does not set {module}_ssl_verify")));
                    }
                }
            }
        }
        for st in &statements[i] {
            let Ok(Some(c)) = verify_client.captures(st.as_str()) else { continue };
            let v = c[1].to_string();
            let (verified, what) = match v.as_str() {
                "on" => ("on", "nginx verifies the client's certificate (\"Enables verification of client certificates\") against ssl_client_certificate: the client authenticates with a certificate, by that certificate's signature algorithm."),
                "optional" => ("optional", "nginx requests the client's certificate and verifies it if the client presents one (\"verifies it if the certificate is present\"); a client without one is let through unauthenticated."),
                "optional_no_ca" => ("off", "nginx requests the client's certificate but does not verify it against a trusted CA (\"does not require it to be signed by a trusted CA certificate\"): any check happens outside nginx, which this file does not show."),
                _ => ("off", "nginx does not ask the client for a certificate (also nginx's default): clients are not authenticated by TLS here."),
            };
            out.push(asset(rel_path, n, vec![
                ("protocol", json!("tls")), ("version", Value::Null), ("basis", json!("configured_verification")), ("peer_verification", json!(verified)),
                ("verification_setting", json!(format!("ssl_verify_client {v}"))), ("deprecated", json!(false)), ("excerpt", json!(excerpt)),
                ("description", json!(format!("The client's certificate (ssl_verify_client {v}): {what}"))),
            ]));
        }
        // `dict(offs)`: one per setting, the last `where`, in first-seen order.
        let mut once: Vec<(String, String)> = vec![];
        for (s, w) in offs {
            match once.iter_mut().find(|(k, _)| *k == s) {
                Some(e) => e.1 = w,
                None => once.push((s, w)),
            }
        }
        for (setting, where_) in once {
            out.push(asset(rel_path, n, vec![
                ("protocol", json!("tls")), ("version", Value::Null), ("basis", json!("configured_verification")), ("peer_verification", json!("off")),
                ("verification_setting", json!(setting)), ("deprecated", json!(false)), ("excerpt", json!(excerpt)),
                ("description", json!(format!("The backend's certificate is not verified ({setting}; {where_}): this TLS hop is encrypted but not authenticated, so whoever sits on the path can stand in for the server. It is not visible from outside."))),
            ]));
        }
    }
    out
}

/// scan.py `_upstream_verification_across_includes`: a "<module>_ssl_verify not set" row in a
/// file that a file read includes (directly or through another include) is dropped when one of
/// those files sets the module's `*_ssl_verify`.
pub fn upstream_verification_across_includes(r: &mut crate::scan::ScanResult, root: &std::path::Path) {
    let claim = |a: &Map<String, Value>| a.get("basis").and_then(Value::as_str) == Some("configured_verification")
        && a.get("verification_setting").and_then(Value::as_str).is_some_and(|s| s.ends_with("_ssl_verify not set"));
    if !r.protocols.iter().any(claim) {
        return;
    }
    let read: std::collections::BTreeSet<String> = r.files_read.iter().cloned().collect();
    let include = re!(r"^\s*(include|Include|IncludeOptional|\.include|import)\b\s*=?\s*(.+?)\s*;?\s*$");
    let verify_set = re!(r"^\s*(proxy|grpc|uwsgi)_ssl_verify\s", "m");
    let mut sets: Vec<(String, HashSet<String>)> = vec![];
    let mut children: std::collections::HashMap<String, Vec<Vec<String>>> = std::collections::HashMap::new();
    let mut resolved: std::collections::HashMap<(String, String), Vec<String>> = std::collections::HashMap::new();
    for rel in &read {
        let name = rel.rsplit('/').next().unwrap();
        let sfx = match name.rfind('.') {
            Some(i) if i > 0 && i + 1 < name.len() => name[i..].to_lowercase(),
            _ => String::new(),
        };
        if ![".conf", ".cnf", ".cfg", ""].contains(&sfx.as_str()) {
            continue;
        }
        let Ok(raw) = std::fs::read(root.join(rel)) else { continue };
        let text = crate::text::decode_text_replace(&raw);
        if !text.contains("include") {
            continue;
        }
        let lines = crate::text::splitlines(&text);
        let all: Vec<String> = lines.iter().flat_map(|l| nginx_statements(l)).collect();
        let joined = all.join("\n");
        sets.push((rel.clone(), verify_set.captures_iter(joined.as_str()).filter_map(Result::ok).map(|c| c[1].to_string()).collect()));
        for line in &lines {
            let Ok(Some(m)) = include.captures(line.as_str()) else { continue };
            if &m[1] != "include" {
                continue;
            }
            let target = m[2].split('#').next().unwrap().trim().trim_end_matches(';').trim().trim_matches(|c| c == '"' || c == '\'').to_string();
            if target.is_empty() {
                continue;
            }
            let key = (target.clone(), rel.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default());
            let files = resolved.entry(key).or_insert_with(|| {
                crate::adaptive::resolve(&target, rel, &read, root, None).get("files").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default()
            });
            children.entry(rel.clone()).or_default().push(files.clone());
        }
    }
    let mut covered: std::collections::HashMap<String, HashSet<String>> = std::collections::HashMap::new();
    let mut drop: Vec<bool> = vec![false; r.protocols.len()];
    for (i, a) in r.protocols.iter().enumerate() {
        if !claim(a) {
            continue;
        }
        let module = a["verification_setting"].as_str().unwrap().split("_ssl_verify").next().unwrap().to_string();
        let below = covered.entry(module.clone()).or_insert_with(|| {
            let setters: Vec<String> = sets.iter().filter(|(_, s)| s.contains(&module)).map(|(f, _)| f.clone()).collect();
            covered_below(&children, &setters)
        });
        if a.get("path").and_then(Value::as_str).is_some_and(|p| below.contains(p)) {
            drop[i] = true;
        }
    }
    let mut i = 0;
    r.protocols.retain(|_| {
        i += 1;
        !drop[i - 1]
    });
}

fn covered_below(children: &std::collections::HashMap<String, Vec<Vec<String>>>, setters: &[String]) -> HashSet<String> {
    let mut reached: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let mut todo: Vec<(String, String)> = setters.iter().map(|s| (s.clone(), s.clone())).collect();
    while let Some((node, source)) = todo.pop() {
        for group in children.get(&node).map(Vec::as_slice).unwrap_or(&[]) {
            for child in group {
                let have = reached.entry(child.clone()).or_default();
                if have.len() < 2 && !have.contains(&source) {
                    have.push(source.clone());
                    todo.push((child.clone(), source.clone()));
                }
            }
        }
    }
    reached.into_iter().filter(|(f, have)| have.iter().any(|s| s != f)).map(|(f, _)| f).collect()
}

/// `assets.upstream_hop` (row 159): this line's TLS settings are those of the onward connection
/// to a proxied server: ("hop", "hop_basis").
pub fn upstream_hop(line: &str) -> Option<[(String, Value); 2]> {
    if !line.to_lowercase().contains("ssl") && !line.contains("SSLProxy") {
        return None;
    }
    let up_line = re!(r"^\s*(?:SSLProxy\w+\s|ssl-default-server-\w+\s|server\s+[^\s={;]+\s+[^\s={;]+\s[^{=]*$|default-server\s[^{=]*$)");
    let hop = |basis: String| [("hop".to_string(), json!("to_proxied_server")), ("hop_basis".to_string(), json!(basis))];
    if hit(up_line, line) {
        let word = line.split_whitespace().next().unwrap_or("");
        if word.starts_with("SSLProxy") {
            return Some(hop(format!("Apache {word}: set for the connection mod_ssl makes to the backend when it proxies, not for the clients that connect to it")));
        }
        let d = if word.starts_with("ssl-default") { word.to_string() } else { format!("`{word}` line options") };
        return Some(hop(format!("HAProxy {d}: set for the connection HAProxy makes to the server, not for the clients that connect to it")));
    }
    let tls = re!(r"tls|ssl|cipher", "i");
    let nginx = re!(r"^\s*(?:proxy|grpc|uwsgi)_ssl_\w+");
    let statements: Vec<String> = nginx_statements(line).into_iter().filter(|s| hit(tls, s)).collect();
    let upstream: Vec<&String> = statements.iter().filter(|s| hit(nginx, s)).collect();
    if !upstream.is_empty() && upstream.len() == statements.len() {
        let d = upstream[0].split_whitespace().next().unwrap_or("");
        return Some(hop(format!("nginx {d}: set for the connection nginx makes to the proxied server (proxy_pass, grpc_pass, uwsgi_pass), not for the clients that connect to it")));
    }
    None
}
