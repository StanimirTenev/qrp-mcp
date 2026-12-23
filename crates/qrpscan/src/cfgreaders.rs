//! qrp-mcp 0.60.0 configuration readers the port did not carry: `switches.py` (settings that
//! switch protection off), `wireguard.py`, `crypto_policy_name` (row 634) and `fortios.py`
//! (firmware defaults a backup leaves out).

use crate::pyre;
use crate::text::{py_strip, take_chars};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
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

fn map(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.into(), v);
    }
    m
}

fn excerpt(line: &str) -> String {
    take_chars(py_strip(line), 200)
}

// -- switches.py --------------------------------------------------------------------------------

fn place(setting: &str, said: &str, flag: (&str, Value)) -> Map<String, Value> {
    map(vec![("protocol", json!("tls")), ("version", Value::Null), ("basis", json!("configured_switch")), ("setting", json!(setting)),
        ("deprecated", json!(false)), ("description", json!(said)), (flag.0, flag.1)])
}

/// `switches.scan`: (TLS places, static-RSA findings) a switch on this line sets.
pub fn switches_scan(line: &str) -> (Vec<Map<String, Value>>, Vec<Map<String, Value>>) {
    let low = line.to_lowercase();
    let s = line.trim_start();
    if !["tls_disable", "dontenableschusestrongcrypto", "strong-crypto", "ssl-static-key-ciphers", "ssl.endpoint.identification.algorithm", "hostnameverification"].iter().any(|w| low.contains(w))
        || s.starts_with('#') || s.starts_with("//") || s.starts_with("<!--")
    {
        return (vec![], vec![]);
    }
    if hit(re!(r#"^\s*tls_disable\s*=\s*(?:["']?(?:1|true|yes)["']?)\s*(?:#.*)?$"#, "i"), line) {
        return (vec![place("tls_disable", "TLS is disabled for this Vault listener (tls_disable): its traffic is not encrypted. Vault's documentation: \"Vault assumes TLS by default, so you must explicitly disable TLS to opt-in to insecure communication.\"", ("tls_disabled", json!(true)))], vec![]);
    }
    if hit(re!(r"Switch\.System\.Net\.DontEnableSchUseStrongCrypto\s*=\s*true\b", "i"), line) {
        return (vec![place("Switch.System.Net.DontEnableSchUseStrongCrypto", "Strong cryptography is turned off for this .NET application (DontEnableSchUseStrongCrypto=true): \"A value of true disables strong cryptography for your app.\" Older protocols and weaker suites may then be negotiated; which ones depends on the Windows version, not on this file.", ("weak_crypto_allowed", json!(true)))], vec![]);
    }
    if hit(re!(r"^\s*set\s+strong-crypto\s+disable\s*$", "i"), line) {
        return (vec![place("strong-crypto", "FortiOS strong-crypto is disabled: the setting that would \"only allow strong ciphers and digest for HTTPS/SSH/TLS/SSL functions\" is off, so weaker ciphers and digests stay allowed on the device's own services.", ("weak_crypto_allowed", json!(true)))], vec![]);
    }
    if hit(re!(r"^\s*set\s+ssl-static-key-ciphers\s+enable\s*$", "i"), line) {
        return (vec![], vec![map(vec![
            ("family", json!("RSA")), ("key_exchange", json!("RSA")), ("suites", json!([])), ("setting", json!("ssl-static-key-ciphers")), ("basis", json!("configured_switch")),
            ("description", json!("FortiOS ssl-static-key-ciphers is enabled: \"static key ciphers in SSL/TLS connections (e.g. AES128-SHA, AES256-SHA, AES128-SHA256, AES256-SHA256)\" are allowed. Those suites carry the session key under the server's RSA key, so there is no forward secrecy and a recorded session opens to whoever later recovers that key, by a quantum computer included.")),
        ])]);
    }
    let kafka = re!(r#"^\s*(?:[\w.]+\.)?ssl\.endpoint\.identification\.algorithm\s*[=:]\s*["']?["']?\s*$"#);
    let zk = re!(r#"^\s*ssl\.(?:quorum\.)?hostnameVerification\s*[=:]\s*["']?false["']?\s*$"#, "i");
    for (pattern, setting) in [(kafka, "ssl.endpoint.identification.algorithm="), (zk, "ssl.hostnameVerification=false")] {
        if hit(pattern, line) {
            return (vec![map(vec![
                ("protocol", json!("tls")), ("version", Value::Null), ("basis", json!("configured_verification")), ("peer_verification", json!("off")),
                ("verification_setting", json!(setting)), ("deprecated", json!(false)),
                ("description", json!(format!("The server's host name is not verified ({setting}): this TLS hop is encrypted, but whoever sits on the path can stand in for the server with any certificate the trust store accepts."))),
            ])], vec![]);
        }
    }
    (vec![], vec![])
}

/// `switches.helm_tls_disable`: `tlsDisable: true` directly under the top-level `global:`.
pub fn helm_tls_disable(lines: &[String]) -> Vec<Map<String, Value>> {
    let top_key = re!(r"^([A-Za-z_][\w-]*)\s*:");
    let helm = re!(r#"^(\s+)tlsDisable\s*:\s*(?:["']?(?:1|true|yes)["']?)\s*(?:#.*)?$"#);
    let mut out = vec![];
    let (mut top, mut child_indent): (Option<String>, Option<usize>) = (None, None);
    for (i, line) in lines.iter().enumerate() {
        if let Ok(Some(k)) = top_key.captures(line.as_str()) {
            top = Some(k[1].to_string());
            child_indent = None;
            continue;
        }
        if top.as_deref() != Some("global") || line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.chars().count() - line.trim_start().chars().count();
        let ci = *child_indent.get_or_insert(indent);
        if hit(helm, line) && indent == ci {
            let mut p = place("global.tlsDisable", "TLS is disabled by global.tlsDisable, the Vault Helm chart's setting (\"When set to true, changes URLs from https to http\"). Which listener the rendered configuration carries is not stated by this line.", ("tls_disabled", json!(true)));
            p.insert("line".into(), json!(i + 1));
            p.insert("excerpt".into(), json!(excerpt(line)));
            out.push(p);
        }
    }
    out
}

// -- wireguard.py -------------------------------------------------------------------------------

/// `wireguard.scan`: (X25519 rows, private key rows) of a WireGuard configuration.
pub fn wireguard_scan(lines: &[String]) -> (Vec<Map<String, Value>>, Vec<Map<String, Value>>) {
    let section_re = re!(r"^\s*\[(Interface|Peer)\]\s*$");
    let key_re = re!(r"^\s*(PrivateKey|PublicKey|PresharedKey)\s*=\s*([A-Za-z0-9+/]{43}=)\s*$");
    let mut sections: Vec<(String, usize, BTreeSet<String>)> = vec![];
    let mut keys = vec![];
    for (i, line) in lines.iter().enumerate() {
        if let Ok(Some(s)) = section_re.captures(line.as_str()) {
            sections.push((s[1].to_string(), i + 1, BTreeSet::new()));
            continue;
        }
        if let Ok(Some(k)) = key_re.captures(line.as_str()) {
            if let Some(last) = sections.last_mut() {
                last.2.insert(k[1].to_string());
                if &k[1] == "PrivateKey" {
                    keys.push(map(vec![("line", json!(i + 1)), ("type", json!("WireGuard PrivateKey")),
                        ("description", json!("private key material: a WireGuard X25519 private key (wg genkey)")), ("key_algorithm", json!("X25519"))]));
                }
            }
        }
    }
    let keyed = |s: &BTreeSet<String>| s.contains("PrivateKey") || s.contains("PublicKey");
    if !sections.iter().any(|s| keyed(&s.2)) {
        return (vec![], vec![]);
    }
    let mut rows = vec![];
    for (kind, n, names) in &sections {
        if !keyed(names) {
            continue;
        }
        let psk = if names.contains("PresharedKey") {
            "; this peer sets a PresharedKey, the symmetric layer WireGuard documents for post-quantum resistance"
        } else if kind == "Peer" {
            "; no PresharedKey is set"
        } else {
            ""
        };
        rows.push(map(vec![("line", json!(n)), ("algorithm", json!("X25519")), ("evidence_kind", json!("declaration")), ("excerpt", json!(excerpt(&lines[n - 1]))),
            ("description", json!(format!("WireGuard [{kind}]: key exchange by Curve25519 ECDH, fixed by the protocol{psk}")))]));
    }
    (rows, keys)
}

// -- row 634: crypto_policy_name ----------------------------------------------------------------

/// `is_crypto_policies_file`'s `config` case: `crypto-policies/config`.
pub fn is_crypto_policy_config(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    parts.len() >= 2 && parts[parts.len() - 1] == "config" && parts[parts.len() - 2] == "crypto-policies"
}

pub fn crypto_policy_name(lines: &[String]) -> Vec<Map<String, Value>> {
    for (i, line) in lines.iter().enumerate() {
        let text = py_strip(line.split('#').next().unwrap());
        if text.is_empty() {
            continue;
        }
        let mut parts = text.split(':');
        let policy = parts.next().unwrap();
        let subs: Vec<&str> = parts.collect();
        return vec![map(vec![
            ("line", json!(i + 1)), ("protocol", json!("tls")), ("version", Value::Null), ("basis", json!("system_crypto_policy")), ("policy", json!(policy)),
            ("subpolicies", json!(subs)), ("deprecated", json!(false)), ("excerpt", json!(take_chars(text, 200))),
            ("description", json!("the system-wide crypto policy (crypto-policies(7)), named in `policy` and `subpolicies`: what it allows is in its definition (.pol, .pmod), read where the tree has it; no family is claimed from the name")),
        ])];
    }
    vec![]
}

// -- fortios.py ---------------------------------------------------------------------------------

const DOC_VERSION: &str = "7.6.4";
const GLOBAL: &str = "https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/339914554/config-system-global";
const SSL_VPN: &str = "https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/114404382/config-vpn-ssl-settings";
const PHASE1: &str = "https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/305883427/config-vpn-ipsec-phase1-interface";

const DEFAULTS: &[(&str, bool, &str, &str, &str, &str, bool)] = &[
    ("system global", false, "ssl-static-key-ciphers", "enable", "Enable/disable static key ciphers in SSL/TLS connections (e.g. AES128-SHA, AES256-SHA, AES128-SHA256, AES256-SHA256). Default: enable", GLOBAL, false),
    ("system global", false, "strong-crypto", "enable", "Enable to use strong encryption and only allow strong ciphers and digest for HTTPS/SSH/TLS/SSL functions. Default: enable **", GLOBAL, true),
    ("system global", false, "ssl-min-proto-version", "TLSv1-2", "Minimum supported protocol version for SSL/TLS connections (default = TLSv1.2). Default: TLSv1-2 **", GLOBAL, true),
    ("system global", false, "admin-https-ssl-versions", "tlsv1-2 tlsv1-3", "Allowed TLS versions for web administration. Default: tlsv1-2 tlsv1-3 **", GLOBAL, true),
    ("vpn ssl settings", false, "ssl-min-proto-ver", "tls1-2", "SSL minimum protocol version. Default: tls1-2", SSL_VPN, false),
    ("vpn ssl settings", false, "ssl-max-proto-ver", "tls1-3", "SSL maximum protocol version. Default: tls1-3", SSL_VPN, false),
    ("vpn ipsec phase1-interface", true, "dhgrp", "14", "DH group. Default: 14", PHASE1, false),
];

fn blocks(lines: &[String]) -> Vec<(String, usize, BTreeSet<String>)> {
    let config = re!(r"^\s*config\s+(.+?)\s*$");
    let edit = re!(r"^\s*edit\s+(.+?)\s*$");
    let set = re!(r"^\s*set\s+([\w-]+)\b");
    let mut out = vec![];
    let mut stack: Vec<(String, usize, BTreeSet<String>)> = vec![];
    let depth = |stack: &Vec<(String, usize, BTreeSet<String>)>| stack.iter().filter(|(n, _, _)| !n.starts_with('^')).count();
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        let stripped = py_strip(line);
        if let Ok(Some(c)) = config.captures(line.as_str()) {
            let name = c[1].to_lowercase();
            if depth(&stack) == 0 && (name == "global" || name == "vdom") && stack.is_empty() {
                stack.push((format!("^{name}"), number, BTreeSet::new()));
            } else {
                let n = if depth(&stack) == 0 { name } else { String::new() };
                stack.push((n, number, BTreeSet::new()));
            }
            continue;
        }
        if hit(edit, line) && !stack.is_empty() {
            if stack.last().unwrap().0 == "^vdom" {
                stack.push(("^vdom-edit".into(), number, BTreeSet::new()));
            } else {
                let top: Vec<&String> = stack.iter().filter(|b| !b.0.starts_with('^')).map(|b| &b.0).collect();
                let named = top.len() == 1 && !top[0].is_empty();
                let n = if named { format!("{} edit", top[0]) } else { String::new() };
                stack.push((n, number, BTreeSet::new()));
            }
            continue;
        }
        if (stripped == "next" || stripped == "end") && !stack.is_empty() {
            let block = stack.pop().unwrap();
            let name = block.0.clone();
            if !name.is_empty() && !name.starts_with('^') {
                out.push(block);
            }
            if stripped == "end" && name == "^vdom-edit" && stack.last().is_some_and(|b| b.0 == "^vdom") {
                stack.pop();
            }
            continue;
        }
        if let Ok(Some(s)) = set.captures(line.as_str()) {
            if let Some(last) = stack.last_mut() {
                last.2.insert(s[1].to_lowercase());
            }
        }
    }
    out
}

pub struct FortiDefaults {
    pub source: Vec<Map<String, Value>>,
    pub protocols: Vec<Map<String, Value>>,
    pub static_rsa: Vec<Map<String, Value>>,
}

/// `fortios.defaults`: None for a file that is not a FortiOS backup.
pub fn fortios_defaults(lines: &[String]) -> Option<FortiDefaults> {
    let first = lines.first()?;
    let m = re!(r"^#config-version=([\w-]+?)-(\d+\.\d+\.\d+)-FW").captures(first.as_str()).ok().flatten()?;
    let (model, version) = (m[1].to_string(), m[2].to_string());
    let mut out = FortiDefaults { source: vec![], protocols: vec![], static_rsa: vec![] };
    let (mut applied, mut not_evaluated): (Vec<String>, Vec<String>) = (vec![], vec![]);
    for (section, number, settings) in blocks(lines) {
        let per_entry = section.ends_with(" edit");
        let base = if per_entry { &section[..section.len() - 5] } else { section.as_str() };
        for (where_, entry, setting, default, quote, url, by_model) in DEFAULTS {
            if *where_ != base || *entry != per_entry || settings.contains(*setting) {
                continue;
            }
            if *by_model {
                not_evaluated.push(format!("{setting} (config {base}: the CLI reference says its default values may differ between models)"));
                continue;
            }
            let said = format!("`{setting}` is not in this backup, so it takes the firmware default: {default}, as the FortiOS {DOC_VERSION} CLI reference documents it (\"{quote}\", {url}). The backup is from {model} {version}; whether that firmware has the same default is not established from the file.");
            let common = vec![("line", json!(number)), ("excerpt", json!(excerpt(&lines[number - 1]))), ("basis", json!("firmware_default")), ("default_setting", json!(setting)), ("default_value", json!(default))];
            applied.push(format!("{setting} = {default} (line {number})"));
            let mut row = common;
            if *setting == "dhgrp" {
                row.extend([("algorithm", json!("DH")), ("key_size", json!(2048)), ("ike_group", json!(14)), ("evidence_kind", json!("default")),
                    ("description", json!(format!("IKE key exchange group 14 (2048-bit MODP Group, IANA IKEv2 Transform Type 4) by default. {said}")))]);
                out.source.push(map(row));
            } else if *setting == "ssl-static-key-ciphers" {
                row.extend([("family", json!("RSA")), ("key_exchange", json!("RSA")), ("suites", json!([])), ("setting", json!(setting)),
                    ("description", json!(format!("Static RSA key exchange suites allowed by default. {said}")))]);
                out.static_rsa.push(map(row));
            } else {
                let minor = default.chars().last().unwrap();
                row.extend([("protocol", json!("tls")), ("version", json!(format!("TLSv1.{minor}"))), ("banned", json!(false)), ("deprecated", json!(minor == '0' || minor == '1')), ("description", json!(said))]);
                out.protocols.push(map(row));
            }
        }
    }
    let mut ne = not_evaluated.clone();
    ne.push("every other setting this backup omits".into());
    out.protocols.push(map(vec![
        ("protocol", json!("fortios")), ("version", Value::Null), ("line", json!(1)), ("excerpt", json!(excerpt(first))), ("basis", json!("firmware_defaults")),
        ("firmware", json!(format!("{model} {version}"))), ("defaults_documented_for", json!(format!("FortiOS {DOC_VERSION}"))),
        ("defaults_applied", json!(applied)), ("defaults_not_evaluated", json!(not_evaluated)), ("deprecated", json!(false)),
        ("description", json!(format!("A FortiOS backup ({model} {version}) leaves out every setting at its default. Applied here, from the FortiOS {DOC_VERSION} CLI reference: {}. Defaults not evaluated: {}.", if applied.is_empty() { "none".to_string() } else { applied.join(", ") }, ne.join("; ")))),
    ]));
    Some(out)
}

// -- assets.scan_encrypted_at_rest (row 146) ----------------------------------------------------

const HNDL_NOTE: &str = "encrypted at rest: a copy taken today opens once the recipient's key is broken (harvest now, decrypt later)";

fn at_rest(protocol: &str, path: &str, line: usize, excerpt: &str, family: Option<&str>) -> Map<String, Value> {
    let tail = match family {
        Some(f) => format!("The recipient key is {f}."),
        None if protocol == "openpgp" => "The recipient's key family is not in the tree: an OpenPGP fingerprint does not state it.".into(),
        None => "The armour does not state the recipient's key family.".into(),
    };
    let mut m = map(vec![("protocol", json!(protocol)), ("banned", json!(false)), ("basis", json!("encrypted_at_rest")), ("deprecated", json!(false)), ("hndl", json!(true)),
        ("path", json!(path)), ("line", json!(line)), ("excerpt", json!(excerpt)), ("description", json!(format!("A secret {HNDL_NOTE}. {tail}")))]);
    if let Some(f) = family {
        m.insert("recipient_family".into(), json!(f));
    }
    m
}

/// (X25519 findings for age recipients, protocol assets for what is encrypted at rest).
pub fn scan_encrypted_at_rest(rel_path: &str, lines: &[String]) -> (Vec<Map<String, Value>>, Vec<Map<String, Value>>) {
    let age = re!(r"(?<![A-Za-z0-9])age1[02-9ac-hj-np-z]{58}(?![A-Za-z0-9])");
    let armour_re = re!(r"-----BEGIN (AGE ENCRYPTED FILE|PGP MESSAGE)-----");
    let sops_pgp = re!(r#"^\s*-?\s*(?:fp|pgp)\s*:\s*["']?[0-9A-Fa-f]{40}(?![0-9A-Fa-f])"#);
    let sops_meta = re!(r"^sops:\s*$");
    let sops = rel_path.rsplit('/').next() == Some(".sops.yaml") || lines.iter().any(|t| hit(sops_meta, t));
    let (mut findings, mut assets) = (vec![], vec![]);
    for (i, text) in lines.iter().enumerate() {
        let n = i + 1;
        let ex = excerpt(text);
        if text.contains("age1") && hit(age, text) {
            findings.push(map(vec![("path", json!(rel_path)), ("line", json!(n)), ("algorithm", json!("X25519")), ("description", json!(format!("X25519 named by an age recipient; {HNDL_NOTE}"))),
                ("excerpt", json!(ex)), ("evidence_kind", json!("declaration")), ("hndl", json!(true))]));
            assets.push(at_rest("age", rel_path, n, &ex, Some("X25519")));
        }
        let armour = if text.contains("-----BEGIN") { armour_re.captures(text.as_str()).ok().flatten() } else { None };
        if let Some(a) = armour {
            assets.push(at_rest(if a[1].starts_with("AGE") { "age" } else { "openpgp" }, rel_path, n, &ex, None));
        } else if sops && hit(sops_pgp, text) {
            assets.push(at_rest("openpgp", rel_path, n, &ex, None));
        }
    }
    (findings, assets)
}

// -- row 556: assets.android_pins ---------------------------------------------------------------

/// A protocols row for each <pin-set> of an Android network security configuration.
pub fn android_pins(lines: &[String]) -> Vec<Map<String, Value>> {
    let comment = re!(r"<!--.*?-->", "s");
    let joined = lines.join("\n");
    let text = comment.replace_all(&joined, |c: &fancy_regex::Captures<'_, str>| c[0].chars().map(|ch| if ch == '\n' { '\n' } else { ' ' }).collect::<String>()).to_string();
    let pin_set = re!(r"<pin-set\b([^>]*)>(.*?)</pin-set\s*>", "s");
    let pin = re!(r#"<pin\b[^>]*?\bdigest\s*=\s*["']([^"']+)["']"#);
    let expiration_re = re!(r#"\bexpiration\s*=\s*["']([^"']+)["']"#);
    let mut out = vec![];
    for m in pin_set.captures_iter(text.as_str()).filter_map(Result::ok) {
        let start = m.get(0).unwrap().start();
        let line = text[..start].matches('\n').count() + 1;
        let digests: Vec<String> = pin.captures_iter(&m[2]).filter_map(Result::ok).map(|c| c[1].to_string()).collect();
        let expiration = expiration_re.captures(&m[1]).ok().flatten().map(|c| c[1].to_string());
        let set: BTreeSet<&String> = digests.iter().collect();
        let digest = if set.is_empty() { None } else { Some(set.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")) };
        let mut row = map(vec![("line", json!(line)), ("protocol", json!("tls")), ("version", Value::Null), ("basis", json!("configured_pin")), ("pinning", json!("public key")),
            ("pins", json!(digests.len())), ("pin_digest", json!(digest))]);
        if let Some(e) = &expiration {
            row.insert("pin_expiration".into(), json!(e));
        }
        row.insert("deprecated".into(), json!(false));
        row.insert("excerpt".into(), json!(excerpt(&lines[line - 1])));
        let tail = expiration.as_ref().map(|e| format!(" After {e} the pins are not checked.")).unwrap_or_default();
        row.insert("description".into(), json!(format!("TLS here accepts only a chain that holds one of {} public key(s) pinned by their {} digest (Android network security configuration, <pin-set>). The pinned keys and their algorithm are not in this file; a key replaced, by a post-quantum one too, needs these pins replaced with it.{tail}", digests.len(), digest.as_deref().unwrap_or("unnamed"))));
        out.push(row);
    }
    out
}
