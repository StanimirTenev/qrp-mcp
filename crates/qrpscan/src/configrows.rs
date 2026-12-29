//! Readers of qrp-mcp 0.60.0's configuration branch that the port did not have (step 1 rest):
//! `ike.scan_groups`, `ike.scan_auth`, `ike.scan_libreswan`, `ike.scan` (fragmentation),
//! `config_values.scan` and `grammar.device_grammar` (`_device_grammar`). Each follows its
//! Python function line by line; the row dicts keep Python's key order.

use crate::pyre;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

type Row = Map<String, Value>;

fn rx(cell: &'static OnceLock<Regex>, pattern: &str, flags: &str) -> &'static Regex {
    cell.get_or_init(|| pyre::compile(pattern, flags).unwrap())
}

fn caps<'t>(re: &Regex, text: &'t str) -> Option<fancy_regex::Captures<'t, str>> {
    re.captures(text).ok().flatten()
}

fn excerpt(line: &str) -> String {
    take_chars(py_strip(line), 200)
}

fn starts_unindented(line: &str) -> bool {
    line.chars().next().is_some_and(|c| !c.is_whitespace())
}

fn commented(line: &str, marks: &[char]) -> bool {
    line.trim_start().starts_with(marks)
}

/// `ike.IKE_GROUPS[n]`: (family, name, size, curve), from the exported pki table.
pub fn ike_group(n: u64) -> Option<(String, String, Option<i64>, Option<String>)> {
    let g = crate::certificates::pki_tables()["tags"]["ike_groups"].get(n.to_string())?;
    Some((g[0].as_str()?.to_string(), g[1].as_str()?.to_string(), g[2].as_i64(), g[3].as_str().map(str::to_string)))
}

fn strongswan_group(word: &str) -> Option<u64> {
    crate::certificates::pki_tables()["tags"]["strongswan_groups"].get(word)?.as_u64()
}

fn group_row(number: usize, line: &str, n: u64, said_by: &str, curve_ok: bool) -> Option<Row> {
    let (family, name, size, curve) = ike_group(n)?;
    let mut item = Row::new();
    item.insert("line".into(), json!(number));
    item.insert("algorithm".into(), json!(family));
    item.insert("ike_group".into(), json!(n));
    item.insert("description".into(), json!(format!("IKE key exchange group {n} ({name}, IANA IKEv2 Transform Type 4), named by {said_by}")));
    item.insert("excerpt".into(), json!(excerpt(line)));
    item.insert("evidence_kind".into(), json!("declaration"));
    if let Some(s) = size {
        item.insert("key_size".into(), json!(s));
    }
    if let (Some(c), true) = (curve, curve_ok) {
        item.insert("curve".into(), json!(c));
    }
    Some(item)
}

/// `ike.scan_groups`: IKE groups a FortiOS, Cisco IOS XE or Junos configuration names by number.
pub fn scan_groups(lines: &[String]) -> Vec<Row> {
    static FORTI: OnceLock<Regex> = OnceLock::new();
    static JUNOS: OnceLock<Regex> = OnceLock::new();
    static PROPOSAL: OnceLock<Regex> = OnceLock::new();
    static GROUP: OnceLock<Regex> = OnceLock::new();
    static DIGITS: OnceLock<Regex> = OnceLock::new();
    let forti = rx(&FORTI, r"^\s*set\s+dhgrp\s+(\d+(?:\s+\d+)*)\s*$", "i");
    let junos = rx(&JUNOS, r"(?:\bdh-group\s+|\bperfect-forward-secrecy\s+keys\s+|^\s*keys\s+)group(\d+)\s*;?\s*$", "i");
    let proposal = rx(&PROPOSAL, r"^crypto\s+ikev2\s+proposal\b", "i");
    let cisco = rx(&GROUP, r"^\s+group\s+(\d+(?:\s+\d+)*)\s*$", "i");
    let digits = rx(&DIGITS, r"\d+", "");
    let mut out = vec![];
    let mut in_cisco = false;
    for (i, line) in lines.iter().enumerate() {
        if starts_unindented(line) {
            in_cisco = proposal.is_match(line).unwrap_or(false);
        }
        if commented(line, &['#', '!']) {
            continue;
        }
        let found = if let Some(c) = caps(forti, line) {
            Some(("FortiOS", "set dhgrp", c))
        } else if let Some(c) = caps(junos, line) {
            Some(("Junos", "dh-group", c))
        } else if in_cisco {
            caps(cisco, line).map(|c| ("Cisco IOS XE", "crypto ikev2 proposal ... group", c))
        } else {
            None
        };
        let Some((product, setting, c)) = found else { continue };
        for m in digits.find_iter(c.get(1).unwrap().as_str()).flatten() {
            let w = m.as_str();
            if w.len() >= 10 {
                continue;
            }
            if let Some(row) = group_row(i + 1, line, w.parse().unwrap(), &format!("{product} `{setting}`"), true) {
                out.push(row);
            }
        }
    }
    out
}

/// `ike.scan_libreswan`: Libreswan `ike=`/`esp=` lines that name a group as `dhN`.
pub fn scan_libreswan(lines: &[String]) -> Vec<Row> {
    static ALG: OnceLock<Regex> = OnceLock::new();
    static DH: OnceLock<Regex> = OnceLock::new();
    let alg = rx(&ALG, r"^\s*(?:ike|esp|ah|phase2alg)\s*=\s*(\S+)", "i");
    let dh = rx(&DH, r"(?<![A-Za-z0-9])(?:dh(\d+)|(modp\d+(?:s\d+)?))(?![A-Za-z0-9])", "i");
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        let head = line.split('#').next().unwrap_or("");
        let Some(c) = caps(alg, head) else { continue };
        let mut groups: Vec<(u64, String)> = vec![];
        for m in dh.captures_iter(c.get(1).unwrap().as_str()).flatten() {
            let n = match m.get(1) {
                Some(d) => d.as_str().parse::<u64>().ok(),
                None => strongswan_group(&m[2].to_lowercase()),
            };
            if let Some(n) = n.filter(|n| ike_group(*n).is_some()) {
                groups.push((n, m[0].to_string()));
            }
        }
        if !groups.iter().any(|(_, w)| w.to_lowercase().starts_with("dh")) {
            continue;
        }
        let mut by_family: Vec<(String, Vec<(u64, String)>)> = vec![];
        for (n, w) in groups {
            let fam = ike_group(n).unwrap().0;
            match by_family.iter_mut().find(|(f, _)| *f == fam) {
                Some((_, v)) => v.push((n, w)),
                None => by_family.push((fam, vec![(n, w)])),
            }
        }
        for (_, named) in by_family {
            let mut sized: Vec<(i64, u64, String)> =
                named.iter().filter_map(|(n, w)| ike_group(*n).unwrap().2.map(|s| (s, *n, w.clone()))).collect();
            sized.sort();
            let (n, word) = match sized.first() {
                Some((_, n, w)) => (*n, w.clone()),
                None => named[0].clone(),
            };
            if let Some(row) = group_row(i + 1, line, n, &format!("Libreswan `{word}`"), named.len() == 1) {
                out.push(row);
            }
        }
    }
    out
}

fn auth_row(number: usize, line: &str, family: &str, setting: &str) -> Row {
    let mut item = Row::new();
    item.insert("line".into(), json!(number));
    item.insert("algorithm".into(), json!(family));
    item.insert("excerpt".into(), json!(excerpt(line)));
    item.insert("evidence_kind".into(), json!("declaration"));
    item.insert("description".into(), json!(format!("IKE peer authentication by {family} signature ({setting})")));
    item
}

/// `ike.scan_auth`: IKE peer authentication methods that sign with a named family.
pub fn scan_auth(lines: &[String]) -> Vec<Row> {
    static JUNOS: OnceLock<Regex> = OnceLock::new();
    static PROFILE: OnceLock<Regex> = OnceLock::new();
    static CISCO: OnceLock<Regex> = OnceLock::new();
    static LIBRESWAN: OnceLock<Regex> = OnceLock::new();
    static METHOD: OnceLock<Regex> = OnceLock::new();
    static SWANCTL: OnceLock<Regex> = OnceLock::new();
    static KEY: OnceLock<Regex> = OnceLock::new();
    let junos = rx(&JUNOS, r"\bauthentication-method\s+(rsa|dsa|ecdsa)-signatures(?:-(256|384|521))?\s*;?\s*$", "i");
    let profile = rx(&PROFILE, r"^crypto\s+ikev2\s+profile\b", "i");
    let cisco = rx(&CISCO, r"^\s+authentication\s+(?:remote|local)\s+rsa-sig\s*$", "i");
    let libreswan = rx(&LIBRESWAN, r"^\s*(?:left|right)?auth(?:by)?\s*=\s*([\w,+-]+)\s*$", "i");
    let method = rx(&METHOD, r"^(?:(rsasig|rsa-sha1|rsa-sha2(?:_\d+)?)|(ecdsa(?:-sha2(?:_\d+)?)?))$", "i");
    let swanctl = rx(&SWANCTL, r"^\s*auth\s*=\s*(?:eap-\w+:)?((?:rsa(?:/pss)?|ecdsa|ed25519|ed448|pubkey)(?:-[\w/]+)*)\s*$", "i");
    let key = rx(&KEY, r"(?<![\w/])(rsa(?:/pss)?|ecdsa)(?:-(\d{3,5}))?(?![\w/])", "i");
    let mut out = vec![];
    let mut in_profile = false;
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        if starts_unindented(line) {
            in_profile = profile.is_match(line).unwrap_or(false);
        }
        if commented(line, &['#', '!']) {
            continue;
        }
        if let Some(j) = caps(junos, line) {
            let family = match j[1].to_lowercase().as_str() {
                "rsa" => "RSA",
                "dsa" => "DSA",
                _ => "ECDSA",
            };
            let last = j[0].split_whitespace().last().unwrap_or("").trim_end_matches(';').to_string();
            let mut item = auth_row(number, line, family, &format!("Junos authentication-method {last}"));
            if let Some(size) = j.get(2) {
                item.insert("key_size".into(), json!(size.as_str().parse::<i64>().unwrap()));
                item.insert("curve".into(), json!(format!("P-{}", size.as_str())));
            }
            out.push(item);
        } else if in_profile && cisco.is_match(line).unwrap_or(false) {
            out.push(auth_row(number, line, "RSA", "Cisco IOS XE IKEv2 profile authentication rsa-sig"));
        } else if let Some(l) = caps(libreswan, line) {
            // `_constraint_rows`, Libreswan branch.
            let mut found: Vec<&str> = vec![];
            for m in l[1].split(',') {
                if let Some(mm) = caps(method, py_strip(m)) {
                    let fam = if mm.get(1).is_some() { "RSA" } else { "ECDSA" };
                    if !found.contains(&fam) {
                        found.push(fam);
                    }
                }
            }
            let setting = format!("Libreswan {}", py_strip(py_strip(line).split('=').next().unwrap_or("")));
            out.extend(found.into_iter().map(|fam| auth_row(number, line, fam, &setting)));
        } else if let Some(s) = caps(swanctl, line) {
            // `_constraint_rows`, strongSwan branch: the first size stated for each family.
            let mut found: Vec<(&str, Option<i64>)> = vec![];
            for m in key.captures_iter(s.get(1).unwrap().as_str()).flatten() {
                let fam = if m[1].to_lowercase().starts_with("rsa") { "RSA" } else { "ECDSA" };
                let size = m.get(2).map(|x| x.as_str().parse::<i64>().unwrap());
                match found.iter_mut().find(|(f, _)| *f == fam) {
                    Some((_, held)) if held.is_none() => *held = size,
                    Some(_) => {}
                    None => found.push((fam, size)),
                }
            }
            for (fam, size) in found {
                let mut item = auth_row(number, line, fam, "strongSwan auth");
                if let Some(s) = size.filter(|s| *s != 0) {
                    item.insert("key_size".into(), json!(s));
                }
                out.push(item);
            }
        }
    }
    out
}

/// `config_values.scan`: algorithms a product's own setting names by value (Caddy, PostgreSQL,
/// OpenVPN).
pub fn config_values(file_name: &str, lines: &[String]) -> Vec<Row> {
    static CADDY: OnceLock<Regex> = OnceLock::new();
    static PG: OnceLock<Regex> = OnceLock::new();
    static HBA: OnceLock<Regex> = OnceLock::new();
    static OVPN: OnceLock<Regex> = OnceLock::new();
    static AUTH: OnceLock<Regex> = OnceLock::new();
    static DH: OnceLock<Regex> = OnceLock::new();
    let caddy = rx(&CADDY, r"^\s*key_type\s+(ed25519|p256|p384|rsa2048|rsa4096)\s*(?:#.*)?$", "");
    let pg = rx(&PG, r#"^\s*password_encryption\s*=\s*['"]?md5['"]?\s*(?:#.*)?$"#, "i");
    let hba = rx(&HBA, r"^\s*(?:local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)\s+\S.*\smd5(?:\s+\S.*)?\s*$", "");
    let ovpn = rx(&OVPN, r"^\s*(?:client|tls-client|tls-server|dev\s+tun|dev\s+tap|remote\s+\S+|tls-version-min\b|<ca>)", "m");
    let auth = rx(&AUTH, r"^\s*auth\s+(SHA1|MD5)\s*(?:#.*)?$", "i");
    let dh = rx(&DH, r"^\s*dh\s+(?!none\b)(\S+)\s*(?:#.*)?$", "i");
    let row = |number: usize, line: &str, family: &str, said: String| {
        let mut m = Row::new();
        m.insert("line".into(), json!(number));
        m.insert("algorithm".into(), json!(family));
        m.insert("excerpt".into(), json!(excerpt(line)));
        m.insert("evidence_kind".into(), json!("declaration"));
        m.insert("description".into(), json!(said));
        m
    };
    let lower = file_name.to_lowercase();
    let openvpn = lower.ends_with(".ovpn") || (lower.ends_with(".conf") && ovpn.is_match(&lines.join("\n")).unwrap_or(false));
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        if commented(line, &['#', ';']) {
            continue;
        }
        if file_name == "Caddyfile" || lower.ends_with(".caddyfile") {
            if let Some(c) = caps(caddy, line) {
                let (family, size, curve) = match &c[1] {
                    "ed25519" => ("Ed25519", None, None),
                    "p256" => ("ECDSA", Some(256), Some("P-256")),
                    "p384" => ("ECDSA", Some(384), Some("P-384")),
                    "rsa2048" => ("RSA", Some(2048), None),
                    _ => ("RSA", Some(4096), None),
                };
                let mut m = row(number, line, family, format!("Caddy key_type {}: the certificate's key ({family}, signature)", &c[1]));
                if let Some(s) = size {
                    m.insert("key_size".into(), json!(s));
                }
                if let Some(cv) = curve {
                    m.insert("curve".into(), json!(cv));
                }
                out.push(m);
            }
        }
        if lower.ends_with(".conf") && pg.is_match(line).unwrap_or(false) {
            out.push(row(number, line, "MD5", "PostgreSQL password_encryption = md5: passwords are stored as an MD5 hash (deprecated by PostgreSQL)".into()));
        }
        if lower == "pg_hba.conf" && hba.is_match(line).unwrap_or(false) {
            out.push(row(number, line, "MD5", "PostgreSQL pg_hba.conf md5 method: SCRAM-SHA-256 or MD5 password authentication (MD5 deprecated by PostgreSQL)".into()));
        }
        if openvpn {
            if let Some(a) = caps(auth, line) {
                let family = a[1].to_uppercase();
                out.push(row(number, line, &family, format!("OpenVPN auth {family}: the data channel's HMAC digest")));
            }
            if let Some(d) = caps(dh, line) {
                out.push(row(number, line, "DH", format!("OpenVPN dh {}: finite-field Diffie-Hellman for the TLS control channel; the parameter file's size is not in this configuration", &d[1])));
            }
        }
    }
    out
}

// -- `ike.scan`: IKEv2 fragmentation where an IKE configuration carries a post-quantum family --

const WHY: &str = "draft-ietf-ipsecme-ikev2-pqc-auth-12 makes fragmentation support a MUST for post-quantum signatures, and RFC 9370 carries additional key exchanges in IKE_INTERMEDIATE so that they can be fragmented (RFC 7383 cannot fragment IKE_SA_INIT).";
const CISCO_DEFAULT: &str = "the default is not confirmed: the IOS XE and ASA documentation give opposite defaults (read through an extraction, not checked word for word), and the platform is not established from the file";

struct Product {
    name: &'static str,
    identify: Vec<Regex>,
    setting: Regex,
    default: Option<&'static str>,
}

fn products() -> &'static Vec<Product> {
    static P: OnceLock<Vec<Product>> = OnceLock::new();
    P.get_or_init(|| {
        let c = |p: &str, f: &str| pyre::compile(p, f).unwrap();
        let swan_set = r"^\s*fragmentation\s*=\s*(\w+)";
        vec![
            Product { name: "Cisco", identify: vec![c(r"^\s*crypto\s+ikev2\b", "m")], setting: c(r"^\s*(no\s+)?crypto\s+ikev2\s+fragmentation\b", "mi"), default: None },
            Product {
                name: "FortiOS",
                identify: vec![c(r"^\s*config\s+vpn\s+ipsec\s+phase1-interface\b", "m")],
                setting: c(r"^\s*set\s+fragmentation\s+(enable|disable)\b", "mi"),
                default: Some("enable (FortiOS 7.6.6 CLI reference: fragmentation on re-transmission)"),
            },
            Product {
                name: "Junos",
                identify: vec![c(r"\bsecurity\s+ike\s+gateway\b", "m")],
                setting: c(r"^\s*set\s+security\s+ike\s+gateway\s+\S+\s+fragmentation\s+(disable|size)\b", "mi"),
                default: Some("enabled (Junos VPN guide, 8 Sep 2026)"),
            },
            Product { name: "OpenBSD iked", identify: vec![], setting: c(r"^\s*set\s+(no)?fragmentation\b", "mi"), default: Some("nofragmentation (iked.conf(5), OpenBSD-current)") },
            Product {
                name: "strongSwan",
                identify: vec![c(r"^\s*connections\s*\{", "m"), c(r"^\s*proposals\s*=", "m"), c(r"(?<![A-Za-z0-9_])ke[1-7]_[a-z]", "i"), c(r"^\s*charon\s*\{", "m")],
                setting: c(swan_set, "mi"),
                default: Some("yes (strongSwan, default since 5.5.1)"),
            },
            Product {
                name: "Libreswan",
                identify: vec![c(r"\baddke[1-7]\s*=", "i"), c(r"\bml_kem_\d", "i"), c(r"^\s*intermediate\s*=", "m")],
                setting: c(swan_set, "mi"),
                default: Some("yes (Libreswan 5.4)"),
            },
            Product { name: "strongSwan or Libreswan", identify: vec![c(r"^\s*conn\s+\S+", "m")], setting: c(swan_set, "mi"), default: Some("yes (strongSwan since 5.5.1; Libreswan 5.4)") },
        ]
    })
}

fn read_setting(name: &str, m: &fancy_regex::Captures<'_, str>) -> String {
    match name {
        "Cisco" | "OpenBSD iked" => if m.get(1).is_some() { "disabled" } else { "enabled" }.into(),
        "FortiOS" => format!("{}d", m[1].to_lowercase()),
        "Junos" => if m[1].to_lowercase() == "disable" { "disabled" } else { "enabled" }.into(),
        _ => {
            let v = m[1].to_lowercase();
            match v.as_str() {
                "yes" => "enabled".into(),
                "no" => "disabled".into(),
                _ => v,
            }
        }
    }
}

/// `ike.scan`: the fragmentation setting of an IKE configuration that carries a post-quantum
/// family. `post_quantum`: (family, first line), sorted by family.
pub fn fragmentation(file_name: &str, lines: &[String], post_quantum: &std::collections::BTreeMap<String, usize>) -> Vec<Row> {
    if post_quantum.is_empty() {
        return vec![];
    }
    let text = lines.join("\n");
    let Some(p) = products().iter().find(|p| {
        if p.name == "OpenBSD iked" {
            file_name == "iked.conf"
        } else {
            p.identify.iter().any(|r| r.is_match(&text).unwrap_or(false))
        }
    }) else {
        return vec![];
    };
    let first = *post_quantum.values().min().unwrap();
    let families: Vec<&String> = post_quantum.keys().collect();
    let mut item = Row::new();
    item.insert("protocol".into(), json!("ike"));
    item.insert("version".into(), json!("IKEv2"));
    item.insert("product".into(), json!(p.name));
    item.insert("post_quantum".into(), json!(families));
    item.insert("line".into(), json!(first));
    item.insert("excerpt".into(), json!(excerpt(&lines[first - 1])));
    item.insert("basis".into(), json!("configured_protocol"));
    item.insert("deprecated".into(), json!(false));
    let found = caps(&p.setting, &text);
    let mut said = match &found {
        Some(m) => {
            let at = m.get(0).unwrap();
            let line_no = text[..at.start()].matches('\n').count() + 1;
            let read = read_setting(p.name, m);
            item.insert("fragmentation".into(), json!(read));
            // match.group(match.lastindex): the last group that took part.
            let value = if ["Cisco", "Junos", "OpenBSD iked"].contains(&p.name) {
                py_strip(at.as_str()).to_string()
            } else {
                (1..m.len()).rev().find_map(|g| m.get(g)).map(|g| py_strip(g.as_str()).to_string()).unwrap_or_default()
            };
            item.insert("fragmentation_setting".into(), json!({"line": line_no, "value": value}));
            format!("set on line {line_no}: {read}")
        }
        None => {
            item.insert("fragmentation".into(), json!("not_found"));
            "not set in the files read".to_string()
        }
    };
    match p.default {
        None => {
            item.insert("fragmentation_default".into(), json!("default not confirmed"));
            said += &if found.is_none() { format!("; {CISCO_DEFAULT}") } else { format!(" ({CISCO_DEFAULT})") };
        }
        Some(d) => {
            item.insert("fragmentation_default".into(), json!(d));
            if found.is_none() {
                said += &format!("; the documented default for {} is {d}", p.name);
            }
        }
    }
    let names: Vec<&str> = families.iter().map(|s| s.as_str()).collect();
    item.insert("description".into(), json!(format!("IKEv2 configuration ({}) carrying {}. Fragmentation (RFC 7383) is {said}. {WHY}", p.name, names.join(", "))));
    vec![item]
}

// -- `grammar.device_grammar` / `_device_grammar` (rows 229, 333) ------------------------------

/// `_device_grammar`: a FortiOS, Cisco IOS or Junos configuration is read in part.
pub fn device_grammar(rel_path: &str, lines: &[String]) -> Option<Value> {
    static CISCO: OnceLock<Regex> = OnceLock::new();
    static JSET: OnceLock<Regex> = OnceLock::new();
    static JBLOCK: OnceLock<Regex> = OnceLock::new();
    let cisco = rx(&CISCO, r"^crypto (?:ikev2|isakmp|ipsec|map) \S", "");
    let jset = rx(&JSET, r"^set security (?:ike|ipsec) \S", "");
    let jblock = rx(&JBLOCK, r"^\s+(?:ike|ipsec) \{\s*$", "");
    let found = (|| {
        if lines.first().is_some_and(|l| l.starts_with("#config-version=")) {
            return Some((1, "FortiOS configuration"));
        }
        let mut in_security = false;
        for (i, line) in lines.iter().enumerate() {
            if cisco.is_match(line).unwrap_or(false) {
                return Some((i + 1, "Cisco IOS configuration"));
            }
            if jset.is_match(line).unwrap_or(false) {
                return Some((i + 1, "Junos configuration"));
            }
            if line.trim_end() == "security {" {
                in_security = true;
            } else if in_security && jblock.is_match(line).unwrap_or(false) {
                return Some((i + 1, "Junos configuration"));
            }
        }
        None
    })()?;
    let (read, not_read) = match found.1 {
        "FortiOS configuration" => (
            "the words it names; `set dhgrp` and `set addke1`-`addke7` group numbers; `strong-crypto`, `ssl-static-key-ciphers` and the TLS version settings; the firmware defaults of `ssl-static-key-ciphers`, SSL VPN `ssl-min-proto-ver`/`ssl-max-proto-ver` and phase1 `dhgrp` where a section leaves them out",
            "which proposal or phase1 a tunnel uses; every other default the backup leaves out (listed as not evaluated); the sections as a whole",
        ),
        "Cisco IOS configuration" => (
            "the words it names; `group` numbers in a `crypto ikev2 proposal`; `authentication remote|local rsa-sig` in a `crypto ikev2 profile`",
            "`crypto isakmp policy` groups (IKEv1); which proposal, profile or crypto map a tunnel uses; defaults the configuration leaves out",
        ),
        _ => (
            "the words it names; `dh-group groupN` and PFS `keys groupN`; `authentication-method` signatures",
            "which proposal or policy a gateway uses; defaults the configuration leaves out",
        ),
    };
    Some(json!({"path": rel_path, "line": found.0, "label": found.1, "reason": "grammar_not_parsed", "read": read, "not_read": not_read}))
}

// -- `assets.scan_openssl_fips` (row 35): lines of an OpenSSL configuration that bring the FIPS
// provider in, and `detectors._join_fips` ----------------------------------------------------

pub fn scan_openssl_fips(rel_path: &str, lines: &[String]) -> Vec<Row> {
    static SECTION: OnceLock<Regex> = OnceLock::new();
    static SETTING: OnceLock<Regex> = OnceLock::new();
    static INCLUDE: OnceLock<Regex> = OnceLock::new();
    static YES: OnceLock<Regex> = OnceLock::new();
    let section = rx(&SECTION, r"^\s*\[\s*([^\]\s]+)\s*\]", "");
    let setting = rx(&SETTING, r##"^\s*([A-Za-z0-9_.]+)\s*=\s*"?([^"#]*?)"?\s*(?:#.*)?$"##, "");
    let include = rx(&INCLUDE, r"^\s*\.include\s*=?\s*\S*fipsmodule\.cnf\b", "");
    let yes = rx(&YES, r"(?:^|,)\s*fips\s*=\s*yes\b", "i");
    let on = ["yes", "on", "true", "1"];
    // {section: [(line, name, value)]} in first-seen order of sections.
    let mut sections: Vec<(String, Vec<(usize, String, String)>)> = vec![];
    let mut current = String::new();
    for (i, text) in lines.iter().enumerate() {
        if let Some(h) = caps(section, text) {
            current = h[1].to_string();
            continue;
        }
        if let Some(s) = caps(setting, text) {
            let entry = (i + 1, s[1].to_string(), py_strip(&s[2]).to_string());
            match sections.iter_mut().find(|(n, _)| *n == current) {
                Some((_, v)) => v.push(entry),
                None => sections.push((current.clone(), vec![entry])),
            }
        }
    }
    let get = |name: &str| sections.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_slice()).unwrap_or(&[]);
    let includes: Vec<usize> = lines.iter().enumerate().filter(|(_, t)| include.is_match(t).unwrap_or(false)).map(|(i, _)| i + 1).collect();
    let provider_sections: std::collections::BTreeSet<String> =
        sections.iter().flat_map(|(_, v)| v.iter()).filter(|(_, n, _)| n == "providers").map(|(_, _, v)| v.clone()).collect();
    let mut out: Vec<Row> = vec![];
    let add = |out: &mut Vec<Row>, number: usize, activation: &str, said: String| {
        let mut m = Row::new();
        m.insert("path".into(), json!(rel_path));
        m.insert("line".into(), json!(number));
        m.insert("activation".into(), json!(activation));
        m.insert("excerpt".into(), json!(excerpt(&lines[number - 1])));
        m.insert("basis".into(), json!("configured_provider"));
        m.insert("description".into(), json!(format!("{said} Activated in configuration, not validated: whether the process that runs the code loads this file is not in the files, and CMVP status is checked against the CMVP list.")));
        out.push(m);
    };
    for &n in &includes {
        add(&mut out, n, "includes_fips_module_config", format!("FIPS module configuration included in {rel_path}:{n}."));
    }
    for sec in &provider_sections {
        for (n, name, value) in get(sec) {
            if name != "fips" {
                continue;
            }
            let activate: Vec<String> = get(value).iter().filter(|(_, k, _)| k == "activate").map(|(_, _, v)| v.to_lowercase()).collect();
            if activate.last().is_some_and(|a| !on.contains(&a.as_str())) {
                continue;
            }
            if activate.is_empty() && includes.is_empty() {
                continue;
            }
            add(&mut out, *n, "loads_fips_provider", format!("FIPS provider activated in {rel_path}:{n} ({name} = {value})."));
        }
    }
    for (_, entries) in &sections {
        for (n, name, value) in entries {
            if (name == "default_properties" && yes.is_match(value).unwrap_or(false)) || (name == "fips_mode" && value.to_lowercase() == "yes") {
                add(&mut out, *n, "fips_default_property", format!("FIPS provider activated in {rel_path}:{n} ({name} = {value}): algorithm fetches default to the FIPS provider."));
            }
        }
    }
    out.sort_by_key(|m| m["line"].as_u64().unwrap());
    out
}

/// `_join_fips`: name the FIPS activation beside every row whose provider is OpenSSL 3.
pub fn join_fips(rows: &mut [crate::detect::Finding], fips: &[Row]) {
    let wher: Vec<String> = fips
        .iter()
        .filter(|f| matches!(f["activation"].as_str(), Some("loads_fips_provider" | "fips_default_property")))
        .map(|f| format!("{}:{}", f["path"].as_str().unwrap_or(""), f["line"]))
        .collect();
    if wher.is_empty() {
        return;
    }
    for f in rows.iter_mut() {
        if f.extra.get("provider").and_then(Value::as_str) == Some("OpenSSL 3") {
            f.extra.insert("fips_provider_configured_in".into(), json!(wher));
        }
    }
}

// -- `detectors.fabric_bccsp`: Hyperledger Fabric's BCCSP block in core.yaml / orderer.yaml -----

pub fn fabric_bccsp(rel_path: &str, lines: &[String], in_test: bool) -> Vec<Row> {
    static BCCSP: OnceLock<Regex> = OnceLock::new();
    static KEY: OnceLock<Regex> = OnceLock::new();
    let bccsp = rx(&BCCSP, r"^(\s*)BCCSP\s*:\s*(?:#.*)?$", "i");
    let key = rx(&KEY, r"^(\s*)([A-Za-z0-9_]+)\s*:\s*([^#]*?)\s*(?:#.*)?$", "");
    let unquote = |v: &str| v.trim_matches(['\'', '"']).to_string();
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        let Some(m) = caps(bccsp, line) else { continue };
        let indent = m[1].chars().count();
        let mut block: Vec<(usize, usize, String, String)> = vec![];
        for (j, text) in lines.iter().enumerate().skip(i + 1) {
            if py_strip(text).is_empty() || text.trim_start().starts_with('#') {
                continue;
            }
            match caps(key, text) {
                Some(k) if k[1].chars().count() > indent => block.push((j, k[1].chars().count(), k[2].to_string(), k[3].to_string())),
                _ => break,
            }
        }
        let Some((at, depth, provider)) = block.iter().find(|(_, _, k, _)| k.to_lowercase() == "default").map(|(j, d, _, v)| (*j, *d, unquote(v).to_uppercase())) else {
            continue;
        };
        let said = match provider.as_str() {
            "SW" => "Hyperledger Fabric BCCSP software provider: ECDSA keys in the node's keystore, for signing and verification, on the curve of its Security level",
            "PKCS11" => "Hyperledger Fabric BCCSP PKCS#11 provider: ECDSA keys generated and held in the HSM, for signing and verification, on the curve of its Security level",
            _ => continue,
        };
        let mut security = None;
        let mut inside = false;
        for (_, d, k, value) in &block {
            if *d == depth {
                inside = k.to_uppercase() == provider;
            } else if inside && k.to_lowercase() == "security" {
                let v = unquote(value);
                if !v.is_empty() && v.chars().all(|c| c.is_numeric()) && value.chars().count() < 10 {
                    security = v.parse::<i64>().ok();
                }
            }
        }
        let Some(security) = security.filter(|s| *s == 256 || *s == 384) else { continue };
        let mut r = Row::new();
        r.insert("path".into(), json!(rel_path));
        r.insert("line".into(), json!(at + 1));
        r.insert("algorithm".into(), json!("ECDSA"));
        r.insert("description".into(), json!(said));
        r.insert("excerpt".into(), json!(excerpt(&lines[at])));
        r.insert("evidence_kind".into(), json!("declaration"));
        r.insert("key_size".into(), json!(security));
        r.insert("curve".into(), json!(format!("P-{security}")));
        r.insert("in_test_code".into(), json!(in_test));
        if provider == "PKCS11" {
            r.insert("key_held".into(), json!("hsm"));
        }
        out.push(r);
    }
    out
}

// -- `mqsc.scan` (row 202): IBM MQ channels without TLS ------------------------------------------

/// `mqsc._commands`: MQSC commands with `+`/`-` continuations joined, with their first line.
fn mqsc_commands(lines: &[String]) -> Vec<(usize, String)> {
    let mut out = vec![];
    let (mut command, mut start) = (String::new(), 0);
    for (i, line) in lines.iter().enumerate() {
        let text = line.trim_end();
        if command.is_empty() {
            start = i + 1;
            if text.trim_start().starts_with('*') {
                continue;
            }
        }
        if text.ends_with(['+', '-']) {
            command.push_str(&text[..text.len() - 1]);
            command.push(' ');
            continue;
        }
        out.push((start, format!("{command}{text}")));
        command.clear();
    }
    if !command.is_empty() {
        out.push((start, command));
    }
    out
}

pub fn mqsc_scan(lines: &[String]) -> Vec<Row> {
    static CHANNEL: OnceLock<Regex> = OnceLock::new();
    static TYPE: OnceLock<Regex> = OnceLock::new();
    static SSLCIPH: OnceLock<Regex> = OnceLock::new();
    static LIKE: OnceLock<Regex> = OnceLock::new();
    let channel = rx(&CHANNEL, r"^\s*(DEFINE|ALTER|DEF)\s+(?:CHANNEL|CHL)\s*\(\s*'?([^')]*)'?\s*\)", "i");
    let kind_re = rx(&TYPE, r"\bCHLTYPE\s*\(\s*(\w+)\s*\)", "i");
    let sslciph = rx(&SSLCIPH, r"\bSSLCIPH\s*\(\s*('?)([^')]*)\1\s*\)", "i");
    let like = rx(&LIKE, r"\bLIKE\s*\(", "i");
    let mut out = vec![];
    for (number, command) in mqsc_commands(lines) {
        let Some(ch) = caps(channel, &command) else { continue };
        let (verb, name) = (ch[1].to_uppercase(), ch[2].to_string());
        let kind = caps(kind_re, &command).map(|k| k[1].to_uppercase()).unwrap_or_else(|| "type not stated".into());
        let cipher = caps(sslciph, &command);
        let (said, setting, flag) = match &cipher {
            Some(c) if py_strip(&c[2]).is_empty() => (
                format!("IBM MQ channel {name} ({kind}) has a blank SSLCIPH: no TLS. IBM: \"To alter an IBM MQ channel to disable TLS, set SSLCIPH to a blank value.\""),
                "SSLCIPH(' ')",
                "tls_disabled",
            ),
            None if verb.starts_with("DEF") => {
                let model = if like.is_match(&command).unwrap_or(false) { "the object named by LIKE".to_string() } else { format!("SYSTEM.DEF.{kind}") };
                (
                    format!("IBM MQ channel {name} ({kind}) is defined without SSLCIPH: it takes the attribute from {model}, which this file does not show. A blank SSLCIPH is a channel without TLS; whether this one has TLS is not established."),
                    "no SSLCIPH",
                    "tls_not_established",
                )
            }
            _ => continue,
        };
        let mut m = Row::new();
        m.insert("line".into(), json!(number));
        m.insert("excerpt".into(), json!(excerpt(&command)));
        m.insert("protocol".into(), json!("tls"));
        m.insert("version".into(), Value::Null);
        m.insert("basis".into(), json!("configured_switch"));
        m.insert("setting".into(), json!(setting));
        m.insert("channel".into(), json!(name));
        m.insert("channel_type".into(), json!(kind));
        m.insert("deprecated".into(), json!(false));
        m.insert("description".into(), json!(said));
        m.insert(flag.into(), json!(true));
        out.push(m);
    }
    out
}

// -- dnssec.py: records in a zone, BIND UDP sizes, RSA DNSKEY and `.private` key files ----------

/// `dnssec.ALGORITHMS`: number -> (IANA mnemonic, family, curve).
pub fn dnssec_algorithm(n: u64) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    Some(match n {
        1 => ("RSAMD5", "RSA", None),
        2 => ("DH", "DH", None),
        3 => ("DSA", "DSA", None),
        5 => ("RSASHA1", "RSA", None),
        6 => ("DSA-NSEC3-SHA1", "DSA", None),
        7 => ("RSASHA1-NSEC3-SHA1", "RSA", None),
        8 => ("RSASHA256", "RSA", None),
        10 => ("RSASHA512", "RSA", None),
        13 => ("ECDSAP256SHA256", "ECDSA", Some("P-256")),
        14 => ("ECDSAP384SHA384", "ECDSA", Some("P-384")),
        15 => ("ED25519", "Ed25519", None),
        16 => ("ED448", "Ed448", None),
        17 => ("SM2SM3", "SM2", None),
        18 => ("MLDSA44", "ML-DSA", None),
        12 => ("ECC-GOST", "GOST R 34.10", None),
        23 => ("ECC-GOST12", "GOST R 34.10", None),
        _ => return None,
    })
}

fn dnssec_records(line: &str) -> Vec<(String, u64, usize)> {
    static RECORDS: OnceLock<Regex> = OnceLock::new();
    if crate::assets::names_none_of(line, &["dnskey", "-key", "ds", "rrsig"]) {
        return vec![];
    }
    let re = rx(
        &RECORDS,
        r#"(?<![A-Za-z0-9-])(?:(?P<kt>C?DNSKEY|(?:static|initial)-key)\s+\d{1,5}\s+3\s+(?P<ka>\d{1,3})\s|(?P<dt>C?DS|(?:static|initial)-ds)\s+\d{1,5}\s+(?P<da>\d{1,3})\s+\d{1,3}\s+["']?[0-9A-Fa-f]{20}|(?P<rt>RRSIG)\s+[A-Z][A-Z0-9]*\s+(?P<ra>\d{1,3})\s+\d{1,3}\s)"#,
        "",
    );
    re.captures_iter(line)
        .flatten()
        .map(|m| {
            let rtype = m.name("kt").or(m.name("dt")).or(m.name("rt")).unwrap().as_str().to_string();
            let number = m.name("ka").or(m.name("da")).or(m.name("ra")).unwrap().as_str().parse().unwrap();
            (rtype, number, m.get(0).unwrap().start())
        })
        .collect()
}

/// `dnssec.scan_records`: (family, position, description, curve) for each known algorithm number.
pub fn dnssec_scan_records(line: &str) -> Vec<(&'static str, usize, String, Option<&'static str>)> {
    dnssec_records(line)
        .into_iter()
        .filter_map(|(rtype, number, pos)| {
            let (mnemonic, family, curve) = dnssec_algorithm(number)?;
            Some((family, pos, format!("{family} named by DNSSEC algorithm {number} ({mnemonic}) in a {rtype} record"), curve))
        })
        .collect()
}

/// `dnssec.unnamed_records`: a record whose algorithm number has no family here.
pub fn dnssec_unnamed_records(line: &str) -> Vec<Row> {
    let mut out = vec![];
    for (rtype, number, _) in dnssec_records(line) {
        if dnssec_algorithm(number).is_some() {
            continue;
        }
        let mnemonic = match number {
            0 => Some("DELETE"),
            252 => Some("INDIRECT"),
            253 => Some("PRIVATEDNS"),
            254 => Some("PRIVATEOID"),
            _ => None,
        };
        let mut m = Row::new();
        m.insert("protocol".into(), json!("dns"));
        m.insert("version".into(), Value::Null);
        m.insert("dnssec_algorithm".into(), json!(number));
        m.insert("dnssec_mnemonic".into(), json!(mnemonic));
        m.insert("basis".into(), json!("unnamed_algorithm_number"));
        m.insert("deprecated".into(), json!(false));
        let which = mnemonic.map(|x| format!(" ({x})")).unwrap_or_else(|| " (unassigned or reserved)".into());
        m.insert("description".into(), json!(format!("DNSSEC algorithm {number}{which} in a {rtype} record: a number this scan does not give a family. What signs with it is not determined here.")));
        out.push(m);
    }
    out
}

/// `dnssec.udp_sizes`: the DNS UDP size budget a BIND configuration sets.
pub fn dnssec_udp_sizes(lines: &[String]) -> Vec<Row> {
    static UDP: OnceLock<Regex> = OnceLock::new();
    static SIGNING: OnceLock<Regex> = OnceLock::new();
    let udp = rx(&UDP, r"^\s*(max-udp-size|edns-udp-size)\s+(\d{3,5})\s*;", "");
    let signing_re = rx(&SIGNING, r"^\s*dnssec-policy\s+\S", "");
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        if let Some(m) = caps(udp, line) {
            let (setting, size) = (m[1].to_string(), m[2].parse::<i64>().unwrap());
            let said = if setting == "max-udp-size" {
                "the largest UDP response this server sends"
            } else {
                "the EDNS buffer this server advertises for the responses it receives"
            };
            let mut a = Row::new();
            a.insert("protocol".into(), json!("dns"));
            a.insert("version".into(), Value::Null);
            a.insert("udp_setting".into(), json!(setting));
            a.insert("udp_size".into(), json!(size));
            a.insert("basis".into(), json!("configured_protocol"));
            a.insert("deprecated".into(), json!(false));
            a.insert("line".into(), json!(i + 1));
            a.insert("excerpt".into(), json!(excerpt(line)));
            a.insert("description".into(), json!(format!("{setting} {size}: {said}, in bytes. A DNSSEC answer larger than this goes over TCP or is truncated.")));
            out.push(a);
        }
    }
    let signing = lines.iter().position(|l| signing_re.is_match(l).unwrap_or(false));
    if let Some(s) = signing {
        if !out.iter().any(|a| a["udp_setting"] == "max-udp-size") {
            let mut a = Row::new();
            a.insert("protocol".into(), json!("dns"));
            a.insert("version".into(), Value::Null);
            a.insert("udp_setting".into(), json!("max-udp-size"));
            a.insert("udp_size".into(), json!(1232));
            a.insert("default_applied".into(), json!(true));
            a.insert("basis".into(), json!("configured_protocol"));
            a.insert("deprecated".into(), json!(false));
            a.insert("line".into(), json!(s + 1));
            a.insert("excerpt".into(), json!(excerpt(&lines[s])));
            a.insert("description".into(), json!("max-udp-size is not set, and BIND's default is 1232 bytes (BIND 9 ARM): the largest UDP response this server sends for the zones it signs."));
            out.push(a);
        }
    }
    out
}

fn bits(modulus: &[u8]) -> Option<i64> {
    let s: &[u8] = &modulus[modulus.iter().position(|&b| b != 0).unwrap_or(modulus.len())..];
    let first = *s.first()?;
    Some((s.len() as i64 - 1) * 8 + (8 - first.leading_zeros() as i64))
}

/// `dnssec.rsa_dnskey_bits`: the modulus size of an RSA DNSKEY on this line (RFC 3110).
pub fn rsa_dnskey_bits(line: &str) -> Option<i64> {
    static RSA: OnceLock<Regex> = OnceLock::new();
    let re = rx(&RSA, r"(?<![A-Za-z0-9-])C?DNSKEY\s+\d{1,5}\s+3\s+(?:1|5|7|8|10)\s+([A-Za-z0-9+/=\s]+?)\s*(?:\)|;|$)", "");
    let m = caps(re, line)?;
    let joined: String = m[1].split_whitespace().collect();
    let blob = crate::der::b64decode_strict(joined.as_bytes())?;
    let first = *blob.first()?;
    let start = if first != 0 {
        1 + first as usize
    } else if blob.len() >= 3 {
        3 + u16::from_be_bytes([blob[1], blob[2]]) as usize
    } else {
        return None;
    };
    if start < blob.len() { bits(&blob[start..]) } else { None }
}

/// `dnssec.private_key_file`: the algorithm (and RSA modulus size) a BIND `.private` names.
pub fn dnssec_private_key_file(lines: &[String]) -> Vec<Row> {
    static ALG: OnceLock<Regex> = OnceLock::new();
    static MODULUS: OnceLock<Regex> = OnceLock::new();
    let alg = rx(&ALG, r"^Algorithm:\s*(\d{1,3})\b", "");
    let modulus = rx(&MODULUS, r"^Modulus:\s*([A-Za-z0-9+/=]+)\s*$", "");
    let mut found: Option<(&str, Option<&str>, usize, String)> = None;
    let mut size = None;
    for (i, line) in lines.iter().enumerate() {
        if let Some(a) = caps(alg, line) {
            if let Some((mnemonic, family, curve)) = dnssec_algorithm(a[1].parse().unwrap()) {
                found = Some((family, curve, i + 1, format!("{family} named by DNSSEC algorithm {} ({mnemonic}) in a BIND private key file", &a[1])));
            }
        }
        if let Some(m) = caps(modulus, line) {
            size = crate::der::b64decode_strict(m[1].as_bytes()).and_then(|b| bits(&b));
        }
    }
    let Some((family, curve, line_no, said)) = found else { return vec![] };
    let mut item = Row::new();
    item.insert("line".into(), json!(line_no));
    item.insert("algorithm".into(), json!(family));
    item.insert("description".into(), json!(said));
    item.insert("excerpt".into(), json!(excerpt(&lines[line_no - 1])));
    item.insert("evidence_kind".into(), json!("declaration"));
    if let (Some(s), "RSA") = (size, family) {
        if s != 0 {
            item.insert("key_size".into(), json!(s));
        }
    } else if let Some(c @ ("P-256" | "P-384")) = curve {
        item.insert("curve".into(), json!(c));
        item.insert("key_size".into(), json!(c[2..].parse::<i64>().unwrap()));
    }
    vec![item]
}

// -- `detectors._join_pins`: the version pinned for a provider's package, from the nearest
// manifest above the file that uses it ----------------------------------------------------------

pub fn package_key(ecosystem: &str, name: &str) -> (String, String) {
    static SEP: OnceLock<regex::Regex> = OnceLock::new();
    if ecosystem == "pypi" {
        let sep = SEP.get_or_init(|| regex::Regex::new(r"[-_.]+").unwrap());
        (ecosystem.into(), sep.replace_all(name, "-").to_lowercase())
    } else {
        (ecosystem.into(), name.into())
    }
}

fn dirname(p: &str) -> &str {
    p.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

/// `detectors.PROVIDER_PACKAGES`: the manifest package a provider is installed as.
pub fn provider_package(provider: &str) -> Option<(&'static str, &'static str)> {
    match provider {
        "pyca/cryptography" => Some(("pypi", "cryptography")),
        "Cloudflare CIRCL" => Some(("go", "github.com/cloudflare/circl")),
        "pqcrypto" => Some(("pypi", "pqcrypto")),
        _ => None,
    }
}

pub fn join_pins(rows: &mut [crate::detect::Finding], pins: &[(String, String, String, String, usize)]) {
    if pins.is_empty() {
        return;
    }
    for f in rows.iter_mut() {
        let Some(package) = f.extra.get("provider").and_then(Value::as_str).and_then(provider_package) else { continue };
        let key = package_key(package.0, package.1);
        let here = dirname(&f.path);
        let above: Vec<(&str, &str, &str, String)> = pins
            .iter()
            .filter(|(e, p, ..)| package_key(e, p) == key)
            .map(|(_, p, v, path, line)| (dirname(path), p.as_str(), v.as_str(), format!("{path}:{line}")))
            .filter(|(d, ..)| d.is_empty() || here == *d || here.starts_with(&format!("{d}/")))
            .collect();
        let Some(deepest) = above.iter().map(|a| a.0.len()).max() else { continue };
        let nearest: Vec<_> = above.iter().filter(|a| a.0.len() == deepest).collect();
        if nearest.iter().any(|a| a.2 != nearest[0].2) {
            continue;
        }
        let (_, name, version, pinned_in) = nearest[0];
        f.extra.insert("provider_pin".into(), json!({"package": name, "version": version, "pinned_in": pinned_in}));
    }
}
