//! `secsettings.py` (row 1021): security settings read by their own grammar, and the ones that are
//! recognised and not decoded. The patterns and tables come from rules.json.
use crate::components::MAC_OR_KDF_NOTE;
use crate::text::{py_strip, take_chars};
use crate::pyre::Regex;
use fancy_regex::Captures;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::OnceLock;

type Row = Map<String, Value>;

#[derive(Default)]
pub struct Found {
    pub rows: Vec<Row>,
    pub protocols: Vec<Row>,
    pub unread: Vec<(usize, String)>,
}

fn t() -> &'static Value {
    &crate::rules::tables()["secsettings"]
}

fn rx(name: &str) -> &'static Regex {
    static R: OnceLock<HashMap<String, Regex>> = OnceLock::new();
    &R.get_or_init(|| {
        let table = t().as_object().unwrap().iter().filter(|(k, _)| k.starts_with('_'));
        table.map(|(k, p)| (k.clone(), crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()).unwrap())).collect()
    })[name]
}

fn at_start<'t>(name: &str, line: &'t str) -> Option<Captures<'t, str>> {
    rx(name).captures(line).ok().flatten().filter(|c| c.get(0).unwrap().start() == 0)
}

fn group<'t>(c: &Captures<'t, str>, i: usize) -> Option<&'t str> {
    c.get(i).map(|m| m.as_str())
}

/// `_strong`: every part of the value fully matches _STRONG.
fn strong(value: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let whole = R.get_or_init(|| crate::pyre::compile(&format!("^(?:{})$", t()["_STRONG"]["pattern"].as_str().unwrap()), "i").unwrap());
    value.split(|c: char| !c.is_alphanumeric()).all(|part| whole.is_match(part).unwrap_or(false))
}

impl Found {
    fn add(&mut self, n: usize, family: &str, said: String, excerpt: &str) -> bool {
        if self.rows.iter().any(|r| r["line"] == n && r["algorithm"] == family) {
            return false;
        }
        let row = json!({"line": n, "algorithm": family, "excerpt": take_chars(py_strip(excerpt), 200), "evidence_kind": "declaration", "description": said});
        self.rows.push(row.as_object().unwrap().clone());
        true
    }

    fn version(&mut self, n: usize, protocol: &str, name: &str, setting: String, excerpt: &str) {
        let row = json!({"line": n, "excerpt": take_chars(py_strip(excerpt), 200), "protocol": protocol, "version": name, "basis": "configured_switch",
            "setting": setting, "deprecated": true, "description": format!("{setting} allows {name}")});
        self.protocols.push(row.as_object().unwrap().clone());
    }

    fn snmp(&mut self, n: usize, table: &str, name: &str, setting: &str, usage: &str, excerpt: &str) {
        match t()[table].get(name.to_uppercase()) {
            None => self.unread.push((n, setting.into())),
            Some(Value::String(family)) => {
                self.add(n, family, format!("{family} {usage} ({setting})"), excerpt);
            }
            _ => {}
        }
    }
}

pub fn scan(lines: &[String], suffix: &str) -> Found {
    let mut out = Found::default();
    let wifi = lines.iter().any(|l| at_start("_WIFI", l).is_some());
    let smb = lines.iter().any(|l| at_start("_SMB_GLOBAL", l).is_some());
    let mac = format!("in HMAC, SNMPv3 authentication; {MAC_OR_KDF_NOTE}");
    let cipher = "as SNMPv3 privacy protocol";
    let yes = |v: &str| ["yes", "true", "1", "on"].contains(&v);
    let no = |v: &str| ["no", "false", "0", "off"].contains(&v);
    for (i, line) in lines.iter().map(String::as_str).enumerate() {
        let n = i + 1;
        let text = py_strip(line);
        if text.is_empty() || ["#", ";", "//", "<!--"].iter().any(|c| text.starts_with(c)) || suffix == ".mqsc" && text.starts_with('*') {
            continue;
        }
        if let Some(c) = rx("_SSH1").captures(line).ok().flatten().filter(|c| c[3].len() <= 4300) {
            let bits: i64 = c[1].parse().unwrap();
            let modulus: num_bigint::BigUint = c[3].parse().unwrap();
            if (modulus.bits() as i64 - bits).abs() <= 1 {
                if out.add(n, "RSA", format!("RSA in an SSH protocol 1 public key of {} bits", &c[1]), line) {
                    out.rows.last_mut().unwrap().insert("key_size".into(), json!(bits));
                }
                continue;
            }
        }
        if let Some(c) = if wifi { at_start("_WIFI_SETTING", line) } else { None } {
            let (key, value) = (&c[1], py_strip(&c[2]));
            if key.starts_with("wep_key") {
                if !value.is_empty() {
                    out.add(n, "RC4", format!("RC4 in WEP (a static key, {key})"), &format!("{key}=..."));
                }
                continue;
            }
            for name in value.split_whitespace() {
                if name.starts_with("WEP") || name == "TKIP" {
                    out.add(n, "RC4", format!("RC4 in {} ({key})", if name == "TKIP" { "TKIP" } else { "WEP" }), line);
                } else if name == "OWE" {
                    out.add(n, "ECDH", format!("ECDH in Opportunistic Wireless Encryption ({key} OWE, RFC 8110)"), line);
                } else if !t()["wifi_known"].as_array().unwrap().iter().any(|k| k == name) && !out.unread.contains(&(n, key.to_string())) {
                    out.unread.push((n, key.into()));
                }
            }
            continue;
        }
        if let Some(c) = at_start("_SNMP", line) {
            if let Some(user) = group(&c, 1) {
                let mut words: Vec<&str> = rx("_WORD").find_iter(user).filter_map(Result::ok).map(|m| m.as_str()).collect();
                if words.first() == Some(&"-e") {
                    words.drain(..words.len().min(2));
                }
                if words.len() >= 3 {
                    let shown: Vec<&str> = words.iter().enumerate().map(|(i, w)| if i == 2 || i == 4 { "..." } else { w }).collect();
                    let excerpt = format!("createUser {}", shown.join(" "));
                    out.snmp(n, "auth", words[1], "createUser authentication", &mac, &excerpt);
                    if words.len() > 3 {
                        out.snmp(n, "priv", words[3], "createUser privacy", cipher, &excerpt);
                    }
                }
            } else if let Some(kind) = group(&c, 2) {
                let auth = kind == "Auth";
                out.snmp(n, if auth { "auth" } else { "priv" }, &c[3], &format!("def{kind}Type"), if auth { &mac } else { cipher }, line);
            } else if let Some(user) = group(&c, 4) {
                for m in rx("_USM").captures_iter(user).filter_map(Result::ok) {
                    let auth = &m[1] == "1";
                    let name = t()[if auth { "usm_auth" } else { "usm_priv" }][&m[2]].as_str().unwrap_or("?");
                    let setting = if auth { "usmUser authentication" } else { "usmUser privacy" };
                    out.snmp(n, if auth { "auth" } else { "priv" }, name, setting, if auth { &mac } else { cipher }, "usmUser ...");
                }
            }
            continue;
        }
        if let Some(c) = if smb { at_start("_SMB_SETTING", line) } else { None } {
            let key = c[1].to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ");
            let value = py_strip(&c[2]);
            let low = value.to_lowercase();
            match key.as_str() {
                "lanman auth" | "client lanman auth" => {
                    if yes(&low) {
                        out.add(n, "DES", format!("DES in the LANMAN password hash and response ({key})"), line);
                    }
                }
                "ntlm auth" | "client ntlmv2 auth" => {
                    let v1 = if key == "ntlm auth" { yes(&low) || low == "ntlmv1-permitted" || low == "mschapv2-and-ntlmv2-only" } else { no(&low) };
                    if v1 {
                        let said = if low.starts_with("mschapv2") { "MS-CHAPv2" } else { "NTLMv1" };
                        out.add(n, "DES", format!("DES in the {said} response ({key} = {low})"), line);
                        out.add(n, "MD4", format!("MD4 as the NT password hash of {said} ({key} = {low})"), line);
                    } else if !(yes(&low) || no(&low) || low == "ntlmv2-only" || low == "disabled") {
                        out.unread.push((n, key));
                    }
                }
                "server min protocol" | "client min protocol" | "min protocol" | "server max protocol" | "client max protocol" | "max protocol" | "protocol" => {
                    let up = value.to_uppercase();
                    if ["NT1", "LANMAN2", "LANMAN1", "CORE", "COREPLUS"].contains(&up.as_str()) {
                        out.version(n, "smb", "SMB 1", format!("{key} = {up}"), line);
                    } else if !(up.starts_with("SMB2") || up.starts_with("SMB3") || up == "DEFAULT") {
                        out.unread.push((n, key));
                    }
                }
                "kerberos encryption types" if low != "strong" => out.unread.push((n, key)),
                _ => {}
            }
            continue;
        }
        if suffix == ".mqsc" {
            if let Some(c) = rx("_CHANNEL").captures(line).ok().flatten() {
                let name = c[1].to_uppercase();
                if let Some(families) = t()["mq_ssl3"].get(&name).and_then(Value::as_array) {
                    for family in families.iter().filter_map(Value::as_str) {
                        out.add(n, family, format!("{family} named by the IBM MQ CipherSpec {name}"), line);
                    }
                    out.version(n, "tls", "SSLv3", format!("SSLCIPH({name})"), line);
                } else if !(name.starts_with("TLS_AES_") || name.starts_with("TLS_CHACHA20_")) {
                    out.unread.push((n, "SSLCIPH".into()));
                }
            }
            continue;
        }
        if let Some(c) = at_start("_ANY", line) {
            if !strong(&c[2]) {
                out.unread.push((n, c[1].into()));
            }
        }
    }
    out
}
