//! `energy.py` (qrp-mcp 0.58.0, rows 791, 792, 793): energy and OT protocol security profiles as
//! protocols rows (DLMS/COSEM security suites, OCPP security profiles, ISO 15118-2/-20, IEEE
//! 2030.5, Modbus/TCP Security, IEC 62351-3), the IEC 62351-6 settings of IEC 61850-6 SCL files,
//! and P-256 named for ISO 15118-20 (a profile mismatch). The patterns are qrp-mcp's, compiled
//! through `pyre`; what each profile fixes, and its source, is qrp-mcp's text.

use crate::pyre;
use crate::text::{py_lstrip, py_rstrip, py_strip, take_chars};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::OnceLock;

/// (algorithms, asymmetric (family, curve)) of DLMS/COSEM security suites 0, 1, 2.
const DLMS_SUITES: [(&[&str], &[(&str, &str)]); 3] = [
    (&["AES-GCM-128", "AES-128 key wrap"], &[]),
    (&["AES-GCM-128", "ECDSA P-256", "ECDH P-256", "SHA-256", "AES-128 key wrap"], &[("ECDSA", "P-256"), ("ECDH", "P-256")]),
    (&["AES-GCM-256", "ECDSA P-384", "ECDH P-384", "SHA-384", "AES-256 key wrap"], &[("ECDSA", "P-384"), ("ECDH", "P-384")]),
];
const DLMS_SOURCE: &str = "GuruxDLMS.c development/include/enums.h:157-172 (DLMS_SECURITY_SUITE)";
const OCPP_SOURCE: &str = "Open Charge Alliance, OCPP Security Operations Guide (January 2026)";
/// (what the profile is, whether it has TLS) of OCPP security profiles 0..3.
const OCPP_PROFILES: [(&str, bool); 4] = [
    ("no OCPP security profile: no authentication and no TLS (libocpp, EVerest)", false),
    ("HTTP Basic authentication without TLS", false),
    ("TLS with HTTP Basic authentication", true),
    ("TLS with client certificates (mutual TLS)", true),
];
const CHARIN_SOURCE: &str = "CharIN, Implementation guide for TLS with ISO 15118 (18.04.2026)";
const ISO15118_2: &[&str] = &["TLS 1.2", "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDSA secp256r1"];
const ISO15118_20: &[&str] = &["TLS 1.3", "mutual authentication", "ECDSA secp521r1 (ecdsa_secp521r1_sha512)", "Ed448"];
const IEEE2030_5: (&[&str], &str) = (&["TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"], "EPRI IEEE-2030.5-Client cipher_suite.md");
const MODBUS: (&[&str], &str) = (
    &["TLS 1.2 or later", "RSA key exchange suite required (R-39)"],
    "Modbus Organization, MODBUS/TCP Security Protocol Specification (2021)",
);
const NOT_PUBLIC: &str = "not stated in a public source this scan read (the standard is paid)";

/// Every match of `scan` holds one of these: the file is read only when it has one.
pub const BYTES: &[&[u8]] = &[
    b"SECURITY_SUITE", b"SecuritySuite", b"ecurityProfile", b"ecurity_profile", b"SECURITY_PROFILE", b"urn:iso",
    b"urn:ieee:std:2030.5", b"50316", b"WithTlsSupport", b"_createSecure", b"15118",
];

const SKIP_START: &[&str] = &["//", "/*", "*", "#", "--", ";", "<!--"];

pub const SCL_EXTENSIONS: &[&str] = &[".icd", ".cid", ".scd", ".iid", ".ssd", ".sed"];
const SCL_MARKER: &[u8] = b"<SCL";
pub const DNP3_PROFILE_MARKER: &[u8] = b"DNP3DeviceProfileDocument";
const SCL_SOURCE: &str = "IEC 61850-6 SCL schema 2007B4 (SCL_IED.xsd)";

struct P {
    dlms_suite: Regex,
    dlms_defined: [Regex; 3],
    dlms_file: regex::bytes::Regex,
    ocpp_profile_decl: Regex,
    ocpp_file: regex::bytes::Regex,
    iso15118: Regex,
    ieee2030_5: Regex,
    modbus_oid: Regex,
    iec62351_3: Regex,
    iso20_mark: Regex,
    iso2_mark: Regex,
    iso20_curves: Regex,
    p256: Regex,
    scl_control: Regex,
    scl_attr: Regex,
    scl_cert: Regex,
    scl_mc: Regex,
    scl_mc_attr: Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| {
        let c = |pat: &str| pyre::compile(pat, "").unwrap();
        let defined = |s: u32| c(&format!(r"^(?:\s*DLMS_SECURITY_SUITE_V{s}\s*=\s*{s}\b)"));
        P {
            dlms_suite: c(r"\b(?:DLMS_SECURITY_SUITE_V|SecuritySuite\.(?:SUITE_|Suite))([0-2])\b"),
            dlms_defined: [defined(0), defined(1), defined(2)],
            dlms_file: regex::bytes::Regex::new(r"(?i-u)dlms|gurux").unwrap(),
            ocpp_profile_decl: c(concat!(
                r#"(?<!\w)["']?(?:SecurityProfile|security_profile|securityProfile|SECURITY_PROFILE)["']?"#,
                r#"\s*(?<![=!<>])(?::|=(?!=))\s*["']?([0-3])\b["']?(?!\.\d)"#
            )),
            ocpp_file: regex::bytes::Regex::new(r"(?i-u)ocpp").unwrap(),
            iso15118: c(r"urn:iso:15118:2:20(?:10|13):MsgDef|urn:iso:std:iso:15118:-20:\w+"),
            ieee2030_5: c(r"urn:ieee:std:2030\.5:ns"),
            modbus_oid: c(concat!(
                r"1\.3\.6\.1\.4\.1\.50316\.802\.1\b|",
                r"\{\s*1\s*,\s*3\s*,\s*6\s*,\s*1\s*,\s*4\s*,\s*1\s*,\s*50316\s*,\s*802\s*,",
                r"\s*1\s*\}"
            )),
            iec62351_3: c(concat!(
                r"\b(?:IedServer_createWithTlsSupport|IedConnection_createWithTlsSupport|",
                r"CS104_Connection_createSecure|CS104_Slave_createSecure)\s*\("
            )),
            iso20_mark: c(r"(?i)15118[-_:]?-?20\b|iso15118_20\b|\bISO_?20\b|iso-20\b"),
            iso2_mark: c(r"(?i)15118[-_:]?-?2\b|iso15118_2\b|\bISO_?2\b|iso-2\b"),
            iso20_curves: c(r"(?i)secp521r1|\bP-521\b|ed448"),
            p256: c(r"(?i)\b(?:prime256v1|secp256r1|P-256|nistp256)\b"),
            scl_control: c(r"<(GSEControl|SampledValueControl)\b([^>]*)>"),
            scl_attr: c(r#"\b(name|securityEnable)\s*=\s*"([^"]*)""#),
            scl_cert: c(r"<(GOOSESecurity|SMVSecurity)\b"),
            scl_mc: c(r"<McSecurity\b([^>]*)"),
            scl_mc_attr: c(r#"\b(signature|encryption)\s*=\s*"([^"]*)""#),
        }
    })
}

fn is(re: &Regex, s: &str) -> bool {
    re.is_match(s).unwrap_or(false)
}

fn comment(stripped: &str) -> bool {
    SKIP_START.iter().any(|s| stripped.starts_with(s)) && !(stripped.starts_with("#define") || stripped.starts_with("#if"))
}

fn strs(list: &[&str]) -> Value {
    json!(list)
}

/// `_row`: a protocols row of a profile; `extra` follows in its order.
fn row(protocol: &str, profile: &str, algorithms: Value, source: Value, said: String, number: usize, line: &str, extra: &[(&str, Value)]) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("protocol".into(), json!(protocol));
    m.insert("version".into(), Value::Null);
    m.insert("basis".into(), json!("protocol_profile"));
    m.insert("deprecated".into(), json!(false));
    m.insert("profile".into(), json!(profile));
    m.insert("profile_algorithms".into(), algorithms);
    m.insert("profile_source".into(), source);
    m.insert("description".into(), json!(said));
    m.insert("line".into(), json!(number));
    m.insert("excerpt".into(), json!(take_chars(py_strip(line), 200)));
    for (k, v) in extra {
        m.insert((*k).into(), v.clone());
    }
    m
}

/// `_declared`: an assignment, a `case` label or an argument.
fn declared(line: &str, start: usize) -> bool {
    let before = py_rstrip(&line[..start]);
    (before.ends_with('=') && !["==", "!=", "<=", ">="].iter().any(|e| before.ends_with(e)))
        || py_lstrip(line).starts_with("case ")
        || before.ends_with('(')
}

/// `scan`: (protocol rows, source rows) of the energy protocol profiles in one file.
pub fn scan(rel_path: &str, raw: &[u8], lines: &[String]) -> (Vec<Map<String, Value>>, Vec<Map<String, Value>>) {
    let p = p();
    let mut protocols = vec![];
    let mut sources = vec![];
    let dlms = p.dlms_file.is_match(raw);
    let ocpp = p.ocpp_file.is_match(raw) || rel_path.to_lowercase().contains("ocpp");
    let mut block = false;
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        let line = line.as_str();
        let stripped = py_strip(line);
        if block {
            block = !stripped.contains("*/");
            continue;
        }
        if stripped.starts_with("/*") && !stripped.contains("*/") {
            block = true;
            continue;
        }
        if stripped.is_empty() || comment(stripped) {
            continue;
        }
        if dlms {
            for m in p.dlms_suite.captures_iter(line).filter_map(Result::ok) {
                let start = m.get(0).unwrap().start();
                let suite: usize = m.get(1).unwrap().as_str().parse().unwrap();
                let (algorithms, asymmetric) = DLMS_SUITES[suite];
                let defined = is(&p.dlms_defined[suite], &line[start..]);
                let kind = if defined || declared(line, start) { "declaration" } else { "reference" };
                let said = format!(
                    "DLMS/COSEM security suite {suite} ({}){}",
                    algorithms.join(", "),
                    if kind == "declaration" { " is set here." } else { " is named here." }
                );
                protocols.push(row(
                    "dlms",
                    &format!("DLMS/COSEM security suite {suite}"),
                    strs(algorithms),
                    json!(DLMS_SOURCE),
                    said,
                    number,
                    line,
                    &[("security_suite", json!(suite)), ("profile_basis", json!(kind))],
                ));
                for (family, curve) in asymmetric {
                    let mut s = Map::new();
                    s.insert("line".into(), json!(number));
                    s.insert("algorithm".into(), json!(family));
                    s.insert("curve".into(), json!(curve));
                    s.insert("key_size".into(), json!(curve[2..].parse::<i64>().unwrap()));
                    s.insert("description".into(), json!(format!("{family} {curve} fixed by DLMS/COSEM security suite {suite}")));
                    s.insert("excerpt".into(), json!(take_chars(stripped, 200)));
                    s.insert("evidence_kind".into(), json!(kind));
                    sources.push(s);
                }
            }
        }
        if ocpp {
            if let Ok(Some(m)) = p.ocpp_profile_decl.captures(line) {
                let value: usize = m.get(1).unwrap().as_str().parse().unwrap();
                let (said, tls) = OCPP_PROFILES[value];
                let text = format!(
                    "OCPP security profile {value}: {said}.{}{}",
                    if tls { "" } else { " The connection to the charging station has no transport encryption." },
                    if tls { " Which TLS suites and keys are used is not fixed by the profile." } else { "" }
                );
                let mut extra = vec![("security_profile", json!(value))];
                if !tls {
                    extra.push(("tls_not_established", json!(true)));
                }
                protocols.push(row(
                    "ocpp",
                    &format!("OCPP security profile {value}"),
                    if tls { Value::Null } else { json!([]) },
                    json!(if value != 0 { OCPP_SOURCE } else { "libocpp (EVerest) connectivity_manager.cpp" }),
                    text,
                    number,
                    line,
                    &extra,
                ));
            }
        }
        for m in p.iso15118.find_iter(line).filter_map(Result::ok) {
            let urn = m.as_str();
            let (profile, fixes) = if urn.contains(":-20:") { ("ISO 15118-20", ISO15118_20) } else { ("ISO 15118-2", ISO15118_2) };
            protocols.push(row(
                "iso15118",
                profile,
                strs(fixes),
                json!(CHARIN_SOURCE),
                format!("{profile} is offered here ({urn}); it fixes {}.", fixes.join(", ")),
                number,
                line,
                &[],
            ));
        }
        if is(&p.ieee2030_5, line) {
            protocols.push(row(
                "ieee2030.5",
                "IEEE 2030.5",
                strs(IEEE2030_5.0),
                json!(IEEE2030_5.1),
                "IEEE 2030.5 (its namespace) is spoken here; the protocol requires TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8. The curve is not stated in that source.".into(),
                number,
                line,
                &[],
            ));
        }
        if is(&p.modbus_oid, line) {
            protocols.push(row(
                "modbus",
                "Modbus/TCP Security",
                strs(MODBUS.0),
                json!(MODBUS.1),
                "The Modbus/TCP Security role OID is read here: TLS 1.2 or later, with an RSA key exchange suite required by the specification (R-39).".into(),
                number,
                line,
                &[],
            ));
        }
        if is(&p.iec62351_3, line) {
            protocols.push(row(
                "iec62351",
                "IEC 62351-3",
                Value::Null,
                Value::Null,
                format!("A TLS connection under IEC 62351-3 is built here; the algorithms of the profile are {NOT_PUBLIC}."),
                number,
                line,
                &[],
            ));
        }
    }
    protocols.extend(iso20_mismatch(lines));
    (protocols, sources)
}

/// `_iso20_mismatch` (row 793): P-256 named in the branch of the file that names ISO 15118-20.
fn iso20_mismatch(lines: &[String]) -> Vec<Map<String, Value>> {
    let p = p();
    let mut out = vec![];
    let mut flagged = std::collections::HashSet::new();
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        if !is(&p.iso20_mark, line) || is(&p.iso2_mark, line) || is(&p.iso20_curves, line) {
            continue;
        }
        for later in number..=(number + 12).min(lines.len()) {
            let text = lines[later - 1].as_str();
            if later > number && is(&p.iso2_mark, text) && !is(&p.iso20_mark, text) {
                break;
            }
            // The curve must be set in code: a comment line, or a line that also names -2 or the
            // curves -20 fixes, says which is which (qrp-mcp d719874).
            let lead = py_lstrip(text);
            let mut code = if ["#", "//", "/*", "*"].iter().any(|s| lead.starts_with(s)) { "" } else { text.split('#').next().unwrap_or("") };
            if is(&p.iso2_mark, code) || is(&p.iso20_curves, code) {
                code = "";
            }
            let curve = p.p256.find(code).ok().flatten().map(|m| m.as_str().to_string());
            let Some(curve) = curve else { continue };
            if flagged.contains(&later) {
                break;
            }
            flagged.insert(later);
            out.push(row(
                "iso15118",
                "ISO 15118-20",
                strs(ISO15118_20),
                json!(CHARIN_SOURCE),
                format!("{curve} is set for ISO 15118-20 here (named at line {number}); the profile fixes ECDSA secp521r1 and Ed448, not P-256."),
                later,
                text,
                &[("profile_mismatch", json!(true)), ("profile_named_at", json!(number))],
            ));
            break;
        }
    }
    out
}

/// `is_scl`: an IEC 61850-6 SCL file, by its extension and root element.
pub fn is_scl(suffix: &str, head: &[u8]) -> bool {
    SCL_EXTENSIONS.contains(&suffix) && memchr::memmem::find(head, SCL_MARKER).is_some()
}

/// `scan_scl` (row 792): the IEC 62351-6 settings of the GOOSE and sampled-value control blocks
/// of an SCL file. An element's attributes may run over several lines; the row is at its start.
pub fn scan_scl(lines: &[String]) -> Vec<Map<String, Value>> {
    let p = p();
    let mut out = vec![];
    let text = lines.join("\n");
    let at = |pos: usize| -> (usize, &str) {
        let number = memchr::memchr_iter(b'\n', &text.as_bytes()[..pos]).count() + 1;
        (number, lines[number - 1].as_str())
    };
    let attrs = |re: &Regex, s: &str| -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = vec![];
        for c in re.captures_iter(s).filter_map(Result::ok) {
            let (k, v) = (c.get(1).unwrap().as_str().to_string(), c.get(2).unwrap().as_str().to_string());
            match found.iter_mut().find(|(a, _)| *a == k) {
                Some(e) => e.1 = v,
                None => found.push((k, v)),
            }
        }
        found
    };
    let get = |list: &[(String, String)], k: &str| list.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
    for m in p.scl_control.captures_iter(&text).filter_map(Result::ok) {
        let element = m.get(1).unwrap().as_str();
        let found = attrs(&p.scl_attr, m.get(2).unwrap().as_str());
        let setting = get(&found, "securityEnable").filter(|s| !s.is_empty());
        let value = setting.clone().unwrap_or_else(|| "None".into());
        let kind = if element == "GSEControl" { "GOOSE" } else { "sampled values" };
        let name = get(&found, "name").unwrap_or_else(|| "?".into());
        let protected = value != "None";
        let said = format!(
            "{kind} control block {name}: securityEnable {value}{}{}",
            if setting.is_some() { "" } else { " (absent; the schema's default)" },
            if protected {
                format!(" -- its messages carry IEC 62351-6 protection; the MAC algorithm is {NOT_PUBLIC}.")
            } else {
                " -- its messages carry no IEC 62351-6 authentication or encryption.".into()
            }
        );
        let mut extra = vec![("security_enable", json!(value))];
        if setting.is_none() {
            extra.push(("default_applied", json!(true)));
        }
        if !protected {
            extra.push(("protection_off", json!(true)));
        }
        let (number, line) = at(m.get(0).unwrap().start());
        out.push(row("iec61850", "IEC 62351-6", Value::Null, json!(SCL_SOURCE), said, number, line, &extra));
    }
    for m in p.scl_cert.captures_iter(&text).filter_map(Result::ok) {
        let element = m.get(1).unwrap().as_str();
        let what = if element == "GOOSESecurity" { "GOOSE" } else { "sampled values" };
        let (number, line) = at(m.get(0).unwrap().start());
        out.push(row(
            "iec61850",
            "IEC 62351-6",
            Value::Null,
            json!(SCL_SOURCE),
            format!("{element}: the certificate that protects {what} is named here; its algorithm is in the certificate, not in this file."),
            number,
            line,
            &[],
        ));
    }
    for m in p.scl_mc.captures_iter(&text).filter_map(Result::ok) {
        let found = attrs(&p.scl_mc_attr, m.get(1).unwrap().as_str());
        let signature = get(&found, "signature").unwrap_or_else(|| "false".into());
        let encryption = get(&found, "encryption").unwrap_or_else(|| "false".into());
        let (number, line) = at(m.get(0).unwrap().start());
        out.push(row(
            "iec61850",
            "IEC 62351-6",
            Value::Null,
            json!(SCL_SOURCE),
            format!("McSecurity: signature {signature}, encryption {encryption} (the schema's default for each is false)."),
            number,
            line,
            &[],
        ));
    }
    out.sort_by_key(|r| r["line"].as_u64().unwrap_or(0));
    out
}
