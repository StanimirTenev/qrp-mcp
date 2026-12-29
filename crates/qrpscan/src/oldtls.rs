//! `oldtls.py` (row 1020): protocol versions in the settings of services that write them in their
//! own way. The sources are quoted there; the patterns come from rules.json.
use crate::pyre::Regex;
use fancy_regex::{Captures, Match};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

type Row = Map<String, Value>;

pub const ORDER: [&str; 6] = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
const COMMENT: [&str; 5] = ["#", ";", "//", "%", "<!--"];
const LISTS: [&str; 8] = ["cyrus", "asterisk", "rabbitmq", "erlang", "wcf", "kestrel", "cloudfront", "app_gateway"];
const REG_BITS: [(u64, &str); 5] = [(0x8, "SSLv2"), (0x20, "SSLv3"), (0x80, "TLSv1.0"), (0x200, "TLSv1.1"), (0x800, "TLSv1.2")];

fn deprecated(name: &str) -> bool {
    ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "DTLSv1.0"].contains(&name)
}

pub(crate) fn rx(name: &str) -> &'static Regex {
    static R: OnceLock<crate::calltext::Patterns> = OnceLock::new();
    R.get_or_init(|| crate::calltext::Patterns::of("oldtls")).get(name)
}

fn all<'t>(name: &str, text: &'t str) -> Vec<Captures<'t, str>> {
    rx(name).captures_iter(text).filter_map(Result::ok).collect()
}

fn one<'t>(name: &str, text: &'t str) -> Option<Captures<'t, str>> {
    rx(name).captures(text).ok().flatten()
}

fn is(name: &str, text: &str) -> bool {
    rx(name).is_match(text).unwrap_or(false)
}

fn yes(v: &str) -> Option<bool> {
    match v.to_lowercase().as_str() {
        "yes" | "true" | "1" | "on" | "y" | "t" => Some(true),
        "no" | "false" | "0" | "off" | "n" | "f" => Some(false),
        _ => None,
    }
}

/// A product's word for a version. `bare`: `Tls` alone is TLS 1.0, as in .NET.
pub fn version(name: &str, bare: bool) -> Option<String> {
    let c = one("_VERSION", name)?;
    let family = c[1].to_lowercase();
    let (major, minor) = (c.get(2).map(|m| m.as_str()), c.get(3).map(|m| m.as_str()));
    if family == "ssl" {
        return major.filter(|m| ["2", "3"].contains(m) && matches!(minor, None | Some("0"))).map(|m| format!("SSLv{m}"));
    }
    let Some(major) = major else { return (bare && family == "tls").then(|| "TLSv1.0".into()) };
    let minor = minor.unwrap_or("0");
    (major == "1" && ["0", "1", "2", "3"].contains(&minor)).then(|| format!("{}TLSv1.{minor}", if family == "dtls" { "D" } else { "" }))
}

struct Found {
    lines: crate::text::Lines,
    given: HashSet<(usize, String, bool)>,
    rows: Vec<Row>,
    unread: Vec<(usize, String)>,
}

#[derive(Default)]
pub struct Said<'a> {
    pub banned: bool,
    pub lowest: Option<&'a str>,
    pub note: &'a str,
}

pub fn row(n: usize, name: &str, setting: &str, excerpt: &str, how: Said) -> Row {
    let said = if how.banned {
        format!("{name} is forbidden here ({setting}).")
    } else {
        let first = match how.lowest {
            Some(low) if low != name => format!("{name} is allowed here: {setting} sets {low} as the lowest version."),
            _ => format!("{name} is enabled here ({setting})."),
        };
        format!("{first}{} Which algorithms it negotiates is not stated by the version.", how.note)
    };
    let excerpt = crate::text::take_chars(&excerpt.split_whitespace().collect::<Vec<_>>().join(" "), 200);
    let row = json!({"line": n, "excerpt": excerpt, "protocol": "tls", "version": name, "banned": how.banned, "basis": "configured_protocol",
        "setting": setting, "deprecated": deprecated(name), "description": said});
    row.as_object().unwrap().clone()
}

/// The minimum itself and the deprecated versions above it, up to a maximum where one is set.
pub fn allowed_from(name: &str, highest: Option<&str>) -> Vec<&'static str> {
    let place = |v: &str| ORDER.iter().position(|o| *o == v);
    let to = highest.and_then(place).map_or(ORDER.len(), |i| i + 1);
    ORDER[place(name).unwrap()..to].iter().copied().filter(|v| *v == name || deprecated(v)).collect()
}

impl Found {
    fn at(&self, pos: usize) -> usize {
        self.lines.at(pos)
    }

    fn add(&mut self, pos: usize, name: &str, setting: &str, excerpt: &str, how: Said) {
        let n = self.at(pos);
        if !self.given.insert((n, name.to_string(), how.banned)) {
            return;
        }
        self.rows.push(row(n, name, setting, excerpt, how));
    }

    fn enabled(&mut self, pos: usize, name: &str, setting: &str, excerpt: &str) {
        self.add(pos, name, setting, excerpt, Said::default());
    }

    fn minimum(&mut self, pos: usize, name: &str, setting: &str, excerpt: &str, off: &HashSet<String>) {
        for later in allowed_from(name, None) {
            if !off.contains(later) {
                self.add(pos, later, setting, excerpt, Said { lowest: Some(name), ..Said::default() });
            }
        }
    }

    /// Every version the list in group 2 names.
    fn listed(&mut self, c: &Captures<str>, start: usize, bare: bool, banned: bool) {
        let (setting, whole, list) = (&c[1], &c[0], c.get(2).unwrap());
        let words: Vec<(usize, &str)> = rx("_TOKEN").find_iter(list.as_str()).filter_map(Result::ok).map(|m| (start + list.start() + m.start(), m.as_str())).collect();
        for (pos, word) in words {
            if bare && word == "Default" {
                self.enabled(pos, "SSLv3", setting, whole);
                self.enabled(pos, "TLSv1.0", setting, whole);
            } else if let Some(name) = version(word, bare) {
                self.add(pos, &name, setting, whole, Said { banned, ..Said::default() });
            } else if !["none", "tls", "ssl", "sslv23"].contains(&word.to_lowercase().as_str()) {
                self.unread.push((self.at(pos), setting.to_string()));
            }
        }
    }

    fn registry(&mut self, text: &str) {
        let (mut offset, mut name, mut key) = (0usize, None::<String>, String::new());
        let mut enabled = false;
        let mut by_default: Option<(u64, usize, &str)> = None;
        for line in text.split('\n').chain(["[]"]) {
            if let Some(c) = one("_REG_KEY", line) {
                if let (false, Some((0, pos, said)), Some(v)) = (enabled, by_default, &name) {
                    self.enabled(pos, v, &key, said);
                }
                let p = if c[1].is_empty() { one("_REG_PROTOCOL", c.get(2).unwrap().as_str()) } else { None };
                name = p.as_ref().and_then(|p| version(&p[1], false));
                key = p.map(|p| format!("SCHANNEL {} {}", &p[1], &p[2])).unwrap_or_default();
                (enabled, by_default) = (false, None);
            } else if let Some(c) = one("_REG_VALUE", line) {
                let value = u64::from_str_radix(&c[2], 16).unwrap();
                let setting = c[1].to_lowercase();
                if setting.ends_with("secureprotocols") {
                    for (bit, v) in REG_BITS {
                        if value & bit != 0 {
                            self.enabled(offset, v, &c[1], line);
                        }
                    }
                } else if !key.is_empty() {
                    match &name {
                        None => self.unread.push((self.at(offset), key.clone())),
                        Some(v) if setting == "enabled" => {
                            enabled = true;
                            let v = v.clone();
                            self.add(offset, &v, &key, line, Said { banned: value == 0, ..Said::default() });
                        }
                        Some(_) => by_default = Some((value, offset, line)),
                    }
                }
            }
            offset += line.len() + 1;
        }
    }
}

/// `_without_xml_comments`: a comment's characters are blanked, its line ends kept.
fn without_xml_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("<!--") {
        let Some(j) = rest[i + 4..].find("-->") else { break };
        out.push_str(&rest[..i]);
        out.extend(rest[i..i + 4 + j + 3].chars().map(|c| if c == '\n' { '\n' } else { ' ' }));
        rest = &rest[i + 4 + j + 3..];
    }
    out + rest
}

fn squid(code: &str) -> &'static str {
    ORDER[code.parse::<usize>().unwrap() - 2]
}

/// (offset, line) with a line that ends in a backslash joined to the next.
fn logical(text: &str) -> Vec<(usize, &str)> {
    let (mut out, mut start) = (vec![], 0);
    while start < text.len() {
        let mut end = text[start..].find('\n').map(|i| start + i);
        while let Some(e) = end.filter(|e| *e > 0 && text.as_bytes()[e - 1] == b'\\') {
            end = text[e + 1..].find('\n').map(|i| e + 1 + i);
        }
        let e = end.unwrap_or(text.len());
        out.push((start, &text[start..e]));
        start = e + 1;
    }
    out
}

fn span<'t>(c: &Captures<'t, str>, i: usize) -> Match<'t> {
    c.get(i).unwrap()
}

/// The services of row 1015.
fn settings_1015(out: &mut Found, t: &str, low: &str, suffix: &str) {
    let none = HashSet::new();
    let has = |w: &str| low.contains(w);
    for (names, banned) in [(&["tls-protocols", "tls-protos", "tls_versions", "bridge_tls_version"][..], false), (&["disabledprotocols", "options"][..], true)] {
        for name in names.iter().filter(|n| has(n) && (**n != "options" || has("no_sslv") || has("no_tlsv"))) {
            for c in all(name, t) {
                out.listed(&c, 0, false, banned);
            }
        }
    }
    if has("min_") || has("tls_version") || has("tls-min-version") {
        for c in all("_MINIMUM", t) {
            let i = (1..11).step_by(2).find(|i| c.get(*i).is_some()).unwrap();
            out.minimum(span(&c, i).start(), &version(&c[i + 1], false).unwrap(), &c[i], &c[0], &none);
        }
        if suffix == ".conf" {
            for block in all("_NATS", t) {
                for c in all("_NATS_MIN", span(&block, 1).as_str()) {
                    out.minimum(span(&block, 1).start() + span(&c, 1).start(), &format!("TLSv1.{}", &c[2]), "tls min_version", &c[0], &none);
                }
            }
        }
    }
    if has("max_version") {
        for c in all("_MAXIMUM", t) {
            out.enabled(span(&c, 1).start(), &version(&c[2], false).unwrap(), &c[1], &c[0]);
        }
    }
    if has("ssl-conf-cmd") {
        for block in all("_LIGHTTPD", t) {
            for c in all("_LIGHTTPD_ITEM", span(&block, 1).as_str()) {
                let (start, setting) = (span(&block, 1).start() + span(&c, 2).start(), format!("ssl-conf-cmd {}", &c[1]));
                let lowest = version(&c[2], false).filter(|v| ORDER.contains(&v.as_str()));
                if let (true, Some(v)) = (c[1].eq_ignore_ascii_case("minprotocol"), lowest) {
                    out.minimum(start, &v, &setting, &c[0], &none);
                    continue;
                }
                for i in all("_SIGNED", span(&c, 2).as_str()) {
                    if let Some(name) = version(&i[2], false) {
                        out.add(start + span(&i, 0).start(), &name, &setting, &c[0], Said { banned: &i[1] == "-", ..Said::default() });
                    }
                }
            }
        }
    }
    if has("ssl.use-sslv") {
        for c in all("_LIGHTTPD_SWITCH", t) {
            out.add(span(&c, 1).start(), &format!("SSLv{}", &c[2]), &c[1], &c[0], Said { banned: &c[3] == "disable", ..Said::default() });
        }
    }
    if ["force-sslv3", "force-tlsv1", "no-sslv3", "no-tlsv1"].iter().any(|w| has(w)) {
        for c in all("_HAPROXY", t) {
            for i in all("_HAPROXY_ITEM", span(&c, 2).as_str()) {
                let name = if &i[2] == "sslv3" { "SSLv3".to_string() } else { format!("TLSv1.{}", &i[2][5..]) };
                out.add(span(&c, 2).start() + span(&i, 0).start(), &name, &format!("{} {}", &c[1], &i[0]), &i[0], Said { banned: &i[1] == "no", ..Said::default() });
            }
        }
    }
    if has("protocol_options:") {
        for c in all("_EJABBERD", t) {
            for i in all("_EJABBERD_ITEM", span(&c, 2).as_str()) {
                out.add(span(&c, 2).start() + span(&i, 0).start(), &version(&i[1], false).unwrap(), "protocol_options", &i[0], Said { banned: true, ..Said::default() });
            }
        }
    }
}

/// (protocol rows, version settings not decoded).
pub fn scan(lines: &[String], suffix: &str) -> (Vec<Row>, Vec<(usize, String)>) {
    let mut text = lines.join("\n");
    if suffix == ".config" {
        text = without_xml_comments(&text);
    }
    let low = text.to_lowercase();
    if !low.contains("tls") && !low.contains("ssl") && suffix != ".reg" {
        return (vec![], vec![]);
    }
    let text = text
        .split('\n')
        .map(|l| if COMMENT.iter().any(|c| crate::text::py_lstrip(l).starts_with(c)) { String::new() } else { rx("_CUT").replace_all(l, "").into_owned() })
        .collect::<Vec<_>>()
        .join("\n");
    let low = text.to_lowercase();
    let has = |w: &str| low.contains(w);
    let t: &str = &text;
    let mut out = Found { lines: crate::text::Lines::new(t.as_bytes()), given: HashSet::new(), rows: vec![], unread: vec![] };
    if has("ssl_") || has("tlsdisablev1") || has("end_") {
        for c in all("_SWITCH", t) {
            let i = [1, 3, 5].into_iter().find(|i| c.get(*i).is_some()).unwrap();
            let setting = span(&c, i);
            let v = one("_SWITCH_VERSION", setting.as_str()).unwrap();
            let name = if v[1].to_lowercase().starts_with("ssl") { format!("SSLv{}", &v[2]) } else { format!("TLSv1.{}", v.get(3).map_or("0", |m| m.as_str())) };
            let Some(value) = yes(&c[i + 1]) else { continue };
            if i == 1 && is("_VSFTPD_OFF", t) {
                continue;
            }
            let note = if i == 1 && !is("_VSFTPD_ON", t) { " It applies only with ssl_enable=YES, which this file does not set." } else { "" };
            out.add(setting.start(), &name, setting.as_str(), &c[0], Said { banned: value == (i == 3), note, ..Said::default() });
        }
    }
    for product in LISTS {
        let word = match product {
            "cyrus" | "rabbitmq" | "erlang" => "versions",
            "asterisk" => "tlsclientmethod",
            _ => "protocols",
        };
        if has(word) && (product != "erlang" || suffix == ".config") && (product != "app_gateway" || suffix == ".tf") {
            for c in all(product, t) {
                out.listed(&c, 0, product == "wcf" || product == "kestrel", product == "app_gateway");
            }
        }
    }
    if has("tlsprotocol") {
        for c in all("_PROFTPD", t) {
            let body = span(&c, 2);
            let items: Vec<(usize, String, String)> = all("_SIGNED", body.as_str()).iter().map(|i| (body.start() + span(i, 0).start(), i[1].to_string(), i[2].to_string())).collect();
            let off: Vec<String> = items.iter().filter(|i| i.1 == "-").filter_map(|i| version(&i.2, false)).collect();
            for (pos, sign, word) in &items {
                if ["ALL", "SSLV23"].contains(&word.to_uppercase().as_str()) && sign != "-" {
                    for name in &ORDER[1..] {
                        if !off.iter().any(|o| o == name) {
                            out.add(*pos, name, &format!("TLSProtocol {word}"), &c[0], Said { note: " It stands for every version the build supports.", ..Said::default() });
                        }
                    }
                } else if let Some(name) = version(word, false) {
                    out.add(*pos, &name, "TLSProtocol", &c[0], Said { banned: sign == "-", ..Said::default() });
                } else {
                    let n = out.at(*pos);
                    out.unread.push((n, "TLSProtocol".into()));
                }
            }
        }
    }
    if has("openssl_options") {
        for c in all("_EXIM", t) {
            let body = span(&c, 2);
            for i in all("_EXIM_ITEM", body.as_str()) {
                let name = version(&i[2], false).unwrap();
                out.add(body.start() + span(&i, 0).start(), &name, "openssl_options", &i[0], Said { banned: &i[1] == "+", ..Said::default() });
            }
        }
    }
    if has("vers-") {
        for (start, line) in logical(t) {
            let items = all("_GNUTLS", line);
            let off: Vec<String> = items.iter().filter(|i| &i[1] != "+").filter_map(|i| version(&i[2], false)).collect();
            for i in &items {
                let pos = start + span(i, 0).start();
                if !i[2].ends_with("ALL") {
                    if let Some(name) = version(&i[2], false) {
                        out.add(pos, &name, "GnuTLS priority string", &i[0], Said { banned: &i[1] != "+", ..Said::default() });
                    }
                } else if &i[1] == "+" {
                    for name in ["TLSv1.0", "TLSv1.1"] {
                        if !off.iter().any(|o| o == name) {
                            out.enabled(pos, name, "GnuTLS priority string", &i[0]);
                        }
                    }
                }
            }
        }
    }
    if has("version") || has("no_") {
        for c in all("_SQUID", t) {
            let (directive, body) = (&c[1], span(&c, 2));
            let (start, body) = (body.start(), body.as_str());
            let mut off = HashSet::new();
            for i in all("_SQUID_NO", body) {
                let name = version(&i[1], false).unwrap();
                out.add(start + span(&i, 0).start(), &name, &format!("{directive} options"), &i[0], Said { banned: true, ..Said::default() });
                off.insert(name);
            }
            for i in all("_SQUID_MIN", body) {
                out.minimum(start + span(&i, 0).start(), &format!("TLSv1.{}", &i[2]), &format!("{directive} {}", &i[1]), &i[0], &off);
            }
            for i in all("_SQUID_ONLY", body) {
                out.enabled(start + span(&i, 0).start(), squid(&i[2]), &format!("{directive} {}", &i[1]), &i[0]);
            }
            if directive == "sslproxy_version"
                && let Some(i) = one("_SQUID_VERSION", body)
            {
                out.enabled(start, squid(&i[1]), directive, &format!("{directive} {}", &i[1]));
            }
        }
    }
    if has("protocolmin") || has("protocol_min") {
        for c in all("_LDAP", t) {
            let setting = c.get(1).or(c.get(2)).unwrap().as_str();
            let (major, minor) = (&c[3], c.get(4).map_or(Some(0), |m| m.as_str().parse::<u32>().ok()));
            let name = match (major, minor) {
                ("2", _) => Some("SSLv2".to_string()),
                ("3", Some(0)) => Some("SSLv3".into()),
                ("3", Some(m)) => Some(format!("TLSv1.{}", m - 1)),
                _ => None,
            };
            let pos = span(&c, 3).start();
            match name.filter(|n| ORDER.contains(&n.as_str())) {
                Some(name) => out.minimum(pos, &name, setting, &c[0], &HashSet::new()),
                None if major != "0" => {
                    let n = out.at(pos);
                    out.unread.push((n, setting.into()));
                }
                None => {}
            }
        }
    }
    if suffix == ".tf" || suffix == ".tfvars" {
        for c in all("_TF_MIN", t) {
            let (setting, value) = (&c[1], &c[2]);
            let name = if let Some(p) = one("_TF_POLICY", value) {
                Some(format!("TLSv1.{}", &p[1]))
            } else if value == "Disabled" && setting == "minimum_tls_version" {
                Some("TLSv1.0".into()) // "all TLS versions are allowed"
            } else if value.starts_with("1.") {
                version(&format!("TLS{value}"), false)
            } else {
                version(value, false)
            };
            let pos = span(&c, 1).start();
            match name.filter(|n| ORDER.contains(&n.as_str())) {
                Some(name) => out.minimum(pos, &name, setting, &c[0], &HashSet::new()),
                None if !setting.ends_with("policy") => {
                    let n = out.at(pos);
                    out.unread.push((n, setting.into()));
                }
                None => {}
            }
        }
    }
    if has("encryption_options") {
        for s in all("_CASSANDRA", t) {
            let body = span(&s, 2);
            for c in all("_CASSANDRA_SETTING", body.as_str()) {
                out.listed(&c, body.start(), false, false);
            }
        }
    }
    if has("transport") && has("method") {
        for s in all("_PJSIP", t) {
            let body = span(&s, 1);
            if is("_PJSIP_TRANSPORT", body.as_str()) {
                for c in all("_PJSIP_METHOD", body.as_str()) {
                    if !["default", "unspecified"].contains(&c[2].to_lowercase().as_str()) {
                        out.listed(&c, body.start(), false, false);
                    }
                }
            }
        }
    }
    settings_1015(&mut out, t, &low, suffix);
    if suffix == ".reg" {
        out.registry(t);
    }
    out.unread.sort();
    out.unread.dedup();
    (out.rows, out.unread)
}

/// A row another reader gave for the same version of the line stays, unless it says the opposite.
pub fn merge(rel_path: &str, rows: Vec<Row>, protocols: &mut Vec<Row>) {
    let key = |p: &Row| (p.get("line").and_then(Value::as_u64), p.get("version").and_then(Value::as_str).map(str::to_string));
    let ours: HashMap<_, usize> =
        if rows.is_empty() { HashMap::new() } else { (0..protocols.len()).filter(|i| protocols[*i].get("path").and_then(Value::as_str) == Some(rel_path)).map(|i| (key(&protocols[i]), i)).collect() };
    for mut row in rows {
        row.insert("path".into(), json!(rel_path));
        let same = ours.get(&key(&row));
        match same {
            None => protocols.push(row),
            Some(i) if protocols[*i].get("banned").and_then(Value::as_bool).unwrap_or(false) != row["banned"].as_bool().unwrap() => protocols[*i] = row,
            Some(_) => {}
        }
    }
}

/// Adds the file's rows, and its settings that were not decoded.
pub fn report(rel_path: &str, suffix: &str, lines: &[String], protocols: &mut Vec<Row>, problems: &mut Vec<Value>) {
    let (rows, unread) = scan(lines, suffix);
    merge(rel_path, rows, protocols);
    problems.extend(unread.into_iter().map(|(n, setting)| json!({"path": rel_path, "line": n, "label": setting, "reason": "setting_not_decoded"})));
}
