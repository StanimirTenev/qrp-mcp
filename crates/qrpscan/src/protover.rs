//! `protover.py` (row 1015): protocol versions that C and C++ code sets through a TLS library's
//! documented calls. The sources are quoted there; the patterns come from rules.json.
use crate::oldtls::{self, Said};
use crate::pyre::Regex;
use fancy_regex::Captures;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const EXTENSIONS: [&str; 7] = [".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"];

const WORDS: [&str; 9] =
    ["_proto_version", "_options", "_method", "SSL_CONF_cmd", "CURL_SSLVERSION", "mbedtls_ssl_conf_m", "gnutls_", "MinVersion", "SetVersion"];

fn rx(name: &str) -> &'static Regex {
    static R: OnceLock<crate::calltext::Patterns> = OnceLock::new();
    R.get_or_init(|| crate::calltext::Patterns::of("protover")).get(name)
}

fn all<'t>(re: &Regex, text: &'t str) -> Vec<Captures<'t, str>> {
    re.captures_iter(text).filter_map(Result::ok).collect()
}

pub fn scan(lines: &[String]) -> Vec<Map<String, Value>> {
    let text = lines.join("\n");
    if !(WORDS.iter().any(|w| text.contains(w)) && rx("_HINT").is_match(&text).unwrap_or(false)) {
        return vec![];
    }
    let (code, bare) = crate::calltext::views(&text, false);
    let at = crate::text::Lines::new(text.as_bytes());
    let mut rows = vec![];
    let mut given: HashSet<(usize, String, bool)> = HashSet::new();
    let mut add = |pos: usize, word: &str, setting: &str, banned: bool| {
        let n = at.at(pos);
        if let Some(name) = oldtls::version(word, false)
            && given.insert((n, name.clone(), banned))
        {
            rows.push(oldtls::row(n, &name, setting, &lines[n - 1], Said { banned, ..Said::default() }));
        }
    };
    let start = |c: &Captures<str>, i: usize| c.get(i).unwrap().start();
    // Row 1074: `if (method == TLSv1_method())` asks and sets nothing.
    let compared = |start: usize, end: Option<usize>| {
        bare[..start].trim_end().ends_with("==")
            || bare[..start].trim_end().ends_with("!=")
            || end.is_some_and(|e| ["==", "!="].iter().any(|o| bare[e + 1..].trim_start().starts_with(o)))
    };
    for m in all(rx("_METHOD"), &bare) {
        let named = m.get(1).unwrap().end();
        if compared(start(&m, 0), crate::calltext::closes(&bare, named + bare[named..].find('(').unwrap())) {
            continue;
        }
        add(start(&m, 0), &m[2], &m[1], false);
    }
    for call in all(rx("_CALL"), &bare) {
        let from = call.get(0).unwrap().end();
        let Some(end) = crate::calltext::closes(&bare, from - 1) else { continue };
        let (name, said) = (&call[1], &code[from..end]);
        if name.starts_with("gnutls_") {
            for i in all(oldtls::rx("_GNUTLS"), said) {
                if !i[2].ends_with("ALL") {
                    add(from + start(&i, 0), &i[2], &format!("{name} priority string"), &i[1] != "+");
                }
            }
        } else if name == "SSL_CONF_cmd" {
            for i in all(rx("_CONF_NO"), said) {
                add(from + start(&i, 0), &i[1], &format!("{name} -no_{}", &i[1]), true);
            }
            for i in all(rx("_CONF"), said) {
                for item in all(rx("_CONF_ITEM"), i.get(2).unwrap().as_str()) {
                    add(from + start(&i, 2) + start(&item, 0), &item[2], &format!("{name} {}", &i[1]), &item[1] == "-");
                }
            }
        } else if name == "curl_easy_setopt" {
            if rx("_CURL_OPTION").is_match(said).unwrap_or(false) {
                for i in all(rx("_CURL"), said) {
                    add(from + start(&i, 0), &i[1], "CURLOPT_SSLVERSION", false);
                }
            }
        } else if name.starts_with("mbedtls_") {
            for i in all(rx("_MBED"), said) {
                add(from + start(&i, 0), &i[1], name, false);
            }
            for i in all(rx("_MBED_MINOR"), said) {
                let datagram = bare.contains("MBEDTLS_SSL_TRANSPORT_DATAGRAM");
                let version = match (&i[1], datagram) {
                    ("0", _) => "SSLv3",
                    ("2", true) => "DTLSv1.0",
                    ("3", true) => "DTLSv1.2",
                    ("1", _) => "TLSv1.0",
                    ("2", _) => "TLSv1.1",
                    ("3", _) => "TLSv1.2",
                    _ => "TLSv1.3",
                };
                add(from + start(&i, 0), version, name, false);
            }
        } else {
            let which = if name.ends_with("options") {
                "_OPTION"
            } else if name.ends_with("Version") {
                "_WOLF"
            } else {
                "_PROTO"
            };
            for i in all(rx(which), said) {
                add(from + start(&i, 0), &i[1], name, name.ends_with("set_options"));
            }
        }
    }
    rows
}

pub fn report(rel_path: &str, lines: &[String], protocols: &mut Vec<Map<String, Value>>) {
    oldtls::merge(rel_path, scan(lines), protocols);
}
