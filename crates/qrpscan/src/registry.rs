//! `registry.py` of qrp-mcp 0.57.0, its first part: algorithm names from the IANA SSH, TLS,
//! JOSE and COSE registries and OpenSSH / OpenSSL (`_names`, `_glob`), and the OpenSSL and
//! ssh-keygen command lines (`_commands`), each with the key size, curve or parameter set the
//! name implies. `rules/qrp-mcp-0.57.0-registry_names.json` is qrp-mcp's own
//! `data/registry_names.json`, copied unchanged. The PEM-label part is `suites::pem_labels`.

use fancy_regex::Regex;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

const DATA: &str = include_str!("../rules/qrp-mcp-0.57.0-registry_names.json");

struct Table {
    data: Value,
    by_name: HashMap<String, Value>,
    /// (the prefix lower-cased once, its row), longest first.
    by_prefix: Vec<(String, Value)>,
    by_quoted: HashMap<String, Value>,
    names_lower: Vec<(String, Value)>,
}

fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| {
        let data: Value = serde_json::from_str(DATA).unwrap();
        let mut by_name = HashMap::new();
        let mut names_lower = vec![];
        for r in data["names"].as_array().unwrap() {
            let k = r[0].as_str().unwrap().to_lowercase();
            by_name.insert(k.clone(), r.clone());
            names_lower.push((k, r.clone()));
        }
        // dict comprehension: a later duplicate key wins; keep the order of first insertion.
        let mut seen = std::collections::HashSet::new();
        names_lower.reverse();
        names_lower.retain(|(k, _)| seen.insert(k.clone()));
        names_lower.reverse();
        let mut by_prefix: Vec<Value> = data["prefixes"].as_array().unwrap().clone();
        by_prefix.sort_by_key(|r| std::cmp::Reverse(r[0].as_str().unwrap().chars().count()));
        let by_prefix = by_prefix.into_iter().map(|r| (r[0].as_str().unwrap().to_lowercase(), r)).collect();
        let by_quoted = data["quoted"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| !r[1].is_null() && r[1].as_str() != Some(""))
            .map(|r| (r[0].as_str().unwrap().to_string(), r.clone()))
            .collect();
        Table { data, by_name, by_prefix, by_quoted, names_lower }
    })
}

fn has_family(r: &Value) -> bool {
    r[1].as_str().is_some_and(|s| !s.is_empty())
}

fn source_label(source: &str) -> &'static str {
    match source {
        "iana-ssh" => "SSH algorithm name (IANA)",
        "openssh" => "SSH algorithm name (OpenSSH)",
        "iana-tls" => "TLS name (IANA)",
        "iana-jose" => "JOSE algorithm name (IANA)",
        "iana-cose" => "COSE algorithm name (IANA)",
        "openssl" => "OpenSSL curve name",
        _ => "registry name",
    }
}

fn params(r: &Value) -> Map<String, Value> {
    r[2].as_object().cloned().unwrap_or_default()
}

/// `_describe`
fn describe(r: &Value, said: &str) -> String {
    let family = r[1].as_str().unwrap_or("None");
    let label = source_label(r[4].as_str().unwrap_or(""));
    match r[3].as_str().filter(|u| !u.is_empty()) {
        Some(u) => format!("{family} used in a {u} (the {label} {said}); {}", crate::components::MAC_OR_KDF_NOTE),
        None => format!("{family} named by the {label} {said}"),
    }
}

/// `_glob`
fn glob(stem: &str) -> Option<Value> {
    if stem.chars().count() < 6 || !(stem.contains('-') || stem.contains('_')) {
        return None;
    }
    let rows: Vec<&Value> = table().names_lower.iter().filter(|(k, _)| k.starts_with(stem)).map(|(_, r)| r).collect();
    let families: std::collections::BTreeSet<String> = rows.iter().map(|r| r[1].to_string()).collect();
    if rows.is_empty() || families.len() != 1 || rows[0][1].is_null() {
        return None;
    }
    let ps: std::collections::BTreeSet<String> = rows.iter().map(|r| canonical(&r[2])).collect();
    let mut row = rows[0].clone();
    if ps.len() != 1 {
        row[2] = Value::Null;
    }
    Some(row)
}

fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            keys.iter().map(|k| format!("{k}={}", m[*k])).collect::<Vec<_>>().join(",")
        }
        other => other.to_string(),
    }
}

fn is_token(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '+' | '*' | '-')
}

/// `_names`: (row, byte position, the text as written).
fn names(line: &str) -> Vec<(Value, usize, String)> {
    let t = table();
    let mut out = vec![];
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !(b[i] as char).is_ascii() || !is_token(b[i] as char) {
            i += 1;
            continue;
        }
        let s = i;
        while i < b.len() && b[i].is_ascii() && is_token(b[i] as char) {
            i += 1;
        }
        let whole = &line[s..i];
        let trimmed = whole.trim_start_matches(['-', '+', '!', '^', '.']);
        let start = s + (whole.len() - trimmed.len());
        let text = trimmed.trim_end_matches(['.', '-', '+']);
        if text.len() < 6 {
            continue;
        }
        let low = text.to_lowercase();
        let mut row = t.by_name.get(&low).cloned();
        if row.is_none() {
            for (pl, p) in &t.by_prefix {
                if low.starts_with(pl.as_str()) && low.len() > pl.len() {
                    row = Some(p.clone());
                    break;
                }
            }
        }
        if row.is_none() && low.ends_with('*') {
            row = glob(low.trim_end_matches('*'));
        }
        if let Some(r) = row.filter(has_family) {
            out.push((r, start, text.to_string()));
        }
    }
    static Q: OnceLock<regex::Regex> = OnceLock::new();
    let q = Q.get_or_init(|| regex::Regex::new(r#"["'`]([A-Za-z0-9][A-Za-z0-9_.+/-]{1,40})["'`]"#).unwrap());
    // finditer: non-overlapping, left to right; the regex crate's find_iter is the same.
    for c in q.captures_iter(line) {
        let m = c.get(1).unwrap();
        if let Some(r) = t.by_quoted.get(m.as_str()) {
            out.push((r.clone(), m.start(), m.as_str().to_string()));
        }
    }
    out
}

struct Cmd {
    openssl_cmd: Regex,
    bare_number: Regex,
    option_before: Regex,
    genpkey_alg: Regex,
    pkeyopt_bits: Regex,
    pkeyopt_curve: Regex,
    newkey: Regex,
    digest_option: Regex,
    ecparam_name: Regex,
    rsa_option: Regex,
    keygen: Regex,
    keygen_type: Regex,
    keygen_bits: Regex,
    split: regex::Regex,
}

fn cmd() -> &'static Cmd {
    static C: OnceLock<Cmd> = OnceLock::new();
    C.get_or_init(|| {
        let r = |p: &str, f: &str| crate::pyre::compile(p, f).unwrap();
        let openssl = r#"(?:(?<![A-Za-z0-9_.-])(?:[\w./-]*/)?openssl|\$\{?[A-Za-z_]*OPENSSL[A-Za-z_]*\}?)["']?(?:\s*,\s*["']|\s+)"#;
        Cmd {
            openssl_cmd: r(&format!(r"{openssl}([a-z0-9-]+)(?![\w-])"), ""),
            bare_number: r(r"(?<![\w.:=-])(?<!-\w)(\d{3,5})(?![\w.])", ""),
            option_before: r(r"(?<![\w-])-[A-Za-z]\w*$", ""),
            genpkey_alg: r(r#"-algorithm["']?(?:\s*,\s*["']|\s+)["']?([A-Za-z0-9-]+)"#, "i"),
            pkeyopt_bits: r(r"(?:rsa_keygen_bits|dsa_paramgen_bits|dh_paramgen_prime_len):(\d{3,5})", ""),
            pkeyopt_curve: r(r"ec_paramgen_curve:([A-Za-z0-9-]+)", ""),
            newkey: r(r#"-newkey["']?(?:\s*,\s*["']|\s+)["']?(rsa-pss|rsa|dsa|ec|ed25519|ed448|x25519|x448)(?::(\d{3,5}))?(?![\w-])"#, "i"),
            digest_option: r(r#"(?<![\w-])-(md5|sha1|sha224|md4)(?![\w-])|-md["']?\s+["']?(md5|sha1)(?![\w-])"#, "i"),
            ecparam_name: r(r#"-name\s+["']?([A-Za-z0-9-]+)"#, ""),
            rsa_option: r(r"(?<![\w-])rsa_(?:keygen_bits|padding_mode|pss_saltlen)(?![\w])", ""),
            keygen: r(r"(?<![\w./-])ssh-key(?:gen|scan)(?![\w-])", ""),
            keygen_type: r(r#"(?<![\w-])-t\s*["']?([A-Za-z0-9,@.-]+)"#, ""),
            keygen_bits: r(r#"(?<![\w-])-b\s*["']?(\d{3,5})"#, ""),
            split: regex::Regex::new(r"[|;&]").unwrap(),
        }
    })
}

const SIZES: [i64; 12] = [512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 7680, 8192, 15360, 16384];

fn caps(re: &Regex, s: &str, from: usize) -> Vec<Vec<Option<(usize, usize)>>> {
    let mut out = vec![];
    let mut at = from;
    while at <= s.len() {
        let Ok(Some(c)) = re.captures_from_pos(s, at) else { break };
        let m = c.get(0).unwrap();
        out.push((0..c.len()).map(|i| c.get(i).map(|g| (g.start(), g.end()))).collect::<Vec<_>>());
        at = if m.end() == m.start() { m.end() + s[m.end()..].chars().next().map_or(1, char::len_utf8) } else { m.end() };
    }
    out
}

fn first(re: &Regex, s: &str) -> Option<Vec<Option<(usize, usize)>>> {
    caps(re, s, 0).into_iter().next()
}

/// `_size_after`
fn size_after(line: &str, start: usize) -> Option<i64> {
    let c = cmd();
    for g in caps(&c.bare_number, line, start) {
        let (s, e) = g[1].unwrap();
        let before = line[..g[0].unwrap().0].trim_end();
        if c.option_before.is_match(before).unwrap_or(false) {
            continue;
        }
        let n: i64 = line[s..e].parse().unwrap_or(0);
        if SIZES.contains(&n) {
            return Some(n);
        }
    }
    None
}

fn curve_params(name: &str) -> Map<String, Value> {
    table().by_name.get(&name.to_lowercase()).map(params).unwrap_or_default()
}

fn int(n: &str) -> Value {
    Value::from(n.parse::<i64>().unwrap_or(0))
}

/// `_commands`
fn commands(line: &str) -> Vec<(String, usize, String, Map<String, Value>)> {
    let t = &table().data;
    let c = cmd();
    let mut out = vec![];
    for g in caps(&c.openssl_cmd, line, 0) {
        let (cs, ce) = g[1].unwrap();
        let name = line[cs..ce].to_lowercase();
        let end = g[0].unwrap().1;
        let tail = &line[end..];
        if let Some(family) = t["openssl_commands"].get(&name).and_then(Value::as_str) {
            let mut params = Map::new();
            if matches!(name.as_str(), "genrsa" | "dhparam" | "dsaparam" | "gendsa") {
                if let Some(size) = size_after(line, end) {
                    params.insert("key_size".into(), Value::from(size));
                }
            }
            if name == "ecparam" {
                if let Some(n) = first(&c.ecparam_name, tail) {
                    let (s, e) = n[1].unwrap();
                    params = curve_params(&tail[s..e]);
                }
            }
            out.push((family.to_string(), cs, format!("{family} named by the OpenSSL command `openssl {name}`"), params));
        } else if let Some(family) = t["openssl_digests"].get(&name).and_then(Value::as_str) {
            out.push((family.to_string(), cs, format!("{family} named by the OpenSSL command `openssl {name}`"), Map::new()));
        }
        if ["genpkey", "req", "x509", "pkey", "pkeyutl", "ca", "dgst", "ts", "cms", "smime", "pkcs12", "crl", "ocsp"].contains(&name.as_str()) {
            let alg = first(&c.genpkey_alg, tail);
            if name == "genpkey" {
                if let Some(a) = &alg {
                    let (s, e) = a[1].unwrap();
                    let an = &tail[s..e];
                    if let Some(family) = t["openssl_genpkey"].get(an.to_uppercase()).and_then(Value::as_str) {
                        let mut params = Map::new();
                        if let Some(b) = first(&c.pkeyopt_bits, tail) {
                            if matches!(family, "RSA" | "DSA" | "DH") {
                                let (s2, e2) = b[1].unwrap();
                                params.insert("key_size".into(), int(&tail[s2..e2]));
                            }
                        }
                        if let Some(cv) = first(&c.pkeyopt_curve, tail) {
                            if family == "EC" {
                                let (s2, e2) = cv[1].unwrap();
                                params = curve_params(&tail[s2..e2]);
                            }
                        }
                        out.push((family.to_string(), end + s, format!("{family} named by `openssl genpkey -algorithm {an}`"), params));
                    }
                }
            }
            if let Some(nk) = first(&c.newkey, tail) {
                let (s, e) = nk[1].unwrap();
                let kind = tail[s..e].to_lowercase();
                if let Some(family) = t["openssl_genpkey"].get(kind.to_uppercase()).and_then(Value::as_str) {
                    let mut params = Map::new();
                    if let Some((s2, e2)) = nk[2] {
                        if matches!(family, "RSA" | "DSA") {
                            params.insert("key_size".into(), int(&tail[s2..e2]));
                        }
                    }
                    let (ws, we) = nk[0].unwrap();
                    let whole = &tail[ws..we];
                    let last = whole.split(crate::text::is_py_space).filter(|x| !x.is_empty()).last().unwrap_or("");
                    out.push((family.to_string(), end + s, format!("{family} named by `openssl {name} -newkey {last}`"), params));
                }
            }
            for d in caps(&c.digest_option, tail, 0) {
                let (ds, de) = d[1].or(d[2]).unwrap();
                let dn = tail[ds..de].to_lowercase();
                if let Some(family) = t["openssl_digests"].get(&dn).and_then(Value::as_str) {
                    let md = if d[2].is_some() { "md " } else { "" };
                    out.push((family.to_string(), end + d[0].unwrap().0, format!("{family} named by the OpenSSL option `-{md}{dn}`"), Map::new()));
                }
            }
        }
    }
    for g in caps(&c.rsa_option, line, 0) {
        let (s, e) = g[0].unwrap();
        out.push(("RSA".into(), s, format!("RSA named by the OpenSSL key option {}", &line[s..e]), Map::new()));
    }
    for g in caps(&c.keygen, line, 0) {
        let (ks, ke) = g[0].unwrap();
        let rest_all = &line[ke..];
        let rest = c.split.split(rest_all).next().unwrap_or("");
        let Some(types) = first(&c.keygen_type, rest) else { continue };
        let bits = first(&c.keygen_bits, rest).map(|b| {
            let (s, e) = b[1].unwrap();
            rest[s..e].to_string()
        });
        let (ts, te) = types[1].unwrap();
        for kind in rest[ts..te].split(',') {
            let mut family = t["ssh_keygen_types"].get(kind.to_lowercase()).and_then(Value::as_str).map(str::to_string);
            if family.is_none() {
                if let Some(r) = table().by_name.get(&kind.to_lowercase()) {
                    family = r[1].as_str().map(str::to_string);
                }
            }
            let Some(family) = family.filter(|f| !f.is_empty()) else { continue };
            let mut params = Map::new();
            if let Some(b) = &bits {
                if family == "RSA" || family == "DSA" {
                    params.insert("key_size".into(), int(b));
                } else if family == "ECDSA" && matches!(b.as_str(), "256" | "384" | "521") {
                    params.insert("curve".into(), Value::from(format!("P-{b}")));
                    params.insert("key_size".into(), int(b));
                }
            }
            let kw = &line[ks..ke];
            out.push((family.clone(), ke + ts, format!("{family} named by `{kw} -t {kind}`"), params));
        }
    }
    out
}

/// `registry.scan` without its PEM part: (family, byte position, description, parameters).
pub fn scan(line: &str) -> Vec<(String, usize, String, Map<String, Value>)> {
    let mut out: Vec<(String, usize, String, Map<String, Value>)> =
        names(line).into_iter().map(|(r, pos, said)| (r[1].as_str().unwrap().to_string(), pos, describe(&r, &said), params(&r))).collect();
    let low = line.to_lowercase();
    if low.contains("openssl") || low.contains("rsa_") || low.contains("ssh-key") {
        out.extend(commands(line));
    }
    out
}

/// Build this module's tables now (they are otherwise built on first use).
pub fn warm() {
    let _ = table();
    let _ = cmd();
}
