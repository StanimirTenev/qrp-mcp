//! `serverxml.py` (row 1022): XML settings of Java servers and firewalls. The sources are quoted
//! there; the patterns and the settings read come from rules.json. The reader expands no entity
//! but XML's five and character references, fetches nothing, and bounds the depth.
use crate::oldtls::{self, ORDER, Said};
use crate::pyre::Regex;
use crate::text::{Lines, py_lstrip, py_strip, take_chars};
use fancy_regex::Captures;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

type Row = Map<String, Value>;

const MAX_DEPTH: usize = 200;
const HEAD: usize = 65536;
const MARK: &str = "qrp:ignore";
const FAMILIES: [&str; 7] = ["3DES", "DES", "RC4", "RC2", "MD5", "SHA1", "MD2"];

struct Node {
    name: String,
    parent: Option<usize>,
    at: usize,
    attributes: Vec<(String, String, usize)>,
    text: Vec<(usize, String)>,
}

#[derive(Default)]
pub struct Reading {
    pub lines: Vec<String>,
    rows: Vec<Row>,
    protocols: Vec<Row>,
    keys: Vec<Row>,
    unread: Vec<(usize, String)>,
}

fn t() -> &'static Value {
    &crate::rules::tables()["serverxml"]
}

fn rx(name: &str) -> &'static Regex {
    static R: OnceLock<HashMap<String, Regex>> = OnceLock::new();
    &R.get_or_init(|| {
        let table = t()["patterns"].as_object().unwrap();
        table.iter().map(|(k, p)| (k.clone(), crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()).unwrap())).collect()
    })[name]
}

fn all<'t>(name: &str, text: &'t str) -> Vec<Captures<'t, str>> {
    rx(name).captures_iter(text).filter_map(Result::ok).collect()
}

fn one<'t>(name: &str, text: &'t str) -> Option<Captures<'t, str>> {
    rx(name).captures(text).ok().flatten()
}

fn find(text: &str, what: &str, from: usize) -> Option<usize> {
    memchr::memmem::find(text.as_bytes().get(from..)?, what.as_bytes()).map(|i| from + i)
}

fn starts(text: &str, what: &str, at: usize) -> bool {
    text.as_bytes().get(at..).is_some_and(|b| b.starts_with(what.as_bytes()))
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap()
}

/// The end of `_NAME` at `at`: characters that are no whitespace and none of `/>=<`.
fn name_end(text: &str, at: usize) -> usize {
    text[at..].char_indices().find(|(_, c)| crate::text::is_py_space(*c) || "/>=<".contains(*c)).map_or(text.len(), |(i, _)| at + i)
}

fn spaces_end(text: &str, at: usize) -> usize {
    text[at..].char_indices().find(|(_, c)| !crate::text::is_py_space(*c)).map_or(text.len(), |(i, _)| at + i)
}

/// `_ATTR` at `at`: (name, value, where the name starts, the end).
fn attribute(text: &str, at: usize) -> Option<(&str, &str, usize, usize)> {
    let start = spaces_end(text, at);
    let end = text[start..].char_indices().find(|(_, c)| crate::text::is_py_space(*c) || "/>=<\"'".contains(*c)).map_or(text.len(), |(i, _)| start + i);
    if start == at || end == start {
        return None;
    }
    let eq = spaces_end(text, end);
    if !starts(text, "=", eq) {
        return None;
    }
    let quote = spaces_end(text, eq + 1);
    let mark = *text.as_bytes().get(quote).filter(|b| **b == b'"' || **b == b'\'')?;
    let close = quote + 1 + memchr::memchr2(mark, b'<', &text.as_bytes()[quote + 1..])?;
    (text.as_bytes()[close] == mark).then(|| (&text[start..end], &text[quote + 1..close], start, close + 1))
}

fn unescape(value: &str) -> String {
    if !value.contains('&') {
        return value.to_string();
    }
    rx("_REFERENCE")
        .replace_all(value, |c: &Captures<str>| {
            if let Some(name) = c.get(1) {
                return match name.as_str() {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "quot" => "\"",
                    _ => "'",
                }
                .to_string();
            }
            let code = c.get(2).map_or_else(|| u32::from_str_radix(&c[3], 16), |d| d.as_str().parse()).unwrap_or(0);
            char::from_u32(code).filter(|c| *c != '\0').map_or_else(|| c[0].to_string(), String::from)
        })
        .into_owned()
}

/// The end of the comment, CDATA, instruction or declaration at `i`.
fn past(text: &str, i: usize) -> Option<usize> {
    for (start, end) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")] {
        if starts(text, start, i) {
            return find(text, end, i + start.len()).map(|j| j + end.len());
        }
    }
    let j = find(text, ">", i);
    if let (Some(inside), Some(j)) = (find(text, "[", i), j)
        && inside < j
    {
        return rx("_DOCTYPE_END").find_from_pos(text, inside).ok().flatten().map(|m| m.end());
    }
    j.map(|j| j + 1)
}

/// The product whose configuration this XML is, by its root element.
pub fn kind(lines: &[String]) -> Option<&'static str> {
    let (mut head, mut size) = (vec![], 0);
    for line in lines {
        head.push(line.as_str());
        size += line.chars().count() + 1;
        if size > HEAD {
            break;
        }
    }
    let text = take_chars(&head.join("\n"), HEAD);
    let text = text.as_str();
    let skip = |i: usize| text[i..].char_indices().find(|(_, c)| !crate::text::is_py_space(*c) && *c != '\u{feff}').map_or(text.len(), |(k, _)| i + k);
    let mut i = skip(0);
    while starts(text, "<?", i) || starts(text, "<!", i) {
        i = skip(past(text, i)?);
    }
    if !starts(text, "<", i) || name_end(text, i + 1) == i + 1 {
        return None;
    }
    let name = local(&text[i + 1..name_end(text, i + 1)]);
    let tag = &text[i..find(text, ">", i).unwrap_or(text.len())];
    let has = |w: &str| text.contains(w);
    if name == "Server" && (tag.contains("shutdown=") || has("<Service")) {
        return Some("Tomcat");
    }
    if ["server", "domain", "host"].contains(&name) && tag.contains("urn:jboss:domain") {
        return Some("WildFly");
    }
    if name == "domain" && (tag.contains("weblogic/domain") || tag.contains("bea.com/ns/weblogic") || has("<ciphersuite>") || has("<minimum-tls-protocol-version>")) {
        return Some("WebLogic");
    }
    if name == "server" && (has("<featureManager") || has("<ssl ") || has("<keyStore ")) {
        return Some("Liberty");
    }
    if name == "Security" && (tag.contains("websphere") || has("<repertoire")) {
        return Some("WebSphere");
    }
    if name == "Configure" && text.to_lowercase().contains("jetty") {
        return Some("Jetty");
    }
    let own = ["<mgt-config>", "<ike-crypto-profiles>", "<ipsec-crypto-profiles>", "<ssl-tls-service-profile>"];
    if name == "config" && (tag.contains("urldb=") || own.iter().any(|w| has(w))) {
        return Some("PAN-OS");
    }
    (name == "pfsense" || name == "opnsense").then_some("pfSense")
}

type Parsed = (Vec<Node>, Vec<(usize, String)>, Option<usize>);

/// (elements in document order, qrp:ignore comments, where reading stopped or None).
fn parse(text: &str) -> Parsed {
    let (mut nodes, mut marks, mut stack, mut pos): (Vec<Node>, Vec<(usize, String)>, Vec<usize>, usize) = (vec![], vec![], vec![], 0);
    loop {
        let Some(i) = find(text, "<", pos) else {
            let stopped = (!stack.is_empty()).then_some(text.len());
            return (nodes, marks, stopped);
        };
        if let (Some(top), true) = (stack.last(), i > pos) {
            nodes[*top].text.push((pos, unescape(&text[pos..i])));
        }
        if starts(text, "<!", i) || starts(text, "<?", i) {
            let Some(end) = past(text, i) else { return (nodes, marks, Some(i)) };
            if starts(text, "<![CDATA[", i) && !stack.is_empty() {
                nodes[*stack.last().unwrap()].text.push((i + 9, text[i + 9..end - 3].to_string()));
            } else if starts(text, "<!--", i) && text[i..end].contains(MARK) {
                marks.push((i, text[i..end].to_string()));
            }
            pos = end;
        } else if starts(text, "</", i) {
            let Some(end) = find(text, ">", i) else { return (nodes, marks, Some(i)) };
            let name = local(py_strip(&text[i + 2..end]));
            if let Some(at) = stack.iter().rposition(|n| nodes[*n].name == name) {
                stack.truncate(at);
            }
            pos = end + 1;
        } else {
            let end = name_end(text, i + 1);
            if end == i + 1 || stack.len() >= MAX_DEPTH {
                return (nodes, marks, Some(i));
            }
            let mut node = Node { name: local(&text[i + 1..end]).to_string(), parent: stack.last().copied(), at: i, attributes: vec![], text: vec![] };
            pos = end;
            while let Some((name, value, at, end)) = attribute(text, pos) {
                node.attributes.push((local(name).to_string(), unescape(value), at));
                pos = end;
            }
            while text.as_bytes().get(pos).is_some_and(|b| b" \t\n\r".contains(b)) {
                pos += 1;
            }
            nodes.push(node);
            if starts(text, "/>", pos) {
                pos += 2;
            } else if starts(text, ">", pos) {
                stack.push(nodes.len() - 1);
                pos += 1;
            } else {
                return (nodes, marks, Some(i));
            }
        }
    }
}

struct Reader<'a> {
    product: &'a str,
    nodes: &'a [Node],
    lines: Lines,
    out: Reading,
}

impl Reader<'_> {
    fn show(&mut self, pos: usize, said: &str) {
        for (n, part) in said.split('\n').enumerate() {
            if let Some(line) = self.out.lines.get_mut(self.lines.at(pos) - 1 + n) {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push_str(part);
            }
        }
    }

    /// (where it starts, the element's own text).
    fn text_of(&self, node: usize) -> (usize, String) {
        let node = &self.nodes[node];
        match node.text.iter().find(|(_, part)| !py_strip(part).is_empty()) {
            Some((start, part)) => {
                let whole: String = node.text.iter().map(|(_, t)| t.as_str()).collect();
                (start + part.len() - py_lstrip(part).len(), py_strip(&whole).to_string())
            }
            None => (node.at, String::new()),
        }
    }

    fn unread(&mut self, n: usize, setting: &str) {
        let item = (n, setting.to_string());
        if !self.out.unread.contains(&item) {
            self.out.unread.push(item);
        }
    }

    fn version(&mut self, n: usize, name: &str, setting: &str, excerpt: &str, how: Said) {
        if !self.out.protocols.iter().rev().take(12).any(|p| p["line"] == n && p["version"] == name && p["banned"] == how.banned) {
            self.out.protocols.push(oldtls::row(n, name, &format!("{} {setting}", self.product), excerpt, how));
        }
    }

    fn versions(&mut self, n: usize, setting: &str, value: &str, excerpt: &str) {
        let items: Vec<(String, String)> = all("_SIGNED", value).iter().map(|c| (c[1].to_string(), c[2].to_string())).collect();
        let off: HashSet<String> = items.iter().filter(|i| i.0 == "-").filter_map(|i| oldtls::version(&i.1, false)).collect();
        for (sign, word) in &items {
            let whole: &[&str] = match word.to_uppercase().as_str() {
                "SSL_TLS" => &ORDER[1..3],
                "SSL_TLSV2" => &ORDER[1..5],
                "SSL" if self.product == "WebSphere" => &ORDER[1..2],
                "TLS" if self.product == "WebSphere" => &ORDER[2..3],
                "ALL" if self.product == "Tomcat" && sign != "-" => &ORDER[2..],
                _ => &[],
            };
            if !whole.is_empty() {
                let note = format!(" It is one of the versions {word} stands for.");
                for name in whole.iter().filter(|v| !off.contains(**v)) {
                    self.version(n, name, setting, excerpt, Said { note: &note, ..Said::default() });
                }
            } else if let Some(name) = oldtls::version(word, false) {
                self.version(n, &name, setting, excerpt, Said { banned: sign == "-", ..Said::default() });
            } else if !["tls", "ssl", "all", "sslv2hello", "default"].contains(&word.to_lowercase().as_str()) {
                self.unread(n, setting);
            }
        }
    }

    fn add(&mut self, n: usize, family: &str, said: String, excerpt: &str, size: Option<i64>, curve: Option<String>) {
        let size = size.map_or(Value::Null, |s| json!(s));
        if self.out.rows.iter().rev().take(12).any(|r| r["line"] == n && r["algorithm"] == family && *r.get("key_size").unwrap_or(&Value::Null) == size) {
            return;
        }
        let excerpt = take_chars(&excerpt.split_whitespace().collect::<Vec<_>>().join(" "), 200);
        let row = json!({"line": n, "algorithm": family, "excerpt": excerpt, "evidence_kind": "declaration", "description": said});
        let mut row = row.as_object().unwrap().clone();
        if !size.is_null() {
            row.insert("key_size".into(), size);
        }
        if let Some(c) = curve {
            row.insert("curve".into(), json!(c));
        }
        self.out.rows.push(row);
    }

    fn act(&mut self, what: &str, pos: usize, setting: &str, value: &str, excerpt: &str, node: usize) {
        let n = self.lines.at(pos);
        let product = self.product;
        match what {
            "ciphers" => {
                let mut kept = String::new();
                if product == "WebSphere" || product == "Liberty" {
                    let gap = |c: char| crate::text::is_py_space(c) || c == ',';
                    let mut rest = value;
                    while !rest.is_empty() {
                        let word = rest.find(gap).unwrap_or(rest.len());
                        if !rest.starts_with('-') {
                            kept.push_str(&rest[..word]);
                        }
                        let after = &rest[word..];
                        let next = after.find(|c| !gap(c)).unwrap_or(after.len());
                        kept.push_str(&after[..next]);
                        rest = &after[next..];
                    }
                } else {
                    kept.push_str(value);
                }
                self.show(pos, &format!("{}=\"{kept}\"", setting.rsplit('/').next().unwrap()));
            }
            "proposals" => self.show(pos, &format!("{setting} = {value}")),
            "versions" => self.versions(n, setting, value, excerpt),
            "minimum" => {
                let known = |v: Option<String>| v.filter(|v| ORDER.contains(&v.as_str()));
                let Some(low) = known(oldtls::version(value, false)) else { return self.unread(n, setting) };
                let mut high = None;
                if product == "PAN-OS"
                    && let Some(parent) = self.nodes[node].parent
                {
                    let top = (parent + 1..self.nodes.len().min(parent + 64)).find(|i| self.nodes[*i].parent == Some(parent) && self.nodes[*i].name == "max-version");
                    high = known(top.and_then(|i| oldtls::version(&self.text_of(i).1, false)));
                }
                let place = |v: &str| ORDER.iter().position(|o| *o == v);
                let high = high.filter(|h| place(h) >= place(&low));
                for name in oldtls::allowed_from(&low, high.as_deref()) {
                    self.version(n, name, setting, excerpt, Said { lowest: Some(&low), ..Said::default() });
                }
            }
            "arguments" => {
                for c in all("_ARGUMENT", value) {
                    let name = if &c[2] == "SSL3" { Some("SSLv3".to_string()) } else { oldtls::version(&c[2], false) };
                    let Some(name) = name.filter(|v| ORDER.contains(&v.as_str())) else { continue };
                    let later = if name == "SSLv3" && &c[1] == "protocolVersion" { vec!["SSLv3"] } else { oldtls::allowed_from(&name, None) };
                    for v in later {
                        self.version(n, v, &format!("weblogic.security.SSL.{}", &c[1]), &c[0], Said { lowest: Some(&name), ..Said::default() });
                    }
                }
            }
            "algorithm" => {
                for c in all("_WORD", value) {
                    let word = &c[0];
                    if let Some(f) = one("_FAMILY", word) {
                        let family = FAMILIES[(1..=7).find(|i| f.get(*i).is_some()).unwrap() - 1];
                        self.add(n, family, format!("{family} set by {product} `{setting}`"), excerpt, None, None);
                    } else if one("_STRONG", word).is_none() {
                        self.unread(n, setting);
                    }
                }
            }
            "group" => {
                for c in all("_WORD", value) {
                    let number = one("_GROUP", &c[0]).map(|g| g[1].to_string());
                    let group = number.as_deref().and_then(|g| g.parse().ok()).and_then(crate::configrows::ike_group);
                    if let (Some((family, name, size, curve)), Some(g)) = (group, number) {
                        let said = format!("IKE key exchange group {g} ({name}, IANA IKEv2 Transform Type 4), named by {product} `{setting}`");
                        self.add(n, &family, said, excerpt, size, curve);
                    } else if one("_STRONG", &c[0]).is_none() {
                        self.unread(n, setting);
                    }
                }
            }
            "bits" => {
                if value.len() < 6 && value.bytes().all(|b| b.is_ascii_digit()) {
                    let bits: i64 = value.parse().unwrap_or(0);
                    if bits > 0 {
                        self.add(n, "DH", format!("DH parameters of {bits} bits set by {product} `{setting}`"), excerpt, Some(bits), None);
                    }
                }
            }
            "curve" => {
                if value.to_lowercase() != "none" {
                    self.show(pos, &format!("ecdh-curve {value}"));
                }
            }
            "key" => {
                // pfSense keeps the base64 of the PEM text.
                let decoded = || crate::der::b64decode_strict(value.as_bytes()).map(|b| b.iter().map(|c| *c as char).collect()).unwrap_or_default();
                let pem: String = if value.starts_with("-----BEGIN") { value.to_string() } else { decoded() };
                if let Some(block) = crate::certificates::pem_blocks(&pem).iter().find(|m| py_strip(m.label).ends_with("PRIVATE KEY")) {
                    let row = json!({"line": n, "type": format!("private key in a {product} configuration"),
                        "description": format!("private key material kept in a {product} configuration")});
                    let mut row = row.as_object().unwrap().clone();
                    row.extend(crate::certificates::load_private_key(&pem[block.start..block.end]));
                    self.out.keys.push(row);
                }
            }
            family => {
                if value.to_lowercase() == "yes" {
                    self.add(n, family, format!("{family} allowed by {product} `{setting}`"), excerpt, None, None);
                }
            }
        }
    }

    /// Set, or Call with Arg, Array and Item, of SslContextFactory's protocols and suites.
    fn jetty(&mut self, first: usize, what: &str) {
        let mut held = vec![first];
        let mut inside = HashSet::from([first]);
        for n in first + 1..self.nodes.len() {
            if !self.nodes[n].parent.is_some_and(|p| inside.contains(&p)) {
                break;
            }
            inside.insert(n);
            held.push(n);
        }
        let name = self.nodes[first].attributes.iter().find(|a| a.0 == "name").unwrap().1.clone();
        for item in held {
            if !["Set", "Arg", "Item"].contains(&self.nodes[item].name.as_str()) {
                continue;
            }
            let (pos, value) = self.text_of(item);
            if value.is_empty() {
                continue;
            }
            let excerpt = format!("{name}: {value}");
            match what {
                "includeciphersuites" => self.act("ciphers", pos, &name, &value, &excerpt, item),
                "protocol" | "includeprotocols" => self.act("versions", pos, &name, &value, &excerpt, item),
                "excludeprotocols" => {
                    for word in value.split(',') {
                        if let Some(v) = oldtls::version(py_strip(word), false) {
                            let n = self.lines.at(pos);
                            self.version(n, &v, &name, &excerpt, Said { banned: true, ..Said::default() });
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn read(lines: &[String], product: &'static str) -> Reading {
    let text = lines.join("\n");
    let (nodes, marks, stopped) = parse(&text);
    let out = Reading { lines: vec![String::new(); lines.len()], ..Reading::default() };
    let mut r = Reader { product, nodes: &nodes, lines: Lines::new(text.as_bytes()), out };
    let (attributes, texts) = (t()["attributes"].get(product), t()["texts"].get(product));
    for (i, node) in nodes.iter().enumerate() {
        for (name, value, pos) in &node.attributes {
            let what = attributes.and_then(|a| a.get(format!("{}@{name}", node.name)).or_else(|| a.get(format!("@{name}")))).and_then(Value::as_str);
            if let (Some(what), false) = (what, py_strip(value).is_empty()) {
                r.act(what, *pos, name, value, &format!("{name}=\"{value}\""), i);
            }
        }
        if let Some(texts) = texts {
            let mut names = vec![node.name.as_str()];
            let mut above = node.parent;
            while let (Some(p), true) = (above, names.len() < 5) {
                names.push(nodes[p].name.as_str());
                above = nodes[p].parent;
            }
            names.reverse();
            for from in 0..names.len() {
                let at = names[from..].join("/");
                if let Some(what) = texts.get(&at).and_then(Value::as_str) {
                    let (pos, value) = r.text_of(i);
                    if !value.is_empty() {
                        let setting = at.replace("/entry", "");
                        let setting = setting.strip_suffix("/member").unwrap_or(&setting);
                        r.act(what, pos, setting, &value, &format!("<{0}>{value}</{0}>", node.name), i);
                    }
                    break;
                }
            }
        }
        if product == "Jetty"
            && (node.name == "Set" || node.name == "Call")
            && let Some((_, name, _)) = node.attributes.iter().find(|a| a.0 == "name")
            && let Some(c) = one("_JETTY", name)
        {
            r.jetty(i, &c[1].to_lowercase());
        }
    }
    for (pos, comment) in &marks {
        r.show(*pos, comment);
    }
    if let Some(at) = stopped {
        let n = r.lines.at(at);
        r.unread(n, "XML from this line on");
    }
    r.out
}

/// Adds the reading's rows; a row of the same family on the same line gives way to it.
pub fn report(r: &mut crate::scan::ScanResult, rel_path: &str, in_test: bool, reading: Reading) {
    let ours: HashSet<(usize, String)> = reading.rows.iter().map(|w| (w["line"].as_u64().unwrap() as usize, w["algorithm"].as_str().unwrap().to_string())).collect();
    r.source_findings.retain(|f| f.path != rel_path || !ours.contains(&(f.line, f.algorithm.clone())));
    for mut row in reading.rows {
        row.insert("path".into(), json!(rel_path));
        row.insert("in_test_code".into(), json!(in_test));
        r.source_findings.push(crate::scan::finding(row, in_test));
    }
    for mut p in reading.protocols {
        p.insert("path".into(), json!(rel_path));
        r.protocols.push(p);
    }
    for mut k in reading.keys {
        k.insert("path".into(), json!(rel_path));
        r.embedded_keys.push(k);
    }
    let mut unread = reading.unread;
    unread.sort();
    r.material_problems.extend(unread.into_iter().map(|(n, setting)| json!({"path": rel_path, "line": n, "label": setting, "reason": "setting_not_decoded"})));
}
