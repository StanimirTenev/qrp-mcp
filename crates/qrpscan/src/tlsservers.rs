//! `tlsservers.py` (row 1058): which TLS server has no key-exchange group set, server by server. The
//! rules and their sources are in the Python module.

use crate::text::{decode_text_replace, splitlines};
use crate::tlsplaces::nginx_statements;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

const DEPTH: usize = 10;

struct P {
    block: Regex,
    server: Regex,
    listen: Regex,
    ssl_on: Regex,
    vhost: Regex,
    vhost_end: Regex,
    engine: Regex,
    include: Regex,
}

fn p() -> &'static P {
    static X: OnceLock<P> = OnceLock::new();
    X.get_or_init(|| P {
        block: Regex::new(r"^\s*([A-Za-z_]+)\b[^{]*\{").unwrap(),
        server: Regex::new(r"^\s*server\s*\{").unwrap(),
        listen: Regex::new(r"^\s*listen\s+([^;]+);").unwrap(),
        ssl_on: Regex::new(r"^\s*ssl\s+on\s*;").unwrap(),
        vhost: Regex::new(r"(?i)^\s*<VirtualHost\b").unwrap(),
        vhost_end: Regex::new(r"(?i)^\s*</VirtualHost\s*>").unwrap(),
        engine: Regex::new(r"(?i)^\s*SSLEngine\s+(\w+)").unwrap(),
        include: Regex::new(r"^\s*(include|Include|IncludeOptional|\.include|import)\b\s*=?\s*(.+?)\s*;?\s*$").unwrap(),
    })
}

/// A server with no group set: `line` to `end` is its place in the file.
pub struct Open {
    pub path: String,
    pub line: usize,
    pub end: usize,
    pub server: &'static str,
}

#[derive(Clone, Default)]
struct Server {
    line: usize,
    end: usize,
    server: &'static str,
    context: String,
    tls: bool,
    listen: bool,
    engine: String,
    group: bool,
    includes: Vec<String>,
    place: bool,
}

/// `_File`: the servers of one configuration file, and what is set around them, by context.
#[derive(Default)]
struct File {
    servers: Vec<Server>,
    group: BTreeSet<String>,
    includes: Vec<(String, String)>,
}

/// `_sets_group`
fn sets_group(statement: &str) -> bool {
    let Some((_, end, _)) = crate::assets::group_setting(statement) else { return false };
    if crate::listeners::upstream_hop(statement).is_some() {
        return false;
    }
    let value = statement[end..].trim_matches(|c| " \t\"'=:;".contains(c)).to_lowercase();
    !value.is_empty() && value != "auto"
}

fn context_of(stack: &[String]) -> String {
    stack.iter().find(|b| matches!(b.as_str(), "http" | "stream" | "mail")).cloned().unwrap_or_default()
}

/// `_read`
fn read(lines: &[String], group_lines: &BTreeSet<usize>, tls_lines: &BTreeSet<usize>) -> File {
    let x = p();
    let mut out = File::default();
    let mut stack: Vec<String> = vec![];
    let mut server: Option<Server> = None;
    let mut depth = 0;
    let mut around = String::new();
    for (i, raw) in lines.iter().enumerate() {
        let n = i + 1;
        let words: Vec<&str> = raw.split('#').next().unwrap().split_whitespace().collect();
        if words.first() == Some(&"bind") && words.contains(&"ssl") {
            out.servers.push(Server { line: n, end: n, server: "HAProxy bind", tls: true, group: group_lines.contains(&n) && words.contains(&"curves"), ..Default::default() });
            continue;
        }
        for st in nginx_statements(raw) {
            if server.is_none() && (x.server.is_match(st) || x.vhost.is_match(st)) {
                let nginx = !x.vhost.is_match(st);
                server = Some(Server { line: n, server: if nginx { "nginx server" } else { "Apache VirtualHost" }, context: context_of(&stack), ..Default::default() });
                depth = stack.len();
            }
            if let Some(b) = x.block.captures(st) {
                stack.push(b[1].to_string());
            } else if st.trim() == "}" {
                stack.pop();
            }
            if group_lines.contains(&n) && sets_group(st) {
                match server.as_mut() {
                    Some(s) => s.group = true,
                    None => {
                        out.group.insert(context_of(&stack));
                    }
                }
            }
            if let Some(m) = x.include.captures(st).filter(|m| matches!(&m[1], "include" | "Include" | "IncludeOptional")) {
                let target = m[2].trim().trim_end_matches(';').trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                if !target.is_empty() {
                    match server.as_mut() {
                        Some(s) => s.includes.push(target),
                        None => out.includes.push((context_of(&stack), target)),
                    }
                }
            }
            if let Some(m) = x.engine.captures(st) {
                *server.as_mut().map(|s| &mut s.engine).unwrap_or(&mut around) = m[1].to_lowercase();
            }
            let mut closed = false;
            if let Some(s) = server.as_mut() {
                if let Some(m) = x.listen.captures(st) {
                    s.listen = true;
                    if m[1].split_whitespace().skip(1).any(|w| w == "ssl" || w == "quic") {
                        s.tls = true;
                    }
                }
                if x.ssl_on.is_match(st) {
                    s.tls = true;
                }
                let nginx = s.server.starts_with("nginx");
                if tls_lines.contains(&n) && !s.listen && nginx {
                    s.place = true;
                }
                closed = if nginx { stack.len() <= depth && st.contains('}') } else { x.vhost_end.is_match(st) };
            }
            if closed {
                let mut s = server.take().unwrap();
                s.end = n;
                out.servers.push(s);
            }
        }
    }
    if let Some(mut s) = server {
        s.end = lines.len();
        out.servers.push(s);
    }
    for s in out.servers.iter_mut() {
        if s.server.starts_with("Apache") {
            let named = tls_lines.range(s.line..=s.end).next().is_some();
            let on = [s.engine.as_str(), around.as_str(), if named { "on" } else { "" }].into_iter().find(|e| !e.is_empty()).unwrap_or("");
            s.tls = !on.is_empty() && on != "off";
        } else if s.place && !s.listen {
            s.tls = true;
        }
    }
    out.servers.retain(|s| s.tls);
    out
}

type Node = (String, String);

/// `_Includes`: which file, in which context of it, has a group set for what it holds.
struct Includes<'a> {
    read: &'a BTreeSet<String>,
    root: &'a Path,
    resolved: HashMap<(String, String), Vec<String>>,
    has: HashSet<Node>,
    parents: HashMap<String, HashSet<Node>>,
    given: HashSet<String>,
}

impl<'a> Includes<'a> {
    fn new(files: &BTreeMap<String, File>, read: &'a BTreeSet<String>, root: &'a Path) -> Self {
        let mut me = Includes { read, root, resolved: HashMap::new(), has: HashSet::new(), parents: HashMap::new(), given: HashSet::new() };
        let mut links: BTreeMap<Node, Vec<Vec<String>>> = BTreeMap::new();
        for (rel, f) in files {
            for (context, target) in &f.includes {
                let found = me.of(rel, target);
                links.entry((rel.clone(), context.clone())).or_default().push(found);
            }
            me.has.extend(f.group.iter().map(|c| (rel.clone(), c.clone())));
        }
        for _ in 0..DEPTH {
            let more: Vec<Node> = links
                .iter()
                .filter(|(node, lists)| !me.has.contains(*node) && lists.iter().flatten().any(|child| me.has.contains(&(child.clone(), String::new()))))
                .map(|(node, _)| node.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            me.has.extend(more);
        }
        for (node, lists) in &links {
            for child in lists.iter().flatten().filter(|c| **c != node.0) {
                me.parents.entry(child.clone()).or_default().insert(node.clone());
            }
        }
        for _ in 0..DEPTH {
            let more: Vec<String> = me
                .parents
                .iter()
                .filter(|(child, nodes)| !me.given.contains(*child) && nodes.iter().all(|n| me.has.contains(n) || n.1.is_empty() && me.given.contains(&n.0)))
                .map(|(child, _)| child.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            me.given.extend(more);
        }
        me
    }

    fn of(&mut self, rel: &str, target: &str) -> Vec<String> {
        let here = rel.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
        let key = (target.to_string(), here.clone());
        if let Some(found) = self.resolved.get(&key) {
            return found.clone();
        }
        let files_of = |target: &str| -> (String, Vec<String>) {
            let got = crate::adaptive::resolve(target, rel, self.read, self.root, None);
            let files = got.get("files").and_then(Value::as_array).into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
            (got["status"].as_str().unwrap_or("").to_string(), files)
        };
        let mut found = files_of(target).1;
        if target.starts_with('/') {
            // Written for the machine it is installed on: the same place beside this file.
            let parts: Vec<&str> = target.split('/').collect();
            for i in 1..parts.len() {
                let (status, files) = files_of(&parts[i..].join("/"));
                found = files.into_iter().filter(|f| status == "followed" && (here.is_empty() || f.starts_with(&format!("{here}/")))).collect();
                if !found.is_empty() {
                    break;
                }
            }
        }
        self.resolved.insert(key, found.clone());
        found
    }

    fn settled(&mut self, rel: &str, server: &Server) -> bool {
        if server.group || self.has.contains(&(rel.to_string(), server.context.clone())) || server.context.is_empty() && self.given.contains(rel) {
            return true;
        }
        server.includes.iter().any(|target| self.of(rel, target).into_iter().any(|child| self.has.contains(&(child, String::new()))))
    }
}

/// `not_settled`
pub fn not_settled(doc: &Value, root: &Path) -> Vec<Open> {
    let mut groups: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut places: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let at = |v: &Value| (v["path"].as_str().unwrap_or("").to_string(), v["line"].as_u64().unwrap_or(0) as usize);
    for place in doc["tls_termination"]["configured_in"].as_array().into_iter().flatten() {
        let (path, line) = at(place);
        (if place["basis"] == "configured_group" { &mut groups } else { &mut places }).entry(path).or_default().insert(line);
    }
    let decided: HashSet<(String, usize)> = doc["evidence"]["protocols"].as_array().into_iter().flatten().filter(|a| a["policy"].as_str().is_some_and(|p| !p.is_empty())).map(at).collect();
    let read_files: Vec<String> = doc["files_read"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
    let mut files: BTreeMap<String, File> = BTreeMap::new();
    let mut lines_of: HashMap<String, Vec<String>> = HashMap::new();
    let none = BTreeSet::new();
    for rel in &read_files {
        let config = crate::tail::is_config(rel);
        if !(config || groups.contains_key(rel) || places.contains_key(rel)) {
            continue;
        }
        let Ok(raw) = std::fs::read(root.join(rel)) else { continue };
        let lines = splitlines(&decode_text_replace(&raw));
        if config {
            files.insert(rel.clone(), read(&lines, groups.get(rel).unwrap_or(&none), places.get(rel).unwrap_or(&none)));
        }
        lines_of.insert(rel.clone(), lines);
    }
    let all: BTreeSet<String> = read_files.iter().cloned().collect();
    let mut links = Includes::new(&files, &all, root);
    let mut out = vec![];
    for (rel, f) in &files {
        for s in &f.servers {
            if !links.settled(rel, s) {
                out.push(Open { path: rel.clone(), line: s.line, end: s.end, server: s.server });
            }
        }
    }
    let blocks = files.values().any(|f| !f.servers.is_empty());
    for (rel, held) in &places {
        // Its servers are asked, or the servers of the files that include it.
        let Some(lines) = lines_of.get(rel) else { continue };
        if files.get(rel).is_some_and(|f| !f.servers.is_empty()) || blocks && links.parents.contains_key(rel) {
            continue;
        }
        let ours = |n: &usize| lines.get(n.wrapping_sub(1)).is_some_and(|l| crate::listeners::upstream_hop(l).is_none());
        let own = held.iter().copied().find(|n| !decided.contains(&(rel.clone(), *n)) && ours(n));
        let set_here = groups.get(rel).is_some_and(|g| g.iter().any(ours));
        if let Some(line) = own.filter(|_| !set_here && !links.given.contains(rel) && !links.has.contains(&(rel.clone(), String::new()))) {
            out.push(Open { path: rel.clone(), line, end: lines.len(), server: "TLS settings of this file" });
        }
    }
    // A server of the test code does not answer for the product; alone, it is what there is.
    let test = |rel: &String| crate::claim::claim().in_test_code(rel);
    if places.keys().chain(groups.keys()).any(|rel| !test(rel)) {
        out.retain(|x| !test(&x.path));
    }
    out.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
    out
}
