//! scan.py's `_tls_client_groups` (row 530: the groups the client side of a TLS connection asks
//! for) and `_trust_stores` (rows 517, 556: the places that load a trust store).

use crate::tlsnames::t2c;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::OnceLock;

type Caps<'a> = fancy_regex::Captures<'a, str>;

fn rx(name: &str) -> &'static Regex {
    static C: OnceLock<HashMap<String, Regex>> = OnceLock::new();
    &C.get_or_init(|| {
        t2c()["tlsclients"]["rx"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), crate::pyre::compile(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).unwrap()))
            .collect()
    })[name]
}

fn g<'a>(c: &Caps<'a>, i: usize) -> Option<&'a str> {
    c.get(i).map(|m| m.as_str())
}

fn search<'a>(name: &str, s: &'a str) -> Option<Caps<'a>> {
    rx(name).captures(s).ok().flatten()
}

fn at_start<'a>(name: &str, s: &'a str) -> Option<Caps<'a>> {
    search(name, s).filter(|c| c.get(0).unwrap().start() == 0)
}

/// `Path.read_text(encoding="utf-8", errors="replace")`: universal newlines.
fn read_text(root: &Path, rel: &str) -> Option<String> {
    std::fs::read(root.join(rel)).ok().map(|raw| crate::text::decode_text_replace(&raw).replace("\r\n", "\n").replace('\r', "\n"))
}

fn suffix(rel: &str) -> String {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => name[i..].to_lowercase(),
        _ => String::new(),
    }
}

/// `_tls_client_groups`
pub fn tls_client_groups(doc: &Value, root: &Path) -> Value {
    let files_read: Vec<String> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    let per_file = |rel: &String| -> Vec<Value> {
        let rel = rel.as_str();
        let mut places = vec![];
        let sfx = suffix(rel);
        let Some(text) = read_text(root, rel) else { return places };
        if !["curves", "ssl_conf_command", "set_ecdh_curve", "CurvePreferences"].iter().any(|w| text.contains(w)) {
            return places;
        }
        let mut side = "client side by the setting";
        if sfx == ".py" {
            if !(search("_PY_CLIENT", &text).is_some() && search("_PY_SERVER", &text).is_none()) {
                return places;
            }
            side = "client: the file connects as a client and serves nothing";
        }
        if sfx == ".go" {
            if !(search("_GO_CLIENT", &text).is_some() && search("_GO_SERVER", &text).is_none()) {
                return places;
            }
            side = "client: the file connects as a client and serves nothing";
        }
        for (i, line) in crate::text::splitlines(&text).iter().enumerate() {
            let stripped = crate::text::py_lstrip(line);
            if stripped.starts_with('#') || stripped.starts_with("//") || stripped.starts_with(';') {
                continue;
            }
            let found: Option<(String, Vec<String>)> = if sfx == ".py" {
                search("_CLIENT_PYTHON", line).map(|m| ("set_ecdh_curve".into(), vec![g(&m, 1).unwrap().to_string()]))
            } else if sfx == ".go" {
                search("_CLIENT_GO", line).map(|m| {
                    let groups = g(&m, 1).unwrap().split(',').map(crate::text::py_strip).filter(|s| !s.is_empty()).map(|s| s.strip_prefix("tls.").unwrap_or(s).to_string()).collect();
                    ("CurvePreferences".into(), groups)
                })
            } else if let Some(m) = at_start("_CLIENT_HAPROXY", line) {
                Some((format!("{} ... curves", g(&m, 1).unwrap()), g(&m, 2).unwrap().split(':').map(str::to_string).collect()))
            } else if let Some(m) = at_start("_CLIENT_HAPROXY_DEFAULT", line) {
                Some((g(&m, 1).unwrap().to_string(), g(&m, 2).unwrap().split(':').map(str::to_string).collect()))
            } else if let Some(m) = at_start("_CLIENT_NGINX", line) {
                Some((format!("{} {}", g(&m, 1).unwrap(), g(&m, 2).unwrap()), g(&m, 3).unwrap().split(':').map(str::to_string).collect()))
            } else {
                search("_CLIENT_CURL", line).map(|m| ("curl --curves".to_string(), g(&m, 1).unwrap().split(':').map(str::to_string).collect()))
            };
            if let Some((setting, groups)) = found {
                places.push(json!({"path": rel, "line": i + 1, "setting": setting, "side": side,
                    "groups": groups.iter().filter(|g| !g.is_empty()).map(|g| crate::tlsplaces::group_entry(g)).collect::<Vec<_>>(),
                    "in_test_code": crate::claim::claim().in_test_code(rel)}));
            }
        }
        places
    };
    let places: Vec<Value> = crate::text::par_map(&files_read, per_file).into_iter().flatten().collect();
    if places.is_empty() {
        return Value::Null;
    }
    json!({"meaning": t2c()["tlsclients"]["CLIENT_GROUPS_MEANING"], "meet_a_listener": "not established", "count": places.len(), "places": places})
}

fn trust_place(rel: &str, n: usize, setting: &str, named: Option<&str>, read: &BTreeSet<String>, anchors: &BTreeMap<String, Vec<Value>>, linked: Option<Vec<String>>) -> Value {
    let linked: Vec<String> = linked.unwrap_or_else(|| match named {
        Some(nm) if !nm.is_empty() && !nm.starts_with('/') => {
            [nm.to_string(), crate::tlsplaces::dir_join(rel, nm)].into_iter().filter(|c| read.contains(c)).collect::<BTreeSet<_>>().into_iter().collect()
        }
        _ => vec![],
    });
    let mut found = vec![];
    for f in &linked {
        for a in anchors.get(f).into_iter().flatten() {
            let mut m = Map::new();
            m.insert("path".into(), a["path"].clone());
            m.insert("line".into(), a["line"].clone());
            m.insert("family".into(), a["algorithm"].clone());
            for k in ["key_size", "curve"] {
                if let Some(v) = a.get(k) {
                    m.insert(k.into(), v.clone());
                }
            }
            m.insert("subject".into(), a["certificate"].get("subject").cloned().unwrap_or(Value::Null));
            m.insert("self_signed".into(), a["certificate"].get("self_signed").cloned().unwrap_or(Value::Null));
            found.push(Value::Object(m));
        }
    }
    json!({"path": rel, "line": n, "in_test_code": crate::claim::claim().in_test_code(rel), "setting": setting, "file": named,
        "file_read": linked, "outside_the_tree": named.is_some_and(|n| n.starts_with('/')), "anchors": found})
}

/// `_trust_stores`
pub fn trust_stores(doc: &Value, root: &Path) -> Value {
    let files_read: Vec<&str> = doc["files_read"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let read: BTreeSet<String> = files_read.iter().map(|s| s.to_string()).collect();
    let mut anchors: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for r in doc["evidence"]["source_code"].as_array().into_iter().flatten() {
        if r.get("certificate").is_some_and(|c| !c.is_null() && c != &json!({})) && r.get("certificate_role").and_then(Value::as_str) == Some("subject_public_key") {
            anchors.entry(r["path"].as_str().unwrap_or("").to_string()).or_default().push(r.clone());
        }
    }
    let owned: Vec<String> = files_read.iter().map(|s| s.to_string()).collect();
    let per_file = |rel: &String| -> Vec<Value> {
        let rel = rel.as_str();
        let mut places = vec![];
        let sfx = match rel.rfind('.') {
            Some(i) => rel[i + 1..].to_lowercase(),
            None => String::new(),
        };
        if sfx != "py" && sfx != "go" && !crate::tail::is_config(rel) {
            return places;
        }
        let Some(text) = read_text(root, rel) else { return places };
        let lines = crate::text::splitlines(&text);
        let android = sfx == "xml" && lines.iter().any(|t| t.contains("<network-security-config"));
        if android {
            // Row 556: <certificates src>; a raw resource is res/raw/<name>.* beside res/xml/.
            let res = crate::signkeys::dirname(&crate::signkeys::dirname(rel));
            let joined = lines.join("\n");
            let without = rx("_XML_COMMENT").replace_all(&joined, |c: &Caps| c.get(0).unwrap().as_str().chars().map(|ch| if ch == '\n' { '\n' } else { ' ' }).collect::<String>()).into_owned();
            for m in rx("NSC_CERTIFICATES").captures_iter(without.as_str()).filter_map(Result::ok) {
                let n = without[..m.get(0).unwrap().start()].matches('\n').count() + 1;
                let src = g(&m, 1).unwrap();
                let raw_dir = if res.is_empty() { "raw".to_string() } else { format!("{res}/raw") };
                let linked: Vec<String> = if let Some(name) = src.strip_prefix("@raw/") {
                    read.iter()
                        .filter(|f| {
                            let parent = crate::signkeys::dirname(f);
                            let stem = { let b = f.rsplit('/').next().unwrap(); match b.rfind('.') { Some(i) if i > 0 && i + 1 < b.len() => &b[..i], _ => b } };
                            parent == raw_dir && stem == name
                        })
                        .cloned()
                        .collect()
                } else {
                    vec![]
                };
                places.push(trust_place(rel, n, "certificates src (Android network security configuration)", Some(src), &read, &anchors, Some(linked)));
            }
        }
        for (i, line) in lines.iter().enumerate() {
            let n = i + 1;
            let mut loads: Vec<(String, Option<String>)> = vec![];
            if sfx == "py" {
                if let Some(m) = search("_TRUST_PYTHON", line) {
                    loads.push((g(&m, 1).or(g(&m, 3)).unwrap().to_string(), g(&m, 2).or(g(&m, 4)).map(str::to_string)));
                }
            }
            if sfx == "go" {
                if let Some(m) = search("_TRUST_GO", line) {
                    let found: Vec<String> = lines[n.saturating_sub(11)..n].iter().filter_map(|l| search("_GO_READ_FILE", l).map(|f| g(&f, 1).unwrap().to_string())).collect();
                    loads.push((g(&m, 1).unwrap().to_string(), found.last().cloned()));
                }
            }
            if android && line.contains("<certificates") {
            } else if sfx != "py" && sfx != "go" {
                let statements: Vec<&str> = if line.contains("_certificate") { crate::tlsplaces::nginx_statements(line) } else { vec![line.split('#').next().unwrap()] };
                for st in statements {
                    if let Some(m) = at_start("_TRUST_NGINX", st) {
                        loads.push((g(&m, 1).or(g(&m, 3)).unwrap().to_string(), g(&m, 2).or(g(&m, 4)).map(str::to_string)));
                    }
                }
            }
            for (setting, named) in loads {
                places.push(trust_place(rel, n, &setting, named.as_deref(), &read, &anchors, None));
            }
        }
        places
    };
    let places: Vec<Value> = crate::text::par_map(&owned, per_file).into_iter().flatten().collect();
    if places.is_empty() {
        return Value::Null;
    }
    json!({"meaning": t2c()["tlsclients"]["TRUST_STORES_MEANING"], "count": places.len(), "places": places})
}
