//! qrp-mcp 0.60.0 `assets.image_pins`, `dockerfile_pins` and `library_support` (row 41, 110):
//! a pinned TLS server image and whether it can negotiate the hybrid groups the tree configures.

use crate::pyre;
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

const TLS_SERVER_IMAGES: &[&str] = &["nginx", "haproxy", "httpd", "traefik", "caddy", "envoy", "openresty"];
const OPENSSL_35_HYBRIDS: [&str; 3] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];

#[derive(Clone, Debug)]
pub struct Pin {
    pub path: String,
    pub line: usize,
    pub image: String,
    pub name: String,
    pub tag: String,
    pub mounts: Vec<String>,
}

fn indent(t: &str) -> usize {
    t.chars().count() - t.trim_start().chars().count()
}

fn meaningful(t: &str) -> bool {
    !t.trim().is_empty() && !t.trim_start().starts_with('#')
}

/// `posixpath.normpath`
fn normpath(p: &str) -> String {
    let abs = p.starts_with('/');
    let mut out: Vec<&str> = vec![];
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !abs {
                    out.push("..");
                }
            }
            x => out.push(x),
        }
    }
    let s = out.join("/");
    if abs { format!("/{s}") } else if s.is_empty() { ".".into() } else { s }
}

fn last_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap()
}

pub fn image_pins(rel_path: &str, lines: &[String]) -> Vec<Pin> {
    let image_line = re!(r#"^(\s*)(?:-\s+)?image:\s*["']?([A-Za-z0-9][\w./-]*?):([A-Za-z0-9_][\w.-]*)["']?\s*(?:#.*)?$"#);
    let volume_item = re!(r#"^\s*-\s+["']?([^\s"':]+):(/[^\s"':]*)(?::\w+)?["']?\s*$"#);
    let base = rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut pins = vec![];
    for (i, text) in lines.iter().enumerate() {
        let Ok(Some(m)) = image_line.captures(text.as_str()) else { continue };
        if !TLS_SERVER_IMAGES.contains(&last_name(&m[2])) {
            continue;
        }
        let (name, tag) = (m[2].to_string(), m[3].to_string());
        let level = m[1].chars().count();
        let number = i + 1;
        let mut first = number - 1;
        while first > 0 && !(meaningful(&lines[first - 1]) && indent(&lines[first - 1]) < level) {
            first -= 1;
        }
        let mut last = number;
        while last < lines.len() && !(meaningful(&lines[last]) && indent(&lines[last]) < level) {
            last += 1;
        }
        let mut mounts = vec![];
        let mut in_volumes = false;
        for inner in &lines[first..last] {
            if !meaningful(inner) {
                continue;
            }
            if indent(inner) == level {
                in_volumes = inner.trim().starts_with("volumes:");
                continue;
            }
            if !in_volumes {
                continue;
            }
            if let Ok(Some(v)) = volume_item.captures(inner.as_str()) {
                let src = &v[1];
                if !src.starts_with('/') && (src.starts_with('.') || src.contains('/')) {
                    let joined = if base.is_empty() { src.to_string() } else { format!("{base}/{src}") };
                    mounts.push(normpath(&joined));
                }
            }
        }
        pins.push(Pin { path: rel_path.into(), line: number, image: format!("{name}:{tag}"), name: last_name(&name).into(), tag, mounts });
    }
    pins
}

pub fn dockerfile_pins(rel_path: &str, lines: &[String]) -> Vec<Pin> {
    let from = re!(r"^\s*FROM\s+(?:--platform=\S+\s+)?([A-Za-z0-9][\w./-]*?):([A-Za-z0-9_][\w.-]*)(?:@\S+)?(?:\s+AS\s+\S+)?\s*$", "i");
    let mut pins = vec![];
    for (i, text) in lines.iter().enumerate() {
        let Ok(Some(m)) = from.captures(text.as_str()) else { continue };
        if TLS_SERVER_IMAGES.contains(&last_name(&m[1])) {
            pins.push(Pin { path: rel_path.into(), line: i + 1, image: format!("{}:{}", &m[1], &m[2]), name: last_name(&m[1]).into(), tag: m[2].to_string(), mounts: vec![] });
        }
    }
    pins
}

pub fn library_support(pins: &[Pin], hybrids: &[(String, usize, String)], files_read: &[String]) -> Vec<Map<String, Value>> {
    if hybrids.is_empty() {
        return vec![];
    }
    let groups: Vec<String> = hybrids.iter().map(|h| h.2.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let read: BTreeSet<&String> = files_read.iter().collect();
    let places: Vec<(String, usize, String)> = hybrids.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
    let mut out = vec![];
    for pin in pins {
        let library = (pin.name == "nginx" && pin.tag == "1.24.0").then_some((
            "OpenSSL 1.1.1 (Debian bullseye)",
            "docker-nginx 1.24.0 stable/debian/Dockerfile is FROM debian:bullseye-slim; bullseye's openssl is 1.1.1w",
        ));
        let mut served: BTreeSet<String> = pin.mounts.iter().filter(|m| read.contains(m)).cloned().collect();
        for f in &read {
            if pin.mounts.iter().any(|m| f.starts_with(&format!("{m}/"))) {
                served.insert((*f).clone());
            }
        }
        let serving: Vec<String> = places.iter().filter(|(p, _, _)| served.contains(p)).map(|(p, n, _)| format!("{p}:{n}")).collect();
        let mut item = Map::new();
        item.insert("path".into(), json!(pin.path));
        item.insert("line".into(), json!(pin.line));
        item.insert("image".into(), json!(pin.image));
        item.insert("basis".into(), json!("pinned_image"));
        item.insert("groups".into(), json!(groups));
        item.insert("group_places".into(), json!(places.iter().map(|(p, n, _)| format!("{p}:{n}")).collect::<Vec<_>>()));
        item.insert("serves".into(), json!(served.iter().collect::<Vec<_>>()));
        item.insert("serves_group_places".into(), json!(serving));
        let mut said;
        if let Some((lib, source)) = library {
            let unknown: Vec<&String> = groups.iter().filter(|g| OPENSSL_35_HYBRIDS.contains(&g.as_str())).collect();
            item.insert("tls_library".into(), json!(lib));
            item.insert("support".into(), json!("not_supported"));
            item.insert("not_negotiable".into(), json!(unknown));
            item.insert("source".into(), json!(source));
            let u = if unknown.is_empty() { "them".to_string() } else { unknown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ") };
            said = format!("{} is pinned here, and its TLS library is {lib} ({source}). OpenSSL added {} in 3.5.0, so a server on this image cannot negotiate {u}, which this tree configures; it may refuse the setting or run with a classical group instead.", pin.image, OPENSSL_35_HYBRIDS.join(", "));
            let rest: Vec<&String> = groups.iter().filter(|g| !OPENSSL_35_HYBRIDS.contains(&g.as_str())).collect();
            if !rest.is_empty() {
                said += &format!(" For {} support in that library is not established here.", rest.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "));
            }
        } else {
            item.insert("tls_library".into(), Value::Null);
            item.insert("support".into(), json!("not_established"));
            said = format!("{} is pinned here. Which TLS library and version that image carries is not established by this scan, so whether it can negotiate {}, which this tree configures, is not established either.", pin.image, groups.join(", "));
        }
        if pin.mounts.is_empty() {
            said += " Which configuration this image serves is not joined here.";
        } else if !serving.is_empty() {
            said += " Its compose service mounts a configuration that names the group.";
        } else if !served.is_empty() {
            said += " Its compose service mounts configuration from this tree that names no hybrid group.";
        } else {
            said += " What its compose service mounts was not read in this scan.";
        }
        item.insert("description".into(), json!(said));
        out.push(item);
    }
    out
}

// -- row 489: kms_references, _link_kms_keys ----------------------------------------------------

/// `kms_references`: the KMS aliases a file writes, and in Terraform the aliases and keys it declares.
pub fn kms_references(rel_path: &str, lines: &[String], terraform: bool) -> Vec<Map<String, Value>> {
    let alias_re = re!(r"(?<![\w/-])alias/[\w/+=,.@-]+");
    let block_re = re!(r#"^\s*resource\s+"(aws_kms_key|aws_kms_alias)"\s+"([\w-]+)""#);
    let any_block = re!(r"^\s*(?:resource|data|module|variable|output|locals)\b");
    let spec_re = re!(r#"^\s*(?:customer_master_key_spec|key_spec)\s*=\s*"(\w+)""#);
    let name_re = re!(r#"^\s*name\s*=\s*"(alias/[^"]+)""#);
    let target_re = re!(r"^\s*target_key_id\s*=\s*aws_kms_key\.([\w-]+)\.(?:key_id|arn|id)\b");
    let mut out: Vec<Map<String, Value>> = vec![];
    let mut block: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        if terraform {
            let start = block_re.captures(line.as_str()).ok().flatten();
            if start.is_some() || any_block.is_match(line).unwrap_or(false) {
                block = None;
            }
            if let Some(s) = start {
                let mut b = Map::new();
                b.insert("kind".into(), json!(format!("tf_{}", &s[1][4..])));
                b.insert("path".into(), json!(rel_path));
                b.insert("line".into(), json!(number));
                b.insert("name".into(), json!(&s[2]));
                out.push(b);
                block = Some(out.len() - 1);
                continue;
            }
            if let Some(bi) = block {
                let b = &mut out[bi];
                let kind = b["kind"].as_str().unwrap().to_string();
                if kind == "tf_kms_key" {
                    if let Ok(Some(m)) = spec_re.captures(line.as_str()) {
                        b.insert("spec".into(), json!(&m[1]));
                        b.insert("line".into(), json!(number));
                    }
                } else if let Ok(Some(m)) = name_re.captures(line.as_str()) {
                    b.insert("alias".into(), json!(&m[1]));
                    b.insert("line".into(), json!(number));
                } else if let Ok(Some(m)) = target_re.captures(line.as_str()) {
                    b.insert("target".into(), json!(&m[1]));
                }
                continue;
            }
        }
        for m in alias_re.find_iter(line).filter_map(Result::ok) {
            let mut a = Map::new();
            a.insert("kind".into(), json!("alias"));
            a.insert("path".into(), json!(rel_path));
            a.insert("line".into(), json!(number));
            a.insert("alias".into(), json!(m.as_str()));
            out.push(a);
        }
    }
    out
}

const COMPOSITES: &[&str] = &[
    "id-MLDSA44-RSA2048-PSS-SHA256", "id-MLDSA44-RSA2048-PKCS15-SHA256", "id-MLDSA44-Ed25519-SHA512", "id-MLDSA44-ECDSA-P256-SHA256",
    "id-MLDSA65-RSA3072-PSS-SHA512", "id-MLDSA65-RSA3072-PKCS15-SHA512", "id-MLDSA65-RSA4096-PSS-SHA512", "id-MLDSA65-RSA4096-PKCS15-SHA512",
    "id-MLDSA65-ECDSA-P256-SHA512", "id-MLDSA65-ECDSA-P384-SHA512", "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "id-MLDSA65-Ed25519-SHA512",
    "id-MLDSA87-ECDSA-P384-SHA512", "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", "id-MLDSA87-Ed448-SHAKE256", "id-MLDSA87-RSA3072-PSS-SHA512",
    "id-MLDSA87-RSA4096-PSS-SHA512", "id-MLDSA87-ECDSA-P521-SHA512",
];

fn spec_half(spec: &str) -> Option<(&'static str, &'static str)> {
    Some(match spec {
        "ML_DSA_44" => ("ML-DSA", "44"),
        "ML_DSA_65" => ("ML-DSA", "65"),
        "ML_DSA_87" => ("ML-DSA", "87"),
        "ECC_NIST_P256" => ("ECDSA", "P-256"),
        "ECC_NIST_P384" => ("ECDSA", "P-384"),
        "ECC_NIST_P521" => ("ECDSA", "P-521"),
        "RSA_2048" => ("RSA", "2048"),
        "RSA_3072" => ("RSA", "3072"),
        "RSA_4096" => ("RSA", "4096"),
        _ => return None,
    })
}

fn dirname(p: &str) -> &str {
    p.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

/// `_link_kms_keys`: a composite named in a file that also writes KMS aliases gets `kms_keys`.
pub fn link_kms_keys(hybrids: &mut [Value], refs: &[Map<String, Value>]) {
    let s = |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let mut aliases: Vec<(String, Vec<&Map<String, Value>>)> = vec![];
    let mut keys: Vec<((String, String), Vec<&Map<String, Value>>)> = vec![];
    for r in refs {
        let kind = s(r, "kind");
        if kind == "tf_kms_alias" && !s(r, "alias").is_empty() {
            let a = s(r, "alias");
            match aliases.iter_mut().find(|(k, _)| *k == a) {
                Some((_, v)) => v.push(r),
                None => aliases.push((a, vec![r])),
            }
        } else if kind == "tf_kms_key" {
            let k = (dirname(&s(r, "path")).to_string(), s(r, "name"));
            match keys.iter_mut().find(|(kk, _)| *kk == k) {
                Some((_, v)) => v.push(r),
                None => keys.push((k, vec![r])),
            }
        }
    }
    let at = |m: &Map<String, Value>| format!("{}:{}", s(m, "path"), m.get("line").map(|v| v.to_string()).unwrap_or_default());
    for hybrid in hybrids.iter_mut() {
        let name = hybrid["name"].as_str().unwrap_or("").to_string();
        if !COMPOSITES.contains(&name.as_str()) {
            continue;
        }
        let path = hybrid["path"].as_str().unwrap_or("").to_string();
        let mut written: Vec<(String, &Map<String, Value>)> = vec![];
        for r in refs {
            if s(r, "kind") == "alias" && s(r, "path") == path {
                let a = s(r, "alias");
                if !written.iter().any(|(k, _)| *k == a) {
                    written.push((a, r));
                }
            }
        }
        if written.is_empty() {
            continue;
        }
        // {tuple(half): text}
        let mut wanted: Vec<((String, Option<String>), String)> = vec![];
        for h in hybrid["halves"].as_array().into_iter().flatten() {
            let fam = h[0].as_str().unwrap_or("").to_string();
            let param = h[1].as_str().map(str::to_string);
            let text = match &param {
                Some(p) if fam == "ML-DSA" => format!("{fam}-{p}"),
                Some(p) => format!("{fam} {p}"),
                None => fam.clone(),
            };
            if !wanted.iter().any(|(k, _)| *k == (fam.clone(), param.clone())) {
                wanted.push(((fam, param), text));
            }
        }
        let mut halves: Vec<Value> = vec![];
        let mut not_linked: Vec<Value> = vec![];
        for (alias, r) in &written {
            let here = at(r);
            let declared: Vec<&Map<String, Value>> = aliases.iter().find(|(k, _)| k == alias).map(|(_, v)| v.clone()).unwrap_or_default();
            let target: Vec<&Map<String, Value>> = if declared.len() == 1 {
                let k = (dirname(&s(declared[0], "path")).to_string(), s(declared[0], "target"));
                keys.iter().find(|(kk, _)| *kk == k).map(|(_, v)| v.clone()).unwrap_or_default()
            } else {
                vec![]
            };
            let reason = if declared.is_empty() {
                "no aws_kms_alias with this name in the files read".to_string()
            } else if declared.len() > 1 {
                "more than one aws_kms_alias with this name".to_string()
            } else if target.len() != 1 {
                "its aws_kms_alias does not name exactly one aws_kms_key of its own directory in the files read".to_string()
            } else if s(target[0], "spec").is_empty() {
                format!("resolves to an aws_kms_key with no key spec in the files read ({})", at(target[0]))
            } else {
                let spec = s(target[0], "spec");
                let half = spec_half(&spec).map(|(f, p)| (f.to_string(), Some(p.to_string())));
                match half.and_then(|h| wanted.iter().find(|(k, _)| *k == h).map(|(_, t)| t.clone())) {
                    None => format!("resolves to an aws_kms_key of spec {spec} ({}), which is neither half", at(target[0])),
                    Some(text) => {
                        halves.push(json!({"half": text, "alias_at": here, "alias_resolved_at": at(declared[0]), "key_at": at(target[0]), "key_spec": spec}));
                        continue;
                    }
                }
            };
            not_linked.push(json!({"alias_at": here, "reason": reason}));
        }
        let got: BTreeSet<String> = halves.iter().filter_map(|h| h["half"].as_str().map(str::to_string)).collect();
        let linked = wanted.iter().all(|(_, t)| got.contains(t));
        hybrid["kms_keys"] = json!({
            "basis": "a KMS alias written in the same file, resolved through a Terraform aws_kms_alias (target_key_id) to an aws_kms_key whose key spec is the half's",
            "linked": linked, "halves": halves, "not_linked": not_linked,
        });
    }
}
