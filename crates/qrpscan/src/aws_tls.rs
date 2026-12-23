//! qrp-mcp 0.60.0 `aws_tls.py`: AWS load-balancer TLS policies -- what a policy name
//! configures, and what an absent one does (the API default, ELBSecurityPolicy-2016-08).

use crate::pyre;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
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

fn hit(re: &Regex, text: &str) -> bool {
    re.is_match(text).unwrap_or(false)
}

// name, protocol versions, post-quantum hybrid offered, RSA key transport offered
const TABLE: &[(&str, &str, bool, bool)] = &[
    ("TLS13-1-3-2021-06", "3", false, false),
    ("TLS13-1-3-PQ-2025-09", "3", true, false),
    ("TLS13-1-2-2021-06", "32", false, false),
    ("TLS13-1-2-PQ-2025-09", "32", true, false),
    ("TLS13-1-2-Res-2021-06", "32", false, false),
    ("TLS13-1-2-Res-PQ-2025-09", "32", true, false),
    ("TLS13-1-2-Ext2-2021-06", "32", false, true),
    ("TLS13-1-2-Ext2-PQ-2025-09", "32", true, true),
    ("TLS13-1-2-Ext1-2021-06", "32", false, true),
    ("TLS13-1-2-Ext1-PQ-2025-09", "32", true, true),
    ("TLS13-1-1-2021-06", "321", false, true),
    ("TLS13-1-0-2021-06", "3210", false, true),
    ("TLS13-1-0-PQ-2025-09", "3210", true, true),
    ("TLS-1-2-Ext-2018-06", "2", false, true),
    ("TLS-1-2-2017-01", "2", false, true),
    ("TLS-1-1-2017-01", "21", false, true),
    ("2016-08", "210", false, true),
    ("TLS13-1-3-FIPS-2023-04", "3", false, false),
    ("TLS13-1-3-FIPS-PQ-2025-09", "3", true, false),
    ("TLS13-1-2-FIPS-2023-04", "32", false, false),
    ("TLS13-1-2-FIPS-PQ-2025-09", "32", true, false),
    ("TLS13-1-2-Res-FIPS-2023-04", "32", false, false),
    ("TLS13-1-2-Res-FIPS-PQ-2025-09", "32", true, false),
    ("TLS13-1-2-Ext2-FIPS-2023-04", "32", false, true),
    ("TLS13-1-2-Ext2-FIPS-PQ-2025-09", "32", true, true),
    ("TLS13-1-2-Ext1-FIPS-2023-04", "32", false, true),
    ("TLS13-1-2-Ext1-FIPS-PQ-2025-09", "32", true, true),
    ("TLS13-1-2-Ext0-FIPS-2023-04", "32", false, false),
    ("TLS13-1-2-Ext0-FIPS-PQ-2025-09", "32", true, false),
    ("TLS13-1-1-FIPS-2023-04", "321", false, true),
    ("TLS13-1-0-FIPS-2023-04", "3210", false, true),
    ("TLS13-1-0-FIPS-PQ-2025-09", "3210", true, true),
    ("TLS13-1-3-RFC9151-FIPS-2023-07", "3", false, false),
    ("TLS13-1-2-RFC9151-FIPS-2023-07", "32", false, false),
    ("TLS13-1-2-Ext0-RFC9151-FIPS-2023-07", "32", false, true),
    ("TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07", "32", false, false),
    ("TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07", "32", false, false),
    ("TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07", "32", false, false),
    ("TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07", "32", false, true),
    ("FS-1-2-Res-2020-10", "2", false, false),
    ("FS-1-2-Res-2019-08", "2", false, false),
    ("FS-1-2-2019-08", "2", false, false),
    ("FS-1-1-2019-08", "21", false, false),
    ("FS-2018-06", "210", false, false),
    ("2015-05", "210", false, true),
];

const CDK_ENUM: &[(&str, &str)] = &[
    ("RECOMMENDED_TLS", "TLS13-1-2-2021-06"), ("TLS13_12_PQ", "TLS13-1-2-PQ-2025-09"),
    ("RECOMMENDED", "2016-08"), ("TLS13_RES", "TLS13-1-2-Res-2021-06"),
    ("TLS13_EXT1", "TLS13-1-2-Ext1-2021-06"), ("TLS13_EXT2", "TLS13-1-2-Ext2-2021-06"),
    ("TLS13_10", "TLS13-1-0-2021-06"), ("TLS13_11", "TLS13-1-1-2021-06"),
    ("TLS13_13", "TLS13-1-3-2021-06"), ("TLS13_13_PQ", "TLS13-1-3-PQ-2025-09"),
    ("TLS13_12_RES_PQ", "TLS13-1-2-Res-PQ-2025-09"), ("TLS13_12_EXT1_PQ", "TLS13-1-2-Ext1-PQ-2025-09"),
    ("TLS13_12_EXT2_PQ", "TLS13-1-2-Ext2-PQ-2025-09"), ("TLS13_10_PQ", "TLS13-1-0-PQ-2025-09"),
    ("FIPS_TLS13_13", "TLS13-1-3-FIPS-2023-04"), ("FIPS_TLS13_12_RES", "TLS13-1-2-Res-FIPS-2023-04"),
    ("FIPS_TLS13_12", "TLS13-1-2-FIPS-2023-04"), ("FIPS_TLS13_12_EXT0", "TLS13-1-2-Ext0-FIPS-2023-04"),
    ("FIPS_TLS13_12_EXT1", "TLS13-1-2-Ext1-FIPS-2023-04"),
    ("FIPS_TLS13_12_EXT2", "TLS13-1-2-Ext2-FIPS-2023-04"),
    ("FIPS_TLS13_11", "TLS13-1-1-FIPS-2023-04"), ("FIPS_TLS13_10", "TLS13-1-0-FIPS-2023-04"),
    ("FIPS_TLS13_13_PQ", "TLS13-1-3-FIPS-PQ-2025-09"), ("FIPS_TLS13_12_PQ", "TLS13-1-2-FIPS-PQ-2025-09"),
    ("FIPS_TLS13_12_RES_PQ", "TLS13-1-2-Res-FIPS-PQ-2025-09"),
    ("FIPS_TLS13_12_EXT0_PQ", "TLS13-1-2-Ext0-FIPS-PQ-2025-09"),
    ("FIPS_TLS13_12_EXT1_PQ", "TLS13-1-2-Ext1-FIPS-PQ-2025-09"),
    ("FIPS_TLS13_12_EXT2_PQ", "TLS13-1-2-Ext2-FIPS-PQ-2025-09"),
    ("FIPS_TLS13_10_PQ", "TLS13-1-0-FIPS-PQ-2025-09"),
    ("FORWARD_SECRECY_TLS12_RES_GCM", "FS-1-2-Res-2020-10"),
    ("FORWARD_SECRECY_TLS12_RES", "FS-1-2-Res-2019-08"), ("FORWARD_SECRECY_TLS12", "FS-1-2-2019-08"),
    ("FORWARD_SECRECY_TLS11", "FS-1-1-2019-08"), ("FORWARD_SECRECY", "FS-2018-06"),
    ("TLS12", "TLS-1-2-2017-01"), ("TLS12_EXT", "TLS-1-2-Ext-2018-06"), ("TLS11", "TLS-1-1-2017-01"),
];

pub const DEFAULT_POLICY: &str = "ELBSecurityPolicy-2016-08";
const DEFAULT_APPLIED: &str = "default applied because ssl_policy is absent";

/// (versions, pq, rsa) of a known policy.
fn policy(name: &str) -> Option<(Vec<&'static str>, bool, bool)> {
    let short = name.strip_prefix("ELBSecurityPolicy-")?;
    let (_, v, pq, rsa) = TABLE.iter().find(|(n, ..)| *n == short)?;
    let versions = v
        .chars()
        .map(|d| match d {
            '3' => "TLSv1.3",
            '2' => "TLSv1.2",
            '1' => "TLSv1.1",
            _ => "TLSv1.0",
        })
        .collect();
    Some((versions, *pq, *rsa))
}

const LITERAL: &str = r"(?<![A-Za-z0-9-])(ELBSecurityPolicy-[A-Za-z0-9-]+?)(?![A-Za-z0-9-])";

/// `aws_tls.scan`: (policy, position) for each known policy this line names.
pub fn scan(line: &str) -> Vec<(String, usize)> {
    let mut out = vec![];
    if line.contains("ELBSecurityPolicy-") {
        for c in re!(LITERAL).captures_iter(line).filter_map(Result::ok) {
            let m = c.get(1).unwrap();
            if policy(m.as_str()).is_some() {
                out.push((m.as_str().to_string(), m.start()));
            }
        }
    }
    if line.contains("SslPolicy.") {
        for c in re!(r"\bSslPolicy\.([A-Z0-9_]+)\b").captures_iter(line).filter_map(Result::ok) {
            let m = c.get(1).unwrap();
            if let Some((_, p)) = CDK_ENUM.iter().find(|(k, _)| *k == m.as_str()) {
                out.push((format!("ELBSecurityPolicy-{p}"), m.start()));
            }
        }
    }
    out
}

/// `aws_tls.unknown`: names set as a policy on this line that the table does not hold.
pub fn unknown(line: &str) -> Vec<String> {
    if !line.contains("ELBSecurityPolicy-") || !hit(re!(r#"(?:\bssl_policy\s*=|\bSslPolicy["']?\s*:)"#), line) {
        return vec![];
    }
    re!(LITERAL).captures_iter(line).filter_map(Result::ok).map(|c| c[1].to_string()).filter(|p| policy(p).is_none()).collect()
}

pub fn unknown_asset(policy: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("protocol".into(), json!("tls"));
    m.insert("version".into(), Value::Null);
    m.insert("policy".into(), json!(policy));
    m.insert("policy_known".into(), json!(false));
    m.insert("deprecated".into(), Value::Null);
    m.insert("basis".into(), json!("configured_protocol"));
    m.insert("description".into(), json!(format!("AWS ELB TLS policy {policy} is not in this scan's table of AWS policies: the TLS versions and key-exchange groups it allows are not determined. AWS's own list of security policies says what it allows.")));
    m
}

pub fn families(name: &str) -> Vec<&'static str> {
    let (_, pq, rsa) = policy(name).unwrap();
    let mut out = vec!["ECDH"];
    if pq {
        out.push("ML-KEM");
    }
    if rsa {
        out.push("RSA");
    }
    out
}

pub fn describe(name: &str, default: bool) -> String {
    let (versions, pq, rsa) = policy(name).unwrap();
    let mut parts = vec![versions.join(", "), if pq { "hybrid ML-KEM groups beside classical (EC)DHE".into() } else { "classical (EC)DHE only, no post-quantum group".into() }];
    if rsa {
        parts.push("RSA key-transport suites".into());
    }
    let mut said = format!("AWS ELB TLS policy {name}: {}.", parts.join("; "));
    if default {
        said += &format!(" Not written in the file: {DEFAULT_APPLIED} (AWS: the default for the CLI, CloudFormation, the CDK and the API; Terraform sends none). The console default differs.");
    }
    said
}

pub fn asset(name: &str, default: bool) -> Map<String, Value> {
    let (versions, pq, _) = policy(name).unwrap();
    let mut m = Map::new();
    m.insert("protocol".into(), json!("tls"));
    m.insert("version".into(), Value::Null);
    m.insert("policy".into(), json!(name));
    m.insert("allows_versions".into(), json!(versions));
    m.insert("post_quantum".into(), json!(pq));
    m.insert("deprecated".into(), json!(versions.iter().any(|v| *v == "TLSv1.0" || *v == "TLSv1.1")));
    m.insert("basis".into(), json!(if default { "provider_default" } else { "configured_protocol" }));
    m.insert("description".into(), json!(describe(name, default)));
    if default {
        m.insert("default_applied".into(), json!(DEFAULT_APPLIED));
    }
    m
}

fn terraform(lines: &[String]) -> Vec<usize> {
    let listener = re!(r#"^\s*resource\s+"aws_(?:lb|alb)_listener"\s+"[^"]*"\s*\{"#);
    let protocol = re!(r#"^\s*protocol\s*=\s*"(HTTPS|TLS)""#, "i");
    let pol = re!(r"^\s*ssl_policy\s*=");
    let string = re!(r#""(?:[^"\\]|\\.)*""#);
    let mut found = vec![];
    let mut i = 0;
    while i < lines.len() {
        if !hit(listener, &lines[i]) {
            i += 1;
            continue;
        }
        let (start, mut depth, mut https, mut has_policy) = (i, 0i64, false, false);
        while i < lines.len() {
            let subbed = string.replace_all(&lines[i], "\"\"");
            let code = subbed.split('#').next().unwrap().split("//").next().unwrap();
            if depth == 1 {
                https = https || hit(protocol, &lines[i]);
                has_policy = has_policy || hit(pol, &lines[i]);
            }
            depth += code.matches('{').count() as i64 - code.matches('}').count() as i64;
            i += 1;
            if depth <= 0 {
                break;
            }
        }
        if https && !has_policy {
            found.push(start + 1);
        }
    }
    found
}

fn indent(line: &str) -> usize {
    line.chars().count() - line.trim_start().chars().count()
}

fn cfn_yaml(lines: &[String]) -> Vec<usize> {
    let ty = re!(r#"^(\s*)Type:\s*["']?AWS::ElasticLoadBalancingV2::Listener["']?\s*$"#);
    let proto = re!(r#"^Protocol:\s*["']?(HTTPS|TLS)["']?\s*$"#);
    let mut found = vec![];
    for (t, line) in lines.iter().enumerate() {
        let Ok(Some(m)) = ty.captures(line.as_str()) else { continue };
        let type_indent = m[1].chars().count();
        let Some(head) = (0..t).rev().find(|&j| !lines[j].trim().is_empty() && indent(&lines[j]) < type_indent) else { continue };
        let mut block: Vec<&String> = vec![];
        for following in &lines[head + 1..] {
            if !following.trim().is_empty() && indent(following) <= indent(&lines[head]) {
                break;
            }
            block.push(following);
        }
        let Some(props) = block.iter().position(|text| text.trim() == "Properties:" && indent(text) == type_indent) else { continue };
        let children: Vec<&&String> = block[props + 1..].iter().filter(|t| !t.trim().is_empty()).collect();
        let child_indent = children.first().map(|c| indent(c)).unwrap_or(0);
        let mut direct: Vec<&str> = vec![];
        for text in children {
            if indent(text) <= type_indent {
                break;
            }
            if indent(text) == child_indent {
                direct.push(text.trim());
            }
        }
        let https = direct.iter().any(|d| hit(proto, d));
        if https && !direct.iter().any(|d| d.starts_with("SslPolicy:")) {
            found.push(head + 1);
        }
    }
    found
}

fn cfn_json(lines: &[String]) -> Vec<usize> {
    let Ok(doc) = serde_json::from_str::<Value>(&lines.join("\n")) else { return vec![] };
    let Some(resources) = doc.get("Resources").and_then(Value::as_object) else { return vec![] };
    let mut found = vec![];
    for (name, resource) in resources {
        if resource.get("Type").and_then(Value::as_str) != Some("AWS::ElasticLoadBalancingV2::Listener") {
            continue;
        }
        let Some(props) = resource.get("Properties").and_then(Value::as_object) else { continue };
        if props.contains_key("SslPolicy") {
            continue;
        }
        if matches!(props.get("Protocol").and_then(Value::as_str), Some("HTTPS") | Some("TLS")) {
            let esc: String = name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c.to_string() } else { format!("\\{c}") }).collect();
            let key = pyre::compile(&format!("\"{esc}\"\\s*:"), "").unwrap();
            found.push(lines.iter().position(|t| hit(&key, t)).map(|i| i + 1).unwrap_or(1));
        }
    }
    found
}

/// `aws_tls.listeners_without_policy`: lines of HTTPS/TLS listener resources that set no policy.
pub fn listeners_without_policy(suffix: &str, lines: &[String]) -> Vec<usize> {
    match suffix {
        ".tf" => terraform(lines),
        ".yaml" | ".yml" => cfn_yaml(lines),
        ".json" => cfn_json(lines),
        _ => vec![],
    }
}
