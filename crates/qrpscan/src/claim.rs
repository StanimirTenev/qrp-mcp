//! Which files qrp-mcp claims, and how it files them (detectors._read_one, up to the branch
//! that reads them). The sets and name patterns come from the exported tables.

use crate::pyre::PyRe;
use crate::rules::tables;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

pub struct Claim {
    pub excluded_dirs: HashSet<String>,
    pub source_ext: HashSet<String>,
    pub config_ext: HashSet<String>,
    pub config_filenames: HashSet<String>,
    pub config_filename_pattern: PyRe,
    pub config_directories: HashSet<String>,
    pub dotenv_name: PyRe,
    pub dotnet_config_name: PyRe,
    pub crypto_policies_dir: String,
    pub iac_ext: HashSet<String>,
    pub certificate_ext: HashSet<String>,
    pub manifest_filenames: HashSet<String>,
    pub nuget_filenames: HashSet<String>,
    pub nuget_suffixes: HashSet<String>,
    pub resolved_names: HashSet<String>,
    pub suffix_ecosystems: HashSet<String>,
    pub project_lock: PyRe,
    pub lockfiles: HashSet<String>,
    pub openpgp_ext: HashSet<String>,
    pub vboot_ext: HashSet<String>,
    pub byte_array_key_name: PyRe,
    pub defconfig_name: PyRe,
    pub device_tree_ext: HashSet<String>,
    pub template_suffixes: Vec<String>,
    pub template_documents: HashSet<String>,
    pub ci_config_filenames: HashSet<String>,
    pub codeowners_locations: Vec<String>,
    pub config_filename: String,
    pub sniff_ext: HashSet<String>,
    pub opcua_marker: Vec<u8>,
    pub android_nsc_marker: Vec<u8>,
    pub zone_file_name: PyRe,
    pub dnssec_key_file_name: PyRe,
    pub zone_file_start: regex::bytes::Regex,
    pub key_peek_max_bytes: u64,
    pub key_header: regex::bytes::Regex,
    pub key_body_line: regex::bytes::Regex,
    pub key_body_min_chars: usize,
    pub test_dirs: HashSet<String>,
    pub test_file: PyRe,
    pub test_path_rule: String,
}

fn set(v: &Value) -> HashSet<String> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}
fn list(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}
fn pyre(v: &Value) -> PyRe {
    PyRe::new(v["pattern"].as_str().unwrap(), v["flags"].as_str().unwrap()).expect("claim pattern")
}
/// A bytes pattern: ASCII semantics, as Python's `re` gives a bytes pattern.
fn bytes_re(v: &Value, anchored: bool) -> regex::bytes::Regex {
    let flags = v["flags"].as_str().unwrap();
    let body = crate::pyre::translate(v["pattern"].as_str().unwrap(), "");
    let body = if anchored { format!("\\A(?:{body})") } else { body };
    // Python flags on, Unicode off: "(?m-u)", not "(?-um)" (which would switch m off too).
    regex::bytes::Regex::new(&format!("(?{flags}-u){body}")).expect("bytes pattern")
}

pub fn claim() -> &'static Claim {
    static C: OnceLock<Claim> = OnceLock::new();
    C.get_or_init(|| {
        let t = &tables()["claim"];
        Claim {
            excluded_dirs: set(&t["excluded_dirs"]),
            source_ext: set(&t["source_extensions"]),
            config_ext: set(&t["config_extensions"]),
            config_filenames: set(&t["config_filenames"]),
            config_filename_pattern: pyre(&t["config_filename_pattern"]),
            config_directories: set(&t["config_directories"]),
            dotenv_name: pyre(&t["dotenv_name"]),
            dotnet_config_name: pyre(&t["dotnet_config_name"]),
            crypto_policies_dir: t["crypto_policies_dir"].as_str().unwrap().to_string(),
            iac_ext: set(&t["iac_extensions"]),
            certificate_ext: set(&t["certificate_extensions"]),
            manifest_filenames: set(&t["manifest_filenames"]),
            nuget_filenames: set(&t["nuget_filenames"]),
            nuget_suffixes: set(&t["nuget_suffixes"]),
            resolved_names: set(&t["resolved_names"]),
            suffix_ecosystems: set(&t["suffix_ecosystems"]),
            project_lock: pyre(&t["project_lock"]),
            lockfiles: set(&t["lockfiles"]),
            openpgp_ext: set(&t["openpgp_key_extensions"]),
            vboot_ext: set(&t["vboot_key_extensions"]),
            byte_array_key_name: pyre(&t["byte_array_key_name"]),
            defconfig_name: pyre(&t["defconfig_name"]),
            device_tree_ext: set(&t["device_tree_extensions"]),
            template_suffixes: list(&t["template_suffixes"]),
            template_documents: set(&t["template_documents"]),
            ci_config_filenames: set(&t["ci_config_filenames"]),
            codeowners_locations: list(&t["codeowners_locations"]),
            config_filename: t["config_filename"].as_str().unwrap().to_string(),
            sniff_ext: set(&t["sniff_extensions"]),
            opcua_marker: t["opcua_marker"].as_str().unwrap().as_bytes().to_vec(),
            android_nsc_marker: t["android_nsc_marker"].as_str().unwrap().as_bytes().to_vec(),
            zone_file_name: pyre(&t["zone_file_name"]),
            dnssec_key_file_name: pyre(&t["dnssec_key_file_name"]),
            zone_file_start: bytes_re(&t["zone_file_start"], true),
            key_peek_max_bytes: t["key_peek_max_bytes"].as_u64().unwrap(),
            key_header: bytes_re(&t["key_header"], false),
            key_body_line: bytes_re(&t["key_body_line"], false),
            key_body_min_chars: t["key_body_min_chars"].as_u64().unwrap() as usize,
            test_dirs: set(&t["test_dirs"]),
            test_file: pyre(&t["test_file"]),
            test_path_rule: t["test_path_rule"].as_str().unwrap().to_string(),
        }
    })
}

/// `PurePath.suffix` as the reference interpreter (Python 3.12) has it: from the last dot,
/// when that dot is neither the first nor the last character of the name (3.14 would give
/// `.` for `dsset-example.com.`; 3.12 gives nothing).
pub fn suffix(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => &name[i..],
        _ => "",
    }
}

pub fn lower(s: &str) -> String {
    s.to_lowercase()
}

/// A file as `_read_one` judges it: its name, its parent directory's name and every
/// directory name above it (absolute: `path.parts[:-1]` includes the root's ancestors).
pub struct FileName<'a> {
    pub name: &'a str,
    pub parent_name: &'a str,
    pub ancestors: &'a [String],
}

impl FileName<'_> {
    pub fn suffix_lower(&self) -> String {
        lower(suffix(self.name))
    }
}

impl Claim {
    pub fn is_crypto_policies_file(&self, f: &FileName) -> bool {
        if !f.ancestors.iter().any(|p| *p == self.crypto_policies_dir) {
            return false;
        }
        let s = f.suffix_lower();
        (f.name == "config" && f.parent_name == self.crypto_policies_dir)
            || s == ".pol"
            || s == ".pmod"
            || (s == ".config" && (f.parent_name == "back-ends" || f.parent_name == "local.d"))
    }

    pub fn is_config_file(&self, f: &FileName) -> bool {
        self.config_ext.contains(&f.suffix_lower())
            || self.config_filenames.contains(f.name)
            || self.is_crypto_policies_file(f)
            || self.dotenv_name.is_match(f.name)
            || self.config_filename_pattern.is_match(f.name)
            || (suffix(f.name).is_empty() && self.config_directories.contains(f.parent_name))
            || self.dotnet_config_name.is_match(f.name)
    }

    pub fn is_certificate_file(&self, f: &FileName) -> bool {
        self.certificate_ext.contains(&f.suffix_lower())
    }

    /// `assets._lock_kind`
    pub fn lock_kind(&self, f: &FileName) -> Option<&'static str> {
        let name = f.name;
        if name == "go.sum" {
            return Some("go.sum");
        }
        if name == "modules.txt" && f.parent_name == "vendor" {
            return Some("modules.txt");
        }
        if name.ends_with(".deps.json") && name.len() > ".deps.json".len() {
            return Some("deps.json");
        }
        if self.project_lock.is_match(name) {
            return Some("packages.lock.json");
        }
        None
    }

    pub fn suffix_ecosystem(&self, f: &FileName) -> bool {
        f.name.ends_with(".gradle.kts") || f.name.ends_with(".versions.toml") || self.suffix_ecosystems.contains(suffix(f.name))
    }

    pub fn is_manifest(&self, f: &FileName) -> bool {
        self.manifest_filenames.contains(f.name)
            || self.lock_kind(f).is_some()
            || self.nuget_filenames.contains(f.name)
            || self.nuget_suffixes.contains(suffix(f.name))
            || self.resolved_names.contains(f.name)
            || self.suffix_ecosystem(f)
    }

    pub fn is_lockfile(&self, f: &FileName) -> bool {
        self.lockfiles.contains(f.name) || self.lock_kind(f).is_some()
    }

    /// `is_ci_config_path`, by the path relative to the root.
    pub fn is_ci_config_path(&self, rel: &str) -> bool {
        let base = rel.rsplit('/').next().unwrap_or(rel);
        let s = lower(suffix(base));
        if (rel.starts_with(".github/workflows/") || rel.starts_with(".circleci/"))
            && (s == ".yml" || s == ".yaml")
        {
            return true;
        }
        self.ci_config_filenames.contains(base)
    }

    /// `rendered_path`: the name a Jinja template renders to, if it is one.
    pub fn rendered_name<'a>(&self, name: &'a str) -> Option<&'a str> {
        let lower_name = lower(name);
        for s in &self.template_suffixes {
            if lower_name.ends_with(s.as_str()) && lower_name.len() > s.len() {
                // Python slices the original name by the suffix's length in characters.
                let keep = name.chars().count() - s.chars().count();
                let end = name.char_indices().nth(keep).map(|(i, _)| i).unwrap_or(name.len());
                return Some(&name[..end]);
            }
        }
        None
    }

    /// `looks_like_key_file`: an unclaimed file that begins with key material.
    pub fn looks_like_key_file(&self, path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else { return false };
        if meta.len() > self.key_peek_max_bytes {
            return false;
        }
        let head = match read_head(path, 4096) {
            Some(h) => h,
            None => return false,
        };
        // Row 775(a) (qrp-mcp 0.60.0): a DER private key from the first byte (a key and then
        // other bytes): the SEQUENCE it starts with parses as an unencrypted private key.
        if let Some(length) = crate::rows060::leading_der_length(&head, meta.len() as usize) {
            let body = if length <= head.len() { head[..length].to_vec() } else { read_head(path, length).unwrap_or_default() };
            return crate::certificates::der_private_key_fields(&body).get("key_algorithm").is_some_and(|v| !v.is_null() && v != "");
        }
        if !self.key_header.is_match(&head) {
            return false;
        }
        let body: usize = self
            .key_body_line
            .find_iter(&head)
            .map(|m| py_bytes_strip(m.as_bytes()).len())
            .sum();
        body >= self.key_body_min_chars
    }

    /// `in_test_code` (TEST_PATH_RULE).
    pub fn in_test_code(&self, rel: &str) -> bool {
        let rel = rel.replace('\\', "/");
        let parts: Vec<&str> = rel.split('/').collect();
        let (dirs, name) = parts.split_at(parts.len() - 1);
        if dirs.iter().any(|p| self.test_dirs.contains(&lower(p)) || self.test_file.is_search(p)) {
            return true;
        }
        let name = name[0];
        let stem = match name.rfind('.') {
            Some(i) => &name[..i],
            None => name,
        };
        self.test_file.is_search(stem)
    }
}

fn read_head(path: &Path, n: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(_) => return None,
        }
    }
    buf.truncate(got);
    Some(buf)
}

/// `bytes.strip()`: ASCII whitespace.
pub fn py_bytes_strip(b: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(*c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = b.iter().position(|c| !ws(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !ws(c)).map(|i| i + 1).unwrap_or(start);
    &b[start..end.max(start)]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suffix_is_python_312() {
        // The reference interpreter (qrp-mcp 0.60.0's venv) is Python 3.12.3: PurePath.suffix
        // there gives '' for `a.` and `.x` for `..x` (3.14 gives `.` and ''). Checked with that
        // venv, 23.12.2026; pytest-dirs snapshot b09d6448d6242844 (`dsset-example.com.`).
        assert_eq!(suffix("a."), "");
        assert_eq!(suffix("dsset-example.com."), "");
        assert_eq!(suffix(".env"), "");
        assert_eq!(suffix("..x"), ".x");
        assert_eq!(suffix("a..b"), ".b");
        assert_eq!(suffix(".a.b"), ".b");
        assert_eq!(suffix("Makefile"), "");
    }
    #[test]
    fn test_code_rule() {
        let c = claim();
        assert!(c.in_test_code("certbot/tests/x.py"));
        assert!(c.in_test_code("a/storage_test.py"));
        assert!(c.in_test_code("a/test_x.py"));
        assert!(!c.in_test_code("src/latest/x.py"));
        assert!(c.in_test_code("App.Tests/x.cs"));
    }
}
