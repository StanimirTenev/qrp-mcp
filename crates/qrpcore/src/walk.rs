//! `detectors.iter_repo_files` and `_git_link_stubs`: every file under the root, minus the
//! excluded directories (counted, not silent), links reported and not followed.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// What the walk is told by the rules on top of it: this crate names no folder and no manifest itself.
pub struct Scope<'a> {
    /// Folders left out by name; their files are counted, by that name.
    pub excluded_dirs: &'a HashSet<String>,
    /// Whether a file name is a package manifest: a `vendor` folder below the root without one beside it is read.
    pub is_manifest: &'a dyn Fn(&str) -> bool,
}

/// What was found and not read.
#[derive(Debug, Clone, PartialEq)]
pub enum Problem {
    Dir(String),
    File(String),
    Symlink(String),
    SymlinkDir(String),
    SymlinkText(String),
}

#[derive(Default)]
pub struct Walk {
    /// Files to read, in `sorted(found)` order (WindowsPath: case-insensitive by parts).
    pub files: Vec<WalkedFile>,
    /// Files removed by an excluded directory name, by that name, in walk order of first hit.
    pub excluded_counts: Vec<(String, usize)>,
    pub excluded_paths: Vec<(String, Vec<String>)>,
    pub problems: Vec<Problem>,
}

#[derive(Clone)]
pub struct WalkedFile {
    pub abs: PathBuf,
    /// Relative, `/`-separated, as display_path gives it.
    pub rel: String,
    /// Absolute directory names above the file (for `path.parts[:-1]` tests).
    pub ancestors: Vec<String>,
}

fn bump(v: &mut Vec<(String, usize)>, key: &str) {
    if let Some(e) = v.iter_mut().find(|(k, _)| k == key) {
        e.1 += 1;
    } else {
        v.push((key.to_string(), 1));
    }
}

fn push_path(v: &mut Vec<(String, Vec<String>)>, key: &str, path: String) {
    if let Some(e) = v.iter_mut().find(|(k, _)| k == key) {
        e.1.push(path);
    } else {
        v.push((key.to_string(), vec![path]));
    }
}

fn is_link(meta: &std::fs::Metadata) -> bool {
    // On Windows, std reports both symbolic links and junctions as symlinks.
    meta.file_type().is_symlink()
}

pub fn components(p: &Path) -> Vec<String> {
    p.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

/// `display_path` for one name: a name that is not valid UTF-8 keeps its bytes visible as
/// backslash escapes (`os.fsencode(rel).decode("utf-8", "backslashreplace")`).
pub fn display_name(name: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = name.as_bytes();
        let mut out = String::new();
        loop {
            match std::str::from_utf8(bytes) {
                Ok(s) => {
                    out.push_str(s);
                    return out;
                }
                Err(e) => {
                    let (good, rest) = bytes.split_at(e.valid_up_to());
                    out.push_str(std::str::from_utf8(good).unwrap());
                    let n = e.error_len().unwrap_or(rest.len());
                    for b in &rest[..n] {
                        out.push_str(&format!("\\x{b:02x}"));
                    }
                    bytes = &rest[n..];
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().into_owned()
    }
}

/// Every regular file under `root`, in one order on every run; what is left out or cannot be entered is in the result.
pub fn walk(root: &Path, c: &Scope) -> Walk {
    let mut w = Walk::default();
    let root_ancestors = components(root);
    let mut found: Vec<(Vec<String>, WalkedFile)> = Vec::new();
    let mut kept_vendor: HashSet<Vec<String>> = HashSet::new();
    // os.walk, top-down: (directory, its parts below the root)
    let mut stack: Vec<(PathBuf, Vec<String>)> = vec![(root.to_path_buf(), vec![])];
    while let Some((dir, dir_parts)) = stack.pop() {
        // A folder that cannot be opened, or whose listing breaks off, is one not entered, the
        // root included (os.walk: onerror, and none of its names).
        let Ok(entries) = std::fs::read_dir(&dir).and_then(|e| e.collect::<Result<Vec<_>, _>>()) else {
            w.problems.push(Problem::Dir(if dir_parts.is_empty() { ".".into() } else { dir_parts.join("/") }));
            continue;
        };
        let mut dirnames: Vec<String> = vec![];
        let mut filenames: Vec<String> = vec![];
        let mut link_dirs: HashSet<String> = HashSet::new();
        // The name as the filesystem has it, by its display form (a name that is not UTF-8).
        let mut real: std::collections::HashMap<String, std::ffi::OsString> = std::collections::HashMap::new();
        for entry in entries {
            let name = display_name(&entry.file_name());
            real.insert(name.clone(), entry.file_name());
            let Ok(ft) = entry.file_type() else {
                filenames.push(name);
                continue;
            };
            if ft.is_dir() {
                dirnames.push(name);
            } else if ft.is_symlink() {
                // entry.is_dir() follows the link: a link to a directory is a dirname.
                let target_is_dir = std::fs::metadata(entry.path()).map(|m| m.is_dir()).unwrap_or(false);
                if target_is_dir {
                    link_dirs.insert(name.clone());
                    dirnames.push(name);
                } else {
                    filenames.push(name);
                }
            } else {
                filenames.push(name);
            }
        }
        dirnames.sort();
        let at = dir_parts.iter().enumerate().position(|(i, part)| {
            c.excluded_dirs.contains(part) && !(part == "vendor" && kept_vendor.contains(&dir_parts[..=i].to_vec()))
        });
        let hit = at.map(|i| dir_parts[i].clone());
        if hit.is_none() && !dir_parts.is_empty() && dirnames.iter().any(|d| d == "vendor") {
            let no_manifest = !filenames.iter().any(|n| (c.is_manifest)(n));
            if no_manifest {
                let mut k = dir_parts.clone();
                k.push("vendor".into());
                kept_vendor.insert(k);
            }
        }
        if hit.is_none() {
            dirnames.retain(|name| {
                let full = dir.join(&real[name]);
                let linked = link_dirs.contains(name)
                    || std::fs::symlink_metadata(&full).map(|m| is_link(&m)).unwrap_or(false);
                if linked {
                    let mut p = dir_parts.clone();
                    p.push(name.clone());
                    w.problems.push(Problem::SymlinkDir(p.join("/")));
                }
                !linked
            });
        } else {
            // os.walk does not descend into a link (followlinks=False).
            dirnames.retain(|name| !link_dirs.contains(name));
        }
        filenames.sort();
        for name in &filenames {
            if let Some(h) = &hit {
                let modules_txt = h == "vendor"
                    && name == "modules.txt"
                    && dir_parts.last().map(|s| s.as_str()) == Some("vendor")
                    && dir_parts.iter().filter(|p| c.excluded_dirs.contains(*p)).count() == 1;
                if !modules_txt {
                    bump(&mut w.excluded_counts, h);
                    let root_key = dir_parts[..=at.unwrap()].join("/");
                    let mut p = dir_parts.clone();
                    p.push(name.clone());
                    push_path(&mut w.excluded_paths, &root_key, p.join("/"));
                    continue;
                }
            }
            let full = dir.join(&real[name]);
            let mut rel_parts = dir_parts.clone();
            rel_parts.push(name.clone());
            let rel = rel_parts.join("/");
            match std::fs::symlink_metadata(&full) {
                Ok(m) if is_link(&m) => {
                    w.problems.push(Problem::Symlink(rel));
                    continue;
                }
                Ok(m) if m.is_file() => {}
                Ok(_) => continue, // not a regular file and not broken: not read, not reported
                Err(_) => {
                    w.problems.push(Problem::File(rel));
                    continue;
                }
            }
            let mut ancestors = root_ancestors.clone();
            ancestors.extend(dir_parts.iter().cloned());
            // qrp-mcp sorts the paths by their parts: a WindowsPath compares them case-folded, a
            // POSIX path as written (`sorted(found_posix, key=lambda p: p.split("/"))`), so on
            // Linux `Makefile` comes before `image-commands.mk`.
            let key: Vec<String> = if cfg!(windows) { rel_parts.iter().map(|s| s.to_lowercase()).collect() } else { rel_parts.clone() };
            found.push((key, WalkedFile { abs: full, rel, ancestors }));
        }
        // Push in reverse so the first sorted name is walked first.
        for name in dirnames.iter().rev() {
            let mut p = dir_parts.clone();
            p.push(name.clone());
            stack.push((dir.join(&real[name]), p));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    w.files = found.into_iter().map(|(_, f)| f).collect();
    w
}

/// `_git_link_stubs`: paths git records as links (mode 120000) that are regular files here.
pub fn git_link_stubs(root: &Path) -> HashSet<String> {
    let mut cmd = std::process::Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashes from a GUI host (the tray)
    }
    let out = cmd
        .args([
            "--no-pager",
            "-c", "core.fsmonitor=false",
            "-c", "core.untrackedCache=false",
            "-c", "core.hooksPath=nul",
            "-c", "log.showSignature=false",
            "-c", "protocol.allow=never",
            "-c", "safe.bareRepository=explicit",
            "--no-optional-locks", "-C",
        ])
        .arg(root)
        .args(["ls-files", "-s", "-z", "--", "."])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_PAGER", "cat")
        .env("PAGER", "cat")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .output();
    let mut stubs = HashSet::new();
    let Ok(out) = out else { return stubs };
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || !text.contains("120000 ") {
        return stubs;
    }
    for entry in text.split('\0') {
        let Some((meta, name)) = entry.split_once('\t') else { continue };
        if meta.starts_with("120000 ") && !name.is_empty() {
            let full = root.join(name);
            if let Ok(m) = std::fs::symlink_metadata(&full) {
                if !m.file_type().is_symlink() && m.is_file() {
                    stubs.insert(name.to_string());
                }
            }
        }
    }
    stubs
}

/// `_stub_target`: the target a link stub names, inside the root, or "outside".
pub fn stub_target(root: &Path, rel: &str) -> String {
    let full = root.join(rel);
    let Ok(raw) = std::fs::read(&full) else { return OUTSIDE_ROOT.into() };
    let head = &raw[..raw.len().min(4096)];
    let Ok(named) = std::str::from_utf8(head) else { return OUTSIDE_ROOT.into() };
    let named = crate::text::py_strip(named);
    let mut parts: Vec<String> = rel.split('/').map(String::from).collect();
    parts.pop();
    for piece in named.split(['/', '\\']) {
        match piece {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return OUTSIDE_ROOT.into();
                }
            }
            p => parts.push(p.to_string()),
        }
    }
    if parts.is_empty() { ".".into() } else { parts.join("/") }
}

pub const OUTSIDE_ROOT: &str = "outside the scanned directory";

#[cfg(test)]
mod tests {
    // `display_path`: Python 0.60.0 lists the file `k\xffey.c` of pytest-dirs snapshot
    // 4b9b068c780ba9a2 as the text `k\xffey.c` (a backslash escape per byte).
    #[cfg(unix)]
    #[test]
    fn display_name_backslash_escapes_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let n = std::ffi::OsStr::from_bytes(b"k\xffey.c");
        assert_eq!(super::display_name(n), "k\\xffey.c");
        assert_eq!(super::display_name(std::ffi::OsStr::from_bytes(b"\xe2\x82x")), "\\xe2\\x82x");
        assert_eq!(super::display_name(std::ffi::OsStr::new("caf\u{e9}.c")), "caf\u{e9}.c");
    }
}
