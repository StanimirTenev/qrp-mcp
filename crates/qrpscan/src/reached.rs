//! `reached.py` of qrp-mcp 0.57.0 (row 554): where in the tree a Python module's cryptography is
//! reached from -- the places in other files read that import the top-level function or class an
//! occurrence is in and call it (or, where no call is seen, the import), by import and name.

use crate::pyre;
use crate::pyre::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

const LIMIT: usize = 10;
const REACHED: &str = "reached from {n} place(s) in other files read, the first ten in reached_from -- a call of the function or class this line is in, or, for a line at module level or a name imported and not called, the import: static, by import and name; a call through another name, a re-export, importlib or a module outside the tree is not followed, so the list can be short; and an import is matched by name only, so a place can be wrong: `import jwt` meant for an installed module beside a local jwt.py of the same name is linked to the local file";

struct P {
    from: Regex,
    import: Regex,
    top: Regex,
    alias: Regex,
}

fn p() -> &'static P {
    static S: OnceLock<P> = OnceLock::new();
    S.get_or_init(|| P {
        from: pyre::compile(r"^\s*from\s+(\.*)([\w.]*)\s+import\s+(.+)$", "").unwrap(),
        import: pyre::compile(r"^\s*import\s+(.+)$", "").unwrap(),
        top: pyre::compile(r"^(?:async\s+def|def|class)\s+([A-Za-z_]\w*)", "").unwrap(),
        alias: pyre::compile(r"^([A-Za-z_][\w.]*)(?:\s+as\s+([A-Za-z_]\w*))?$", "").unwrap(),
    })
}

fn dotted(rel: &str) -> Vec<String> {
    let parts: Vec<String> = rel[..rel.len() - 3].split('/').map(str::to_string).collect();
    if parts.last().map(String::as_str) == Some("__init__") { parts[..parts.len() - 1].to_vec() } else { parts }
}

struct Modules {
    suffix: HashMap<String, Vec<String>>,
    exact: HashMap<String, String>,
}

impl Modules {
    fn new(modules: &[String]) -> Modules {
        let mut m = Modules { suffix: HashMap::new(), exact: HashMap::new() };
        for rel in modules {
            let parts = dotted(rel);
            m.exact.insert(parts.join("."), rel.clone());
            for i in 0..parts.len().saturating_sub(1) {
                m.suffix.entry(parts[i..].join(".")).or_default().push(rel.clone());
            }
        }
        m
    }
    fn absolute(&self, d: &str, importer: &str) -> Option<String> {
        if !d.contains('.') {
            let mut here = dotted(importer);
            here.pop();
            here.push(d.to_string());
            return self.exact.get(&here.join(".")).or_else(|| self.exact.get(d)).cloned();
        }
        if let Some(e) = self.exact.get(d) {
            return Some(e.clone());
        }
        let found = self.suffix.get(d)?;
        (found.len() == 1).then(|| found[0].clone())
    }
}

fn before_hash(s: &str) -> &str {
    s.split('#').next().unwrap_or("")
}

/// `_statements`: (line number, import statement), a parenthesised list joined onto its first line.
fn statements(lines: &[String]) -> Vec<(usize, String)> {
    let mut out = vec![];
    let mut n = 0;
    while n < lines.len() {
        let mut text = before_hash(&lines[n]).to_string();
        let start = n + 1;
        if text.contains("import") && text.contains('(') && !text.contains(')') {
            while n + 1 < lines.len() && !text.contains(')') {
                n += 1;
                text.push(' ');
                text.push_str(before_hash(&lines[n]));
            }
        }
        n += 1;
        if text.contains("import") {
            out.push((start, text.replace(['(', ')', '\u{5c}'], " ")));
        }
    }
    out
}

/// `_imports`: (line, module file, name or None, local alias).
fn imports(rel: &str, lines: &[String], modules: &Modules) -> Vec<(usize, String, Option<String>, String)> {
    let p = p();
    let own = dotted(rel);
    let package: Vec<String> = if rel.ends_with("__init__.py") { own.clone() } else { own[..own.len().saturating_sub(1)].to_vec() };
    let mut out = vec![];
    for (number, text) in statements(lines) {
        if let Ok(Some(m)) = p.from.captures(&text) {
            let dots = m.get(1).map(|x| x.as_str()).unwrap_or("");
            let module = m.get(2).map(|x| x.as_str()).unwrap_or("");
            let names = m.get(3).map(|x| x.as_str()).unwrap_or("");
            let relative = !dots.is_empty();
            let target = if relative {
                let up = dots.chars().count() - 1;
                if up > package.len() {
                    continue;
                }
                let mut t: Vec<String> = package[..package.len() - up].to_vec();
                if !module.is_empty() {
                    t.push(module.to_string());
                }
                t.join(".")
            } else {
                module.to_string()
            };
            let look = |d: &str| -> Option<String> { if relative { modules.exact.get(d).cloned() } else { modules.absolute(d, rel) } };
            for piece in names.split(',') {
                let Ok(Some(a)) = p.alias.captures(crate::text::py_strip(piece)) else { continue };
                let name = a.get(1).unwrap().as_str().to_string();
                let alias = a.get(2).map(|x| x.as_str().to_string()).unwrap_or_else(|| name.clone());
                let sub = look(&if target.is_empty() { name.clone() } else { format!("{target}.{name}") });
                if let Some(sub) = sub {
                    out.push((number, sub, None, alias));
                    continue;
                }
                let file = if target.is_empty() { None } else { look(&target) };
                if let Some(file) = file {
                    out.push((number, file, Some(name), alias));
                }
            }
            continue;
        }
        if let Ok(Some(m)) = p.import.captures(&text) {
            for piece in m.get(1).unwrap().as_str().split(',') {
                let Ok(Some(a)) = p.alias.captures(crate::text::py_strip(piece)) else { continue };
                if let Some(file) = modules.absolute(a.get(1).unwrap().as_str(), rel) {
                    let alias = a.get(2).or(a.get(1)).unwrap().as_str().to_string();
                    out.push((number, file, None, alias));
                }
            }
        }
    }
    out
}

/// `_top_level`: line number -> the top-level def or class it is in.
fn top_level(lines: &[String]) -> HashMap<usize, String> {
    let mut out = HashMap::new();
    let mut current: Option<String> = None;
    for (i, text) in lines.iter().enumerate() {
        let first = text.chars().next();
        if !crate::text::py_strip(text).is_empty() && !matches!(first, Some(' ' | '\t' | '#' | '@' | ')' | ']' | '}')) {
            current = p().top.captures(text).ok().flatten().and_then(|m| m.get(1)).map(|m| m.as_str().to_string());
        }
        if let Some(c) = &current {
            out.insert(i + 1, c.clone());
        }
    }
    out
}

/// `annotate`: `reached_from`, `reached_from_count` and `reached` on each Python occurrence.
pub fn annotate(texts_read: &Texts, files_read: &[String], items: &mut [Value]) {
    let wanted: BTreeSet<String> = items
        .iter()
        .filter(|i| i["path"].as_str().is_some_and(|p| p.ends_with(".py")) && !matches!(i["evidence_kind"].as_str(), Some("comment" | "ban")))
        .map(|i| i["path"].as_str().unwrap().to_string())
        .collect();
    if wanted.is_empty() {
        return;
    }
    let mut paths: Vec<String> = files_read.iter().filter(|r| r.ends_with(".py")).cloned().collect();
    paths.sort();
    let modules = Modules::new(&paths);
    // Each importing file read on its own (its places are set members, so the order of the
    // files does not show), across threads; then merged.
    type Reached = HashMap<(String, Option<String>), BTreeSet<String>>;
    let lstrip_hash = |t: &str| crate::text::py_lstrip(t).starts_with('#');
    let one_file = |rel: &String, out: &mut Reached, compiled: &mut HashMap<String, Regex>| {
        let Some(lines) = texts_read.get(rel) else { return };
        let mut re = |pat: String| -> Regex { compiled.entry(pat.clone()).or_insert_with(|| pyre::compile(&pat, "").unwrap()).clone() };
        let bound: Vec<_> = imports(rel, lines, &modules).into_iter().filter(|b| wanted.contains(&b.1) && &b.1 != rel).collect();
        for (n, file, name, alias) in bound {
            out.entry((file.clone(), None)).or_default().insert(format!("{rel}:{n}"));
            let esc = regex::escape(&alias);
            if let Some(name) = name {
                let call = re(format!(r"(?<![\w.]){esc}\s*\("));
                let hits: BTreeSet<String> = lines
                    .iter()
                    .enumerate()
                    .filter(|(k, t)| k + 1 != n && t.contains(alias.as_str()) && !lstrip_hash(t) && call.is_match(t).unwrap_or(false))
                    .map(|(k, _)| format!("{rel}:{}", k + 1))
                    .collect();
                let e = out.entry((file, Some(name))).or_default();
                if hits.is_empty() {
                    e.insert(format!("{rel}:{n}"));
                } else {
                    e.extend(hits);
                }
            } else {
                let attr = re(format!(r"(?<![\w.]){esc}\.([A-Za-z_]\w*)\s*\("));
                for (k, t) in lines.iter().enumerate() {
                    if !t.contains(alias.as_str()) || lstrip_hash(t) {
                        continue;
                    }
                    for m in attr.captures_iter(t).filter_map(Result::ok) {
                        out.entry((file.clone(), Some(m.get(1).unwrap().as_str().to_string()))).or_default().insert(format!("{rel}:{}", k + 1));
                    }
                }
            }
        }
    };
    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    let size = paths.len().div_ceil(jobs).max(1);
    let mut reached: Reached = HashMap::new();
    let carry = crate::pyre::Carry::default();
    let c = &carry;
    let parts: Vec<Reached> = std::thread::scope(|scope| {
        let handles: Vec<_> = paths
            .chunks(size)
            .map(|part| {
                let one_file = &one_file;
                scope.spawn(move || {
                    let mut out: Reached = HashMap::new();
                    let mut compiled: HashMap<String, Regex> = HashMap::new();
                    c.run(|| {
                        for rel in part {
                            one_file(rel, &mut out, &mut compiled);
                        }
                    });
                    out
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    carry.join();
    for part in parts {
        for (k, v) in part {
            reached.entry(k).or_default().extend(v);
        }
    }
    let texts: HashMap<&String, &Vec<String>> = paths.iter().filter(|r| wanted.contains(*r)).filter_map(|r| texts_read.get(r).map(|l| (r, l))).collect();
    if reached.is_empty() {
        return;
    }
    let tops: HashMap<&String, HashMap<usize, String>> = texts.iter().map(|(r, l)| (*r, top_level(l))).collect();
    for item in items.iter_mut() {
        let Some(path) = item["path"].as_str().map(str::to_string) else { continue };
        if !path.ends_with(".py") || matches!(item["evidence_kind"].as_str(), Some("comment" | "ban")) {
            continue;
        }
        let line = item["line"].as_u64().unwrap_or(0) as usize;
        let name = tops.get(&path).and_then(|t| t.get(&line)).cloned();
        if let Some(places) = reached.get(&(path, name)).filter(|p| !p.is_empty()) {
            let ordered: Vec<&String> = places.iter().collect();
            item["reached_from"] = json!(ordered.iter().take(LIMIT).collect::<Vec<_>>());
            item["reached_from_count"] = json!(ordered.len());
            item["reached"] = json!(REACHED.replace("{n}", &ordered.len().to_string()));
        }
    }
}

/// `assets._py_module`: the import name of a PyPI package.
fn py_module(package: &str, names: &Value) -> String {
    let low = package.to_lowercase();
    names.get(&low).and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| low.replace('-', "_"))
}

/// The same, by the exported table of import names.
pub fn module_of(package: &str) -> String {
    py_module(package, &crate::certificates::pki_tables()["join_imports"]["py_import_names"])
}

/// `assets.join_imports` (row 157): each pypi/npm dependency row gets `imported_in` where a file
/// read imports it.
pub fn join_imports(texts_read: &Texts, files_read: &[String], dependencies: &mut [Value]) {
    let t = &crate::certificates::pki_tables()["join_imports"];
    let names_table = &t["py_import_names"];
    let c = |k: &str| pyre::compile(t[k]["pattern"].as_str().unwrap(), t[k]["flags"].as_str().unwrap()).unwrap();
    let (py_import, js_import) = (c("py_import"), c("js_import"));
    let js_suffixes: Vec<&str> = t["js_suffixes"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let eco = |d: &Value| d["ecosystem"].as_str().unwrap_or("").to_string();
    let pkg = |d: &Value| d["package"].as_str().unwrap_or("").to_string();
    let wanted_py: BTreeSet<String> = dependencies.iter().filter(|d| eco(d) == "pypi").map(|d| py_module(&pkg(d), names_table)).collect();
    let wanted_npm: BTreeSet<String> = dependencies.iter().filter(|d| eco(d) == "npm").map(pkg).collect();
    if wanted_py.is_empty() && wanted_npm.is_empty() {
        return;
    }
    let mut paths: Vec<&String> = files_read.iter().collect();
    paths.sort();
    let mut seen: HashMap<(String, String), Vec<String>> = HashMap::new();
    for rel in paths {
        let ecosystem = if rel.ends_with(".py") {
            "pypi"
        } else if js_suffixes.iter().any(|s| rel.ends_with(s)) {
            "npm"
        } else {
            continue;
        };
        let wanted = if ecosystem == "pypi" { &wanted_py } else { &wanted_npm };
        if wanted.is_empty() {
            continue;
        }
        let Some(lines) = texts_read.get(rel) else { continue };
        for (i, line) in lines.iter().enumerate() {
            // Both import patterns need one of these words; a line without them matches neither.
            if !(line.contains("import") || (ecosystem == "npm" && (line.contains("require") || line.contains("from")))) {
                continue;
            }
            let names: Vec<String> = if ecosystem == "pypi" {
                match py_import.captures(line).ok().flatten() {
                    Some(m) if m.get(1).is_some_and(|g| !g.as_str().is_empty()) => vec![m.get(1).unwrap().as_str().to_string()],
                    Some(m) => m
                        .get(2)
                        .map(|g| g.as_str().split(',').map(|n| crate::text::py_strip(n).split('.').next().unwrap_or("").to_string()).collect())
                        .unwrap_or_default(),
                    None => vec![],
                }
            } else {
                js_import.captures_iter(line).filter_map(Result::ok).filter_map(|m| m.get(1).map(|g| g.as_str().to_string())).collect()
            };
            for name in names {
                if wanted.contains(&name) {
                    seen.entry((ecosystem.to_string(), name)).or_default().push(format!("{rel}:{}", i + 1));
                }
            }
        }
    }
    for d in dependencies.iter_mut() {
        let key = (eco(d), if eco(d) == "pypi" { py_module(&pkg(d), names_table) } else { pkg(d) });
        let Some(places) = seen.get(&key).filter(|p| !p.is_empty()) else { continue };
        d["imported_in"] = json!(places.iter().take(10).collect::<Vec<_>>());
        d["imported_count"] = json!(places.len());
        let more = if places.len() > 1 { format!(" and {} more places", places.len() - 1) } else { String::new() };
        d["imported"] = json!(format!(
            "imported in {}{more}: declared and imported, not only declared; which algorithm a call uses is not read from the import",
            places[0]
        ));
    }
}

/// The lines of files read, as `Path.read_text(encoding="utf-8", errors="replace").splitlines()`.
pub type Texts = HashMap<String, Vec<String>>;

/// The Python and JavaScript files read, each read once across threads (join_imports and
/// annotate both read them).
pub fn read_texts(root: &std::path::Path, files_read: &[String]) -> Texts {
    let t = &crate::certificates::pki_tables()["join_imports"];
    let js: Vec<&str> = t["js_suffixes"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    let wanted: Vec<&String> = files_read.iter().filter(|r| r.ends_with(".py") || js.iter().any(|s| r.ends_with(s))).collect();
    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    let size = wanted.len().div_ceil(jobs).max(1);
    std::thread::scope(|scope| {
        let parts: Vec<_> = wanted
            .chunks(size)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .filter_map(|rel| {
                            let raw = std::fs::read(root.join(rel.as_str())).ok()?;
                            Some(((*rel).clone(), crate::text::splitlines(&crate::text::decode_text_replace(&raw))))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        parts.into_iter().flat_map(|h| h.join().unwrap()).collect()
    })
}
