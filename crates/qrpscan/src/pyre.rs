//! Python `re` syntax to fancy-regex syntax, for the patterns exported from qrp-mcp.
//!
//! Only what the exported tables use is translated; anything else is left as written, and a
//! pattern that then fails to compile is reported by `compile` (and by the test that compiles
//! every exported pattern).

use fancy_regex::{Regex, RegexBuilder};

/// Translate a Python pattern: `\Z` -> `\z`, `{,n}` -> `{0,n}`, a literal `[` or a doubled
/// `&&`/`~~`/`--` inside a class escaped, and the flags as a leading inline group.
pub fn translate(pattern: &str, flags: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    if !flags.is_empty() {
        out.push_str("(?");
        out.push_str(flags);
        out.push(')');
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut in_class = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            if n == 'Z' && !in_class {
                out.push_str("\\z");
            } else {
                out.push(c);
                out.push(n);
            }
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            } else if c == '[' {
                // A literal `[` inside a class: regex-syntax would read it as a nested class.
                out.push_str("\\[");
                i += 1;
                continue;
            } else if (c == '&' || c == '~' || c == '-') && i + 1 < chars.len() && chars[i + 1] == c {
                // Python reads `&&`, `~~`, `--` in a class literally; regex-syntax as set operations.
                out.push('\\');
                out.push(c);
                i += 1;
                continue;
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            out.push(c);
            i += 1;
            // `[]...]` and `[^]...]`: a leading `]` is a literal in Python.
            if i < chars.len() && chars[i] == '^' {
                out.push('^');
                i += 1;
            }
            if i < chars.len() && chars[i] == ']' {
                out.push_str("\\]");
                i += 1;
            }
            continue;
        }
        if c == '{' && i + 1 < chars.len() && chars[i + 1] == ',' {
            out.push_str("{0");
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Compile a Python pattern with its flags (`i`, `m`, `s`).
pub fn compile(pattern: &str, flags: &str) -> Result<Regex, String> {
    let translated = translate(pattern, flags);
    RegexBuilder::new(&translated)
        .backtrack_limit(10_000_000)
        .build()
        .map_err(|e| format!("{e}"))
}

/// The pattern with every look-around group removed: it matches wherever the original does
/// (a look-around only restricts), so a line it does not match cannot match the original.
/// Used as a fast pre-check with the `regex` crate; None where that crate cannot compile it.
pub fn relaxed(pattern: &str, flags: &str) -> Option<regex::Regex> {
    let t = translate(pattern, flags);
    let b: Vec<char> = t.chars().collect();
    let mut out = String::with_capacity(t.len());
    let mut i = 0;
    let mut in_class = false;
    let mut changed = false;
    while i < b.len() {
        let c = b[i];
        if c == '\\' && i + 1 < b.len() {
            out.push(c);
            out.push(b[i + 1]);
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            out.push(c);
            i += 1;
            if i < b.len() && b[i] == '^' {
                out.push('^');
                i += 1;
            }
            if i < b.len() && b[i] == ']' {
                out.push(']');
                i += 1;
            }
            continue;
        }
        let look = c == '('
            && i + 2 < b.len()
            && b[i + 1] == '?'
            && (b[i + 2] == '=' || b[i + 2] == '!' || (b[i + 2] == '<' && i + 3 < b.len() && (b[i + 3] == '=' || b[i + 3] == '!')));
        if look {
            // Skip to the matching close paren.
            let mut depth = 0;
            let mut j = i;
            let mut cls = false;
            while j < b.len() {
                let d = b[j];
                if d == '\\' {
                    j += 2;
                    continue;
                }
                if cls {
                    if d == ']' {
                        cls = false;
                    }
                } else if d == '[' {
                    cls = true;
                    if j + 1 < b.len() && b[j + 1] == '^' {
                        j += 1;
                    }
                    if j + 1 < b.len() && b[j + 1] == ']' {
                        j += 1;
                    }
                } else if d == '(' {
                    depth += 1;
                } else if d == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            i = j + 1;
            changed = true;
            // A quantifier on the removed group would now apply to what precedes it.
            if i < b.len() && matches!(b[i], '?' | '*' | '+' | '{') {
                return None;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    if !changed {
        return None;
    }
    regex::Regex::new(&out).ok()
}

/// A Python pattern with both of its uses: `search` (anywhere) and `match` (at the start).
pub struct PyRe {
    pub search: Regex,
    pub at_start: Regex,
}

impl PyRe {
    pub fn new(pattern: &str, flags: &str) -> Result<PyRe, String> {
        let search = compile(pattern, flags)?;
        let body = translate(pattern, "");
        let prefix = if flags.is_empty() { String::new() } else { format!("(?{flags})") };
        let at_start = RegexBuilder::new(&format!("{prefix}\\A(?:{body})"))
            .backtrack_limit(10_000_000)
            .build()
            .map_err(|e| format!("{e}"))?;
        Ok(PyRe { search, at_start })
    }
    /// `re.search`
    pub fn is_search(&self, s: &str) -> bool {
        self.search.is_match(s).unwrap_or(false)
    }
    /// `re.match`
    pub fn is_match(&self, s: &str) -> bool {
        self.at_start.is_match(s).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn translates_python_only_syntax() {
        assert_eq!(translate(r"a\Z", ""), r"a\z");
        assert_eq!(translate(r"x{,3}", "i"), r"(?i)x{0,3}");
        assert_eq!(translate(r"[[a]", ""), r"[\[a]");
        assert_eq!(translate(r"[]a]", ""), r"[\]a]");
    }
}

/// A fancy pattern with its relaxed pre-check (see `relaxed`): `is_possible` answers in the
/// `regex` crate whether the pattern can match at all, before the backtracking search runs.
pub struct Fancy {
    pub re: Regex,
    pub pre: Option<regex::Regex>,
}

impl Fancy {
    pub fn new(pattern: &str, flags: &str) -> Fancy {
        Fancy { re: compile(pattern, flags).expect("pattern"), pre: relaxed(pattern, flags) }
    }
    pub fn is_possible(&self, s: &str) -> bool {
        self.pre.as_ref().is_none_or(|p| p.is_match(s))
    }
    /// (start, end) of every match.
    pub fn spans(&self, s: &str) -> Vec<(usize, usize)> {
        if !self.is_possible(s) {
            return vec![];
        }
        self.re.find_iter(s).filter_map(Result::ok).map(|m| (m.start(), m.end())).collect()
    }
    /// Every match's groups, as (start, end) per group (None where a group did not take part).
    pub fn groups(&self, s: &str) -> Vec<Vec<Option<(usize, usize)>>> {
        if !self.is_possible(s) {
            return vec![];
        }
        self.re
            .captures_iter(s)
            .filter_map(Result::ok)
            .map(|c| (0..c.len()).map(|i| c.get(i).map(|m| (m.start(), m.end()))).collect())
            .collect()
    }
}
