//! `calltext.py`: the calls of a C or JavaScript file read as calls, however they are laid out.
//! `views` gives the text twice, byte for byte in the same places: without comments, and also
//! without what the strings hold.
use crate::pyre::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

const LONGEST: usize = 4000;

fn blank(s: &str) -> String {
    s.bytes().map(|b| if b == b'\n' { '\n' } else { ' ' }).collect()
}

pub fn views(text: &str, js: bool) -> (String, String) {
    static C: OnceLock<Regex> = OnceLock::new();
    static JS: OnceLock<Regex> = OnceLock::new();
    let rx = if js {
        JS.get_or_init(|| crate::pyre::compile(r#""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/"#, "").unwrap())
    } else {
        C.get_or_init(|| crate::pyre::compile(r#""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*[\s\S]*?\*/"#, "").unwrap())
    };
    let (mut code, mut bare, mut at) = (String::with_capacity(text.len()), String::with_capacity(text.len()), 0);
    for m in rx.find_iter(text).filter_map(Result::ok) {
        let found = m.as_str();
        let empty = blank(found);
        for out in [&mut code, &mut bare] {
            out.push_str(&text[at..m.start()]);
        }
        at = m.end();
        if found.starts_with('/') {
            code.push_str(&empty);
            bare.push_str(&empty);
        } else {
            code.push_str(found);
            bare.push_str(&found[..1]);
            bare.push_str(&empty[1..empty.len() - 1]);
            bare.push_str(&found[found.len() - 1..]);
        }
    }
    code.push_str(&text[at..]);
    bare.push_str(&text[at..]);
    (code, bare)
}

/// Where the parenthesis opened at `opened` closes.
pub fn closes(bare: &str, opened: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (n, (i, c)) in bare[opened..].char_indices().enumerate() {
        if n == LONGEST {
            return None;
        }
        depth += match c {
            '(' => 1,
            ')' => -1,
            _ => 0,
        };
        if depth == 0 {
            return Some(opened + i);
        }
    }
    None
}

/// The patterns a Python module gives rules.json, each compiled when it is first asked for: a run
/// over a tree that needs few of them does not pay for all.
pub struct Patterns(HashMap<&'static str, (&'static Value, OnceLock<Regex>)>);

impl Patterns {
    pub fn of(module: &str) -> Patterns {
        let table = crate::rules::tables()[module].as_object().unwrap();
        Patterns(table.iter().map(|(k, p)| (k.as_str(), (p, OnceLock::new()))).collect())
    }

    pub fn get(&self, name: &str) -> &Regex {
        let (p, compiled) = &self.0[name];
        compiled.get_or_init(|| crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()).unwrap())
    }
}
