//! Apple property lists (`.plist`, ZA-OPRAVYANE row 306; qrp-mcp plist.py): App Transport
//! Security settings and keys or certificates stored as base64 strings or data. The file is
//! read as Python's plistlib reads it (XML through expat, or binary), so a file plistlib
//! refuses is refused here too.

use crate::certificates::Row;
use crate::pki;
use crate::text::{is_py_space, py_strip, take_chars};
use serde_json::{Value, json};

/// A plistlib value, as far as the scan looks at it.
#[derive(Clone, Debug)]
pub enum PVal {
    Dict(Vec<(String, PVal)>),
    Array(Vec<PVal>),
    Str(String),
    Data(Vec<u8>),
    Bool(bool),
    /// An integer, real, date, UID or None: never a key or a switch.
    Other,
}

fn dict_set(d: &mut Vec<(String, PVal)>, k: String, v: PVal) {
    // A Python dict: a repeated key keeps its first place and takes the last value.
    if let Some(e) = d.iter_mut().find(|(n, _)| *n == k) {
        e.1 = v;
    } else {
        d.push((k, v));
    }
}

// --- XML, as expat and plistlib's _PlistParser ------------------------------------------------

enum Ev {
    Start(String),
    End(String),
    Text(String),
}

/// The events expat reports, or None where expat raises (not well-formed, an entity
/// declaration, which plistlib refuses).
fn xml_events(raw: &[u8]) -> Option<Vec<Ev>> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let s = text.replace("\r\n", "\n").replace('\r', "\n");
    let b = s.as_bytes();
    let mut i = 0;
    let mut ev = vec![];
    let mut stack: Vec<String> = vec![];
    let mut seen_root = false;
    let name_end = |i: usize| -> usize {
        let mut j = i;
        while j < b.len() && !(b[j] as char).is_ascii_whitespace() && b[j] != b'>' && b[j] != b'/' {
            j += 1;
        }
        j
    };
    while i < b.len() {
        if b[i] == b'<' {
            if s[i..].starts_with("<?") {
                let e = s[i..].find("?>")? + i;
                i = e + 2;
            } else if s[i..].starts_with("<!--") {
                let e = s[i + 4..].find("-->")? + i + 4;
                i = e + 3;
            } else if s[i..].starts_with("<![CDATA[") {
                if stack.is_empty() {
                    return None;
                }
                let e = s[i + 9..].find("]]>")? + i + 9;
                ev.push(Ev::Text(s[i + 9..e].to_string()));
                i = e + 3;
            } else if s[i..].starts_with("<!DOCTYPE") {
                if seen_root {
                    return None;
                }
                // To the closing '>', past an internal subset in brackets.
                let mut j = i + 9;
                let mut depth = 0;
                let mut quote: Option<u8> = None;
                loop {
                    let c = *b.get(j)?;
                    match quote {
                        Some(q) if c == q => quote = None,
                        Some(_) => {}
                        None => match c {
                            b'"' | b'\'' => quote = Some(c),
                            b'[' => depth += 1,
                            b']' => depth -= 1,
                            b'>' if depth == 0 => break,
                            _ => {}
                        },
                    }
                    j += 1;
                }
                if s[i..j].contains("<!ENTITY") {
                    return None;
                }
                i = j + 1;
            } else if s[i..].starts_with("</") {
                let ne = name_end(i + 2);
                let name = &s[i + 2..ne];
                let close = s[ne..].find('>')? + ne;
                if !s[ne..close].chars().all(|c| c.is_ascii_whitespace()) {
                    return None;
                }
                if stack.pop()? != name {
                    return None;
                }
                ev.push(Ev::End(name.to_string()));
                i = close + 1;
            } else {
                let ne = name_end(i + 1);
                if ne == i + 1 {
                    return None;
                }
                let name = s[i + 1..ne].to_string();
                // To the tag's end, past quoted attribute values.
                let mut j = ne;
                let mut quote: Option<u8> = None;
                loop {
                    let c = *b.get(j)?;
                    match quote {
                        Some(q) if c == q => quote = None,
                        Some(_) if c == b'<' => return None,
                        Some(_) => {}
                        None => match c {
                            b'"' | b'\'' => quote = Some(c),
                            b'<' => return None,
                            b'>' => break,
                            _ => {}
                        },
                    }
                    j += 1;
                }
                let empty = b[j - 1] == b'/' && j - 1 >= ne;
                if stack.is_empty() && seen_root {
                    return None;
                }
                seen_root = true;
                ev.push(Ev::Start(name.clone()));
                if empty {
                    ev.push(Ev::End(name));
                } else {
                    stack.push(name);
                }
                i = j + 1;
            }
        } else {
            let e = s[i..].find('<').map(|e| e + i).unwrap_or(b.len());
            let chunk = &s[i..e];
            if stack.is_empty() {
                if !chunk.chars().all(|c| matches!(c, ' ' | '\t' | '\n')) {
                    return None;
                }
            } else {
                ev.push(Ev::Text(unescape(chunk)?));
            }
            i = e;
        }
    }
    if !seen_root || !stack.is_empty() {
        return None;
    }
    Some(ev)
}

fn unescape(t: &str) -> Option<String> {
    if !t.contains('&') {
        return if t.contains("]]>") { None } else { Some(t.to_string()) };
    }
    let mut out = String::new();
    let mut rest = t;
    while let Some(a) = rest.find('&') {
        out.push_str(&rest[..a]);
        let e = rest[a..].find(';')? + a;
        let name = &rest[a + 1..e];
        let c = match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ if name.starts_with("#x") => char::from_u32(u32::from_str_radix(&name[2..], 16).ok()?)?,
            _ if name.starts_with('#') => char::from_u32(name[1..].parse().ok()?)?,
            _ => return None,
        };
        out.push(c);
        rest = &rest[e + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// `binascii.a2b_base64` (not strict): characters outside the alphabet skipped, the end at
/// the first padding that completes a quantum; an unfinished quantum is an error.
fn a2b_base64(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let mut quad = 0;
    let mut acc: u32 = 0;
    let mut pads = 0;
    let mut padding = false;
    for c in s.bytes() {
        if c == b'=' {
            padding = true;
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    // The bytes of the short quantum (CPython writes them as the bits arrive).
                    if quad == 2 {
                        out.push((acc >> 4) as u8);
                    } else {
                        out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]);
                    }
                    return Some(out);
                }
            }
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        if padding {
            // Data after padding that did not complete a quantum: CPython carries on.
            padding = false;
            pads = 0;
        }
        acc = (acc << 6) | v;
        quad += 1;
        if quad == 4 {
            out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]);
            quad = 0;
            acc = 0;
        }
    }
    if quad != 0 { None } else { Some(out) }
}

fn py_int_ok(raw: &str) -> bool {
    let (t, base) = if raw.starts_with("0x") || raw.starts_with("0X") { (&raw[2..], 16) } else { (py_strip(raw), 10) };
    let t = if base == 16 { py_strip(t) } else { t };
    let t = t.strip_prefix(['+', '-']).unwrap_or(t);
    !t.is_empty()
        && !t.starts_with('_')
        && !t.ends_with('_')
        && !t.contains("__")
        && t.chars().all(|c| c == '_' || c.is_digit(base))
}

fn py_float_ok(raw: &str) -> bool {
    let t = py_strip(raw);
    let u = t.strip_prefix(['+', '-']).unwrap_or(t).to_ascii_lowercase();
    if ["inf", "infinity", "nan"].contains(&u.as_str()) {
        return true;
    }
    if t.contains("__") || t.starts_with('_') || t.ends_with('_') {
        return false;
    }
    t.replace('_', "").parse::<f64>().is_ok() && !u.starts_with("inf") && !u.starts_with("nan")
}

fn date_ok(s: &str) -> bool {
    // _dateParser: YYYY(-MM(-DD(THH(:MM(:SS)?)?)?)?)?Z, matched at the start; then datetime(*lst).
    let b = s.as_bytes();
    let d = |i: usize, n: usize| -> Option<u32> {
        let p = b.get(i..i + n)?;
        if p.iter().all(u8::is_ascii_digit) { std::str::from_utf8(p).ok()?.parse().ok() } else { None }
    };
    let Some(year) = d(0, 4) else { return false };
    let mut i = 4;
    let mut parts = vec![];
    for (sep, _) in [(b'-', 0), (b'-', 1), (b'T', 2), (b':', 3), (b':', 4)] {
        if b.get(i) == Some(&sep) {
            if let Some(v) = d(i + 1, 2) {
                parts.push(v);
                i += 3;
                continue;
            }
        }
        break;
    }
    if b.get(i) != Some(&b'Z') {
        return false;
    }
    if year < 1 {
        return false;
    }
    let month = parts.first().copied().unwrap_or(1);
    let day = parts.get(1).copied().unwrap_or(1);
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => return false,
    };
    day >= 1 && day <= dim && parts.get(2).is_none_or(|h| *h < 24) && parts.get(3).is_none_or(|m| *m < 60) && parts.get(4).is_none_or(|x| *x < 60)
}

enum Frame {
    Dict(Vec<(String, PVal)>),
    Array(Vec<PVal>),
}

/// An open container and the key it was opened under: plistlib places it in its parent on
/// `begin` and fills it after; placing it on `end` gives the same result, order included,
/// since nothing else enters the parent in between.
struct Open {
    key: Option<String>,
    frame: Frame,
}

fn xml_loads(raw: &[u8]) -> Option<PVal> {
    let events = xml_events(raw)?;
    let mut stack: Vec<Open> = vec![];
    let mut key: Option<String> = None;
    let mut root: Option<PVal> = None;
    let mut data = String::new();
    // add_object: into the open dict under the key, as the root, or into the open array.
    fn add(stack: &mut [Open], key: &mut Option<String>, root: &mut Option<PVal>, v: PVal) -> Option<()> {
        if let Some(k) = key.take() {
            match &mut stack.last_mut()?.frame {
                Frame::Dict(d) => dict_set(d, k, v),
                Frame::Array(_) => return None,
            }
        } else if stack.is_empty() {
            *root = Some(v);
        } else {
            match &mut stack.last_mut()?.frame {
                Frame::Array(a) => a.push(v),
                Frame::Dict(_) => return None,
            }
        }
        Some(())
    }
    for e in events {
        match e {
            Ev::Text(t) => data.push_str(&t),
            Ev::Start(n) => {
                data.clear();
                match n.as_str() {
                    // The container is placed when it closes (its contents are only known then);
                    // add_object's checks are made now, as plistlib makes them on begin.
                    "dict" | "array" => {
                        if stack.len() >= crate::nesting::LIMIT {
                            return None;
                        }
                        // add_object's checks, made on begin as plistlib makes them.
                        let ok = match (&key, stack.last()) {
                            (Some(_), Some(o)) => matches!(o.frame, Frame::Dict(_)),
                            (Some(_), None) => false,
                            (None, None) => true,
                            (None, Some(o)) => matches!(o.frame, Frame::Array(_)),
                        };
                        if !ok {
                            return None;
                        }
                        let frame = if n == "dict" { Frame::Dict(vec![]) } else { Frame::Array(vec![]) };
                        stack.push(Open { key: key.take(), frame });
                    }
                    _ => {}
                }
            }
            Ev::End(n) => {
                let v = match n.as_str() {
                    "dict" | "array" => {
                        if n == "dict" && key.as_deref().is_some_and(|k| !k.is_empty()) {
                            return None;
                        }
                        let o = stack.pop()?;
                        let v = match o.frame {
                            Frame::Dict(d) => PVal::Dict(d),
                            Frame::Array(a) => PVal::Array(a),
                        };
                        key = o.key;
                        add(&mut stack, &mut key, &mut root, v)?;
                        continue;
                    }
                    "key" => {
                        if key.as_deref().is_some_and(|k| !k.is_empty()) || !matches!(stack.last()?.frame, Frame::Dict(_)) {
                            return None;
                        }
                        key = Some(std::mem::take(&mut data));
                        continue;
                    }
                    "true" => PVal::Bool(true),
                    "false" => PVal::Bool(false),
                    "integer" => {
                        if !py_int_ok(&std::mem::take(&mut data)) {
                            return None;
                        }
                        PVal::Other
                    }
                    "real" => {
                        if !py_float_ok(&std::mem::take(&mut data)) {
                            return None;
                        }
                        PVal::Other
                    }
                    "string" => PVal::Str(std::mem::take(&mut data)),
                    "data" => PVal::Data(a2b_base64(&std::mem::take(&mut data))?),
                    "date" => {
                        if !date_ok(&std::mem::take(&mut data)) {
                            return None;
                        }
                        PVal::Other
                    }
                    _ => continue,
                };
                add(&mut stack, &mut key, &mut root, v)?;
            }
        }
    }
    Some(root.unwrap_or(PVal::Other))
}

// --- binary, as plistlib's _BinaryPlistParser -------------------------------------------------

struct Bin<'a> {
    raw: &'a [u8],
    ref_size: usize,
    offsets: Vec<u64>,
    depth: usize,
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, &x| (a << 8) | x as u64)
}

impl Bin<'_> {
    fn read(&self, pos: usize, n: usize) -> Option<&[u8]> {
        self.raw.get(pos..pos.checked_add(n)?)
    }
    fn size(&self, low: u8, pos: &mut usize) -> Option<usize> {
        if low != 0xF {
            return Some(low as usize);
        }
        let m = *self.raw.get(*pos)? & 0x3;
        *pos += 1;
        let s = 1usize << m;
        let v = be(self.read(*pos, s)?);
        *pos += s;
        usize::try_from(v).ok()
    }
    fn refs(&self, n: usize, pos: &mut usize) -> Option<Vec<u64>> {
        if self.ref_size == 0 && n > 0 {
            return None;
        }
        let d = self.read(*pos, n.checked_mul(self.ref_size)?)?;
        *pos += d.len();
        Some(d.chunks(self.ref_size.max(1)).take(n).map(be).collect())
    }
    fn object(&mut self, r: u64) -> Option<PVal> {
        self.depth += 1;
        // One more than the containers: what lies in the innermost is an object too.
        if self.depth > crate::nesting::LIMIT + 1 {
            return None;
        }
        let v = self.object_inner(r).filter(|v| self.depth <= crate::nesting::LIMIT || !matches!(v, PVal::Dict(_) | PVal::Array(_)));
        self.depth -= 1;
        v
    }
    fn object_inner(&mut self, r: u64) -> Option<PVal> {
        let off = *self.offsets.get(usize::try_from(r).ok()?)? as usize;
        let token = *self.raw.get(off)?;
        let (hi, lo) = (token & 0xF0, token & 0x0F);
        let mut pos = off + 1;
        Some(match token {
            0x00 => PVal::Other,
            0x08 => PVal::Bool(false),
            0x09 => PVal::Bool(true),
            0x0f => PVal::Data(vec![]),
            0x22 => {
                self.read(pos, 4)?;
                PVal::Other
            }
            0x23 | 0x33 => {
                self.read(pos, 8)?;
                PVal::Other
            }
            _ if hi == 0x10 || hi == 0x80 => PVal::Other,
            _ if hi == 0x40 => {
                let s = self.size(lo, &mut pos)?;
                PVal::Data(self.read(pos, s)?.to_vec())
            }
            _ if hi == 0x50 => {
                let s = self.size(lo, &mut pos)?;
                let d = self.read(pos, s)?;
                if !d.is_ascii() {
                    return None;
                }
                PVal::Str(String::from_utf8(d.to_vec()).ok()?)
            }
            _ if hi == 0x60 => {
                let s = self.size(lo, &mut pos)?.checked_mul(2)?;
                let d = self.read(pos, s)?;
                let u: Vec<u16> = d.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                PVal::Str(String::from_utf16(&u).ok()?)
            }
            _ if hi == 0xA0 => {
                let s = self.size(lo, &mut pos)?;
                let refs = self.refs(s, &mut pos)?;
                let mut a = vec![];
                for x in refs {
                    a.push(self.object(x)?);
                }
                PVal::Array(a)
            }
            _ if hi == 0xD0 => {
                let s = self.size(lo, &mut pos)?;
                let keys = self.refs(s, &mut pos)?;
                let objs = self.refs(s, &mut pos)?;
                let mut d = vec![];
                for (k, o) in keys.into_iter().zip(objs) {
                    let k = match self.object(k)? {
                        PVal::Str(s) => s,
                        // An unhashable key: TypeError, an invalid file.
                        PVal::Dict(_) | PVal::Array(_) => return None,
                        PVal::Bool(b) => if b { "True" } else { "False" }.to_string(),
                        PVal::Data(b) => format!("b{:?}", String::from_utf8_lossy(&b)),
                        PVal::Other => "None".to_string(),
                    };
                    let v = self.object(o)?;
                    dict_set(&mut d, k, v);
                }
                PVal::Dict(d)
            }
            _ => return None,
        })
    }
}

fn binary_loads(raw: &[u8]) -> Option<PVal> {
    if raw.len() < 32 {
        return None;
    }
    let t = &raw[raw.len() - 32..];
    let offset_size = t[6] as usize;
    let ref_size = t[7] as usize;
    let num = be(&t[8..16]);
    let top = be(&t[16..24]);
    let table = usize::try_from(be(&t[24..32])).ok()?;
    if offset_size == 0 {
        return None;
    }
    let n = usize::try_from(num).ok()?;
    let d = raw.get(table..table.checked_add(n.checked_mul(offset_size)?)?)?;
    let offsets = d.chunks(offset_size).map(be).collect();
    Bin { raw, ref_size, offsets, depth: 0 }.object(top)
}

/// `plistlib.loads`: binary by its header, XML by its prefix, None for anything else or a
/// file that does not parse.
pub fn loads(raw: &[u8]) -> Option<PVal> {
    let head = &raw[..raw.len().min(32)];
    if head.starts_with(b"bplist00") {
        return binary_loads(raw);
    }
    let bom = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    if bom.starts_with(b"<?xml") || bom.starts_with(b"<plist") {
        return xml_loads(raw);
    }
    None
}

// --- the scan ------------------------------------------------------------------------------------

fn walk<'a>(node: &'a PVal, path: &mut Vec<&'a str>, out: &mut Vec<(Vec<&'a str>, &'a PVal)>) {
    match node {
        PVal::Dict(d) => {
            for (k, v) in d {
                path.push(k);
                walk(v, path, out);
                path.pop();
            }
        }
        PVal::Array(a) => {
            for v in a {
                walk(v, path, out);
            }
        }
        _ => out.push((path.clone(), node)),
    }
}

fn line_of(lines: &[String], needle: &str) -> usize {
    lines.iter().position(|l| l.contains(needle)).map(|i| i + 1).unwrap_or(1)
}

fn der(value: &[u8]) -> Option<(pki::KeyInfo, &'static str)> {
    let named = |i: Option<pki::KeyInfo>| i.filter(|i| !i.algorithm.is_empty());
    if let Some(i) = named(pki::load_der_private_key(value)) {
        return Some((i, "private key"));
    }
    if let Some(i) = named(pki::load_der_public_key(value)) {
        return Some((i, "public key"));
    }
    let cert = pki::load_certificate(value)?;
    named(pki::spki_key_info(cert.spki_raw)).map(|i| (i, "certificate"))
}

/// Matches `^TLSv1\.([0-3])$` (Python's `$` also before a final newline): the digit.
fn tls_version(v: &str) -> Option<char> {
    let v = v.strip_suffix('\n').unwrap_or(v);
    let d = v.strip_prefix("TLSv1.")?;
    let mut c = d.chars();
    let x = c.next().filter(|x| ('0'..='3').contains(x))?;
    c.next().is_none().then_some(x)
}

pub struct Found {
    pub source: Vec<Row>,
    pub keys: Vec<Row>,
    pub protocols: Vec<Row>,
}

/// `plist.scan`: the rows of one plist; None when it does not parse. `lines` is empty for a
/// binary plist.
pub fn scan(rel_path: &str, raw: &[u8], lines: &[String]) -> Option<Found> {
    let data = loads(raw)?;
    let mut leaves = vec![];
    walk(&data, &mut vec![], &mut leaves);
    let mut out = Found { source: vec![], keys: vec![], protocols: vec![] };
    for (path, value) in leaves {
        let name = path.last().copied().unwrap_or("");
        let in_ats = path.contains(&"NSAppTransportSecurity");
        if in_ats && name == "NSAllowsArbitraryLoads" && matches!(value, PVal::Bool(true)) {
            let number = line_of(lines, name);
            let excerpt = if lines.is_empty() { name.to_string() } else { take_chars(py_strip(&lines[number - 1]), 200) };
            out.protocols.push(row(json!({
                "path": rel_path, "line": number, "excerpt": excerpt, "protocol": "tls", "version": null,
                "basis": "configured_switch", "setting": "NSAllowsArbitraryLoads",
                "tls_disabled": true, "deprecated": false,
                "description": "App Transport Security is disabled for every domain not listed (NSAllowsArbitraryLoads true): \"Disabling ATS means that unsecured HTTP connections are allowed\", and the minimum TLS version check is off."})));
        } else if in_ats && name.ends_with("MinimumTLSVersion") && matches!(value, PVal::Str(_)) {
            let PVal::Str(v) = value else { unreachable!() };
            if let Some(d) = tls_version(v) {
                let number = if lines.is_empty() { 1 } else { line_of(lines, v) };
                let version = format!("TLSv1.{d}");
                let whose = if path.len() > 1 { path[path.len() - 2] } else { "these domains" };
                out.protocols.push(row(json!({
                    "path": rel_path, "line": number, "excerpt": format!("{name} {v}"),
                    "protocol": "tls", "version": version, "banned": false,
                    "basis": "configured_protocol", "deprecated": d == '0' || d == '1',
                    "description": format!("{version} is the minimum ATS allows for {whose} ({name}; Apple's default is TLSv1.2).")})));
            }
        } else if let PVal::Str(_) | PVal::Data(_) = value {
            let blob = match value {
                PVal::Data(b) => b.clone(),
                PVal::Str(s) => {
                    if s.chars().count() < 64 {
                        continue;
                    }
                    let joined: String = s.chars().filter(|c| !is_py_space(*c)).collect();
                    if !joined.is_ascii() {
                        continue;
                    }
                    match crate::der::b64decode_strict(joined.as_bytes()) {
                        Some(b) => b,
                        None => continue,
                    }
                }
                _ => unreachable!(),
            };
            if blob.first() != Some(&0x30) {
                continue;
            }
            let Some((info, kind)) = der(&blob) else { continue };
            let family = info.algorithm.clone();
            let number = if lines.is_empty() { 1 } else { line_of(lines, &format!("<key>{name}</key>")) };
            let mut r = row(json!({"path": rel_path, "line": number, "algorithm": family,
                "evidence_kind": "declaration", "excerpt": format!("<key>{name}</key>"),
                "description": format!("{family} {kind} stored in a property list (DER under `{name}`)")}));
            let size = info.size.filter(|s| *s != 0);
            if let Some(s) = size {
                r.insert("key_size".into(), json!(s));
            }
            if let Some(c) = info.curve.as_ref().filter(|c| !c.is_empty()) {
                r.insert("curve".into(), json!(c));
            }
            out.source.push(r);
            if kind == "private key" {
                let mut k = row(json!({"path": rel_path, "line": number, "type": "private key in a property list",
                    "description": format!("private key material under `{name}`"), "key_algorithm": family}));
                if let Some(s) = size {
                    k.insert("key_size".into(), json!(s));
                }
                out.keys.push(k);
            }
        }
    }
    Some(out)
}

fn row(v: Value) -> Row {
    match v {
        Value::Object(m) => m,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn xml_and_refusals() {
        assert!(loads(b"<plist><dict><key>x</key>").is_none());
        assert!(loads(b"hello").is_none());
        let v = loads(b"<?xml version=\"1.0\"?><plist><dict><key>a</key><string>x &amp; y</string><key>b</key><true/></dict></plist>").unwrap();
        let PVal::Dict(d) = v else { panic!() };
        assert!(matches!(&d[0].1, PVal::Str(s) if s == "x & y"));
        assert!(matches!(d[1].1, PVal::Bool(true)));
        assert!(loads(b"<plist><dict><key>a</key><integer>x</integer></dict></plist>").is_none());
        assert_eq!(a2b_base64("TWFu\n").unwrap(), b"Man");
        assert_eq!(a2b_base64("\tTWE=\n").unwrap(), b"Ma");
        assert_eq!(a2b_base64("TQ==").unwrap(), b"M");
        assert!(a2b_base64("TWF").is_none());
    }
}
