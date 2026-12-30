//! Bytes to lines exactly as qrp-mcp reads them: `certificates.decode_text` then
//! `str.splitlines()`.

/// `decode_text`: UTF-16 by BOM or by the NUL-byte shape of the first 4096 bytes, else UTF-8;
/// undecodable bytes are dropped (`errors="ignore"`).
pub fn decode_text(raw: &[u8]) -> String {
    if raw.starts_with(b"\xff\xfe") || raw.starts_with(b"\xfe\xff") {
        // Python's "utf-16" codec reads the BOM and drops it.
        let le = raw.starts_with(b"\xff\xfe");
        return utf16(&raw[2..], le);
    }
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let head = &raw[..raw.len().min(4096)];
    let pairs = head.len() / 2;
    if pairs >= 4 {
        let odd = head.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
        let even = head.iter().step_by(2).filter(|b| **b == 0).count();
        let tenth = 0.1 * pairs as f64;
        if odd as f64 >= tenth && even == 0 {
            return utf16(raw, true);
        }
        if even as f64 >= tenth && odd == 0 {
            return utf16(raw, false);
        }
    }
    utf8_ignore(raw)
}

/// Whether the start of a file is no text decode_text can give (B1 M8; certificates.not_text).
pub fn not_text(raw: &[u8]) -> bool {
    if raw.starts_with(b"\xff\xfe\x00\x00") || raw.starts_with(b"\x00\x00\xfe\xff") {
        return true;
    }
    let head = &raw[..raw.len().min(4096)];
    if raw.starts_with(b"\xff\xfe") || raw.starts_with(b"\xfe\xff") || (head.is_ascii() && !head.contains(&0)) {
        return false;
    }
    let count = |of: fn(u8) -> bool| head.iter().filter(|b| of(**b)).count();
    let (len, pairs) = (head.len() as f64, (head.len() / 2) as f64);
    let odd = head.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
    let even = head.iter().step_by(2).filter(|b| **b == 0).count();
    if pairs >= 4.0 && odd.max(even) as f64 >= 0.1 * pairs && odd.min(even) == 0 {
        return false; // UTF-16 without its mark
    }
    if (odd + even) as f64 >= 0.1 * len {
        return true;
    }
    match std::str::from_utf8(head) {
        Ok(_) => return false,
        // A character the 4,096 bytes cut in two.
        Err(e) if e.error_len().is_none() && raw.len() > 4096 => return false,
        Err(_) => {}
    }
    if count(|b| b < 32 && !matches!(b, 9..=13 | 27)) as f64 >= 0.05 * len {
        return true;
    }
    // EBCDIC: the letters lie above 0x80, the space is 0x40 and no line ends in 0x0A.
    2 * count(|b| b >= 128) > head.len() && !head.contains(&b'\n') && count(|b| b == 0x40) > count(|b| b == 0x20)
}

fn utf8_ignore(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        out.push_str(chunk.valid());
    }
    out
}

fn utf16(raw: &[u8], le: bool) -> String {
    let units = raw.chunks_exact(2).map(|c| if le {
        u16::from_le_bytes([c[0], c[1]])
    } else {
        u16::from_be_bytes([c[0], c[1]])
    });
    char::decode_utf16(units).filter_map(Result::ok).collect()
}

/// `str.splitlines()`: every Python line boundary, no trailing empty line.
pub fn splitlines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                lines.push(std::mem::take(&mut current));
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                lines.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    if any && !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Python's `str.strip()` (whitespace by `str.isspace`).
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| is_py_space(c))
}

pub fn py_lstrip(s: &str) -> &str {
    s.trim_start_matches(|c: char| is_py_space(c))
}

pub fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(|c: char| is_py_space(c))
}

pub fn is_py_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\x1f' | '\u{85}')
        || (c as u32 > 127 && c.is_whitespace())
}

/// The first `n` characters (Python `s[:n]`).
pub fn take_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn splitlines_matches_python() {
        assert_eq!(splitlines("a\r\nb\rc\nd"), vec!["a", "b", "c", "d"]);
        assert_eq!(splitlines("a\n"), vec!["a"]);
        assert_eq!(splitlines("a\n\n"), vec!["a", ""]);
        assert_eq!(splitlines("a\x0cb\u{2028}c"), vec!["a", "b", "c"]);
        assert!(splitlines("").is_empty());
    }
    #[test]
    fn decode_drops_invalid_utf8_and_reads_utf16() {
        assert_eq!(decode_text(b"a\xffb"), "ab");
        assert_eq!(decode_text(b"\xff\xfea\x00b\x00"), "ab");
        assert_eq!(decode_text(b"a\x00b\x00c\x00d\x00"), "abcd");
    }
}

/// `Path.read_text(encoding="utf-8", errors="replace")`: invalid bytes as U+FFFD.
pub fn decode_text_replace(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

/// The bytes with every CRLF folded to LF.
pub fn fold_crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\r' && raw.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/// `blocks.line_finder`: the line an offset is on, without counting from the start each time.
pub struct Lines(Vec<usize>);

impl Lines {
    pub fn new(text: &[u8]) -> Lines {
        Lines(memchr::memchr_iter(b'\n', text).collect())
    }
    pub fn at(&self, offset: usize) -> usize {
        self.0.partition_point(|b| *b < offset) + 1
    }
}

/// `f` over `items` across threads, the results in the items' order.
pub fn par_map<T: Send, F: Fn(&String) -> T + Sync>(items: &[String], f: F) -> Vec<T> {
    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    if items.len() < 16 || jobs < 2 {
        return items.iter().map(&f).collect();
    }
    let size = items.len().div_ceil(jobs * 4).max(1);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let chunks: Vec<&[String]> = items.chunks(size).collect();
    let carry = crate::pyre::Carry::default();
    let mut parts: Vec<(usize, Vec<T>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..jobs)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = vec![];
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= chunks.len() {
                            break;
                        }
                        done.push((i, carry.run(|| chunks[i].iter().map(&f).collect::<Vec<T>>())));
                    }
                    done
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    carry.join();
    parts.sort_by_key(|p| p.0);
    parts.into_iter().flat_map(|p| p.1).collect()
}

thread_local! {
    static LOWERED: std::cell::RefCell<(String, String)> = const { std::cell::RefCell::new((String::new(), String::new())) };
}

/// Whether an ASCII word can be looked for in the line's lower case: the two characters outside ASCII
/// that are an ASCII letter (s, k) in another case are not in it.
pub fn lowers_plainly(line: &str) -> bool {
    line.is_ascii() || !line.contains(['\u{17f}', '\u{212a}'])
}

/// `use_low` over the line in lower case, which is made once for the many checks made of one line.
pub fn with_low<T>(line: &str, use_low: impl FnOnce(&str) -> T) -> T {
    LOWERED.with_borrow_mut(|(last, low)| {
        if last != line {
            *low = line.to_lowercase();
            last.clear();
            last.push_str(line);
        }
        use_low(low)
    })
}
