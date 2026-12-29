//! The twins of tests/test_long_lines_linear.py and of the tests of batch W6 (0.63.0).

use serde_json::Value;

fn tree(name: &str, files: &[(&str, Vec<u8>)]) -> Value {
    let dir = std::env::temp_dir().join(format!("qrpscan-w6-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, bytes) in files {
        std::fs::write(dir.join(file), bytes).unwrap();
    }
    let mut r = crate::scan::scan_repo(&dir);
    let mut doc = crate::coverage::document_with(&dir.to_string_lossy(), &mut r, 0.0, true);
    crate::tail::at_level(&mut doc, "full");
    let _ = std::fs::remove_dir_all(&dir);
    doc
}

/// B1 S6: every name of a long cipher list is still weighed, and a name inside an owner is held by it.
#[test]
fn a_long_cipher_list_and_an_owner() {
    let line = format!("  ssl_ciphers {};", "RC4-SHA:".repeat(2000));
    let doc = tree("ciphers", &[("nginx.conf", format!("server {{\n{line}\n}}\n").into_bytes())]);
    assert!(doc["detected_algorithms"].to_string().contains("RC4"), "{}", doc["detected_algorithms"]);
    let url = "x = 'https://github.com/rsa/rsa-tools' RSA";
    let old = |s: usize, e: usize| {
        crate::rules::tables()["owner_names"].as_array().unwrap().iter().any(|p| {
            let p = crate::pyre::compile(p["pattern"].as_str().unwrap(), p["flags"].as_str().unwrap()).unwrap();
            p.captures_iter(url).filter_map(Result::ok).any(|c| c.get(1).is_some_and(|g| g.start() <= s && e <= g.end()))
        })
    };
    for start in 0..url.len() {
        for end in start + 1..=url.len() {
            assert_eq!(crate::rows063b::names_an_owner(url, start, end), old(start, end), "{start} {end}");
        }
    }
}

/// B1 S5: a file nested too deep is named as not decoded and the one beside it is read; 50,000
/// levels of a property list overflowed the stack.
#[test]
fn a_deep_file_never_stops_the_scan() {
    let md5 = b"import hashlib\nh = hashlib.md5(p)\n".to_vec();
    let plist = |open: &str, close: &str, n: usize| format!("<?xml version=\"1.0\"?>\n<plist version=\"1.0\">{}{}</plist>\n", open.repeat(n), close.repeat(n)).into_bytes();
    let json = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n)).into_bytes();
    let files = [
        ("a.json", json(50_000)),
        ("a.plist", plist("<array>", "</array>", 50_000)),
        ("b.plist", plist("<dict><key>k</key>", "</dict>", 1_000)),
        ("c.json", json(100)),
        ("c.plist", plist("<array>", "</array>", 60)),
        ("z.py", md5),
    ];
    let doc = tree("deep", &files);
    assert_eq!(doc["claimed_but_not_decoded"], serde_json::json!(["a.json", "a.plist", "b.plist"]));
    let rows = doc["evidence"]["source_code"].as_array().unwrap();
    assert!(rows.len() == 1 && rows[0]["path"] == "z.py", "{rows:?}");
}

/// B1 S1: the signs of a comment that held a marker and nothing else go with it, so the line reads
/// as it did; a comment with other words, or one that is not closed on the line, keeps them.
#[test]
fn a_marker_leaves_the_line_as_it_was() {
    let cases = [
        ("h = md5(p)  # qrp:ignore MD5 a", "h = md5(p)"),
        ("h = md5(p); /* qrp:ignore MD5 a */", "h = md5(p);"),
        ("h = md5(p) // qrp:ignore MD5 a", "h = md5(p)"),
        ("<a md5=\"1\"/> <!-- qrp:ignore MD5 a -->", "<a md5=\"1\"/>"),
        ("x = 1  # why # qrp:ignore MD5 a", "x = 1  # why"),
        ("x = 1  # why, qrp:ignore MD5 a", "x = 1  # why,"),
        ("f(); /* qrp:ignore MD5 a", "f(); /*"),
        ("# qrp:ignore MD5 a", "#"),
        ("/* qrp:ignore MD5 a */", "/*"),
    ];
    let lines: Vec<String> = cases.iter().map(|c| c.0.to_string()).collect();
    let (_, out) = crate::tail::read_markers("a.py", &lines);
    for ((line, left), out) in cases.iter().zip(&out) {
        assert_eq!(out.len(), line.len(), "{line}");
        let words: Vec<&str> = out.split_whitespace().filter(|w| *left != "/*" || *w != "*/").collect();
        assert_eq!(words, left.split_whitespace().collect::<Vec<_>>(), "{line}");
    }
}

/// B1 M8: UTF-32, EBCDIC and bytes that are no text are named unreadable; UTF-16, a one-byte page and
/// a script with a binary tail are read.
#[test]
fn bytes_that_are_no_text_are_not_read() {
    let md5 = "import hashlib\nh = hashlib.md5(p)\n";
    let wide = |n: usize| md5.bytes().flat_map(|b| std::iter::once(b).chain(std::iter::repeat_n(0, n))).collect::<Vec<u8>>();
    // Letters above 0x80, the space 0x40, the line's end 0x25, as code page 037 writes them.
    let ebcdic: Vec<u8> = md5.repeat(5).bytes().map(|b| match b { b' ' => 0x40, b'\n' => 0x25, b'a'..=b'z' => b + 0x20, _ => 0x4b }).collect();
    let mut state = 1u32;
    let noise: Vec<u8> = std::iter::repeat_with(|| { state = state.wrapping_mul(1_103_515_245).wrapping_add(12345); (state >> 16) as u8 }).take(3000).collect();
    let files = [
        ("a32.py", wide(3)),
        ("b_ebcdic.py", ebcdic),
        ("c_noise.py", noise.clone()),
        ("d16.py", wide(1)),
        ("e_latin.py", [md5.as_bytes(), b"# caf\xe9\n"].concat()),
        ("f_cut.py", format!("#{}\n{md5}", "\u{436}".repeat(5000)).into_bytes()),
        ("g_tail.py", [md5.repeat(200).as_bytes(), &noise].concat()),
    ];
    let doc = tree("bytes", &files);
    assert_eq!(doc["unreadable_files"], serde_json::json!(["a32.py", "b_ebcdic.py", "c_noise.py"]));
    let read: std::collections::BTreeSet<&str> = doc["evidence"]["source_code"].as_array().unwrap().iter().filter_map(|r| r["path"].as_str()).collect();
    assert_eq!(read.into_iter().collect::<Vec<_>>(), ["d16.py", "e_latin.py", "f_cut.py", "g_tail.py"]);
}
