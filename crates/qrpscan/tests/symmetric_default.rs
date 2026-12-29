//! Batch 0.63.0, task Z: hashes and ciphers are in the result and the CBOM unless --no-symmetric.
use std::process::Command;

fn run(name: &str, args: &[&str]) -> (i32, serde_json::Value) {
    let tree = std::env::temp_dir().join(format!("qrpscan-symmetric-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("a.py"), "import hashlib\nhashlib.sha256(b'')\nhashlib.md5(b'')\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_qrpscan")).arg(args[0]).arg(&tree).args(&args[1..]).output().unwrap();
    let _ = std::fs::remove_dir_all(&tree);
    (out.status.code().unwrap(), serde_json::from_slice(&out.stdout).unwrap_or_default())
}

#[test]
fn on_unless_switched_off() {
    for (args, on) in [
        (&["scan"][..], true),
        (&["scan", "--symmetric"], true),
        (&["scan", "--no-symmetric"], false),
        (&["scan", "--symmetric", "--no-symmetric"], false),
    ] {
        let (code, doc) = run("scan", args);
        assert_eq!((code, doc.get("symmetric").is_some()), (0, on), "{args:?}");
    }
    let names = |args: &[&str]| -> Vec<String> { run("cbom", args).1["components"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap().to_string()).collect() };
    assert!(names(&["cbom"]).contains(&"SHA-256".to_string()));
    let off = names(&["cbom", "--no-symmetric"]);
    assert!(off.contains(&"MD5".to_string()) && !off.contains(&"SHA-256".to_string()));
    // cbom-of reads a scan already written: the options are not its own.
    assert_eq!(run("of", &["cbom-of", "--no-symmetric"]).0, 2);
}
