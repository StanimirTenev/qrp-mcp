//! `qrpscan scan <tree> [--out FILE]`: the result as JSON, with qrp-mcp's key names.
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `qrpscan pyspans <file>...`: one JSON line per file, the row-690 spans (for the oracle).
    if args.first().map(String::as_str) == Some("pyspans") {
        for p in &args[1..] {
            let got = std::fs::read(p).ok().and_then(|raw| qrpscan::pyast::spans(&raw));
            let v = match got {
                Some((n, c)) => serde_json::json!({"path": p, "names": n, "calls": c}),
                None => serde_json::json!({"path": p, "names": null, "calls": null}),
            };
            println!("{v}");
        }
        return;
    }
    let out_arg = args.iter().position(|a| a == "--out").and_then(|i| args.get(i + 1)).map(PathBuf::from);
    // `qrpscan cbom-of <scan.json> [--out FILE]`: cyclonedx.build on a scan document already
    // written (qrp-mcp's or qrpscan's), for checking the transformation on its own.
    if args.first().map(String::as_str) == Some("cbom-of") && args.len() >= 2 {
        let scan: serde_json::Value = match std::fs::read(&args[1]).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("qrpscan: {}: {e}", args[1]);
                std::process::exit(2);
            }
        };
        write_out(&qrpscan::cbom::build(&scan), out_arg.as_ref());
        return;
    }
    let cbom = args.first().map(String::as_str) == Some("cbom");
    if !(cbom || args.first().map(String::as_str) == Some("scan")) || args.len() < 2 {
        eprintln!("usage: qrpscan scan|cbom <tree> [--out FILE] [--level full|masked|trimmed]\n       qrpscan cbom-of <scan.json> [--out FILE]");
        std::process::exit(2);
    }
    let tree = PathBuf::from(&args[1]);
    let out = out_arg;
    let root = match std::fs::canonicalize(&tree) {
        // Without the verbatim prefix canonicalize gives on Windows (two backslashes, ?, one).
        Ok(p) => PathBuf::from(p.to_string_lossy().trim_start_matches("\u{5c}\u{5c}?\u{5c}").to_string()),
        Err(e) => {
            eprintln!("qrpscan: {}: {e}", tree.display());
            std::process::exit(2);
        }
    };
    if !root.is_dir() {
        eprintln!("qrpscan: not a directory: {}", root.display());
        std::process::exit(2);
    }
    if std::env::var("QRPSCAN_TIMING").is_ok() {
        let t = std::time::Instant::now();
        qrpscan::detect::warm();
        eprintln!("compile rules {:.3}s", t.elapsed().as_secs_f64());
    }
    let clock = std::time::Instant::now();
    let mut result = qrpscan::scan::scan_repo(&root);
    let seconds = clock.elapsed().as_secs_f64();
    if std::env::var("QRPSCAN_TIMING").is_ok() {
        eprintln!("phases (ms, summed over threads): {:?}; total {seconds:.2}s", qrpscan::detect::phase_ms());
        eprintln!("phase-2c readers (ms, summed over threads): outside, names loop, jose: {:?}", qrpscan::detect::extra_ms());
        eprintln!("outside readers (ms): runtime, remote_signing, go, timestamps: {:?}", qrpscan::detect::sub_ms());
    }
    let td = std::time::Instant::now();
    let mut doc = qrpscan::coverage::document(&root.to_string_lossy(), &mut result, seconds);
    // --level full | masked | trimmed (qrp-mcp's default: masked), applied last as _at_level.
    let level = args.iter().position(|a| a == "--level").and_then(|i| args.get(i + 1)).map(String::as_str).unwrap_or("masked");
    if !["full", "masked", "trimmed"].contains(&level) {
        eprintln!("qrpscan: --level must be full, masked or trimmed");
        std::process::exit(2);
    }
    qrpscan::tail::at_level(&mut doc, level);
    if std::env::var("QRPSCAN_TIMING").is_ok() {
        eprintln!("document {:.3}s", td.elapsed().as_secs_f64());
    }
    let sha = doc["findings_fingerprint"]["sha256"].as_str().unwrap_or("").to_string();
    if cbom {
        write_out(&qrpscan::cbom::build(&doc), out.as_ref());
    } else {
        write_out(&doc, out.as_ref());
    }
    eprintln!("findings sha256 {sha} (qrp-mcp findings fingerprint 1)");
}

fn write_out(doc: &serde_json::Value, out: Option<&PathBuf>) {
    let text = serde_json::to_string_pretty(doc).unwrap() + "\n";
    match out {
        Some(p) => std::fs::write(p, text).unwrap_or_else(|e| {
            eprintln!("qrpscan: {}: {e}", p.display());
            std::process::exit(1);
        }),
        None => print!("{text}"),
    }
}
