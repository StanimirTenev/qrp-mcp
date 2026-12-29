//! `qrpscan scan <tree> [--out FILE]`: the result as JSON, with qrp-mcp's key names.
use std::path::PathBuf;

/// A run that broke exits 2, as one that was refused: 1 is a gate's answer (B1 S5).
fn main() {
    if std::panic::catch_unwind(run).is_err() {
        eprintln!("qrpscan: the run did not finish");
        std::process::exit(2);
    }
}

fn run() {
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
    // --subject-type T, --subject-identifier ID (row 1014), as `qrp-mcp cbom` takes them; `=` too.
    let mut args = args;
    let subject_type = take_option(&mut args, "--subject-type");
    let subject_identifier = take_option(&mut args, "--subject-identifier");
    // The module of symuse.rs beside the scan: on, unless --no-symmetric; the last one said counts,
    // as qrp-mcp takes them.
    let said: Vec<String> = args.iter().filter(|a| *a == "--symmetric" || *a == "--no-symmetric").cloned().collect();
    args.retain(|a| !said.contains(a));
    let symmetric = said.last().is_none_or(|a| a == "--symmetric");
    if !said.is_empty() && !matches!(args.first().map(String::as_str), Some("scan" | "cbom")) {
        eprintln!("qrpscan: {} belongs to scan and cbom", said[0]);
        std::process::exit(2);
    }
    let subject = (subject_type.as_deref(), subject_identifier.as_deref());
    if subject != (None, None) && !matches!(args.first().map(String::as_str), Some("cbom" | "cbom-of")) {
        eprintln!("qrpscan: --subject-type and --subject-identifier belong to cbom and cbom-of");
        std::process::exit(2);
    }
    if let Some(refused) = qrpscan::subject::problem(subject.0, subject.1) {
        eprintln!("qrpscan: {refused}");
        std::process::exit(2);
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
        write_out(&qrpscan::cbom::build_for(&scan, subject.0, subject.1), out_arg.as_ref());
        return;
    }
    let cbom = args.first().map(String::as_str) == Some("cbom");
    if !(cbom || args.first().map(String::as_str) == Some("scan")) || args.len() < 2 {
        eprintln!("usage: qrpscan scan|cbom <tree> [--out FILE] [--level full|masked|trimmed] [--no-symmetric]\n       qrpscan cbom-of <scan.json> [--out FILE]\n       cbom, cbom-of: [--subject-type product|deployment|service|system] [--subject-identifier ID]\n       ID: a package URL for a product, a tag URI (RFC 4151) for the others");
        std::process::exit(2);
    }
    if let Some(refused) = not_taken(&args[2..]) {
        eprintln!("qrpscan: {refused}");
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
    let mut doc = qrpscan::coverage::document_with(&root.to_string_lossy(), &mut result, seconds, symmetric);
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
        write_out(&qrpscan::cbom::build_for(&doc, subject.0, subject.1), out.as_ref());
    } else {
        write_out(&doc, out.as_ref());
    }
    eprintln!("findings sha256 {sha} (qrp-mcp findings fingerprint 1)");
}

/// Row 1055: an argument this command does not take is refused. `--mandate cnsa-2.0
/// --min-coverage 100` was ignored and the exit code was 0, which a pipeline reads as a pass.
fn not_taken(rest: &[String]) -> Option<String> {
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--out" | "--level" if i + 1 < rest.len() => i += 2,
            a @ ("--out" | "--level") => return Some(format!("{a} needs a value")),
            // Taken as qrp-mcp takes it: this command reads no configuration file.
            "--no-config" => i += 1,
            a => return Some(format!("{a} is not taken here; the gates, profiles, baselines and SARIF are qrp-mcp's")),
        }
    }
    None
}

/// The value of `--name VALUE` or `--name=VALUE`, taken out of the arguments; exit 2 without one.
fn take_option(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name || a.strip_prefix(name).is_some_and(|r| r.starts_with('=')))?;
    let first = args.remove(i);
    if let Some(v) = first.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
        return Some(v.to_string());
    }
    if i >= args.len() || args[i].starts_with("--") {
        eprintln!("qrpscan: {name} needs a value");
        std::process::exit(2);
    }
    Some(args.remove(i))
}

fn write_out(doc: &serde_json::Value, out: Option<&PathBuf>) {
    let text = serde_json::to_string_pretty(doc).unwrap() + "\n";
    match out {
        Some(p) => std::fs::write(p, text).unwrap_or_else(|e| {
            eprintln!("qrpscan: {}: {e}", p.display());
            std::process::exit(2);
        }),
        None => print!("{text}"),
    }
}
