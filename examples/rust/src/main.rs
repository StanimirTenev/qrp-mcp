//! cargo run -- DIR
use serde_json::Value;

fn main() {
    let root = std::fs::canonicalize(std::env::args().nth(1).expect("a folder")).expect("a folder that exists");
    let mut scan = qrpscan::scan::scan_repo(&root);
    let mut result = qrpscan::coverage::document_with(&root.to_string_lossy(), &mut scan, 0.0, true);
    // Before the result leaves your program: stars out the quoted lines, secrets among them.
    qrpscan::tail::at_level(&mut result, "masked");

    let sections = result["evidence"].as_object().unwrap().values();
    let rows = sections.chain([&result["symmetric"]["places"]]).filter_map(Value::as_array).flatten();
    for r in rows.filter(|r| r["use"] == "use") {
        println!("{}:{} {}", r["path"].as_str().unwrap(), r["line"], r["algorithm"].as_str().unwrap());
    }
    println!("read {} of {} files", result["files_read"].as_array().unwrap().len(), result["files_present"]);
    // The CycloneDX 1.6 document of the same scan: qrpscan::cbom::build(&result)
}
