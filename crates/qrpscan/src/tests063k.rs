//! Row 1015, protover/C, protover/services and keysize/JS, against Python's answers
//! (tests/_cases_063k.py writes them).
use serde_json::{Map, Value, json};

fn pick(items: &Value, fields: &[&str], missing_too: bool) -> Vec<Value> {
    let one = |e: &Value| Value::Object(fields.iter().filter(|k| missing_too || e.get(**k).is_some()).map(|k| (k.to_string(), e[*k].clone())).collect::<Map<_, _>>());
    items.as_array().unwrap().iter().map(one).collect()
}

#[test]
fn r1015k_the_same_answers_as_python() {
    let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/row1015k.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 28);
    let mut wrong = vec![];
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let dir = std::env::temp_dir().join(format!("qrpscan-063k-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (file, text) in case["files"].as_object().unwrap() {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text.as_str().unwrap()).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        crate::tail::at_level(&mut doc, "full");
        let _ = std::fs::remove_dir_all(&dir);
        let got = json!({
            "rows": pick(&doc["evidence"]["source_code"], &["path", "line", "algorithm", "evidence_kind", "description", "excerpt", "curve", "key_size", "role", "operation"], false),
            "protocols": pick(&doc["evidence"]["protocols"], &["path", "line", "protocol", "version", "setting", "deprecated", "banned", "description", "excerpt"], true),
            "not_decoded": doc["coverage"]["examined_partly"]["items"]});
        for k in ["rows", "protocols", "not_decoded"] {
            let none = vec![];
            let (a, b) = (got[k].as_array().unwrap_or(&none), case[k].as_array().unwrap_or(&none));
            if a != b {
                let at = (0..a.len().max(b.len())).find(|i| a.get(*i) != b.get(*i)).unwrap();
                wrong.push(format!("{name} {k} {at}:\n  got  {:?}\n  want {:?}", a.get(at), b.get(at)));
            }
        }
    }
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}
