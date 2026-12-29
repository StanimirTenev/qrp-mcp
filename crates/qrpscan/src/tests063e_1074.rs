//! Row 1074, against Python's answers (tests/_cases_1074.py writes them).
use serde_json::{Map, Value};

#[test]
fn r1074_the_same_answers_as_python() {
    let fixture: Value = serde_json::from_str(include_str!("../tests/fixtures/row1074.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    let mut wrong = vec![];
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let dir = std::env::temp_dir().join(format!("qrpscan-1074-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, text) in case["files"].as_object().unwrap() {
            std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let mut doc = crate::coverage::document(&dir.to_string_lossy(), &mut r, 0.0);
        crate::tail::at_level(&mut doc, "full");
        let _ = std::fs::remove_dir_all(&dir);
        let fields = ["path", "line", "version", "banned", "deprecated", "description", "excerpt"];
        let got: Vec<Value> = doc["evidence"]["protocols"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Value::Object(fields.iter().map(|k| (k.to_string(), e.get(*k).cloned().unwrap_or(Value::Null))).collect::<Map<_, _>>()))
            .collect();
        if &got != case["protocols"].as_array().unwrap() {
            wrong.push(format!("{name}:\n  got  {got:?}\n  want {:?}", case["protocols"]));
        }
    }
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}
