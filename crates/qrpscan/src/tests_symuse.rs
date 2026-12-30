//! The --symmetric module against the files tests/test_symuse_module.py reads.
#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::path::Path;

    fn section(files: &[String], root: &Path) -> Value {
        crate::symuse::section(files, |p| std::fs::read(root.join(p)).ok().map(|raw| crate::text::decode_text(&raw)), &[])
    }

    #[test]
    fn symuse_a_project_per_language_gives_what_its_lines_say() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/symuse");
        let mark = regex::Regex::new(r"(?:#|//|/\*)~ (.*?)(?:\*/)?\s*$").unwrap();
        let mut seen = 0;
        for project in std::fs::read_dir(&root).unwrap().map(|p| p.unwrap().path()) {
            for f in std::fs::read_dir(&project).unwrap().map(|p| p.unwrap().file_name().into_string().unwrap()) {
                let text = std::fs::read_to_string(project.join(&f)).unwrap();
                let rows = section(std::slice::from_ref(&f), &project);
                for (n, line) in text.split('\n').enumerate() {
                    let mut got: Vec<&Value> = rows["places"].as_array().unwrap().iter().filter(|r| r["line"] == json!(n + 1)).collect();
                    // The core's own generator rows are not in this call.
                    let wanted: Vec<Vec<&str>> = mark.captures(line).map_or(vec![], |m| m.get(1).unwrap().as_str().split(',').map(|w| w.trim().split(';').collect()).collect());
                    for w in &wanted {
                        let Some(i) = got.iter().position(|r| r["algorithm"] == w[0]) else {
                            assert_eq!(w[0], "CSPRNG", "{f}:{}", n + 1);
                            continue;
                        };
                        let row = got.remove(i);
                        for field in &w[1..] {
                            let (k, v) = field.split_once('=').unwrap();
                            assert_eq!(row[k], v, "{f}:{}", n + 1);
                        }
                        seen += 1;
                    }
                    assert!(got.is_empty(), "{f}:{} {got:?}", n + 1);
                }
            }
        }
        assert!(seen > 220, "{seen}");
    }

    #[test]
    fn symuse_every_rule_answers_as_in_python() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/symuse_rules.json")).unwrap();
        for (lang, case) in cases.as_object().unwrap() {
            let files = [case["file"].as_str().unwrap().to_string()];
            let got = crate::symuse::section(&files, |_| case["text"].as_str().map(str::to_string), &[]);
            assert_eq!(serde_json::to_string(&got).unwrap(), serde_json::to_string(&case["section"]).unwrap(), "{lang}");
        }
        assert_eq!(cases.as_object().unwrap().len(), 11);
    }

    /// The size, the mode and the digest out of a name (tests/test_variants_in_cbom.py writes the answers).
    #[test]
    fn symuse_a_name_answers_as_in_python() {
        let cases: Value = serde_json::from_str(include_str!("../tests/fixtures/symuse_variants.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let files = [case[0].as_str().unwrap().to_string()];
            let got = crate::symuse::section(&files, |_| case[1].as_str().map(str::to_string), &[]);
            assert_eq!(serde_json::to_string(&got).unwrap(), serde_json::to_string(&case[2]).unwrap(), "{}", case[1]);
        }
        assert!(cases.as_array().unwrap().len() > 30);
    }

    #[test]
    fn symuse_one_table_for_both_engines() {
        let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/qrp_mcp/data/symuse.json");
        if ours.is_file() {
            assert_eq!(std::fs::read_to_string(ours).unwrap(), crate::symuse::TABLE);
        }
    }

    #[test]
    fn symuse_moves_nothing_of_the_core() {
        let files = json!({"a.py": "import hashlib\nh = hashlib.md5(b'')\ns = hashlib.sha256(b'')\n"});
        let off = crate::testtree::document(&files);
        assert!(off.get("symmetric").is_none());
        let bom = crate::cbom::build(&off);
        let mut on = off.clone();
        on["symmetric"] = crate::symuse::section(&["a.py".into()], |_| files["a.py"].as_str().map(str::to_string), &[]);
        let with = crate::cbom::build(&on);
        assert_ne!(bom["serialNumber"], with["serialNumber"]);
        let (old, new) = (bom["components"].as_array().unwrap(), with["components"].as_array().unwrap());
        for c in old {
            let now = new.iter().find(|n| n["bom-ref"] == c["bom-ref"]).unwrap();
            assert_eq!(c["cryptoProperties"], now["cryptoProperties"]);
            for o in c["evidence"]["occurrences"].as_array().into_iter().flatten() {
                assert!(now["evidence"]["occurrences"].as_array().unwrap().contains(o));
            }
        }
        assert!(new.iter().any(|c| c["name"] == "SHA-256"));
    }
}
