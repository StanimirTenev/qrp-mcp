//! Batch 0.63.0, weak uses that passed unseen (S2, S4, M7, M10, M13), against Python's answers
//! (tests/_cases_063w.py writes the fixtures).

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    /// `_key`: P-256 with the scalar 1, as (DER, PEM), each in base64: made here, never stored.
    fn key() -> (String, String) {
        let der = concat!(
            "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420",
            "0000000000000000000000000000000000000000000000000000000000000001a14403420004",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        );
        let der: Vec<u8> = (0..der.len() / 2).map(|i| u8::from_str_radix(&der[2 * i..2 * i + 2], 16).unwrap()).collect();
        let body = base64(&der);
        let lines: Vec<&str> = (0..body.len().div_ceil(64)).map(|i| &body[64 * i..(64 * i + 64).min(body.len())]).collect();
        let word = "PRIVATE";
        let pem = format!("-----BEGIN {word} KEY-----\n{}\n-----END {word} KEY-----\n", lines.join("\n"));
        (body, base64(pem.as_bytes()))
    }

    fn base64(raw: &[u8]) -> String {
        const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for three in raw.chunks(3) {
            let n = three.iter().chain([0, 0].iter()).take(3).fold(0u32, |n, b| n << 8 | *b as u32);
            for i in 0..4 {
                out.push(if i <= three.len() { LETTERS[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        out
    }

    fn pick(items: &Value, fields: &[&str]) -> Vec<Value> {
        let one = |e: &Value| Value::Object(fields.iter().filter(|k| e.get(**k).is_some()).map(|k| (k.to_string(), e[*k].clone())).collect::<Map<_, _>>());
        items.as_array().into_iter().flatten().map(one).collect()
    }

    fn same(fixture: &str, at_least: usize) {
        let fixture: Value = serde_json::from_str(fixture).unwrap();
        let cases = fixture["cases"].as_array().unwrap();
        assert!(cases.len() >= at_least);
        let (der, pem) = key();
        let mut wrong = vec![];
        for case in cases {
            let files = case["files"].to_string().replace("@KEY@", &der).replace("@PEM@", &pem);
            let doc = crate::testtree::document_with(&serde_json::from_str(&files).unwrap(), true);
            let got = json!({
                "rows": pick(&doc["evidence"]["source_code"], &["path", "line", "algorithm", "evidence_kind", "description", "curve", "key_size", "use", "use_reason"]),
                "keys": pick(&doc["evidence"]["embedded_keys"], &["path", "line", "type", "name", "algorithm", "key_algorithm", "key_size", "curve", "description"]),
                "places": pick(&doc["symmetric"]["places"], &["path", "line", "algorithm", "symbol", "mode", "bits", "construction", "purpose"]),
            });
            for part in ["rows", "keys", "places"] {
                if got[part] != case[part] {
                    wrong.push(format!("{} {part}:\n  rust   {}\n  python {}", case["name"], got[part], case[part]));
                }
            }
            assert!(!doc.to_string().contains(&der[..60]) && !doc.to_string().contains(&pem[40..100]), "a key is quoted");
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn s2_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/rows2w.json"), 18);
    }

    #[test]
    fn s4_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/rows4w.json"), 19);
    }

    #[test]
    fn m7_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/rowm7w.json"), 7);
    }

    #[test]
    fn m10_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/rowm10w.json"), 15);
    }

    #[test]
    fn m13_the_same_answers_as_python() {
        same(include_str!("../tests/fixtures/rowm13w.json"), 5);
    }
}
