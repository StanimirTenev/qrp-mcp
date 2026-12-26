"""Inputs of row 787, shared with the Rust twin (crates/qrpscan/tests/fixtures/row787.json).

T marks a line that is test code, P one that is product code. Run as a script this writes the
fixture, with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[1] / "crates/qrpscan/tests/fixtures/row787.json"
K = "let k = RsaPrivateKey::new(&mut rng, 2048);"
FN = f"fn a() {{ {K} }}"

CASES = {
    # nearcore 1bd120c, chain/client/src/pending_transaction_queue.rs:518-725, its shape
    "nearcore": {"q.rs": f"""{FN} // P
#[cfg(test)]
mod tests {{
    use super::*;
    #[test]
    fn test_pending_nonce_round_trips_an_ml_dsa_handle() {{
        {K} // T
        let s = SigningKey::<MlDsa65>::generate(); // T
    }}
}}
fn b() {{ {K} }} // P
"""},
    "all": {"a.rs": f"#[cfg(all(test, feature = \"x\"))]\nmod t {{\n  {FN} // T\n}}\n"},
    "all_nested": {"a.rs": f"#[cfg(all(unix, any(test, all(test, windows))))]\nmod t {{\n  {FN} // T\n}}\n"},
    "any": {"a.rs": f"#[cfg(any(test, feature = \"x\"))]\nmod t {{\n  {FN} // P\n}}\n"},
    "any_all_test": {"a.rs": f"#[cfg(any(test, all(test, unix)))]\n{FN} // T\n"},
    "not": {"a.rs": f"#[cfg(not(test))]\nmod t {{\n  {FN} // P\n}}\n"},
    "not_not": {"a.rs": f"#[cfg(not(not(test)))]\n{FN} // T\n"},
    "not_any": {"a.rs": f"#[cfg(not(any(not(test), windows)))]\n{FN} // T\n"},
    "not_all": {"a.rs": f"#[cfg(not(all(test, unix)))]\n{FN} // P\n"},
    "feature_named_test": {"a.rs": f"#[cfg(feature = \"test\")]\n{FN} // P\n#[cfg(test_utils)]\nfn b() {{ {K} }} // P\n"},
    "cfg_attr": {"a.rs": f"#[cfg_attr(test, derive(Debug))]\nfn b() {{ {K} }} // P\n"},
    "fn": {"a.rs": f"#[cfg(test)]\npub(crate) const fn a() -> [u8; 4] {{\n  {K} // T\n}}\nfn b() {{ {K} }} // P\n"},
    "impl": {"a.rs": f"#[cfg(test)]\nimpl<A, B> Foo for Bar<A, B> {{\n  {FN} // T\n}}\nimpl Baz {{ {FN} }} // P\n"},
    "use": {"a.rs": f"#[cfg(test)]\nuse rsa::{{RsaPrivateKey, RsaPublicKey}}; // T\nuse p256::ecdsa::SigningKey; // P\n{FN} // P\n"},
    "const": {"a.rs": f"#[cfg(test)]\nconst A: Alg = Alg {{ n: \"RSA-2048\" }}; // T\nconst B: &str = \"RSA-3072\"; // P\n"},
    "statement": {"a.rs": f"fn a() {{\n  #[cfg(test)]\n  {K} // T\n  {K} // P\n  #[cfg(test)] {{\n    {K} // T\n  }}\n  {K} // P\n}}\n"},
    "field": {"a.rs": "struct S {\n  #[cfg(test)]\n  k: rsa::RsaPrivateKey, // T\n  p: rsa::RsaPrivateKey, // P\n}\n"},
    "test_fn": {"a.rs": f"#[test]\nfn t() {{ {K} }} // T\nfn b() {{ {K} }} // P\n"},
    "tokio": {"a.rs": f"#[tokio::test(flavor = \"multi_thread\")]\nasync fn t() {{ {K} }} // T\nfn b() {{ {K} }} // P\n"},
    "test_and_more": {"a.rs": f"#[test]\n#[should_panic(expected = \"]\")]\n/// words\n#[ignore]\nfn t() {{ {K} }} // T\n{FN} // P\n"},
    "other_first": {"a.rs": f"#[allow(dead_code)]\n#[cfg(test)]\nfn t() {{ {K} }} // T\n#[allow(dead_code)]\n{FN} // P\n"},
    "bench": {"a.rs": f"#[bench]\nfn t(b: &mut Bencher) {{ {K} }} // T\n"},
    "nested": {"a.rs": f"mod a {{\n  {FN} // P\n  #[cfg(test)]\n  mod t {{ mod u {{\n    {FN} // T\n  }} }}\n  fn b() {{ {K} }} // P\n}}\n"},
    "braces": {"a.rs": f"""#[cfg(test)]
mod t {{
  const A: &str = "}}}}";
  const B: &str = r#"}} " }}"#;
  const C: char = '}}'; const D: char = '\\''; const E: u8 = b'}}';
  /* }} /* }} */ }} */ // }}
  fn f<'a>(x: &'a str) -> &'a str {{ x }}
  {FN} // T
}}
{FN} // P
"""},
    "said_in_text": {"a.rs": f"// #[cfg(test)]\nconst S: &str = \"#[cfg(test)]\";\n/* #[test] */\n{FN} // P\n"},
    "inner": {"a.rs": f"#![allow(x)]\n#![cfg(test)]\n{FN} // T\n"},
    "inner_block": {"a.rs": f"{FN} // P\nmod t {{\n  #![cfg(test)]\n  {FN} // T\n}}\nfn b() {{ {K} }} // P\n"},
    "one_line": {"a.rs": f"#[cfg(test)] mod t {{ {FN} }} // T\n#[cfg(test)] use a::B; fn b() {{ {K} }} // P\n"},
    "file_module": {"src/lib.rs": f"#[cfg(test)]\nmod checks;\nmod prod;\n{FN} // P\n",
                    "src/checks.rs": f"mod deep;\n{FN} // T\n", "src/checks/deep.rs": f"{FN} // T\n",
                    "src/prod.rs": f"{FN} // P\n#[cfg(test)]\nmod more;\n", "src/prod/more.rs": f"{FN} // T\n"},
    "file_module_dir": {"src/x/mod.rs": "#[cfg(test)] mod checks; mod checks2;\n",
                        "src/x/checks/mod.rs": f"{FN} // T\n", "src/x/checks2.rs": f"{FN} // P\n"},
    "not_rust": {"a.py": "#[cfg(test)]\nk = rsa.generate_private_key(65537, 2048) # P\n"},
    "unclosed": {"a.rs": f"{FN} // P\n#[cfg(test)]\nmod t {{\n  {FN} // T\n"},
}


def write(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(text.encode())


def marked(files, mark):
    return {(path, n) for path, text in files.items() for n, line in enumerate(text.split("\n"), 1)
            if line.endswith((f"// {mark}", f"# {mark}"))}


def answers():
    import os
    import tempfile

    os.environ["QRP_ENGINE"] = "python"
    from qrp_mcp.scan import scan_directory
    out = []
    for name, files in CASES.items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            r = scan_directory(d)
        out.append({"name": name, "files": files, "test_code": r["test_code"],
                    "source_code": r["evidence"]["source_code"], "randomness": r["randomness"]})
    return out


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", "utf-8")
