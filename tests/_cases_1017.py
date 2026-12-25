"""The inputs of tests/test_batch062_1017.py: name -> (the tree is ready, files).

`READY` and `NOT_READY` hold each shape in more than one layout. The Rust twin reads the same
inputs with Python's answers from crates/qrpscan/tests/fixtures/row1017.json, which
`python tests/_cases_1017.py` writes and test_batch062_1017.py checks."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

OQS = "import oqs\n"
JCA = ' java.security.KeyPairGenerator.getInstance(alg);\n'

NOT_READY: dict[str, dict[str, str]] = {
    # The external test's seven inputs (chatgpt-2026-12-25/zip/isolated-results.json).
    "zip_plain": {"a.py": 'display_label = "no label"\n'},
    "zip_label": {"a.py": 'display_label = "ML-KEM-768"\n'},
    "zip_comment": {"a.py": "# ML-KEM-768\n"},
    "zip_log": {"a.py": 'print("ML-KEM-768")\n'},
    # 1. A variable nothing reads.
    "py_indented": {"a.py": 'def f():\n    display_label = "ML-KEM-768"\n    return 1\n'},
    "py_comment": {"a.py": 'display_label = "ML-KEM-768"  # display_label is shown\n'},
    "py_single": {"a.py": "display_label = 'ML-KEM-768'\n"},
    "py_typed": {"a.py": 'label: str = "ML-KEM-768"\n'},
    "py_printed": {"a.py": 'label = "ML-KEM-768"\nprint(label)\n'},
    "py_printed_fstring": {"a.py": 'label = "ML-KEM-768"\nprint(f"alg: {label}", 1)\n'},
    "py_logged": {"a.py": 'import logging\nlogger = logging.getLogger()\ndef f():\n'
                          '    label = "ML-KEM-768"\n    logger.info("uses %s", label)\n'},
    "py_upper_printed": {"a.py": 'LABEL = "ML-KEM-768"\nprint(LABEL)\n'},
    "py_twice": {"a.py": 'label = "ML-KEM-512"\nlabel = "ML-KEM-768"\n'},
    "py_read_in_prose_only": {"a.py": 'label = "ML-KEM-768"\n', "README.md": "the label\n"},
    "js": {"a.js": 'const label = "ML-KEM-768";\n'},
    "js_indented": {"a.mjs": "function f() {\n  let label = 'ML-KEM-768' // shown\n  return 1\n}\n"},
    "js_logged": {"a.js": 'const label = `ML-KEM-768`;\nconsole.log("alg", label);\n'},
    "ts": {"a.ts": 'const label: string = "ML-KEM-768";\n'},
    "ts_export": {"a.ts": "export const label = 'ML-KEM-768';\n"},
    "java": {"A.java": 'class A { void f() {\n  String label = "ML-KEM-768";\n} }\n'},
    "java_final": {"A.java": 'class A {\n  void f() {\n    final String label = "ML-KEM-768"; // x\n'
                             '    System.out.println(label);\n  }\n}\n'},
    "java_static": {"A.java": 'class A {\n  private static final String label = "ML-KEM-768";\n}\n'},
    "kotlin": {"a.kt": 'fun f() {\n    val label = "ML-KEM-768"\n}\n'},
    "kotlin_typed": {"a.kt": 'fun f() {\n    val label: String = "ML-KEM-768"\n    println(label)\n}\n'},
    "scala": {"A.scala": 'def f() = {\n  val label = "ML-KEM-768"\n  1\n}\n'},
    "swift": {"a.swift": 'func f() {\n    let label = "ML-KEM-768"\n}\n'},
    "swift_typed": {"a.swift": 'let label: String = "ML-KEM-768"\nprint(label)\n'},
    "go": {"a.go": 'package a\nfunc f() {\n\tlabel := "ML-KEM-768"\n\t_ = 1\n}\n'},
    "go_var": {"a.go": 'package a\nimport "fmt"\nfunc f() {\n\tvar label string = "ML-KEM-768"\n'
                       '\tfmt.Println(label)\n}\n'},
    "rust": {"a.rs": 'fn f() {\n    let label = "ML-KEM-768";\n}\n'},
    "rust_typed": {"a.rs": "const label: &'static str = \"ML-KEM-768\";\nfn f() {\n"
                           '    println!("{}", label);\n}\n'},
    "cs": {"a.cs": 'class A { void F() {\n  var label = "ML-KEM-768";\n} }\n'},
    "cs_typed": {"a.cs": 'class A {\n  void F() {\n    string label = "ML-KEM-768"; // x\n'
                         '    Console.WriteLine(label);\n  }\n}\n'},
    "rb": {"a.rb": "label = 'ML-KEM-768'\n"},
    "rb_puts": {"a.rb": 'def f\n  label = "ML-KEM-768"\n  puts label\nend\n'},
    "php": {"a.php": '<?php\n$label = "ML-KEM-768";\n'},
    "php_echo": {"a.php": "<?php\nfunction f() {\n  $label = 'ML-KEM-768'; # x\n  echo $label;\n}\n"},
    "c": {"a.c": 'void f(void) {\n  const char *label = "ML-KEM-768";\n}\n'},
    "c_array": {"a.c": 'void f(void)\n{\n    char label[] = "ML-KEM-768"; /* x */\n'
                       '    printf("%s\\n", label);\n}\n'},
    "cpp": {"a.cpp": 'void f() {\n  std::string label = "ML-KEM-768";\n}\n'},
    # 2. A display key.
    "dict": {"a.py": 'row = {"label": "ML-KEM-768"}\n'},
    "dict_lines": {"a.py": "row = {\n    'title': 'ML-KEM-768',  # shown\n    'n': 1,\n}\n"},
    "dict_read": {"a.py": 'row = {"label": "ML-KEM-768", "n": 1}\nshow(row["label"])\n'},
    "keyword": {"a.py": 'Button(label="ML-KEM-768")\n'},
    "keyword_lines": {"a.py": "Button(\n    1,\n    tooltip='ML-KEM-768'\n)\n"},
    "argparse_help": {"a.py": 'p.add_argument("--x", help="ML-KEM-768")\n'},
    "json": {"a.json": '{"title": "ML-KEM-768"}\n'},
    "json_lines": {"a.json": '{\n  "n": 1,\n  "description": "ML-KEM-768"\n}\n'},
    "js_object": {"a.js": 'const row = { label: "ML-KEM-768", n: 1 };\n'},
    "js_object_lines": {"a.js": "show({\n  helpText: 'ML-KEM-768',\n});\n"},
    "rb_symbol": {"a.rb": "row = { :label => 'ML-KEM-768' }\n"},
    "rb_keyword": {"a.rb": 'button(label: "ML-KEM-768")\n'},
    "php_array": {"a.php": "<?php\n$row = ['label' => 'ML-KEM-768'];\n"},
    "swift_argument": {"a.swift": 'Text(label: "ML-KEM-768")\n'},
    "kotlin_argument": {"a.kt": 'fun f() {\n    Button(text = "ML-KEM-768")\n}\n'},
    "go_struct": {"a.go": 'package a\nvar x = Row{Label: "ML-KEM-768"}\n'},
    # 3. A plain list.
    "list": {"a.py": 'words = ["and", "ML-KEM-768", "or"]\n'},
    "list_lines": {"a.py": "stopwords = [\n    'and',\n    'ML-KEM-768',  # x\n]\n"},
    "list_read": {"a.py": 'words = ["and", "ML-KEM-768"]\nfor w in words:\n    count(w)\n'},
    "list_other_name": {"a.py": 'colours = ("red", "ML-KEM-768")\n'},
    "js_list": {"a.js": "const words = ['and', 'ML-KEM-768'];\n"},
    "java_list": {"A.java": 'class A { void f() {\n  String[] words = {"and", "ML-KEM-768"};\n} }\n'},
    "go_list": {"a.go": 'package a\nfunc f() {\n\twords := []string{"and", "ML-KEM-768"}\n}\n'},
    "rust_list": {"a.rs": 'fn f() {\n    let words = vec!["and", "ML-KEM-768"];\n}\n'},
}

READY: dict[str, dict[str, str]] = {
    "zip_call": {"a.py": 'import oqs\nkem = oqs.KeyEncapsulation("ML-KEM-768")\n'},
    "call_indented": {"a.py": "import oqs\ndef f():\n    return oqs.KeyEncapsulation('ML-KEM-768')  # x\n"},
    "var": {"a.py": OQS + 'alg = "ML-KEM-768"\nkem = oqs.KeyEncapsulation(alg)\n'},
    "var_printed_too": {"a.py": OQS + 'alg = "ML-KEM-768"\nprint(alg)\nkem = oqs.KeyEncapsulation(alg)\n'},
    "var_in_a_printed_call": {"a.py": OQS + 'alg = "ML-KEM-768"\nprint(oqs.KeyEncapsulation(alg))\n'},
    "var_in_a_printed_template": {"a.py": OQS + 'alg = "ML-KEM-768"\nprint(f"{oqs.KeyEncapsulation(alg)}")\n'},
    "var_display_name": {"a.py": OQS + 'label = "ML-KEM-768"\nkem = oqs.KeyEncapsulation(label)\n'},
    "var_after_else": {"a.py": OQS + 'if x: alg = "ML-KEM-512"\nelse: alg = "ML-KEM-768"\nkem = oqs.KeyEncapsulation(alg)\n'},
    "var_other_file": {"cfg.py": 'kem_alg = "ML-KEM-768"\n',
                       "m.py": "import oqs, cfg\nkem = oqs.KeyEncapsulation(cfg.kem_alg)\n"},
    "var_by_getattr": {"cfg.py": 'kem_alg = "ML-KEM-768"\n',
                       "m.py": 'import oqs, cfg\nkem = oqs.KeyEncapsulation(getattr(cfg, "kem_alg"))\n'},
    "var_other_file_utf16": {"a.cs": 'static class A {\n  public static string kemAlg = "ML-KEM-768";\n}\n',
                             "b.cs": "utf16:class B { void F() { Use(A.kemAlg); } }\n"},
    "attribute": {"a.py": 'class A:\n    def __init__(self):\n        self.alg = "ML-KEM-768"\n        self.k = K(self.alg)\n'},
    "attribute_alone": {"a.py": 'class A:\n    def __init__(self):\n        self.alg = "ML-KEM-768"\n'},
    "class_attribute": {"a.py": 'class A(Base):\n    """x"""\n\n    algorithm = "ML-KEM-768"\n'},
    "java_field": {"A.java": 'class A extends Base {\n  protected String algorithm = "ML-KEM-768";\n}\n'},
    "last_argument": {"a.py": 'kem = make(\n    alg="ML-KEM-768"\n)\n'},
    "default_argument": {"a.py": 'def f(label="ML-KEM-768"):\n    return K(label)\n'},
    "default_argument_lines": {"a.py": 'def f(\n    text="ML-KEM-768",\n):\n    return K(text)\n'},
    "key_label_of_a_kem": {"a.py": 'k = KeyEncapsulation(label="ML-KEM-768")\n'},
    "dict_alg": {"a.py": 'row = {"alg": "ML-KEM-768"}\n'},
    "dict_alg_beside_label": {"a.py": 'row = {"label": "ML-KEM-768", "alg": "ML-KEM-768"}\n'},
    "webcrypto_name": {"a.js": 'const a = { name: "ML-KEM-768" };\n'},
    "keyword_alg": {"a.py": 'Thing(algorithm="ML-KEM-768")\n'},
    "keyword_group": {"a.py": "Thing(\n    group='ML-KEM-768',\n)\n"},
    "json_alg": {"a.json": '{"kem": "ML-KEM-768"}\n'},
    "json_alg_lines": {"a.json": '{\n  "title": "x",\n  "algorithm": "ML-KEM-768"\n}\n'},
    "list_groups": {"a.py": 'groups = ["ML-KEM-768"]\n'},
    "list_supported": {"a.py": "supported_groups = [\n    'ML-KEM-768',\n]\n"},
    "list_kems": {"a.js": 'const kems = ["ML-KEM-768"];\n'},
    "list_passed": {"a.py": 'use(["ML-KEM-768"])\n'},
    "list_read_other_name": {"a.py": 'names = ["ML-KEM-768"]\nfor n in names:\n    K(n)\n'},
    "js_call": {"a.js": 'const {generateKeyPairSync} = require("node:crypto");\nconst keys = generateKeyPairSync("ml-kem-768");\n'},
    "js_ternary": {"a.js": 'use({ alg: x ? "text" : "ML-KEM-768" });\n'},
    "go_call": {"a.go": 'package a\nimport "crypto/mlkem"\nfunc f() { _, _ = mlkem.GenerateKey1024() }\n'},
    "java_var": {"A.java": 'class A { void f() throws Exception {\n String alg = "ML-DSA-65";\n' + JCA + "} }\n"},
    "nginx": {"nginx.conf": "server {\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768;\n}\n"},
    "sshd": {"sshd_config": "KexAlgorithms mlkem768x25519-sha256\n"},
    "yaml": {"a.yaml": "kem_algorithm: ML-KEM-768\n"},
    "yaml_quoted": {"a.yml": 'tls:\n  kem: "ML-KEM-768"  # x\n'},
    "toml": {"a.toml": 'kem = "ML-KEM-768"\n'},
    "non_ascii": {"a.py": OQS + 'é = "жж"; x = 1\nalg = "ML-KEM-768"  # ключ\nkem = oqs.KeyEncapsulation(alg)\n'},
}


def write(root, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if text.startswith("utf16:"):
            path.write_bytes(text[6:].encode("utf-16"))
        else:
            path.write_bytes(text.encode("utf-8"))


FIXTURE = Path(__file__).parents[1] / "crates/qrpscan/tests/fixtures/row1017.json"


def answers() -> list[dict]:
    """What the Python engine says about each input."""
    from qrp_mcp.scan import scan_directory
    out = []
    for ready, table in ((False, NOT_READY), (True, READY)):
        for name, files in table.items():
            with tempfile.TemporaryDirectory() as tmp:
                write(Path(tmp), files)
                result = scan_directory(Path(tmp))
            out.append({"name": name, "ready": ready, "files": files,
                        "summary": result["summary"],
                        "source_code": result["evidence"]["source_code"],
                        "available_not_ready": {f["algorithm_family"]: f["available_not_ready"]
                                                for f in result["findings"]
                                                if f.get("available_not_ready")}})
    return out


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
