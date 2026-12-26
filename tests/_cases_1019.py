"""Inputs of row 1019, shared with the Rust twin (crates/qrpscan/tests/fixtures/row1019.json).

Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/row1019.json"
# The four noisy files of the external negative set: quantakrypto/pqc-tools 09a0a5d,
# packages/core/test/benchmark/corpus/negative (Apache-2.0).
EXTERNAL = {p.name: {p.name: p.read_text("utf-8")}
            for p in sorted((Path(__file__).parent / "fixtures/row1019").iterdir())}

NOT_USED = {
    **EXTERNAL,
    "js_universal": {"a.js": 'const rsaLabel = "universal echo";\nconsole.log(rsaLabel);\nshow(rsaLabel);\n'},
    "py_words": {"a.py": 'stopwords = ["and", "ecdsa", "or"]\n'},
    "py_words_lines": {"a.py": 'STOP_WORDS = {\n    "and",\n    "ecdsa",\n}\nok = [w for w in t if w not in STOP_WORDS]\n'},
    "py_dict_words": {"a.py": 'CFG = {"stopwords": ["and", "ecdsa"]}\n'},
    "js_words": {"a.js": 'const keywords = ["rsa", "ecdsa"];\nif (keywords.includes(x)) { hit(); }\n'},
    "ts_words": {"a.ts": 'export const stopWords: string[] = ["rsa", "ecdsa"];\n'},
    "go_words": {"a.go": 'package a\nvar stopWords = []string{"and", "ecdsa"}\n'},
    "java_words": {"A.java": 'class A { void f() {\n  String[] stopwords = {"and", "ecdsa"};\n} }\n'},
    "rs_words": {"a.rs": 'const STOPWORDS: &[&str] = &["and", "ecdsa"];\n'},
    "json_words": {"a.json": '{"keywords": ["ecdsa", "rsa"]}\n'},
    "yaml_words": {"a.yaml": "stopwords:\n  - and\n  - ecdsa\n"},
    "yaml_words_flat": {"a.yaml": "x:\n  keywords:\n  - and\n  # more\n  - ecdsa\n"},
    "yaml_words_inline": {"a.yaml": "stopwords: [and, ecdsa]\n"},
    "toml_words": {"a.toml": 'stopwords = ["and", "ecdsa"]\n'},
    "toml_words_lines": {"a.toml": 'stopwords = [\n  "and",\n  "ecdsa",\n]\n'},
    "py_help": {"a.py": 'p.add_argument("--in", help="a file signed with ECDSA")\n'},
    "py_title": {"a.py": 'row = {"title": "ECDSA signatures", "n": 1}\n'},
    "js_label": {"a.js": 'const o = { label: "ECDSA", n: 1 };\n'},
    "tf_description": {"a.tf": 'output "k" {\n  description = "the ECDSA public key"\n  value = 1\n}\n'},
    "tf_one_line": {"a.tf": 'variable "k" { description = "an ECDSA key" }\n'},
    "tf_heredoc": {"a.tf": 'variable "k" {\n  description = <<-EOT\n    One of ssh-rsa or\n    ecdh-sha2-nistp256\n  EOT\n  type = string\n}\n'},
    "tf_error": {"a.tf": 'variable "k" {\n  validation {\n    condition = var.k != ""\n    error_message = "Use ECDSA or RSA."\n  }\n}\n'},
    "tf_pqc": {"a.tf": 'variable "k" {\n  description = "e.g. ML-KEM-768"\n}\n'},
    "yaml_title": {"a.yaml": "title: ECDSA\n"},
    "js_name": {"a.js": 'import { createHash } from "crypto";\nconst rsaToken = "user-session";\nconsole.log(rsaToken);\nfoo(rsaToken);\n'},
    "pem_compared": {"a.go": 'package a\nconst rsaBegin = "-----BEGIN RSA PRIVATE KEY-----"\nfunc f(s string) bool { return strings.HasPrefix(s, rsaBegin) }\n'},
    "rs_param": {"a.rs": "fn show(rsa_text: &str) {\n    println!(\"{}\", rsa_text);\n}\n"},
}
RSA_NEW = "let k = RsaPrivateKey::new(&mut rng, 2048);"
# The same words where they choose or name what runs: every one stays a use.
USED = {
    # A name whose text is an algorithm's own identifier is what the code chooses by, not a text (found by
    # the regression over 185 repositories: an SSH client's constants).
    "ts_ssh_names": {"a.ts": "const SSH_ED25519 = 'ssh-ed25519';\nconst ECDSA_SHA2_NISTP256 = 'ecdsa-sha2-nistp256';\n"
                             "function f(t) {\n  if (t === SSH_ED25519) { return sign(concat(encodeString(SSH_ED25519), raw)); }\n"
                             "  switch (t) { case ECDSA_SHA2_NISTP256: return 32; }\n}\n"},
    "py_ssh_names": {"a.py": 'SSH_RSA = "ssh-rsa"\ndef f(t):\n    if t == SSH_RSA:\n        return send(SSH_RSA)\n'},
    "go_ssh_names": {"a.go": 'package a\nconst sshECDSA = "ecdsa-sha2-nistp256"\nfunc f(t string) bool { return t == sshECDSA }\n'},
    "py_algorithms": {"a.py": 'import jwt\nd = jwt.decode(t, k, algorithms=["ES256"])\n'},
    "py_through_a_name": {"a.py": 'import jwt\nALGS = ["ES256"]\nd = jwt.decode(t, k, algorithms=ALGS)\n'},
    "py_through_words": {"a.py": 'import jwt\nwords = ["ES256"]\nd = jwt.decode(t, k, algorithms=words)\n'},
    "py_words_read_elsewhere": {"a.py": 'keywords = ["ecdsa"]\n', "b.py": "from a import keywords\nfor k in keywords:\n    make(k)\n"},
    "py_label_selects": {"a.py": 'row = {"label": "ECDSA"}\nk = generate_key(row["label"])\n'},
    "py_help_and_default": {"a.py": 'p.add_argument("--alg", help="RSA or ECDSA", default="ECDSA")\n'},
    "py_ciphers": {"a.py": 'ctx.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")\n'},
    "py_key_name": {"a.py": 'import hashlib\nrsa_key = "secret words here"\nsign_rsa(rsa_key)\n'},
    "js_algorithms": {"a.js": 'jwt.verify(t, k, { algorithms: ["ES256"] });\n'},
    "ts_through_a_name": {"a.ts": 'const ALGS: string[] = ["ES256"];\njwt.verify(t, k, { algorithms: ALGS });\n'},
    "js_curves": {"a.js": 'tls.createServer({ ecdhCurve: "P-256:X25519", ciphers: "ECDHE-RSA-AES128-GCM-SHA256" });\n'},
    "js_name_used": {"a.js": 'const crypto = require("crypto");\nconst rsaLabel = "session";\nconst s = crypto.createSign(rsaLabel);\n'},
    "go_suites": {"a.go": 'package a\nvar c = tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}\n'},
    "go_methods": {"a.go": 'package a\nvar p = jwt.NewParser(jwt.WithValidMethods([]string{"ES256"}))\n'},
    "java_suites": {"A.java": 'class A { void f(SSLSocket s) {\n  s.setEnabledCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"});\n} }\n'},
    "java_through_a_name": {"A.java": 'class A { void f(SSLSocket s) {\n  String[] names = {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"};\n  s.setEnabledCipherSuites(names);\n} }\n'},
    "rs_validation": {"a.rs": "fn f() { let mut v = Validation::new(Algorithm::ES256); v.algorithms = vec![Algorithm::ES256]; }\n"},
    "rs_param_used": {"a.rs": "fn f(rsa_config: &str) {\n    let k = load_signer(rsa_config);\n}\n"},
    "rs_param_key": {"a.rs": "fn f(rsa_pem: &str) {\n    let k = hmac_sign(rsa_pem);\n}\n"},
    "tf_algorithm": {"a.tf": 'resource "tls_private_key" "k" {\n  algorithm = "ECDSA"\n  ecdsa_curve = "P256"\n}\n'},
    "tf_default": {"a.tf": 'variable "k" {\n  description = "host keys"\n  default = ["ecdsa-sha2-nistp256"]\n}\n'},
    "tf_same_line": {"a.tf": 'variable "k" { description = "ECDSA", default = "ECDSA" }\n'},
    "tf_policy": {"a.tf": 'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'},
    "yaml_algorithms": {"a.yaml": "jwt:\n  algorithms:\n    - ES256\n"},
    "yaml_ciphers": {"a.yaml": "tls:\n  cipherSuites:\n    - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\n"},
    "yaml_labels_elsewhere": {"a.yaml": "description: a server\nalgorithm: ECDSA\n"},
    "sshd": {"sshd_config": "HostKeyAlgorithms ecdsa-sha2-nistp256\nKexAlgorithms ecdh-sha2-nistp256\n"},
    "toml_algorithms": {"a.toml": 'algorithms = ["ES256"]\n'},
    "pem_built": {"a.js": 'const crypto = require("crypto");\nconst RSA_BEGIN = "-----BEGIN RSA PRIVATE KEY-----";\nconst k = crypto.createPrivateKey(RSA_BEGIN + body);\n'},
    "json_alg": {"a.json": '{"title": "x", "alg": "ES256"}\n'},
}


def write(root, files):
    for name, text in files.items():
        (root / name).write_bytes(text.encode())


def answers():
    import os
    import tempfile

    os.environ["QRP_ENGINE"] = "python"
    from qrp_mcp.scan import scan_directory
    out = []
    for name, files in {**NOT_USED, **USED}.items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            r = scan_directory(d)
        out.append({"name": name, "files": files, "summary": r["summary"], "findings": r["findings"],
                    "source_code": r["evidence"]["source_code"], "iac": r["evidence"]["iac"],
                    "named_but_not_used_lines": r["named_but_not_used_lines"]})
    return out


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", "utf-8")
