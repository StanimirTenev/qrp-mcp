"""Inputs of row 816, shared with the Rust twin (crates/qrpscan/tests/fixtures/row816.json).

Run as a script this writes the fixture, with the Python engine's answers."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[1] / "crates/qrpscan/tests/fixtures/row816.json"
KEYS = Path(__file__).parent / "fixtures" / "row885_keys.json"
# kritichna-infrastruktura/propuski-14.12/fx/sample: Asterisk's pjsip.conf, its transport.
PJSIP = "[transport-tls]\ntype=transport\nprotocol=tls\nmethod=tlsv1\ncipher=ADH-AES256-SHA\n"
NGINX = ("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ecdh_curve X25519:prime256v1;\n"
         "  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n}\n")
SSHD = "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nHostKeyAlgorithms ssh-rsa\n"
PQC = "import oqs\nk = oqs.KeyEncapsulation('ML-KEM-768')\n"
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"


def _pem():
    body = json.loads(KEYS.read_text("utf-8"))["RSA PRIVATE KEY"]
    return "\n".join(["-----BEGIN RSA PRIVATE KEY-----", *textwrap.wrap(body, 64),
                      "-----END RSA PRIVATE KEY-----", ""])


# Read as the inner type, named as a template; none of it is a use.
TEMPLATES = {
    **{f"pjsip{s}": {f"pjsip.conf{s}": PJSIP} for s in (".sample", ".example", ".dist", ".template", ".tmpl", ".SAMPLE")},
    "nginx": {"nginx.conf.sample": NGINX},
    "sshd": {"sshd_config.example": SSHD},
    "dotenv": {".env.example": "JWT_ALG=RS256\nSECRET_KEY=change-me-change-me-change-me\n"},
    "yaml": {"app.yaml.tmpl": "jwt:\n  algorithm: ES256\n"},
    "json": {"c.json.dist": '{"alg": "RS256"}\n'},
    "tf": {"main.tf.example": 'resource "tls_private_key" "k" {\n  algorithm = "RSA"\n  rsa_bits  = 2048\n}\n'},
    "py": {"settings.py.example": RSA},
    "docker": {"Dockerfile.template": "FROM nginx:1.25\nRUN openssl req -newkey rsa:2048 -nodes\n"},
    "ci": {".github/workflows/r.yml.example": "on: push\njobs:\n  a:\n    steps:\n      - run: openssl dgst -sha256 -sign k.pem f\n      - run: ssh-keygen -t rsa -b 2048\n"},
    "manifest": {"requirements.txt.example": "cryptography==42.0.0\n"},
    "pqc": {"kem.py.sample": PQC},
    "ike": {"ipsec.conf.sample": "conn a\n  ike=aes256-sha256-modp2048\n  esp=aes256-sha256-ecp256\n"},
    "jinja": {"nginx.conf.sample.j2": NGINX},
    "nested": {"etc/samples/pjsip.conf.sample": PJSIP},
}
# The file itself, and names the rule does not take.
CONTROLS = {
    "conf": {"pjsip.conf": PJSIP},
    "nginx_itself": {"nginx.conf": NGINX},
    "jinja_alone": {"nginx.conf.j2": NGINX},
    "sample_in_the_name": {"sample.conf": PJSIP},
}
NOT_READ = {
    "unknown_type": {"notes.sample": PJSIP, "data.bin.example": PJSIP},
    "caddyfile": {"Caddyfile.tmpl": "example.com {\n  tls { curves x25519 }\n}\n"},
}
# A template beside code: the readiness is the code's, or withheld; never the template's.
BESIDE = {
    "pqc_and_empty": {"kem.py": PQC, ".env.example": "PORT=80\n"},
    "pqc_and_classical": {"kem.py": PQC, "pjsip.conf.sample": PJSIP},
    "rsa_and_pqc": {"k.py": RSA, "kem.py.sample": PQC},
    "both": {"pjsip.conf": PJSIP, "pjsip.conf.sample": PJSIP},
    "key": {"server.key.example": _pem(), "a.py": "x = 1\n"},
}
ALL = {**TEMPLATES, **CONTROLS, **NOT_READ, **BESIDE}
PARTS = ("summary", "findings", "evidence", "templates", "files_scanned", "files_present",
         "files_skipped_by_type", "files_read", "named_but_not_used", "named_but_not_used_lines",
         "test_code", "tls_listeners", "tls_client_groups", "trust_stores", "cipher_suites",
         "hybrid_names", "oids_not_known", "chosen_outside_files", "claimed_but_not_decoded")


def write(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(text.encode())


def answers():
    import os
    import tempfile

    os.environ["QRP_ENGINE"] = "python"
    from qrp_mcp.scan import scan_directory
    out = []
    for name, files in ALL.items():
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), files)
            r = scan_directory(d)
        out.append({"name": name, "files": files, "result": {k: r.get(k) for k in PARTS}})
    return out


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", "utf-8")
