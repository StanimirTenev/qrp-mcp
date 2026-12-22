"""Rows 985 and 778 (0.60.0): text about cryptography in a data file read as its use.

Row 985 (BF-CBOM@f3e6dbaf analysis/adapters, ciphersift@a82b3ae rules/): (a) prose in a YAML
scalar -- `notes: >` with "(RSA-PKCS1-1.5-SHA-256, ECDSA-secp521r1, ...) or JCA spellings (DESede,
...)" -- gave ECDSA/EC/3DES as `call`, high, and the key size 521 from the text; (b) another
scanner's detection rules (ciphersift `match: - call: crypto/ed25519.Sign`, Semgrep `pattern:`)
gave thousands of "uses". Row 778 (eudi-lib-android-wallet-core 5988be9): a gitleaks stop word
`"ecdsa",` in security/gitleaks/gitleaks.toml counted as ECDSA use outside tests.

Now (a) a YAML line that is prose -- a block scalar's text or a plain value that reads as a sentence,
judged as a sentence in a string literal is -- names and does not use (`comment`), except under a
key that holds a script (`run`, `script`, `command`, ...); (b) a YAML or TOML file whose shape is a
detection rule set (Semgrep `pattern*:` keys; a `match:` list of `call:`/`ref:`/`import:` entries;
gitleaks/trufflehog `[[rules]]` + `regex`, `stopwords`, `keywords`) names and does not use
(`not_a_use_rule: detection_rule`). Decided by the file's content, never by its directory.
Controls: a CI `run: |` step with an openssl command, a TLS setting in YAML (also under a `rules/`
directory), `algorithm: RSA` in a plain config.

Not changed (row 985 remainder): dictionaries of names that are not detection rules (BF-CBOM
analysis/data/algorithms.yaml, analysis/adapters/*.yaml `dictionary:`), and code snippets kept in
YAML (BF-CBOM mutation/catalog) -- telling a catalog of names from a configuration needs a decision.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory


def _rows(tmp_path: Path, name: str, text: str) -> list[dict]:
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)["evidence"]["source_code"]


def _uses(rows: list[dict]) -> list[dict]:
    return [e for e in rows if e.get("evidence_kind") not in ("comment", "ban", "identifier")]


_ADAPTER = ("spec: example\nnotes: >\n  Names follow the registry (RSA-PKCS1-1.5-SHA-256,\n"
            "  ECDSA-secp521r1, HKDF-SHA-256, AES-128-GCM) or JCA spellings (DESede, NATIVEPRNG, HMACSHA2).\n")


@pytest.mark.parametrize("text", [
    _ADAPTER,
    _ADAPTER.replace("notes: >", "notes: >-"),
    _ADAPTER.replace("notes: >", "description: |"),
    "id: x\ndescription: Detects the ECDSA signatures that the service uses for its tokens\n",
    "items:\n  - note: >\n      The old ECDSA keys are rotated by the platform team every night.\n",
])
def test_row_985_prose_in_yaml_is_not_a_use(tmp_path, text):
    rows = _rows(tmp_path, "adapter.yaml", text)
    assert _uses(rows) == []
    assert not any(e.get("key_size") == 521 or e.get("curve") for e in _uses(rows))


_CIPHERSIFT = """id: go.asym.ed25519
kind: source
language: go
name: Ed25519 signatures in Go
description: >-
  Detects Ed25519 via crypto/ed25519.
asset:
  type: algorithm
  primitive: signature
  family: Ed25519
match:
- call: crypto/ed25519.GenerateKey
- call: crypto/ed25519.Sign
- ref: crypto/x509.Ed25519
"""
_SEMGREP = """rules:
  - id: weak-rsa
    languages: [python]
    severity: WARNING
    message: RSA key under 2048 bits
    pattern: rsa.generate_private_key(public_exponent=65537, key_size=1024)
  - id: ecdsa
    patterns:
      - pattern-either:
          - pattern: ec.generate_private_key(ec.SECP256R1())
"""
_GITLEAKS = """title = "gitleaks config"
[[rules]]
id = "private-key"
regex = '''(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY'''
keywords = ["-----begin"]
[allowlist]
stopwords = [
    "ecdsa",
    "rsa",
]
"""
_TRUFFLEHOG = """detectors:
  - name: ecdsa-key
    keywords:
      - ecdsa
    regex:
      key: 'ECDSA_[A-Z0-9]{32}'
"""


@pytest.mark.parametrize("name,text", [
    ("rules/go/go.asym.ed25519.yaml", _CIPHERSIFT),
    ("anywhere/ed.yml", _CIPHERSIFT),
    ("semgrep/crypto.yaml", _SEMGREP),
    ("security/gitleaks/gitleaks.toml", _GITLEAKS),
    (".gitleaks.toml", _GITLEAKS),
    ("trufflehog.yaml", _TRUFFLEHOG),
])
def test_rows_985_778_detection_rule_files_name_and_do_not_use(tmp_path, name, text):
    rows = _rows(tmp_path, name, text)
    assert _uses(rows) == []
    assert {e.get("not_a_use_rule") for e in rows if e.get("evidence_kind") != "comment"
            or e.get("not_a_use_rule") == "detection_rule"} <= {"detection_rule"}


@pytest.mark.parametrize("name,text", [
    (".github/workflows/sign.yml", "jobs:\n  s:\n    steps:\n      - run: |\n"
                                   "          openssl ecparam -name prime256v1 -genkey -out key.pem\n"
                                   "          openssl dgst -sha256 -sign key.pem the.tar\n"),
    ("rules/tls.yaml", "tls:\n  ecdh_curves: secp384r1\n  cipher_suites: ECDHE-ECDSA-AES256-GCM-SHA384\n"),
    ("config.yaml", "signing:\n  algorithm: ECDSA\n  curve: secp384r1\n"),
])
def test_rows_985_778_controls_stay(tmp_path, name, text):
    assert _uses(_rows(tmp_path, name, text))
