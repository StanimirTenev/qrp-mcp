"""Trees and subjects for rows 1012-1014, shared by test_batch062_1012_1014.py and the Rust tests.

`python tests/_cases_1012.py` (PYTHONPATH=src) writes crates/qrpscan/tests/fixtures/row1012.json:
the inputs with Python's answers. The names are written out, not read from the tables under test."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

FIXTURE = Path(__file__).parent.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "row1012.json"
URI = "http://opcfoundation.org/UA/SecurityPolicy#"
CURVES = ("nistP256", "nistP384", "brainpoolP256r1", "brainpoolP384r1", "curve25519", "curve448")
# The 30 of the profile database.
OPCUA = ["None", "Basic128Rsa15", "Basic256", "Basic256Sha256", "Aes128_Sha256_RsaOaep",
         "Aes256_Sha256_RsaPss", "RSA_DH_AesGcm", "RSA_DH_ChaChaPoly", "PubSub-Aes128-CTR",
         "PubSub-Aes256-CTR", "ECC_curve25519_ChaCha20Poly1305", "ECC_curve448_ChaCha20Poly1305",
         *(f"ECC_{c}{suffix}" for c in CURVES for suffix in ("", "_AesGcm", "_ChaChaPoly"))]


def opcua_config(policies: list[str]) -> str:
    return ("{ securityPolicies: [\n"
            + "".join(f'  {{ policy: "{URI}{p}" }},\n' for p in policies) + "]}\n")


TREES: dict[str, dict[str, str]] = {
    "opcua": {"server.json5": opcua_config(OPCUA)},
    "opcua_one": {"server.json5": opcua_config(["Basic128Rsa15"])},
    "opcua_unknown": {"server.json5": opcua_config(["Basic192"])},
    "energy": {
        "dlms.c": "#include <dlms.h>\ns = DLMS_SECURITY_SUITE_V0;\ns = DLMS_SECURITY_SUITE_V1;\n"
                  "s = DLMS_SECURITY_SUITE_V2;\n",
        "iso.py": 'A = "urn:iso:15118:2:2013:MsgDef"\nB = "urn:iso:std:iso:15118:-20:Common"\n'
                  'C = "urn:ieee:std:2030.5:ns"\nD = "1.3.6.1.4.1.50316.802.1"\n',
        "ocpp.json": '{"SecurityProfile": 2, "ocpp": "2.0.1"}\n'},
    "energy_mismatch": {"mk.sh": "# keys for ISO 15118-20\nEC_CURVE=prime256v1\n"},
    "aws": {"lb.tf": "".join(
        f'resource "aws_lb_listener" "l{i}" {{\n  protocol = "HTTPS"\n  ssl_policy = "{p}"\n}}\n'
        for i, p in enumerate(("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
                               "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-No-Such-2030-01")))},
    "ssh": {"sshd_config": "Protocol 2\nKexAlgorithms curve25519-sha256\nPort 22\n",
            "authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8Ht8Z3j6yDWPBHQtOp/R9rjWvfMYo3MSA/K6q8D86r a@b\n"},
    "ike": {"ipsec.conf": "conn a\n  keyexchange=ikev2\n  ike=aes256-sha384-ecp384-ke1_mlkem768\n"
                          "  fragmentation=yes\n"},
    "tls_version": {"nginx.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n}\n"},
    "plain": {"a.py": "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"},
}

PURL, TAG = "pkg:generic/example@1.0", "tag:example.org,2026:deployment/sso-prod"
TYPES = ("product", "deployment", "service", "system")
GOOD: list[tuple[str | None, str | None]] = [
    (None, None), *((t, PURL if t == "product" else TAG) for t in TYPES), *((t, None) for t in TYPES),
    ("product", "pkg:npm/%40angular/core@17.0.1"),
    ("product", "pkg:maven/com.acme/tomcat-catalina@9.0.14?packaging=jar"),
    ("product", "pkg:docker/x@sha256%3A244fd4?repository_url=gcr.io/a&arch=amd64#sub/path"),
    ("system", "tag:integrator.example,2026-12:system/sas-110kv-reference"),
    ("service", "tag:ops@example.org,2026-12-25:service/idp#eu"),
]
BAD: list[tuple[str | None, str | None]] = [
    ("product", TAG), ("deployment", PURL), ("service", PURL), ("system", PURL),
    (None, PURL), (None, TAG), ("application", PURL), ("Product", PURL), ("product", ""),
    ("product", "example"), ("product", "pkg:"), ("product", "pkg:npm"), ("product", "pkg:npm/"),
    ("product", "pkg:npm/@angular/core"), ("product", "pkg://npm/x"), ("product", "pkg:npm/a b"),
    ("product", "pkg:npm/x\n"), ("product", "pkg:npm/x?arch"), ("product", "PKG:npm/x"),
    ("deployment", "tag:"), ("deployment", "tag:example.org:x"), ("deployment", "tag:example.org,26:x"),
    ("deployment", "tag:example.org,2026-13:x"), ("deployment", "tag:example.org,2026-12-32:x"),
    ("deployment", "tag:-a.org,2026:x"), ("deployment", "tag:example.org,2026:a b"),
    ("deployment", "tag:example.org,2026:x\n"), ("deployment", "urn:example:x"), ("deployment", ""),
]


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def linked(document: dict) -> list[dict]:
    """The protocol components and the implied ones."""
    return [c for c in document["components"]
            if (c.get("cryptoProperties") or {}).get("assetType") == "protocol"
            or c["bom-ref"].startswith("implied:")]


def answers() -> dict:
    from qrp_mcp import cyclonedx, subject
    from qrp_mcp.scan import scan_directory
    trees = []
    for name, files in TREES.items():
        with tempfile.TemporaryDirectory() as tmp:
            document = cyclonedx.build(scan_directory(write(Path(tmp), files)))
        trees.append({"name": name, "files": files, "components": linked(document),
                      "compositions": document["compositions"],
                      "lifecycles": document["metadata"]["lifecycles"]})
    return {"trees": trees, "subjects": [
        {"type": t, "identifier": i, "problem": subject.problem(t, i),
         "fields": None if subject.problem(t, i) else subject.fields(t, i)} for t, i in GOOD + BAD]}


if __name__ == "__main__":
    os.environ["QRP_ENGINE"] = "python"
    sys.stdout.reconfigure(encoding="utf-8")
    FIXTURE.write_text(json.dumps(answers(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
