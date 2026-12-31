"""0.64.0: a name that holds an algorithm's name is no setting of it (row 1169, found by Motohiro Suzuki, QSV), and the members of a
JSON Web Key say what the key is (RFC 7517). FAULTS read otherwise on the start commit; TWINS must not change.
`python tests/_cases_0640.py fixture` writes the answers the Rust twin is held to."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
from _cases_w28 import scan, write  # noqa: E402

FIXTURE = HERE.parent / "crates" / "qrpscan" / "tests" / "fixtures" / "names0640.json"
U, M, N = "use", "mention", "not_established"
_FLOW = ".github/workflows/p.yml"
_ON = "name: checks\non: push\n"
_JOBS = "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
_JWK = 'const k = await crypto.subtle.importKey(\n  "jwk",\n  {\n    kty: "RSA",\n    n: n,\n    e: "AQAB",\n    alg: "RS256",\n  },\n  alg, false, ["verify"]);\n'

# name: (file, text, line, [(algorithm, use, reason)] of that line)
Case = tuple[str, str, int, list[tuple[str, str, str]]]
_NAME = [("ML-DSA", N, "not_settled")]
_SET = [("ML-DSA", U, "setting")]
FAULTS: dict[str, Case] = {
    "workflow_group": (_FLOW, _ON + "concurrency:\n  group: demo-mldsa-precheck-v0-1\n" + _JOBS, 4, _NAME),
    "workflow_group_ref": (_FLOW, _ON + "concurrency:\n  group: ${{ github.ref }}-mldsa\n" + _JOBS, 4, _NAME),
    "workflow_type": (_FLOW, _ON + "env:\n  type: mldsa-precheck\n" + _JOBS, 4, _NAME),
    "workflow_curve": (_FLOW, _ON + "env:\n  curve: mldsa-demo\n" + _JOBS, 4, _NAME),
    "pod_label": ("pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  labels:\n    group: mldsa-team\n", 5, _NAME),
    "toml_group": ("c.toml", '[owner]\ngroup = "mldsa-team"\n', 2, _NAME),
    "gradle_group": ("build.gradle", 'group = "org.mldsa.demo"\n', 1, _NAME),
    "classical_name": ("c.toml", '[owner]\ntype = "rsa-2048-team"\n', 2, [("RSA", N, "not_settled")]),
    "jwk_kty": ("a.js", _JWK, 4, [("RSA", U, "option")]),
    "jwk_alg": ("a.js", _JWK, 7, [("RSA", U, "option")]),
    "jwk_quoted": ("a.js", _JWK.replace("kty:", '"kty":'), 4, [("RSA", U, "option")]),
}
TWINS: dict[str, Case] = {
    "real_algorithm": ("c.toml", '[tls]\nalgorithm = "ML-DSA-65"\n', 2, _SET),
    "real_type": ("c.toml", '[key]\ntype = "mldsa65"\n', 2, _SET),
    "real_curve": ("c.toml", '[tls]\ncurve = "X25519MLKEM768"\n', 2, [("ML-KEM", U, "setting"), ("X25519", U, "setting")]),
    "real_groups": ("c.conf", "Groups = X25519MLKEM768:X25519\n", 1, [("ML-KEM", U, "setting"), ("X25519", U, "setting")]),
    "real_group_beside_a_name": ("c.toml", '[tls]\ngroup = "X25519MLKEM768, my-mlkem-team"\n', 2, [("ML-KEM", U, "setting"), ("X25519", U, "setting")]),
    "real_kms": ("a.tf", 'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "ML_KEM_768"\n}\n', 2, [("ML-KEM", U, "setting")]),
    "real_jwt": ("elasticsearch.yml", "xpack.security.authc.realms.jwt.jwt1:\n  allowed_signature_algorithms: [RS256]\n", 2, [("RSA", U, "setting")]),
    "data_stays_text": ("a.js", "const crypto = require('crypto');\ncrypto.createHmac('sha256', 'md5');\n", 2, [("MD5", M, "text")]),
}


def answers(tmp: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, (path, text, *_) in {**FAULTS, **TWINS}.items():
        result = scan(write(tmp / name, {path: text}))
        out[name] = {"files": {path: text}, "evidence": [rows_of(result), result["use_counts"]], "readiness": result["summary"]["pqc_readiness"]}
    return {"cases": out}


def rows_of(result: dict[str, Any]) -> list[list[Any]]:
    """[path, line, algorithm, use, reason] of every row of the code and of the infrastructure files."""
    return sorted([r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"]] for c in ("source_code", "iac") for r in result["evidence"][c])


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(answers(Path(d)), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
