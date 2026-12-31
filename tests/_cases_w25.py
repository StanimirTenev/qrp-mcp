"""The shapes of W25, each with its twin. `python tests/_cases_w25.py fixture` writes the Rust twin's answers."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).parents[1] / "crates/qrpscan/tests/fixtures/w25_unnamed.json"
_JAVA = """import java.security.*;
class S {
  byte[] go(PrivateKey k, byte[] d, String alg) throws Exception {
    Signature s = Signature.getInstance(%s);
    s.initSign(k); s.update(d); return s.sign();
  }
}
"""
SIGNS = _JAVA % "alg"
RSA_SIGNS = _JAVA % '"SHA256withRSA"'
AGREES = "import javax.crypto.KeyAgreement;\nclass A { Object go(String a) throws Exception { return KeyAgreement.getInstance(a); } }\n"
MAKES = "import java.security.KeyPairGenerator;\nclass G { Object go(String a) throws Exception { return KeyPairGenerator.getInstance(a); } }\n"
MLDSA = 'import java.security.*;\nclass M { Object go() throws Exception { return Signature.getInstance("ML-DSA-65"); } }\n'
COMMENT = "class C {\n  // Signature s = Signature.getInstance(algorithm);\n  int x;\n}\n"
RB = "require 'openssl'\ndef go(key, data)\n  key.sign(OpenSSL::Digest::SHA256.new, data)\nend\n"
RB_HASH = "require 'openssl'\ndef go(data)\n  OpenSSL::Digest::SHA256.new.digest(data)\nend\n"
_NAME = "Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s"


def _snow(name: str) -> str:
    return f'use snow::Builder;\npub fn go() -> Builder {{\n    Builder::new("{name}".parse().unwrap())\n}}\n'


# name -> files, headline, key establishment, signature, undetermined (None where the part is not there)
HEADS: dict[str, tuple[dict[str, str], str, str, str, str | None]] = {
    "signs": ({"S.java": SIGNS}, "not_established", "none_found", "not_established", None),
    "agrees": ({"A.java": AGREES}, "not_established", "not_established", "none_found", None),
    "makes_a_key": ({"G.java": MAKES}, "not_established", "none_found", "none_found", "not_established"),
    "signs_in_tests_only": ({"src/test/java/S.java": SIGNS}, "not_established", "none_found", "not_established", None),
    "beside_rsa": ({"S.java": SIGNS, "R.java": RSA_SIGNS}, "classical_only", "none_found", "classical_only", None),
    "beside_mldsa": ({"S.java": SIGNS, "M.java": MLDSA}, "not_established", "none_found", "not_established", None),
    "agrees_beside_rsa": ({"A.java": AGREES, "R.java": RSA_SIGNS}, "classical_only", "not_established", "classical_only", None),
    "makes_a_key_beside_mldsa": ({"G.java": MAKES, "M.java": MLDSA}, "not_established", "none_found", "not_established", "not_established"),
    "only_a_hash_named": ({"s.rb": RB}, "not_established", "none_found", "not_established", None),
    # The twins: nothing of theirs moves.
    "rsa": ({"R.java": RSA_SIGNS}, "classical_only", "none_found", "classical_only", None),
    "mldsa": ({"M.java": MLDSA}, "pqc_ready", "none_found", "pqc_ready", None),
    "comment": ({"C.java": COMMENT}, "unknown", "none_found", "none_found", None),
    "hash": ({"h.rb": RB_HASH}, "unknown", "none_found", "none_found", None),
    "tests_beside_rsa": ({"R.java": RSA_SIGNS, "src/test/java/S.java": SIGNS}, "classical_only", "none_found", "classical_only", None),
    "noise": ({"n.rs": _snow(_NAME)}, "classical_only", "classical_only", "none_found", None),
    "noise_comment": ({"n.rs": f"// speaks {_NAME}\nfn go() {{}}\n"}, "unknown", "none_found", "none_found", None),
}

# name -> (file, text, the family of the row or None)
NOISE: dict[str, tuple[str, str, str | None]] = {
    "snow": ("a.rs", _snow(_NAME), "X25519"),
    "snow_448": ("a.rs", _snow("Noise_IK_448_ChaChaPoly_BLAKE2b"), "X448"),
    "fallback": ("a.rs", _snow("Noise_XXfallback+psk0_25519_AESGCM_SHA256"), "X25519"),
    "deferred": ("a.rs", _snow("Noise_X1X1_25519_AESGCM_SHA3/256"), "X25519"),
    "constant": ("a.rs", f'const P: &str = "{_NAME}";\nfn go() {{ let b = snow::Builder::new(P.parse().unwrap()); }}\n', "X25519"),
    "python": ("a.py", f"from noise.connection import NoiseConnection\nn = NoiseConnection.from_name(b'{_NAME}')\n", "X25519"),
    "java": ("A.java", f'class A {{ Object go() throws Exception {{ return new HandshakeState("{_NAME}", HandshakeState.INITIATOR); }} }}\n', "X25519"),
    "c": ("a.c", f'int go(NoiseHandshakeState **s) {{\n  return noise_handshakestate_new_by_name(s, "{_NAME}", 1);\n}}\n', "X25519"),
    "js": ("a.js", f"const s = createSession('{_NAME}');\n", "X25519"),
    "comment": ("a.rs", f'// Builder::new("{_NAME}")\nfn go() {{}}\n', None),
    "message": ("a.rs", f'fn go() {{ println!("{_NAME}"); }}\n', None),
    "sentence": ("a.rs", f'fn go() {{ start("we speak {_NAME} here"); }}\n', None),
    "error": ("a.py", f"raise ValueError('{_NAME}')\n", None),
    "log": ("a.js", f"logger.info('{_NAME}');\n", None),
    "compared": ("a.c", f'int is(const char *n) {{ return strcmp(n, "{_NAME}") == 0; }}\n', None),
    "constant_unused": ("a.rs", f'const P: &str = "{_NAME}";\n', None),
    "constant_printed": ("a.rs", f'const P: &str = "{_NAME}";\nfn go() {{ println!("{{}}", P); }}\n', None),
    "default_value": ("a.py", f"def go(name='{_NAME}'):\n    pass\n", None),
    "other_curve": ("a.rs", _snow("Noise_NN_secp256k1_ChaChaPoly_SHA256"), None),
    "a_list": ("a.rs", _snow("Noise_NNhfs_25519+Kyber1024_ChaChaPoly_SHA256"), None),
    "not_the_form": ("a.rs", _snow("Noise_25519_ChaChaPoly_BLAKE2s"), None),
}


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8", newline="\n")
    return root


def scan(root: Path) -> dict[str, Any]:
    from qrp_mcp.scan import scan_directory
    return json.loads(json.dumps(scan_directory(str(root), symmetric=True)))


def head(summary: dict[str, Any]) -> dict[str, Any]:
    return {k: summary.get(k) for k in ("pqc_readiness", "readiness_by_role", "readiness_not_established", "readiness_open", "by_role")}


def rows(result: dict[str, Any]) -> list[list[Any]]:
    return [[r["path"], r["line"], r["algorithm"], r["use"], r["use_reason"], r["description"]] for r in result["evidence"]["source_code"]]


def answers(tmp: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, files in {**{k: v[0] for k, v in HEADS.items()}, **{f"noise/{k}": {v[0]: v[1]} for k, v in NOISE.items()}}.items():
        result = scan(write(tmp / name.replace("/", "_"), files))
        out[name] = {"files": files, "head": head(result["summary"]), "rows": rows(result),
                     "findings": [[f["raw_value"], f["quantum_vulnerable"], f["weak_key"], f["reason"]] for f in result["findings"]]}
    return out


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    import os
    import tempfile
    os.environ["QRP_ENGINE"] = "python"
    with tempfile.TemporaryDirectory() as d:
        FIXTURE.write_text(json.dumps(answers(Path(d)), indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
