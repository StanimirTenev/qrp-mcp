"""Row 675: generating a signing key in a shell script gave no row, and the step that signs
with it said "key not in the files read" although the key was made in the same tree.

`keytool -genkeypair -alias release -keyalg RSA -keysize 2048 -keystore release.jks` and
`cosign generate-key-pair` (scripts/new-signing-key.sh of the release-signing probe, 0.55.0)
gave nothing; `jarsigner -keystore release.jks ... release` and `cosign sign --key
cosign.key` could not say what they sign with. Operation: key generation for signing;
ecosystem: the JDK keytool and cosign command lines.

Spellings (saved under triazh-0.56/izpalnenie/izvori/675-keygen): keytool(1), JDK 21:
`-genkeypair` (and the older `-genkey`, which JDK 21 still answers to), `-keyalg alg`,
`-keysize size`, `-groupname name` ("an Elliptic Curve name"), `-keystore`, `-alias`; the
default sizes "3072 (when using -genkeypair and -keyalg is "RSA", "RSASSA-PSS", or "DH")",
"384 ... "EC"", "2048 ... "DSA"", "255 ... "EdDSA", or "XDH"". jarsigner signs with
`-keystore` and the alias after the jar. cosign generate-key-pair: writes `cosign.key`,
or `<prefix>.key` with `--output-key-prefix`, or a key in `--kms URI` / a provider URI
(k8s://, github://, gitlab://), not a file; the key is ECDSA P-256 by default
(pkg/cosign/keys.go `GeneratePrivateKeyWithAlgorithm(nil)` -> PKIX_ECDSA_P256_SHA_256,
main @ 8d7d8498).
"""
import pytest

from qrp_mcp.scan import scan_directory


def _scan(tmp_path, script, workflow=None):
    t = tmp_path / "repo"
    (t / "scripts").mkdir(parents=True)
    (t / "scripts" / "keys.sh").write_text("#!/bin/sh\n" + "\n".join(script) + "\n")
    if workflow:
        (t / ".github" / "workflows").mkdir(parents=True)
        (t / ".github" / "workflows" / "release.yml").write_text(
            "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
            + "".join(f"      - run: {w}\n" for w in workflow))
    return scan_directory(t)


def _rows(r, line):
    return [e for e in r["evidence"]["source_code"] if e["path"] == "scripts/keys.sh" and e["line"] == line]


@pytest.mark.parametrize("line, family, size, curve", [
    ("keytool -genkeypair -alias release -keyalg RSA -keysize 2048 -keystore release.jks", "RSA", 2048, None),
    ("keytool -genkey -alias release -keyalg RSA -keystore release.jks", "RSA", 3072, None),
    ("keytool -genkeypair -keyalg RSASSA-PSS -keystore r.jks", "RSA", 3072, None),
    ("keytool -genkeypair -keyalg EC -groupname secp256r1 -keystore r.jks", "EC", 256, "P-256"),
    ("keytool -genkeypair -keyalg EC -keystore r.jks", "EC", 384, "P-384"),
    ("keytool -genkeypair -keyalg DSA -keysize 1024 -keystore r.jks", "DSA", 1024, None),
    ("keytool -genkeypair -keyalg Ed25519 -keystore r.jks", "Ed25519", None, None),
    ("keytool -genkeypair -keyalg EdDSA -keystore r.jks", "EdDSA", None, None),
    ("keytool -genkeypair -keyalg Ed448 -keystore r.jks", "Ed448", None, None),
    ("keytool -keystore r.jks -keyalg rsa -genkeypair -alias me", "RSA", 3072, None),
])
def test_keytool_key_generation_is_a_row(tmp_path, line, family, size, curve):
    rows = _rows(_scan(tmp_path, [line]), 2)
    assert [e["algorithm"] for e in rows] == [family], rows
    (e,) = rows
    assert e.get("key_size") == size
    assert e.get("curve") == curve


@pytest.mark.parametrize("line", [
    "cosign generate-key-pair",
    "cosign generate-key-pair --output-key-prefix release",
])
def test_cosign_key_generation_is_an_ecdsa_p256_row(tmp_path, line):
    rows = _rows(_scan(tmp_path, [line]), 2)
    assert [(e["algorithm"], e.get("curve")) for e in rows] == [("ECDSA", "P-256")], rows


def test_jarsigner_names_the_key_keytool_generated_in_the_tree(tmp_path):
    r = _scan(tmp_path, ["keytool -genkeypair -alias release -keyalg RSA -keysize 2048 -keystore release.jks"],
              ["jarsigner -keystore release.jks -sigalg SHA256withRSA dist/app.jar release"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "jarsigner"]
    assert s["key_algorithm"].startswith("RSA-2048, generated at scripts/keys.sh:2 by `keytool -genkeypair`")
    assert s["key_algorithm_basis"] == "generated_in"


def test_jarsigner_with_another_alias_is_not_joined(tmp_path):
    r = _scan(tmp_path, ["keytool -genkeypair -alias test -keyalg RSA -keystore release.jks"],
              ["jarsigner -keystore release.jks dist/app.jar release"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "jarsigner"]
    assert s.get("key_algorithm_basis") != "generated_in"


@pytest.mark.parametrize("gen, key", [
    ("cosign generate-key-pair", "cosign.key"),
    ("cosign generate-key-pair --output-key-prefix release", "release.key"),
])
def test_cosign_sign_names_the_key_generated_in_the_tree(tmp_path, gen, key):
    r = _scan(tmp_path, [gen], [f"cosign sign --key {key} ghcr.io/acme/app:1"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "cosign_sign"]
    assert s["key_algorithm"].startswith("ECDSA P-256, generated at scripts/keys.sh:2 by `cosign generate-key-pair`")


@pytest.mark.parametrize("gen", ["cosign generate-key-pair --kms awskms:///alias/release",
                                 "cosign generate-key-pair k8s://ns/release"])
def test_a_cosign_key_made_in_a_key_service_is_no_file(tmp_path, gen):
    r = _scan(tmp_path, [gen], ["cosign sign --key cosign.key ghcr.io/acme/app:1"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "cosign_sign"]
    assert s.get("key_algorithm_basis") != "generated_in"
