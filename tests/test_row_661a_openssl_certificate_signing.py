"""Row 661 (a): signing a certificate with a CA key from a shell script left no trace.

`openssl x509 -req -in portal.csr -CA ca.crt -CAkey ca.key -days 825 -sha256 -out portal.crt`
(pki/issue-cert.sh:3 of the four-places probe, 0.55.0) gave neither a `ci_pipeline` nor a
`source_code` row. Operation: certificate signing; ecosystem: the openssl command line.

Every spelling of the operation in OpenSSL 3.0.13's own help and manual pages (saved under
triazh-0.56/izpalnenie/izvori/661-openssl): openssl-x509(1) signs with `-key`/`-signkey`
("Key for signing"; "Same as -key") or as a micro-CA with `-CA` and `-CAkey` ("default is
-CA arg"); openssl-ca(1) signs with `-keyfile` ("The CA private key") or the private_key of
its config, and `-key` there is a password, not a key; openssl-req(1) signs with `-x509`
("Output an X.509 certificate structure instead of a cert request") or `-CA` ("implies
-x509"), with `-key` or a key made by `-newkey`/`-keyout`. One test per spelling.
"""
import pytest

from qrp_mcp.scan import scan_directory

CASES = [
    # (line, the key the step names or None, what the key is when generated on line 1)
    ("openssl x509 -req -in portal.csr -CA ca.crt -CAkey ca.key -days 825 -sha256 -out portal.crt",
     "ca.key"),
    ("openssl x509 -req -in portal.csr -CA ca.pem -days 825 -out portal.crt", "ca.pem"),
    ("openssl x509 -req -in portal.csr -signkey ca.key -out portal.crt", "ca.key"),
    ("openssl x509 -req -in portal.csr -key ca.key -out portal.crt", "ca.key"),
    ("openssl x509 -new -subj /CN=x -key ca.key -out ca.crt", "ca.key"),
    ("openssl x509 -in old.crt -signkey ca.key -out new.crt", "ca.key"),
    ("openssl ca -batch -in portal.csr -out portal.crt -keyfile ca.key", "ca.key"),
    ("openssl ca -batch -in portal.csr -out portal.crt -keyfile ca.key -key s3cret", "ca.key"),
    ("openssl ca -selfsign -in ca.csr -keyfile ca.key -out ca.crt", "ca.key"),
    ("openssl ca -gencrl -keyfile ca.key -out ca.crl", "ca.key"),
    ("openssl ca -config ca.cnf -batch -in portal.csr -out portal.crt", None),
    ("openssl req -new -x509 -key ca.key -out ca.crt -days 3650", "ca.key"),
    ("openssl req -x509 -newkey rsa:4096 -nodes -keyout ca.key -out ca.crt -subj /CN=ca", "ca.key"),
    ("openssl req -in portal.csr -CA ca.crt -CAkey ca.key -out portal.crt", "ca.key"),
]

NOT_SIGNING = [
    "openssl x509 -in portal.crt -noout -text",
    "openssl req -new -key portal.key -out portal.csr",
    "openssl ca -revoke portal.crt -keyfile ca.key",
    "openssl verify -CAfile ca.crt portal.crt",
    # The apt/apk package, the most common Dockerfile line: `ca` is not the command here.
    "apt-get install -y --no-install-recommends openssl ca-certificates",
    "apk add --no-cache openssl ca-certificates curl",
]


def _steps(tmp_path, lines):
    t = tmp_path / "repo"
    (t / "pki").mkdir(parents=True)
    (t / "pki" / "issue-cert.sh").write_text("#!/bin/sh\n" + "\n".join(lines) + "\n")
    r = scan_directory(t)
    return [s for s in r["evidence"]["ci_pipeline"] if s.get("command_type") == "openssl_cert_sign"]


@pytest.mark.parametrize("line, key", CASES)
def test_each_spelling_is_a_certificate_signing_step(tmp_path, line, key):
    steps = _steps(tmp_path, [line])
    assert len(steps) == 1, steps
    (s,) = steps
    assert s["line"] == 2 and s["path"] == "pki/issue-cert.sh"
    if key:
        assert s["signing_key"]["path"] == f"pki/{key}" or s["signing_key"]["path"] == key
    else:
        assert "signing_key" not in s
    assert s["key_algorithm"]


@pytest.mark.parametrize("line", NOT_SIGNING)
def test_reading_or_requesting_is_not_signing_a_certificate(tmp_path, line):
    assert _steps(tmp_path, [line]) == []


def test_the_ca_key_generated_in_the_same_script_is_named(tmp_path):
    steps = _steps(tmp_path, ["openssl genrsa -out ca.key 4096",
                              "openssl x509 -req -in p.csr -CA ca.crt -CAkey ca.key -out p.crt"])
    (s,) = steps
    assert s["key_algorithm"].startswith("RSA-4096, generated at pki/issue-cert.sh:2")
    assert s["key_algorithm_basis"] == "generated_in"


def test_a_self_signed_request_names_the_key_it_generates(tmp_path):
    (s,) = _steps(tmp_path, ["openssl req -x509 -newkey rsa:3072 -nodes -keyout ca.key -out ca.crt"])
    assert s["key_algorithm"].startswith("RSA-3072, generated at pki/issue-cert.sh:2 by `openssl req -newkey`")


def test_the_probe_line_of_row_661(tmp_path):
    steps = _steps(tmp_path, [
        'openssl req -new -newkey rsa:2048 -nodes -keyout portal.key -out portal.csr -subj "/CN=portal"',
        "openssl x509 -req -in portal.csr -CA ca.crt -CAkey ca.key -days 825 -sha256 -out portal.crt"])
    assert [(s["line"], s["signing_key"]["path"]) for s in steps] == [(3, "ca.key")]
