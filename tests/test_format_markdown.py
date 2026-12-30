"""`scan --format markdown`: the scan grouped by what to do, the same bytes from both engines."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from qrp_mcp import server

EXAM = Path(__file__).resolve().parent / "exam" / "cases"
FILES = {
    "a.py": "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa, x25519, ed25519\n"
            "a = hashlib.md5(b'x')\n"
            "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
            "n = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
            "x = x25519.X25519PrivateKey.generate()\n"
            "e = ed25519.Ed25519PrivateKey.generate()\n"
            "# hashlib.md5 was here\n",
    "tests/test_a.py": "import hashlib\nhashlib.md5(b'y')\n",
    "notes.xyz": "?\n",
}


def _tree(tmp_path, files):
    for rel, text in files.items():
        (tmp_path / "repo" / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "repo" / rel).write_text(text, encoding="utf-8", newline="\n")
    return tmp_path / "repo"


def _page(tmp_path, tree, *extra):
    out = tmp_path / "out.md"
    server.scan_to_file([str(tree), "--format", "markdown", "--out", str(out), *extra])
    return out.read_bytes()


def _groups(page):
    parts = re.split(r"^## (.+)$", page.decode("utf-8"), flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def test_each_row_is_in_its_group(tmp_path):
    groups = _groups(_page(tmp_path, _tree(tmp_path, FILES)))
    assert list(groups) == ["Weak now", "Key establishment", "Certificates", "Signatures",
                            "Not established", "Not read"]
    where = {name: re.findall(r"^- `(\S+:\d+)` (\S+?):?(?: |$)", text, re.M)
             for name, text in groups.items()}
    assert where["Weak now"] == [("a.py:3", "MD5"), ("a.py:4", "RSA")]
    assert where["Key establishment"] == [("a.py:6", "X25519")]
    assert where["Signatures"] == [("a.py:7", "Ed25519")]
    assert ("a.py:5", "RSA") in where["Not established"]
    assert not any("tests/" in at or at == "a.py:8" for w in where.values() for at, _ in w)
    assert "notes.xyz" in groups["Not read"] and "type_not_claimed" in groups["Not read"]


def test_the_replacement_is_the_one_of_the_finding(tmp_path):
    tree = _tree(tmp_path, FILES)
    groups = _groups(_page(tmp_path, tree))
    out = tmp_path / "out.json"
    server.scan_to_file([str(tree), "--out", str(out)])
    findings = {f["algorithm_family"]: f for f in json.loads(out.read_text("utf-8"))["findings"]}
    assert findings["X25519"]["replacement"]["options"][0]["use"] in groups["Key establishment"]
    assert findings["MD5"]["replacement"]["options"][0]["use"] in groups["Weak now"]
    # a signature group offers no key-establishment scheme
    assert "ML-KEM" not in groups["Signatures"] and "ML-DSA" in groups["Signatures"]
    other = _groups(_page(tmp_path, tree, "--profile", "de-bsi"))
    assert other["Key establishment"] != groups["Key establishment"]


TLS = {"a.conf": "server {\n listen 443 ssl;\n ssl_protocols TLSv1.3;\n"
                 " ssl_certificate /etc/ssl/site.pem;\n}\n"}


def test_what_the_scan_could_not_settle_is_said(tmp_path):
    page = _page(tmp_path, _tree(tmp_path, TLS)).decode("utf-8")
    part = _groups(page.encode())["Not established"]
    assert "no key exchange is set in the files read" in part and "a.conf:4" in part
    assert "would_read" not in page and "{" not in page


def test_commands_go_by_what_they_do_with_the_finding_s_reason(tmp_path):
    groups = _groups(_page(tmp_path, _tree(tmp_path, {".github/workflows/r.yml":
        "on: push\njobs:\n  a:\n    steps:\n      - run: cosign sign --key k app\n"
        "      - run: gpg --encrypt -r x f\n"})))
    assert "r.yml:5" in groups["Signatures"] and "r.yml:6" not in groups["Signatures"]
    assert "r.yml:6" in groups["Key establishment"]
    assert "should be reviewed manually" in groups["Signatures"]


@pytest.mark.parametrize("which", ["small", "exam", "tls"])
def test_the_same_bytes_from_both_engines_and_at_every_level(tmp_path, monkeypatch, which):
    qrpscan = pytest.importorskip("qrpscan")
    from qrp_mcp import __version__
    if qrpscan.PORT_OF != f"qrp-mcp {__version__}":
        pytest.skip("qrpscan is a port of another release")
    tree = EXAM if which == "exam" else _tree(tmp_path, TLS if which == "tls" else FILES)
    ran = []
    real = qrpscan.scan_repo
    monkeypatch.setattr(qrpscan, "scan_repo", lambda p, **kw: ran.append(p) or real(p, **kw))
    monkeypatch.delenv("QRP_ENGINE", raising=False)
    rust = _page(tmp_path, tree)
    assert len(ran) == 1
    assert _page(tmp_path, tree, "--level", "trimmed") == rust
    monkeypatch.setenv("QRP_ENGINE", "python")
    assert _page(tmp_path, tree) == rust and len(ran) == 2


def test_places_are_bounded_and_the_count_is_whole(tmp_path):
    tree = _tree(tmp_path, {"a.py": "import hashlib\n" + "hashlib.md5(b'x')\n" * 25})
    weak = _groups(_page(tmp_path, tree))["Weak now"]
    assert "25 place(s)" in weak and "and 15 more" in weak
    assert len(re.findall(r"^- `a\.py:", weak, re.M)) == 10


def test_a_clean_tree_still_says_what_was_read(tmp_path):
    page = _page(tmp_path, _tree(tmp_path, {"a.py": "x = 1\n"})).decode("utf-8")
    assert "| Weak now | 0 |" in page and "## Not read" in page


def test_readiness_is_the_scan_s_own(tmp_path):
    """A post-quantum name in an annotation only is not in use (row 690): the page does not say so."""
    tree = _tree(tmp_path, {"a.py": "from cryptography.hazmat.primitives.asymmetric import mldsa, rsa\n"
                                    "k = rsa.generate_private_key(65537, 3072)\n"
                                    "def f(key: mldsa.MLDSA44PublicKey) -> None: ...\n"})
    page = _page(tmp_path, tree).decode("utf-8")
    out = tmp_path / "out.json"
    server.scan_to_file([str(tree), "--out", str(out)])
    said = json.loads(out.read_text("utf-8"))["summary"]["readiness_by_role"]
    assert f"signature `{said['signature']}`" in page and "already in use" not in page


def test_a_file_name_cannot_write_markdown():
    from qrp_mcp import whatfirst
    assert whatfirst._code("a`b") == "`` a`b ``"
    assert "\n" not in whatfirst._code("a\n## Weak now")


def test_a_committed_key_and_a_certificate(tmp_path):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "exam.example")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(datetime.datetime(2026, 1, 1))
            .not_valid_after(datetime.datetime(2036, 1, 1)).sign(key, hashes.SHA256()))
    groups = _groups(_page(tmp_path, _tree(tmp_path, {
        "k.pem": key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                   s.NoEncryption()).decode(),
        "c.pem": cert.public_bytes(s.Encoding.PEM).decode()})))
    assert "k.pem:1" in groups["Weak now"] and "key material in the tree" in groups["Weak now"]
    assert "rotate the key and remove it" in groups["Weak now"]
    assert "c.pem:1" in groups["Certificates"] and "c.pem" not in groups["Signatures"]
