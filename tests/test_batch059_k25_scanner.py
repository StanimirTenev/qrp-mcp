"""Batch 0.59.0, class K25 (rows 752, 753, 754, 755, 749): the scanner itself.

752: `ike.ppk_secrets` ran its swanctl tokenizer over every configuration file, a .json too, and
the section-name group had no left boundary: a long hex run with no `{` after it was tried from
every position (bitcoinjs-lib test/fixtures/block.json: 94 s of a 100 s scan). The PPK rows of row
526 must not change (PARTIDA §6 item 7).
"""

from __future__ import annotations

import time

import pytest

from qrp_mcp import ike
from qrp_mcp.scan import scan_directory

pytestmark = pytest.mark.batch059

HEX = "ab" * 35_000            # 70 000 hex characters, no `{` after them


def test_752_a_long_hex_run_is_read_in_under_a_second():
    start = time.perf_counter()
    assert ike.ppk_secrets([f'"hex": "{HEX}",']) == []
    assert time.perf_counter() - start < 1.0


def test_752_a_json_file_with_a_long_hex_run_scans_quickly(tmp_path):
    (tmp_path / "block.json").write_text('{\n  "hex": "' + HEX + '"\n}\n')
    start = time.perf_counter()
    scan_directory(tmp_path)
    assert time.perf_counter() - start < 5.0


def test_752_the_ppk_secret_is_still_read(tmp_path):
    (tmp_path / "swanctl.conf").write_text(
        "secrets {\n    ppk1 {\n        secret = 0x" + "00" * 32 + "\n        id = a\n    }\n}\n")
    rows = scan_directory(tmp_path)["evidence"]["embedded_keys"]
    assert [(r["line"], r["type"], r.get("key_size")) for r in rows] == \
        [(3, "strongSwan PPK secret", 256)]


def test_752_the_gate_needs_both_words():
    assert ike.may_hold_ppk(["secrets {", "  ppk1 {"])
    assert not ike.may_hold_ppk(["secret = x", "ppk1 {"])
    assert not ike.may_hold_ppk(["secrets {", "  eap1 {"])


# 753: on Windows `git ls-files -s -z` was read in the locale's code page (cp1251), so a link
# git records with a non-ASCII name was another name, and its checked-out stub (core.symlinks=
# false) was read as a certificate. Here the code page is simulated: a git call that does not say
# its encoding is decoded as cp1251, as on that machine, while the file system stays as it is.
def _cp1251_by_default(monkeypatch):
    import subprocess
    real_run, real_popen = subprocess.run, subprocess.Popen

    def run(*args, **kwargs):
        if kwargs.get("text") and "encoding" not in kwargs:
            kwargs["encoding"] = "cp1251"
        return real_run(*args, **kwargs)

    class Popen(real_popen):
        def __init__(self, *args, **kwargs):
            if kwargs.get("text") and "encoding" not in kwargs:
                kwargs["encoding"] = "cp1251"
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "Popen", Popen)


def test_753_a_link_with_a_non_ascii_name_is_a_link_not_a_certificate(tmp_path, monkeypatch):
    import shutil
    import subprocess
    if not shutil.which("git"):
        pytest.skip("git is not installed")
    git = ["git", "-C", str(tmp_path), "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run(git + ["init", "-q"], check=True)
    (tmp_path / "real.txt").write_text("-----BEGIN CERTIFICATE-----\n")
    (tmp_path / "връзка.pem").symlink_to("real.txt")
    subprocess.run(git + ["add", "-A"], check=True)
    subprocess.run(git + ["commit", "-qm", "x"], check=True)
    # Checked out as git does with core.symlinks=false: a text file holding the target.
    (tmp_path / "връзка.pem").unlink()
    (tmp_path / "връзка.pem").write_text("real.txt")
    _cp1251_by_default(monkeypatch)
    result = scan_directory(tmp_path)
    assert [s["path"] for s in result["symlinks_not_followed"]] == ["връзка.pem"]
    assert "връзка.pem" not in result.get("claimed_but_not_decoded", [])


# 754: `str(Path(rel).parent / named)` is `conf\certs\srv.crt` on Windows and never one of the
# files read (`conf/certs/srv.crt`); `str(Path(f).parent)` never `res/raw`. Simulated by a Path
# whose str() is written with backslashes, as WindowsPath's is, while it still opens files here.
def _windows_str(monkeypatch):
    from pathlib import PosixPath

    from qrp_mcp import scan as scan_mod

    class WindowsStr(PosixPath):
        def __str__(self):
            return super().__str__().replace("/", "\\")

        def __fspath__(self):
            return super().__str__()

    monkeypatch.setattr(scan_mod, "Path", WindowsStr)


def test_754_a_listeners_certificate_is_linked_with_windows_paths(tmp_path, monkeypatch):
    (tmp_path / "conf/certs").mkdir(parents=True)
    (tmp_path / "conf/nginx.conf").write_text(
        "server {\n    listen 443 ssl;\n    ssl_certificate certs/srv.crt;\n}\n")
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed")
    # A certificate the scan parses: only a parsed one is linked (test_row_490_tls_listeners).
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(tmp_path / "k.pem"),
                    "-out", str(tmp_path / "conf/certs/srv.crt"), "-days", "1", "-subj", "/CN=x"],
                   check=True, capture_output=True)
    (tmp_path / "k.pem").unlink()
    _windows_str(monkeypatch)
    (listener,) = scan_directory(tmp_path)["tls_listeners"]["places"]
    assert [c["file_read"] for c in listener["certificates"]] == [["conf/certs/srv.crt"]]


def test_754_a_trust_store_and_an_android_raw_anchor_are_linked_with_windows_paths(
        tmp_path, monkeypatch):
    (tmp_path / "app/certs").mkdir(parents=True)
    (tmp_path / "app/client.py").write_text(
        "import ssl\nctx = ssl.create_default_context(cafile='certs/ca.pem')\n")
    (tmp_path / "app/certs/ca.pem").write_text("not a certificate\n")
    res = tmp_path / "src/main/res"
    (res / "xml").mkdir(parents=True)
    (res / "raw").mkdir()
    (res / "xml/network_security_config.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n'
        '    <base-config>\n        <trust-anchors>\n'
        '            <certificates src="@raw/extracas"/>\n'
        '        </trust-anchors>\n    </base-config>\n</network-security-config>\n')
    (res / "raw/extracas.pem").write_text("not a certificate\n")
    _windows_str(monkeypatch)
    places = scan_directory(tmp_path)["trust_stores"]["places"]
    assert sorted((p["path"], p["file_read"]) for p in places) == [
        ("app/client.py", ["app/certs/ca.pem"]),
        ("src/main/res/xml/network_security_config.xml", ["src/main/res/raw/extracas.pem"])]


# 755: `adaptive._resolve` fell back on `root.glob(pattern)`, which ignores case on Windows and not
# here, so a lead's status depended on the machine. The tree is not read here (read = set()), so
# only the fallback decides.
def _tree_755(root):
    for name in ("conf.d/a.conf", "conf.d/sub/b.conf", "top.conf", "live/x/cert.pem"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("x\n")


def test_755_a_pattern_of_another_case_is_not_in_the_tree_whatever_glob_does(tmp_path, monkeypatch):
    import fnmatch
    from pathlib import Path

    from qrp_mcp import adaptive
    _tree_755(tmp_path)
    real_glob = Path.glob

    def windows_glob(self, pattern):     # what root.glob does on Windows: case ignored
        return iter(p for p in real_glob(self, "**/*")
                    if fnmatch.fnmatch(p.relative_to(self).as_posix().lower(), pattern.lower()))

    monkeypatch.setattr(Path, "glob", windows_glob)
    # And a literal path: os.path.lexists ignores case on Windows as root.glob does.
    assert adaptive._resolve("TOP.CONF", "nginx.conf", set(), tmp_path)["status"] == "not_found"
    assert adaptive._resolve("top.conf", "nginx.conf", set(), tmp_path)["status"] == \
        "in_the_tree_not_read"
    assert adaptive._resolve("CONF.D/*.CONF", "nginx.conf", set(), tmp_path)["status"] == "not_found"
    assert adaptive._resolve("conf.d/*.conf", "nginx.conf", set(), tmp_path)["status"] == \
        "in_the_tree_not_read"


@pytest.mark.parametrize("pattern", [
    "conf.d/*.conf", "conf.d/*", "*.conf", "*/a.conf", "conf.d/*/b.conf", "**/b.conf", "**/top.conf",
    "**/*.pem", "live/*/cert.pem", "conf.d/*.CONF", "nothing/*.conf", "conf.?/a.conf", "[ct]*.conf",
    "conf.d/**", "**"])
def test_755_the_same_files_as_root_glob_on_linux(tmp_path, pattern):
    """The semantics are root.glob's, not fnmatch over a whole path: `*` stays inside its
    component (`*.conf` is top.conf only) and `**/top.conf` reaches a top-level top.conf."""
    from qrp_mcp import adaptive
    _tree_755(tmp_path)
    assert adaptive._glob_case(tmp_path, pattern) == any(tmp_path.glob(pattern))


# 749: one tree checked out with CRLF (Windows, `* text=auto`) and with LF gave two CBOMs, first
# in `qrp:coverage:corpus:content_digest`, a digest over the raw bytes. Simulated by writing the
# same files with CRLF and with LF, under one folder name, outside git. Only the content digest is
# this row's: the CRLF file here is read and not cited. A cited file's own `hashes` stay over its
# raw bytes (sha256_crlf_as_lf beside them) -- the second test pins that remainder -- and the
# `.git` count and the folder name are not touched.
def _tree_749(root, eol):
    root.mkdir(parents=True)
    (root / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    (root / "notes.conf").write_bytes(("[section]" + eol + "name = value" + eol).encode())
    return root


def test_749_a_crlf_and_an_lf_checkout_give_one_cbom(tmp_path, monkeypatch):
    import json

    from qrp_mcp import cyclonedx
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796860800")
    docs, results = [], []
    for eol, where in (("\n", "lf"), ("\r\n", "crlf")):
        result = scan_directory(_tree_749(tmp_path / where / "tree", eol))
        results.append(result)
        docs.append(json.dumps(cyclonedx.build(result), sort_keys=True))
    raw = [r["coverage"]["corpus"]["content_digest"] for r in results]
    folded = [r["coverage"]["corpus"]["content_digest_crlf_as_lf"] for r in results]
    assert raw[0] != raw[1] and folded[0] == folded[1]
    assert raw[0] == folded[0]           # an LF tree: the two digests are one
    assert docs[0] == docs[1]


def test_749_a_cited_crlf_file_keeps_its_raw_hash_the_remainder(tmp_path, monkeypatch):
    """Not closed by 749: a file an occurrence cites keeps `hashes` over its raw bytes, so a CRLF
    and an LF copy of it still give two CBOMs, equal in content_digest and sha256_crlf_as_lf."""
    import json

    from qrp_mcp import cyclonedx
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796860800")
    files = []
    for eol, where in (("\n", "lf"), ("\r\n", "crlf")):
        root = _tree_749(tmp_path / where / "tree", "\n")
        (root / "app.py").write_bytes((root / "app.py").read_text().replace("\n", eol).encode())
        doc = cyclonedx.build(scan_directory(root))
        props = {p["name"]: p["value"] for p in doc["properties"]}
        cited = {c["name"]: c for c in doc["components"] if c.get("type") == "file"}
        files.append((props["qrp:coverage:corpus:content_digest"], cited["app.py"]))
    (digest_a, file_a), (digest_b, file_b) = files
    assert digest_a == digest_b
    assert file_a["hashes"] != file_b["hashes"]
    assert json.dumps(file_a["properties"][-1]) == json.dumps(file_b["properties"][-1])
