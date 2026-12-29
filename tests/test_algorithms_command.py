"""`qrp-mcp algorithms [NAME]` and the library table, both from the data the package carries."""
from __future__ import annotations

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from qrp_mcp import server

ROOT = Path(__file__).resolve().parent.parent


def _run(capsysbinary, *argv):
    with pytest.raises(SystemExit) as stop:
        server.main(["algorithms", *argv])
    out, err = capsysbinary.readouterr()
    return stop.value.code, out.decode("utf-8"), err.decode("utf-8")


def test_the_list_holds_every_family_of_the_tool_and_the_weak_ones(capsysbinary):
    code, out, _ = _run(capsysbinary, "--format", "json")
    listed = {f["family"]: f for f in json.loads(out)["families"]}
    assert code == 0
    for row in server.list_algorithms()["algorithms"]:
        assert listed[row["family"]]["classification"] == row["classification"]
    assert listed["MD5"]["classification"] == "deprecated_weak"
    assert len(listed) == len(json.loads(out)["families"])


@pytest.mark.parametrize("name", ["ML-KEM", "ml-kem"])
def test_a_family_gives_its_libraries_and_calls(capsysbinary, name):
    code, out, _ = _run(capsysbinary, name)
    assert code == 0 and "mlkem.GenerateKey768()" in out and "Go standard library" in out
    # a whole family name is that family only: X25519MLKEM768 lines stay, plain RSA ones do not
    assert "EVP_PKEY_RSA" not in out


def test_a_library_and_a_part_of_a_call(capsysbinary):
    answer = json.loads(_run(capsysbinary, "liboqs", "--format", "json")[1])
    assert [r["library"] for r in answer["libraries"]] == ["liboqs"] and answer["calls"]
    answer = json.loads(_run(capsysbinary, "evp_pkey_rsa", "--format", "json")[1])
    assert {s["spelling"] for s in answer["calls"]} >= {"EVP_PKEY_RSA", "EVP_PKEY_RSA_PSS"}


def test_an_unknown_name_is_said_and_is_not_a_success(capsysbinary):
    code, out, err = _run(capsysbinary, "no-such-thing")
    assert (code, out) == (1, "") and "does not say a scanned tree is free of it" in err


def test_no_scan_and_no_network(capsysbinary, monkeypatch):
    def refused(*_a, **_k):
        raise AssertionError("called")
    monkeypatch.setattr(server, "scan_directory", refused)
    monkeypatch.setattr(socket, "socket", refused)
    assert _run(capsysbinary, "RSA")[0] == 0


@pytest.mark.parametrize("url,expected", [
    ("https://raw.githubusercontent.com/openssl/openssl/openssl-3.0/doc/man3/RSA_new.pod",
     ("library", "OpenSSL", "3.0")),
    ("https://raw.githubusercontent.com/Mbed-TLS/mbedtls/v3.6.2/include/x.h",
     ("library", "Mbed TLS", "3.6.2")),
    ("https://raw.githubusercontent.com/wevm/viem/main/README.md",
     ("library", "wevm/viem", "branch main")),
    ("https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html",
     ("library", "Java SE (JCA)", "21")),
    ("https://nginx.org/en/docs/http/ngx_http_ssl_module.html",
     ("library", "nginx", "not stated")),
    ("https://www.rfc-editor.org/rfc/rfc7468.txt", ("standard", "RFC", "not stated")),
    ("none", ("none", "no documentation source", "not stated")),
])
def test_library_and_version_are_read_from_the_address(url, expected):
    from qrp_mcp import libraries
    assert libraries.of_source(url) == expected


def test_every_catalogue_address_has_a_library_name():
    """A new address with no name in libraries._PAGES would put its host in the table."""
    from urllib.parse import urlparse

    from qrp_mcp import libraries
    bare = {s["source"] for s in libraries.spellings()
            if s["source_kind"] == "library" and s["library"] == urlparse(s["source"]).netloc}
    assert not bare


def test_the_table_counts_every_spelling_once():
    from qrp_mcp import libraries, operations
    total = sum(len(e["spellings"]) for d in operations.catalogue() for e in d["ecosystems"])
    held = libraries.spellings()
    in_rows = sum(sum(r["closed"].values()) for r in libraries.library_rows())
    assert len(held) == total
    assert in_rows == sum(1 for s in held if s["source_kind"] == "library")


def test_the_page_and_the_catalogue_agree(tmp_path):
    from qrp_mcp import libraries
    page = (ROOT / "docs" / "what-it-reads.md").read_text(encoding="utf-8")
    assert libraries.markdown_table() in page, "run scripts/gen_library_table.py"
    # control: one spelling fewer is another table
    held = libraries.spellings()
    libraries_spellings, libraries.spellings = libraries.spellings, lambda: held[1:]
    try:
        assert libraries.markdown_table() not in page
    finally:
        libraries.spellings = libraries_spellings
    check = subprocess.run([sys.executable, str(ROOT / "scripts" / "gen_library_table.py"),
                            "--check"], capture_output=True, text=True)
    assert check.returncode == 0, check.stdout + check.stderr
