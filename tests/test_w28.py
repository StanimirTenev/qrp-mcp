"""W28: the argument that chooses the algorithm, joined literals, the names of Windows and .NET, the files not read."""

from __future__ import annotations

import copy
import json

import pytest
from _cases_w28 import FAULTS, FIXTURE, TWINS, UNREAD, not_read, places, rows, scan, write

from qrp_mcp import failon, symuse

CASES = {**FAULTS, **TWINS}


@pytest.mark.parametrize("name", CASES)
def test_the_line_says_its_algorithm(name, tmp_path):
    path, text, line, core, section = CASES[name]
    result = scan(write(tmp_path, {path: text}))
    assert sorted(r[2:5] for r in rows(result) if r[1] == line) == sorted(map(list, core))
    assert sorted((r[2:4] for r in places(result) if r[1] == line), key=str) == sorted(map(list, section), key=str)


@pytest.mark.parametrize("symmetric", [True, False])
@pytest.mark.parametrize("call, stops", [
    ('hmac.digest(b"abc", b"md5", "sha384")', False), ('hmac.digest(b"abc", b"xyz", "sha384")', False), ('hashlib.md5(m).digest()', True),
    ('hmac.new(k, b"sha1", hashlib.sha256)', False), ('hmac.new(b"md5", b"x", "sha512")', False), ('hashlib.new("sha256", b"md5")', False),
    ('hmac.new(k, m, "md5")', True)])
def test_the_gate_follows_the_algorithm_and_not_the_data(call, stops, symmetric, tmp_path):
    result = scan(write(tmp_path, {"a.py": f"import hashlib\nimport hmac\n\n\ndef f(k, m):\n    return {call}\n"}), symmetric)
    assert failon.apply(result, ["weak"]) is stops


def test_the_data_changes_nothing(tmp_path):
    seen = set()
    for n, data in enumerate(("xyz", "md5", "sha1", "RSA", "des", "hmac-md5", "sha512")):
        result = scan(write(tmp_path / str(n), {"a.py": f'import hmac\nhmac.digest(b"{data}", b"{data}", "sha384")\n'}))
        seen.add(json.dumps(places(result)))
        assert not [r for r in rows(result) if r[3] != "mention"], data
    assert len(seen) == 1


def test_every_call_that_reads_its_arguments_says_which_one_chooses():
    """Python, Go, ...: each rule of the table whose algorithm or digest the arguments give has its `chosen` entry, or
    is one of the calls whose digest an object made before holds."""
    without = {"mbedtls_md_hmac_starts", "mbedtls_cipher_cmac_starts", "mbedtls_aes_cmac_prf_128", "mbedtls_pkcs5_pbkdf2_hmac"}
    missing = []
    for lang, spec in symuse.table()["languages"].items():
        for key, value in spec["rules"].items():
            if value.startswith("@") and not value.startswith("@generic"):
                for name in _names(key):
                    if symuse._chosen(lang, name) is None and name not in without:
                        missing.append((lang, name))
    assert missing == []


def _names(key: str) -> list[str]:
    import re
    m = re.search(r"\(([^()]*)\)(\??)", key)
    if not m:
        return [key]
    return [n for part in m[1].split("|") + ([""] if m[2] else []) for n in _names(key[:m.start()] + part + key[m.end():])]


# --- The files that were not read -----------------------------------------------------------------------------

def test_the_files_not_read_are_the_stored_ones(tmp_path):
    """The Rust twin (tests_w28.rs) is held to the same stored list, so one engine cannot name a file the other does not."""
    stored = json.loads(FIXTURE.read_text(encoding="utf-8"))["unread"]
    assert stored["files"] == UNREAD
    found = not_read(scan(write(tmp_path, UNREAD)))
    assert found == stored["not_read"]
    assert {r[0] for r in found} >= {"type_not_claimed", "report_document", "claimed_but_not_decoded", "excluded directory"}


def test_the_fingerprint_of_the_findings_does_not_hold_the_files_not_read(tmp_path):
    """Why the list is compared by itself: the fingerprint is equal for two results that name other files as not read."""
    from qrp_mcp.scan import findings_fingerprint
    one = scan(write(tmp_path, UNREAD))
    other = copy.deepcopy(one)
    other["coverage"]["not_examined"][0]["paths"].remove("photo.png")
    assert findings_fingerprint(one)["sha256"] == findings_fingerprint(other)["sha256"]
    assert not_read(one) != not_read(other)
