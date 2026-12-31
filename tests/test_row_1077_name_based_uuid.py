"""Row 1077: a name-based UUID is a hash (RFC 9562: version 3 is MD5, version 5 is SHA-1). It is said
in the hash section with the role `identifier`; it is no finding and moves no gate."""
from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory

CASES = {
    "a.py": ("import uuid\na = uuid.uuid3(NS, 'x')\nb = uuid.uuid5(NS, 'x')\nc = uuid.uuid4()\n", {(2, "MD5"), (3, "SHA1")}),
    "b.py": ("from uuid import uuid5 as make\nb = make(NS, 'x')\n", {(2, "SHA1")}),
    "A.java": ("package p;\nimport java.util.*;\nclass A { UUID f(byte[] b) {\n return UUID.nameUUIDFromBytes(b); }\n UUID g() { return UUID.randomUUID(); } }\n", {(4, "MD5")}),
    "a.go": ('package p\nimport "github.com/google/uuid"\nfunc f() {\n a := uuid.NewMD5(ns, d)\n b := uuid.NewSHA1(ns, d)\n c := uuid.New()\n _, _, _ = a, b, c\n}\n', {(4, "MD5"), (5, "SHA1")}),
    "b.go": ('package p\nimport "github.com/gofrs/uuid/v5"\nvar a = uuid.NewV3(ns, "x")\n', {(3, "MD5")}),
    "a.ts": ("import { v5 as uuidv5, v4 } from 'uuid';\nconst a = uuidv5('x', NS);\nconst b = v4();\n", {(2, "SHA1")}),
    "b.js": ("const { v3 } = require('uuid');\nconst a = v3('x', NS);\n", {(2, "MD5")}),
}
TWINS = {"a.py": "def uuid3(a, b):\n    return a\nx = uuid3(NS, 'x')\n",
         "c.js": "import { v3 } from './mine';\nconst a = v3('x', NS);\n",
         "B.java": "package p;\nimport q.UUID;\nclass B { Object f(byte[] b) { return UUID.nameUUIDFromBytes(b); } }\n"}


@pytest.mark.parametrize("name", CASES)
def test_the_hash_is_named_with_its_role(tmp_path, name):
    text, want = CASES[name]
    (tmp_path / name).write_text(text, encoding="utf-8")
    result = scan_directory(tmp_path, symmetric=True)
    places = [p for p in result["symmetric"]["places"] if p["algorithm"] != "CSPRNG"]
    assert {(p["line"], p["algorithm"]) for p in places} == want
    assert {(p["role"], p["use"]) for p in places} == {("identifier", "use")}
    # `uuid.NewMD5` names the hash, and a name alone is a row of its own kind (row 1163).
    assert [r for r in result["evidence"]["source_code"] if r["evidence_kind"] != "identifier"] == []


@pytest.mark.parametrize("name", TWINS)
def test_another_function_of_the_name_is_not_one(tmp_path, name):
    (tmp_path / name).write_text(TWINS[name], encoding="utf-8")
    assert scan_directory(tmp_path, symmetric=True)["symmetric"]["places"] == []
