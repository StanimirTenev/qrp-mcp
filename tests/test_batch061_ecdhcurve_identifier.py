"""Batch 0.61.0, item 5 (Python suspect of the Rust port, round 2): `iso20_ecdhCurveType_X448 = 1`,
a C enum member in EVerest's ISO 15118-20 headers, was read as a TLS group setting.

`_TLS_GROUP_SETTING` matched `ecdhCurve` (Node's option, rows 403/404) inside the identifier
`iso20_ecdhCurveType_X448`: the line's X448 row carried the `tls_termination` note of a TLS
place, and its ECDH row was dropped by `_drop_ecdh_named_only_by_the_setting` as if a group
setting had named it. Node's option is the whole word `ecdhCurve`; a word character after it
makes another identifier. (A leading boundary is not added: `options.ecdhCurve` and
`{ecdhCurve:` are the option.)
"""
import pytest

from qrp_mcp.scan import scan_directory

ENUM = ("typedef enum {\n    iso20_ecdhCurveType_SECP521 = 0,\n    iso20_ecdhCurveType_X448 = 1\n"
        "} iso20_ecdhCurveType;\n")


def test_an_enum_member_is_not_a_group_setting(tmp_path):
    (tmp_path / "t.h").write_text(ENUM)
    r = scan_directory(tmp_path)
    line3 = [e for e in r["evidence"]["source_code"] if e["line"] == 3]
    assert sorted(e["algorithm"] for e in line3) == ["ECDH", "X448"]
    assert [e for e in line3 if e.get("tls_termination")] == []
    assert r["evidence"]["tls_groups"] == []


@pytest.mark.parametrize("line", ["const server = tls.createServer({ ecdhCurve: 'P-256', key, cert });",
                                  "options.ecdhCurve = 'P-384';",
                                  "tls.createSecureContext({ecdhCurve: 'X25519:P-256'})"])
def test_the_node_option_is_still_a_group_setting(tmp_path, line):
    (tmp_path / "s.js").write_text(line + "\n")
    assert scan_directory(tmp_path)["evidence"]["tls_groups"]
