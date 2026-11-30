"""Row 638 (27.11.2026; with row 608's side note, probe linkedin-postove/2026-11-25/stai-2/proba/gagan):
swanctl's `certs = gw-a.pem` is a lead, followed where strongSwan looks.

On 0.54.0 `certs = gw-a.pem` written inside a one-line section (`local { auth = pubkey  certs =
gw-a.pem }`) gave no lead at all, a list (`certs = a.pem, b.pem`) gave none either, and a clean line
was looked up beside swanctl.conf -- `not_found` -- while strongSwan reads it from swanctl/x509, where
the gagan probe had the certificate (read on its own, never tied to the connection).

swanctl.conf(5) (docs.strongswan.org/docs/latest/swanctl/swanctlConf.html, saved 30.11.2026):
`certs` "The certificates may use a relative path from the swanctl/x509 directory or an absolute
path"; `cacerts` and `authorities.<name>.cacert` "from the swanctl/x509ca directory"; `pubkeys`
"The public keys may use a relative path from the swanctl/pubkey directory". Each is a
comma-separated list. The lead's rule is `strongswan_credential`, its setting the keyword.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qrp_mcp.scan import scan_directory


def _leads(root: Path) -> list[dict]:
    items = scan_directory(root)["chosen_outside_files"]["leads"]["items"]
    return [i for i in items if i["rule"] == "strongswan_credential"]


def _tree(root: Path, conf: str, files=()) -> Path:
    (root / "swanctl").mkdir(parents=True, exist_ok=True)
    (root / "swanctl" / "swanctl.conf").write_text(conf)
    for rel in files:
        (root / "swanctl" / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / "swanctl" / rel).write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    return root


@pytest.mark.parametrize("setting, sub", [("certs", "x509"), ("cacerts", "x509ca"),
                                          ("pubkeys", "pubkey")])
def test_each_setting_is_followed_into_its_directory(tmp_path, setting, sub):
    conf = f"connections {{\n  gw {{\n    local {{\n      {setting} = gw-a.pem\n    }}\n  }}\n}}\n"
    leads = _leads(_tree(tmp_path, conf, [f"{sub}/gw-a.pem"]))
    assert [(l["line"], l["setting"], l["target"]) for l in leads] == [(4, setting, "gw-a.pem")]
    assert leads[0]["status"] == "followed" and leads[0]["files"] == [f"swanctl/{sub}/gw-a.pem"]


def test_the_authorities_cacert(tmp_path):
    conf = "authorities {\n  ca {\n    cacert = root.pem\n  }\n}\n"
    leads = _leads(_tree(tmp_path, conf, ["x509ca/root.pem"]))
    assert leads and leads[0]["status"] == "followed", leads


def test_a_one_line_section_and_a_list(tmp_path):
    conf = ("connections {\n  gw {\n    local { auth = pubkey\n      certs = gw-a.pem, gw-b.pem }\n"
            "  }\n}\n")
    leads = _leads(_tree(tmp_path, conf, ["x509/gw-b.pem"]))
    got = sorted((l["line"], l["target"], l["status"]) for l in leads)
    assert got == [(4, "gw-a.pem", "not_found"), (4, "gw-b.pem", "followed")], got


def test_an_absolute_path_is_outside(tmp_path):
    leads = _leads(_tree(tmp_path, "c {\n  certs = /etc/swanctl/x509/a.pem\n}\n"))
    assert leads and leads[0]["status"] == "outside_the_tree"


def test_the_triage_probe_line(tmp_path):
    conf = ("connections {\n  gw {\n    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\n"
            "    local { auth = pubkey\n      certs = gw-a.pem }\n  }\n}\n")
    leads = _leads(_tree(tmp_path, conf))
    assert [(l["line"], l["status"]) for l in leads] == [(5, "not_found")]
