"""Row 795 (12.12.2026, fixtures from the LinkedIn thread with Brian C on IIS2Bleed): a web.config
with `<machineKey validationKey="<hex>" decryptionKey="<hex>" validation="HMACSHA256"
decryption="AES"/>` gave nothing on 0.57.0 -- no algorithm and no embedded key. The operation:
a symmetric key or secret written literally in a framework's configuration is an embedded key
(`key_material: "shared secret"`) with the algorithm the configuration names; a generated value
(`AutoGenerate`) or one read from the environment is not."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from qrp_mcp.scan import scan_directory

_HARD = ('<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <system.web>\n'
         '    <machineKey validationKey="' + "A1" * 64 + '" decryptionKey="' + "0F" * 32
         + '" validation="HMACSHA256" decryption="AES" />\n  </system.web>\n</configuration>\n')


def _keys(tmp_path, name, text):
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)["evidence"]["embedded_keys"]


def test_row_795_hardcoded_machine_key_is_two_embedded_keys(tmp_path):
    keys = _keys(tmp_path, "App1/web.config", _HARD)
    assert [(k["line"], k["type"], k.get("key_algorithm"), k["key_size"], k["key_material"])
            for k in keys] == [
        (4, "ASP.NET machineKey validationKey", "HMAC-SHA256", 512, "shared secret"),
        (4, "ASP.NET machineKey decryptionKey", "AES", 256, "shared secret")]


def test_row_795_autogenerate_is_not_embedded(tmp_path):
    text = ('<configuration><system.web>\n<machineKey validationKey="AutoGenerate,IsolateApps" '
            'decryptionKey="AutoGenerate,IsolateApps" validation="SHA1" decryption="3DES" />\n'
            '</system.web></configuration>\n')
    assert _keys(tmp_path, "App2/web.config", text) == []


def test_row_795_machine_key_over_several_lines(tmp_path):
    text = ('<configuration>\n<machineKey\n   validationKey="' + "AB" * 32 + '"\n'
            '   validation="HMACSHA512" />\n</configuration>\n')
    keys = _keys(tmp_path, "web.config", text)
    assert [(k["line"], k.get("key_algorithm")) for k in keys] == [(2, "HMAC-SHA512")]


@pytest.mark.parametrize("name, text, kind", [
    ("mysite/settings.py", "SECRET_KEY = 'django-insecure-9x$k2!q7w0e8r5t6y1u3i4o'\n", "Django/Flask SECRET_KEY"),
    ("app.py", "app.config['SECRET_KEY'] = 'a8f5f167f44f4964e6c998dee827110c'\n", "Flask secret key"),
    ("app2.py", "app.secret_key = 'a8f5f167f44f4964e6c998dee827110c'\n", "Flask secret key"),
    ("config/secrets.yml", "production:\n  secret_key_base: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n", "Rails secret_key_base"),
    (".env", "APP_NAME=x\nAPP_KEY=base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10=\n", "Laravel APP_KEY"),
], ids=lambda v: str(v)[:14])
def test_row_795_framework_secret_is_embedded(tmp_path, name, text, kind):
    assert [k["type"] for k in _keys(tmp_path, name, text)] == [kind]


@pytest.mark.parametrize("name, text", [
    ("settings.py", "SECRET_KEY = os.environ['SECRET_KEY']\n"),
    ("settings2.py", "SECRET_KEY = os.getenv('DJANGO_SECRET', 'x')\n"),
    ("settings3.py", "SECRET_KEY = 'short'\n"),
    ("secrets.yml", "production:\n  secret_key_base: <%= ENV[\"SECRET_KEY_BASE\"] %>\n"),
    (".env", "APP_KEY=\n"),
], ids=lambda v: str(v)[:14])
def test_row_795_a_secret_from_elsewhere_is_not_embedded(tmp_path, name, text):
    assert _keys(tmp_path, name, text) == []


def test_row_795_the_finding_says_secret_not_ppk_and_the_cbom_names_it(tmp_path):
    (tmp_path / "web.config").write_text(_HARD)
    result = scan_directory(tmp_path)
    reasons = [f["reason"] for f in result["findings"] if f["source"] == "repo_embedded_key"]
    assert reasons and all("PPK" not in r and "machineKey" in r for r in reasons)
    out = tmp_path.parent / (tmp_path.name + "-cbom.json")
    subprocess.run([sys.executable, "-c", "import sys; from qrp_mcp.server import main; "
                    "sys.argv[0] = 'qrp-mcp'; sys.exit(main())", "cbom", str(tmp_path),
                    "--out", str(out)], check=True, capture_output=True)
    names = {c["name"] for c in json.loads(out.read_text())["components"]}
    assert "ASP.NET machineKey decryptionKey, 256 bits" in names
