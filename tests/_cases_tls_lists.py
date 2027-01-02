"""Settings that list TLS groups, by the names other products give them (rows 1172, 1173). `python tests/_cases_tls_lists.py fixture`
writes what Python reads, for the Rust test `tests_tls_lists.rs`.

Each: file, text, {group: line} offered alone, and what each finding's rows say (`use` of the source rows, by line)."""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from qrp_mcp.scan import scan_directory  # noqa: E402

FIXTURE = ROOT / "crates/qrpscan/tests/fixtures/tls_lists.json"
PG = "postgresql.conf"
POSTGRESQL = {
    "pg_default": (PG, "ssl = on\nssl_groups = 'X25519:prime256v1'\n", {"X25519": 2, "prime256v1": 2}, {2: {"use"}}),
    "pg_nist_name": (PG, "ssl = on\nssl_groups = 'P-256'\n", {"P-256": 2}, {2: {"use"}}),
    "pg_hybrid": (PG, "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'\n", {"X25519": 1, "prime256v1": 1}, {1: {"use"}}),
    "pg_hybrid_alone": (PG, "ssl_groups = 'X25519MLKEM768'\n", {}, {1: {"use"}}),
    "pg_bare": (PG, "ssl_groups = X25519\n", {"X25519": 1}, {1: {"use"}}),
    "pg_no_sign": (PG, "ssl_groups 'X25519:P-384'\n", {"X25519": 1, "P-384": 1}, {1: {"use"}}),
    "pg_capitals": (PG, "SSL_GROUPS='secp521r1'\n", {"secp521r1": 1}, {1: {"use"}}),
    "pg_commented": (PG, "#ssl_groups = 'X25519:prime256v1'\nssl_groups = 'X25519'   # not prime256v1\n", {"X25519": 2}, {1: {"mention"}}),
    "pg_comment_glued": (PG, "ssl_groups = 'X25519'# prime256v1\n", {"X25519": 1}, {}),
    "pg_command": ("run.sh", "exec postgres -c ssl=on -c ssl_groups='X25519:prime256v1'\n", {"X25519": 1, "prime256v1": 1}, {1: {"use"}}),
    "pg_old_name": (PG, "ssl_ecdh_curve = 'prime256v1'\n", {"prime256v1": 1}, {1: {"use"}}),
    "pg_old_name_comment": (PG, "ssl_ecdh_curve = 'X25519'   # not prime256v1\n", {"X25519": 1}, {}),
    "ruby_value": ("a.rb", 'conf = "ssl_ecdh_curve #{first}:prime256v1;"\n', {"prime256v1": 1}, {}),
    "ruby_value_quoted": (PG, "ssl_groups = '#{first}:prime256v1'\n", {"prime256v1": 1}, {}),
    "nginx_comment": ("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519 # prime256v1\n    ;\n}\n", {"X25519": 3}, {}),
    "another_name": ("app.ini", "my_ssl_groups = admin,x25519\nssl_groups_enabled = p256\nssl_groups = admin,users\n", {}, {}),
}
NTP = "ntp.conf"
NTPSEC = {
    "nts_p256": (NTP, "nts enable\nnts tlsecdhcurves P-256\n", {"P-256": 2}, {2: {"use"}}),
    "nts_prime": (NTP, "nts tlsecdhcurves X25519:prime256v1\n", {"X25519": 1, "prime256v1": 1}, {1: {"use"}}),
    "nts_mlkem": (NTP, "nts tlsecdhcurves MLKEM768\n", {}, {1: {"use"}}),
    "nts_hybrid": (NTP, "nts tlsecdhcurves X25519MLKEM768\n", {}, {1: {"use"}}),
    "nts_three": (NTP, "nts enable\nnts key /etc/ntp/key.pem\nnts mintls TLS1.3\nnts tlsecdhcurves X25519MLKEM768:X25519:P-256\nserver time.example.org nts\n",
                  {"X25519": 4, "P-256": 4}, {4: {"use"}}),
    "nts_one_line": (NTP, "nts enable mintls TLS1.3 tlsecdhcurves X25519:secp384r1 tlsciphersuites TLS_AES_256_GCM_SHA384 cert /etc/p-256/x25519.pem\n",
                     {"X25519": 1, "secp384r1": 1}, {1: {"use", "mention"}}),         # the P-256 of the path is no curve that is set
    "nts_quoted": (NTP, 'nts tlsecdhcurves "X25519:secp384r1"\n', {"X25519": 1, "secp384r1": 1}, {1: {"use"}}),
    "nts_commented": (NTP, "#nts tlsecdhcurves P-256\nnts tlsecdhcurves X25519 # prime256v1\nnts enable # tlsecdhcurves P-384\n", {"X25519": 2}, {}),
    "nts_included": ("tls.conf", "nts tlsecdhcurves X25519:P-256\n", {"X25519": 1, "P-256": 1}, {1: {"use"}}),
    "ntp_classic": (NTP, "driftfile /var/lib/ntp/drift\nserver 0.pool.ntp.org iburst\nrestrict default kod nomodify\nkeys /etc/ntp/keys\n", {}, {1: set()}),
    "nts_no_list": (NTP, "nts enable\nserver time.example.org nts\n", {}, {1: set(), 2: set()}),
    "nts_prose": ("README.md", "Set `nts tlsecdhcurves P-256` in ntp.conf.\n", {}, {1: set()}),
}
CASES = {**POSTGRESQL, **NTPSEC}
NO_SETTING = ("another_name", "ntp_classic", "nts_no_list", "nts_prose")


def read(path: str, text: str) -> dict:
    with tempfile.TemporaryDirectory() as tree:
        (Path(tree) / path).write_text(text, encoding="utf-8")
        found = scan_directory(tree)
    rows = [[section, r.get("line"), r.get("algorithm") or r.get("family"), r.get("curve"), r.get("group"), r.get("setting"),
             r.get("use"), r.get("use_reason")] for section, items in found["evidence"].items() for r in items]
    return {"rows": rows, "readiness": found["summary"]["pqc_readiness"], "termination": bool(found.get("tls_termination"))}


if __name__ == "__main__" and sys.argv[1:] == ["fixture"]:
    FIXTURE.write_text(json.dumps({n: {"files": {c[0]: c[1]}, "said": read(c[0], c[1])} for n, c in CASES.items()}, indent=1) + "\n",
                       encoding="utf-8")
    print(f"{len(CASES)} cases in {FIXTURE}")
