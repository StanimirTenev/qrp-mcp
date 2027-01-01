"""Row 1180: only the curve in a hybrid's own name is its classical half.

`ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1` gave the ECDH findings of P-256 and P-384 "classical half of a
composite", which has no date. Neither is a part of X25519MLKEM768. Each list: what the source rows say, by family and curve,
and the groups offered alone; `half` is the half of a hybrid, `half+` the half that is offered alone too, with its dates beside."""

import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qrp_mcp import mandates  # noqa: E402
from qrp_mcp.scan import scan_directory  # noqa: E402

P256, P384, CX = "2027-12-31", "2032-12-31", "2026-12-30"
NGINX = "server {{\n  listen 443 ssl;\n  ssl_ecdh_curve {};\n}}\n"
_PY = "import logging\nfrom cryptography.hazmat.primitives.asymmetric import ec\nfrom cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n"
_GO = 'package a\n\nimport ("crypto/ecdh"; "crypto/rand")\n\nfunc f() {\n'
LISTS = {
    "four": ("nginx.conf", NGINX.format("X25519MLKEM768:X25519:prime256v1:secp384r1"),
             {("X25519", None): "half+", ("EC", "P-256"): P256, ("EC", "P-384"): P384, ("ECDH", "P-256"): P256, ("ECDH", "P-384"): P384},
             {"X25519": CX, "prime256v1": P256, "secp384r1": P384}),
    "p256_hybrid": ("nginx.conf", NGINX.format("SecP256r1MLKEM768:X25519:prime256v1"),
                    {("X25519", None): CX, ("EC", "P-256"): "half+", ("ECDH", "P-256"): "half+"}, {"X25519": CX, "prime256v1": P256}),
    "p384_hybrid": ("nginx.conf", NGINX.format("SecP384r1MLKEM1024:P-256"),
                    {("EC", "P-384"): "half", ("EC", "P-256"): P256, ("ECDH", "P-384"): "half", ("ECDH", "P-256"): P256}, {"P-256": P256}),
    "hybrid_alone": ("nginx.conf", NGINX.format("X25519MLKEM768"), {("X25519", None): "half"}, {}),
    "haproxy": ("haproxy.cfg", "global\n  ssl-default-bind-curves X25519MLKEM768:secp384r1\n",
                {("X25519", None): "half", ("EC", "P-384"): P384}, {"secp384r1": P384}),
    "go": ("a.go", 'package a\n\nimport "crypto/tls"\n\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}}\n',
           {("X25519", None): "half", ("ECDH", None): P256}, {"CurveP256": P256}),
    "go_half": ("a.go", 'package a\n\nimport "crypto/tls"\n\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}}\n',
                {("X25519", None): CX}, {"X25519": CX}),
    "openvpn": ("server.conf", "dev tun\ntls-server\ntls-groups X25519:secp256r1\n",
                {("X25519", None): CX, ("EC", "P-256"): P256}, {"X25519": CX, "secp256r1": P256}),
    "ssh": ("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256\n",
            {("X25519", None): "half+", ("EC", "P-256"): P256, ("ECDH", "P-256"): P256}, {"curve25519-sha256": CX, "ecdh-sha2-nistp256": P256}),
    "ssh_p256": ("sshd_config", "KexAlgorithms mlkem768nistp256-sha256,ecdh-sha2-nistp384\n",
                 {("EC", "P-256"): "half", ("EC", "P-384"): P384, ("ECDH", "P-256"): "half", ("ECDH", "P-384"): P384}, {"ecdh-sha2-nistp384": P384}),
    "ike": ("swanctl.conf", "connections { a {\n  proposals = aes256gcm16-prfsha384-ecp256-ke1_mlkem768, aes256gcm16-prfsha384-ecp384\n} }\n",
            {("EC", "P-256"): "half", ("EC", "P-384"): P384}, {"ecp384": P384}),
    "ike_x": ("swanctl.conf", "connections { a {\n  proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768, aes256gcm16-prfsha384-x25519\n} }\n",
              {("X25519", None): "half+"}, {"x25519": CX}),
    "ike_dh": ("swanctl.conf", "connections { a {\n  proposals = aes256gcm16-prfsha384-modp3072-ke1_mlkem768, aes256gcm16-prfsha384-modp3072\n} }\n",
               {("DH", None): "half+"}, {"modp3072": P384}),
    # W32, finding 7: a hybrid in a comment or a message on the line is combined with nothing.
    "comment": ("a.py", _PY + "k = X25519PrivateKey.generate()  # replace with X25519MLKEM768\n", {("X25519", None): CX}, {}),
    "comment_ec": ("a.py", _PY + "k = ec.generate_private_key(ec.SECP256R1())  # SecP256r1MLKEM768 later\n", {("EC", "P-256"): P256}, {}),
    "comment_go": ("a.go", _GO + "\tk, _ := ecdh.P256().GenerateKey(rand.Reader) // TODO SecP256r1MLKEM768\n}\n", {("EC", "P-256"): P256, ("ECDH", "P-256"): P256}, {}),
    "message": ("a.py", _PY + "k = X25519PrivateKey.generate(); logging.info('no X25519MLKEM768 yet')\n", {("X25519", None): CX}, {}),
    "comment_nginx": ("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519; # X25519MLKEM768 later\n}\n", {("X25519", None): CX}, {"X25519": CX}),
    "comment_beside": ("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_ecdh_curve X25519MLKEM768:X25519:P-256; # not SecP256r1MLKEM768\n}\n",
                       {("X25519", None): "half+", ("ECDH", "P-256"): P256}, {"X25519": CX, "P-256": P256}),
}


@pytest.fixture(scope="module", params=LISTS)
def read(request, tmp_path_factory):
    path, text, rows, alone = LISTS[request.param]
    tree = tmp_path_factory.mktemp("t")
    (tree / path).write_text(text)
    result = scan_directory(tree)
    mandates.apply(result, ["nist-ir-8547", "eu-pqc-roadmap"], date(2027, 1, 1), None)
    return result["evidence"], rows, alone


def _said(clause):
    if clause["status"] != "composite_allowed":
        return (clause.get("at_the_latest") or clause)["disallowed_after"]
    return "half+" if "also_offered_alone" in clause else "half"


def test_only_the_curve_of_the_hybrid_is_its_half(read):
    evidence, rows, _ = read
    got = {(i["algorithm"], i.get("curve")): _said(i["mandates"]["nist-ir-8547"])
           for i in evidence["source_code"] if i["algorithm"] in ("X25519", "EC", "ECDH", "DH") and "mandates" in i}
    assert {k: got.get(k) for k in rows} == rows
    dated = {(i["algorithm"], i.get("curve")): "deadline" in i["mandates"]["eu-pqc-roadmap"]
             for i in evidence["source_code"] if i["algorithm"] in ("X25519", "EC", "ECDH", "DH") and "mandates" in i}
    assert {k: dated[k] for k in rows} == {k: not v.startswith("half") for k, v in rows.items()}


def test_every_group_offered_alone_has_its_date(read):
    evidence, _, alone = read
    offered = [i for c in ("tls_groups", "ssh_kex", "ike_proposals") for i in evidence.get(c, [])]
    assert {i["group"]: _said(i["mandates"]["nist-ir-8547"]) for i in offered} == alone


def test_the_half_repeats_the_dates_of_the_group_offered_alone(read):
    evidence, _, alone = read
    for item in evidence["source_code"]:
        for beside in (item.get("mandates") or {}).get("nist-ir-8547", {}).get("also_offered_alone", []):
            assert beside["disallowed_after"] == alone[beside["group"]]
