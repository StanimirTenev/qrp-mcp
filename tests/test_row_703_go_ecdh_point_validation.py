"""Row 703: Go crypto/ecdh used only to validate an ECDSA public key read as a TLS group
and a key exchange.

Boulder @2f84643 (0.55.0), linter/lints/cpcps/lint_subscriber_server_certificate.go:259-286:
`case *x509.AugmentedECDSA:` ... `ecdhCurve = ecdh.P256()` (and P384, P521), whose only use
is `ecdhCurve.NewPublicKey(key.Raw.Bytes)` -- "the ECC Full Public Key Validation Routine"
of an ECDSA certificate key. The scan gave `tls_groups` `P256 ... offered alone, setting:
ecdhCurve` and ECDH `key_establishment` rows, and these alone made
`readiness_by_role.key_establishment = classical_only` for Boulder.

crypto/ecdh (go doc, go 1.22.2, saved under izvori/703-go-ecdh): a Curve's `GenerateKey`
"generates a random PrivateKey", `NewPrivateKey`/`NewPublicKey` "checks that key is valid
and returns" the key, and the exchange is `(*PrivateKey).ECDH(remote)`. A Go file that names
an ecdh curve and never generates or takes a private key, nor calls ECDH, validates public
keys: its rows are EC, not ECDH, with no key-establishment role, and `ecdh.P256()` is not a
TLS group setting (Node's `ecdhCurve:` option still is).
"""
import pytest

from qrp_mcp.scan import scan_directory

LINTER = """package cpcps

import (
	"crypto/ecdh"
	"crypto/elliptic"
)

func check(key *x509.AugmentedECDSA) error {
	var ecdhCurve ecdh.Curve
	switch key.Pub.Curve {
	case elliptic.P256():
		ecdhCurve = ecdh.P256()
	case elliptic.P384():
		ecdhCurve = ecdh.P384()
	}
	_, err := ecdhCurve.NewPublicKey(key.Raw.Bytes)
	return err
}
"""

EXCHANGE = """package kx

import (
	"crypto/ecdh"
	"crypto/rand"
)

func agree(peer *ecdh.PublicKey) ([]byte, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(peer)
}
"""


def _scan(tmp_path, text):
    (tmp_path / "f.go").write_text(text)
    return scan_directory(tmp_path)


def test_point_validation_is_not_a_tls_group(tmp_path):
    r = _scan(tmp_path, LINTER)
    assert r["evidence"]["tls_groups"] == []


def test_point_validation_is_not_key_establishment(tmp_path):
    r = _scan(tmp_path, LINTER)
    rows = [e for e in r["evidence"]["source_code"] if e["line"] in (9, 12, 14)
            and e.get("evidence_kind") not in ("comment", "identifier")]
    assert rows
    assert not any(e["algorithm"] == "ECDH" for e in rows), rows
    assert not any(e.get("role") == "key_establishment" for e in rows), rows
    assert r["summary"]["readiness_by_role"]["key_establishment"] != "classical_only"


def test_an_exchange_in_the_file_keeps_ecdh(tmp_path):
    r = _scan(tmp_path, EXCHANGE)
    rows = [e for e in r["evidence"]["source_code"] if e["line"] == 9]
    assert any(e["algorithm"] == "ECDH" for e in rows), rows
    assert r["summary"]["readiness_by_role"]["key_establishment"] == "classical_only"


@pytest.mark.parametrize("line", ["const server = tls.createServer({ ecdhCurve: 'P-256', key, cert });",
                                  "options.ecdhCurve = 'P-384';"])
def test_the_node_option_is_still_a_group_setting(tmp_path, line):
    (tmp_path / "s.js").write_text(line + "\n")
    r = scan_directory(tmp_path)
    assert r["evidence"]["tls_groups"], r["evidence"]["tls_groups"]
