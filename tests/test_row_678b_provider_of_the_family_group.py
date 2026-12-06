"""Row 678 (b): "which library signs what". In the custody probe (0.55.0), signer/sign_tx.py
`key.sign(payload, ec.ECDSA(hashes.SHA256()))` came out `provider: null`, though the file
imports pyca (`from cryptography.hazmat.primitives.asymmetric import ec`) and OAEP in another
probe carried `provider: pyca/cryptography`. The import line is a row of EC, the signing
line a row of ECDSA: the provider was pooled per family, and ECDSA had no row naming one.

The elliptic-curve names are one library's one module: EC, ECDSA and ECDH (and Ed25519/EdDSA)
now pool the providers the file names, as one group. Two providers named for the group in
one file: still absent, not guessed.
"""
from qrp_mcp.scan import scan_directory

SIGN_TX = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
           "from cryptography.hazmat.primitives import hashes\n\n"
           "def new_wallet_key():\n    return ec.generate_private_key(ec.SECP256K1())\n\n"
           "def sign_withdrawal(key, payload: bytes) -> bytes:\n"
           "    return key.sign(payload, ec.ECDSA(hashes.SHA256()))\n")


def test_the_ecdsa_signing_line_names_pyca(tmp_path):
    (tmp_path / "sign_tx.py").write_text(SIGN_TX)
    r = scan_directory(tmp_path)
    rows = [e for e in r["evidence"]["source_code"] if e["line"] == 8 and e["algorithm"] == "ECDSA"]
    assert rows and all(e.get("provider") == "pyca/cryptography" for e in rows), rows
