from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding


def seal(rsa_key, body):
    return rsa_key.sign(body, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())


def approve(body):
    key = ed25519.Ed25519PrivateKey.generate()
    return key.sign(body)


def stamp(key, body):
    return key.sign(body, ec.ECDSA(hashes.SHA256()))
