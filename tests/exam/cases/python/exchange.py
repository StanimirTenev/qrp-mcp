from cryptography.hazmat.primitives.asymmetric import ec, x25519


def agree(peer):
    mine = x25519.X25519PrivateKey.generate()
    return mine.exchange(peer)


def agree_p256(mine, peer):
    return mine.exchange(ec.ECDH(), peer)
