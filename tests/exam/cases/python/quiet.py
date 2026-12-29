# ECDSA was removed from this module last spring.
import hashlib

SHOP_CLOSED = "We are closed on Easter and on Sundays"
desk_number = 25519


def digest(body):
    return hashlib.sha256(body).hexdigest()


def parsa(row):
    return row.split(",")
