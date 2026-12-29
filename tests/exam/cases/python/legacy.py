import hashlib


def tag(body):
    return hashlib.md5(body).hexdigest()


def tag_old(body):
    return hashlib.sha1(body).hexdigest()
