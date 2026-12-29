"""B1 S6: a cipher list of a thousand names took 10 s, each name searching the whole line again for
the names of owners, and 8,000 hash calls asked each other which one holds which.

The work is counted, not timed, and the answers are those of the old questions, asked one by one.
"""

from __future__ import annotations

import random

from qrp_mcp import detectors, symuse
from qrp_mcp.scan import scan_directory


class _Counting:
    def __init__(self, pattern):
        self.pattern, self.asked = pattern, 0

    def finditer(self, text):
        self.asked += 1
        return self.pattern.finditer(text)


def test_a_cipher_list_is_searched_once_for_owners(tmp_path, monkeypatch):
    (tmp_path / "nginx.conf").write_text("server {\n ssl_ciphers " + "RC4-SHA:" * 200 + ";\n}\n")
    patterns = [_Counting(p) for p in detectors._OWNER_NAMES]
    monkeypatch.setattr(detectors, "_OWNER_NAMES", tuple(patterns))
    scan_directory(tmp_path, settings=None)
    # A few passes ask, each once a line; 200 names used to ask 200 times.
    assert max(p.asked for p in patterns) < 20


def test_the_owner_of_a_name_is_the_same_as_when_every_match_is_asked():
    words = ["github.com/", "RSA", "rsa", "-labs/", "org.", "com.", "DES", "@", "https://", ".io/",
             "/", ".", " ", "'", "ed25519", "digest", "=", ":", "vendor", "-"]
    rng = random.Random(6)
    held = 0
    for _ in range(1500):
        line = "".join(rng.choice(words) for _ in range(rng.randrange(1, 25)))
        for _ in range(6):
            start = rng.randrange(len(line))
            end = min(len(line), start + rng.randrange(1, 9))
            old = any(m.start(1) <= start and end <= m.end(1)
                      for p in detectors._OWNER_NAMES for m in p.finditer(line))
            assert detectors._names_an_owner(line, start, end) is old, (line, start, end)
            held += old
    assert held > 20


def _old_holder(hits, h):
    inside = [p for p in hits if p["at"] < h["at"] < p["stop"]
              and symuse.kind(p["algorithm"]) in ("mac", "kdf")]
    return inside[-1] if inside else None


def test_the_call_that_holds_a_digest_is_the_same_as_when_every_pair_is_asked():
    rng = random.Random(7)
    names = ["HMAC", "PBKDF2", "MD5", "SHA-256", "AES"]
    assert {symuse.kind(n) for n in names} >= {"mac", "kdf", "hash"}
    held = 0
    for _ in range(600):
        hits = []
        for _ in range(rng.randrange(0, 14)):
            at = rng.randrange(40)
            hits.append({"at": at, "stop": at + rng.randrange(0, 25), "algorithm": rng.choice(names)})
        new = symuse._holders(hits)
        for n, h in enumerate(hits):
            assert new.get(n) is _old_holder(hits, h)
            held += n in new
    assert held > 100


def test_many_hash_calls_do_not_ask_each_other(monkeypatch):
    asked = 0

    class Hit(dict):
        def __getitem__(self, key):
            nonlocal asked
            asked += key in ("at", "stop")
            return dict.__getitem__(self, key)

    hits = [Hit(at=n * 10, stop=n * 10 + 5, algorithm="MD5", how="call", symbol="hashlib.md5")
            for n in range(1000)]
    assert len(symuse._absorb(hits)) == 1000
    assert asked < 10_000
