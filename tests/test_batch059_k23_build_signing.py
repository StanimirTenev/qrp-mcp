"""Batch 0.59.0, class K23 (rows 912, 737): signing and key generation on the command line or in a
build give no row.

912: OpenWrt signs every package and image with usign (Ed25519) and the apk v3 index with an EC
P-256 key from `openssl ecparam`; on 0.58.0 the whole tree has no Ed25519 row. The fixture is
`razuznavane-iot-2/proba/fixture/dvojnici/src/r12/mk/` (image-commands.mk:2, Makefile:4, sign.sh:2,
:4); `usign -G/-V` and `ucert -A` are the other spellings PARTIDA §4 names.

Not here, on purpose: RouterOS `/certificate add` without `key-size` (=> RSA-2048) is И until the
MikroTik manual is read (PARTIDA §8 item 8; on 18.12 help.mikrotik.com only redirected to a
script-only page), and `fwtool -S` names no algorithm. `signify`/`minisign` are И too.

737: the signing in `regress/unittests/` is a test script, not `repo_ci_pipeline`.
"""

from __future__ import annotations

import pytest

from _batch059 import at, fails_until, must_not_flip, scan, show

pytestmark = pytest.mark.batch059

MK = "r12/mk/"
FILES = {
    MK + "image-commands.mk": "define Build/sign\n\tusign -S -m $@ -s $(BUILD_KEY) -x $@.sig\n"
                              "\tfwtool -S $@.sig $@\nendef\n",
    MK + "Makefile": "$(BUILD_KEY_APK_SEC):\n\topenssl ecparam -name prime256v1 -genkey -noout -out "
                     "$(BUILD_KEY_APK_SEC)\nindex:\n\t$(STAGING_DIR_HOST)/bin/apk mkndx --allow-untrusted "
                     "--sign $(BUILD_KEY_APK_SEC) --output packages.adb *.apk\n",
    MK + "sign.sh": "#!/bin/sh\nusign -S -m Packages -s key-build -x Packages.sig\n"
                    "openssl ecparam -name prime256v1 -genkey -noout -out private-key.pem\n"
                    "apk mkndx --sign private-key.pem --output packages.adb *.apk\n",
    MK + "keys.sh": "#!/bin/sh\nusign -G -s key-build -p key-build.pub\n"
                    "usign -V -m Packages -p key-build.pub -x Packages.sig\n"
                    "ucert -A -c image.ucert -x image.sig\n",
}


def _names(items):
    return " ".join(f"{e.get('algorithm')} {e.get('key_algorithm')} {e.get('curve')}" for e in items)


@fails_until("912")
@pytest.mark.parametrize("path, line, family", [
    ("image-commands.mk", 2, "Ed25519"),
    ("sign.sh", 2, "Ed25519"),
    ("keys.sh", 2, "Ed25519"),
    ("keys.sh", 3, "Ed25519"),
    ("keys.sh", 4, "Ed25519"),
    ("Makefile", 4, "P-256"),
    ("sign.sh", 4, "P-256"),
], ids=lambda v: str(v))
def test_912_build_signing_names_its_algorithm(tmp_path, path, line, family):
    result = scan(tmp_path, FILES)
    found = at(result, MK + path, line)
    assert family in _names(found), f"912: {path}:{line} gives no {family} row: {show(found)}"


@must_not_flip
def test_912_openssl_ecparam_stays_ec_p256(tmp_path):
    result = scan(tmp_path, FILES)
    for path, line in (("Makefile", 2), ("sign.sh", 3)):
        found = at(result, MK + path, line)
        assert any(e.get("algorithm") == "EC" for e in found), show(found)


@fails_until("737")
def test_737_signing_in_regress_unittests_is_not_a_ci_pipeline(tmp_path):
    path = "regress/unittests/sshsig/mktestdata.sh"
    result = scan(tmp_path, {path: "#!/bin/sh\nssh-keygen -t rsa -C \"RSA test\" -N \"\" -f rsa -m PEM\n"
                                   "ssh-keygen -Y sign -f rsa -n unittest@opensshd.org - < signed-data > rsa.sig\n"})
    sources = {f["source"] for f in result["findings"] if f["algorithm_family"] == "signing_command"}
    assert sources and "repo_ci_pipeline" not in sources, f"737: test-script signing has source {sources}"
