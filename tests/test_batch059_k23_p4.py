"""Batch 0.59.0 P4, class K23 (rows 912, 737): the spellings beyond P1's fixture.

Sources (P4.md): usign c4c72b1 main.c usage and edsign (Ed25519 only); ucert.c signs and verifies
through usign_s/usign_v, `-A: append signature`, `-I: issue cert and revoker`; fwtool.c
`-S <file>: Append signature file to firmware image`. minisign is left without a family: its
page says `-S` signs with SLH-DSA by default and Ed25519 with `-E`.
"""

from __future__ import annotations

import pytest

from _batch059 import scan

pytestmark = pytest.mark.batch059


def _steps(tmp_path, files):
    return {(e["path"], e["line"]): e for e in scan(tmp_path, files)["evidence"]["ci_pipeline"]}


def test_912_ucert_issue_and_append_are_ed25519_steps(tmp_path):
    steps = _steps(tmp_path, {"k.sh": "#!/bin/sh\nucert -I -c a.ucert -p k.pub -s k.key\n"
                                      "ucert -A -c a.ucert -x a.sig\n"})
    for line in (2, 3):
        assert steps[("k.sh", line)]["command_type"] == "ucert_sign"
        assert steps[("k.sh", line)]["key_algorithm"].startswith("Ed25519")


def test_912_fwtool_takes_the_signature_a_step_of_the_file_wrote(tmp_path):
    steps = _steps(tmp_path, {"img.mk": 'define Build/sign\n\tusign -S -m "$@" -s "$(BUILD_KEY)" -x "$@.sig"\n'
                                        '\tucert -A -c "$@.ucert" -x "$@.sig"\n\tfwtool -S "$@.ucert" "$@"\nendef\n'})
    step = steps[("img.mk", 4)]
    assert step["command_type"] == "fwtool_sign"
    assert step["key_algorithm"] == "Ed25519, the ucert signature written at img.mk:3"


def test_912_fwtool_with_a_signature_from_elsewhere_is_not_determined(tmp_path):
    step = _steps(tmp_path, {"img.sh": "#!/bin/sh\nfwtool -S given.sig image.bin\n"})[("img.sh", 2)]
    assert step["key_algorithm"].startswith("not determined")


def test_912_fwtool_extract_is_not_a_signing_step(tmp_path):
    assert not _steps(tmp_path, {"img.sh": "#!/bin/sh\nfwtool -s /dev/null -t image.bin\n"})


def test_912_apk_sign_key_spelling(tmp_path):
    steps = _steps(tmp_path, {"idx.sh": "#!/bin/sh\nopenssl ecparam -name secp384r1 -genkey -noout -out k.pem\n"
                                        "apk mkndx --sign-key=k.pem --output p.adb *.apk\n"})
    assert steps[("idx.sh", 3)]["key_algorithm"].startswith("EC secp384r1 (P-384), generated at idx.sh:2")


def test_912_a_variable_is_another_files_key_only_in_its_own_file(tmp_path):
    steps = _steps(tmp_path, {"a/Makefile": "k:\n\topenssl ecparam -name prime256v1 -genkey -out $(KEY)\n",
                              "b/Makefile": "i:\n\tapk mkndx --sign $(KEY) --output p.adb *.apk\n"})
    assert steps[("b/Makefile", 2)]["key_algorithm"].startswith("not determined")


@pytest.mark.parametrize("line", ["usign -F -p key.pub", "usign -h", "echo usign"])
def test_912_other_usign_options_name_no_algorithm(tmp_path, line):
    result = scan(tmp_path, {"u.sh": f"#!/bin/sh\n{line}\n"})
    assert not [e for e in result["evidence"]["source_code"] if e["path"] == "u.sh"]


def test_912_minisign_keeps_no_family(tmp_path):
    step = _steps(tmp_path, {"m.sh": "#!/bin/sh\nminisign -S -s my.key -m file\n"})[("m.sh", 2)]
    assert step["key_algorithm"].startswith("not determined")


def test_737_signing_outside_test_code_stays_a_pipeline_source(tmp_path):
    result = scan(tmp_path, {"release/sign.sh": "#!/bin/sh\nssh-keygen -Y sign -f k -n file a.tar\n"})
    sources = {f["source"] for f in result["findings"] if f["algorithm_family"] == "signing_command"}
    assert sources == {"repo_ci_pipeline"}


def test_737_test_script_source(tmp_path):
    result = scan(tmp_path, {"regress/unittests/sshsig/mktestdata.sh":
                             "#!/bin/sh\nssh-keygen -Y sign -f rsa -n x - < d > rsa.sig\n"})
    sources = {f["source"] for f in result["findings"] if f["algorithm_family"] == "signing_command"}
    assert sources == {"repo_test_script"}


def test_912_openwrts_continued_block_each_fwtool_takes_its_own_ucert(tmp_path):
    block = ('\t$(if $(CONFIG_SIGN_FIRMWARE),[ ! -s "$(BUILD_KEY)" ] || { \\\n'
             '\t\tcp "$(BUILD_KEY).ucert" "$@.ucert" ;\\\n'
             '\t\tusign -S -m "$@" -s "$(BUILD_KEY)" -x "$@.sig" ;\\\n'
             '\t\tucert -A -c "$@.ucert" -x "$@.sig" ;\\\n'
             '\t\tfwtool -S "$@.ucert" "$@" ;\\\n\t})\n')
    steps = _steps(tmp_path, {"image-commands.mk": f"define Build/a\n{block}endef\n\ndefine Build/b\n{block}endef\n"})
    fw = sorted((line, s["key_algorithm"]) for (p, line), s in steps.items() if s["command_type"] == "fwtool_sign")
    assert fw == [(2, "Ed25519, the ucert signature written at image-commands.mk:2"),
                  (11, "Ed25519, the ucert signature written at image-commands.mk:11")]
    assert not any(k.startswith("_") for s in steps.values() for k in s)


def test_912_openwrts_conditional_apk_sign_past_the_excerpt(tmp_path):
    mk = ("$(BUILD_KEY_APK_SEC):\n"
          "\t$(STAGING_DIR_HOST)/bin/openssl ecparam -name prime256v1 -genkey -noout -out $(BUILD_KEY_APK_SEC)\n\n"
          "idx:\n\t[ -f $(PACKAGE_INDEX_FILE) ] || \\\n"
          "\t(cd $(PACKAGE_DIR_ALL) && $(STAGING_DIR_HOST)/bin/apk mkndx \\\n"
          "\t\t\t--root $(TOPDIR) \\\n\t\t\t--keys-dir $(TOPDIR) \\\n\t\t\t--allow-untrusted \\\n"
          "\t\t\t$(if $(CONFIG_SIGNED_PACKAGES),--sign $(BUILD_KEY_APK_SEC),) \\\n"
          "\t\t\t--output $(PACKAGE_INDEX_FILE) *.apk)\n")
    steps = _steps(tmp_path, {"package/Makefile": mk})
    (step,) = [s for s in steps.values() if s["command_type"] == "apk_sign"]
    assert step["key_algorithm"].startswith("EC prime256v1 (P-256), generated at package/Makefile:2")


@pytest.mark.parametrize("line, step", [
    ("signify -S -s key.sec -m SHA256", True), ("signify -Sz -s k.sec -m f.tgz -x f.tgz.sig", True),
    ("signify -G -n -p k.pub -s k.sec", False), ("signify -V -p k.pub -m SHA256", False)])
def test_912_signify_is_ed25519(tmp_path, line, step):
    result = scan(tmp_path, {"s.sh": f"#!/bin/sh\n{line}\n"})
    assert [e["algorithm"] for e in result["evidence"]["source_code"] if e["path"] == "s.sh"] == ["Ed25519"]
    steps = [e for e in result["evidence"]["ci_pipeline"] if e["path"] == "s.sh"]
    assert bool(steps) == step
    if step:
        assert steps[0]["key_algorithm"].startswith("Ed25519")


def test_912_signify_check_names_no_algorithm(tmp_path):
    result = scan(tmp_path, {"s.sh": "#!/bin/sh\nsignify -C -p k.pub -x SHA256.sig\n"})
    assert not [e for e in result["evidence"]["source_code"] if e["path"] == "s.sh"]
