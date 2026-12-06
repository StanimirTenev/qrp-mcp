"""Row 677 (and the gpg part of 675): a gpg key generated for encryption had no role, and a
gpg step was not joined to the key generated for the same user id.

`gpg --quick-generate-key archive@acme.example rsa4096 encr 5y` came out RSA 4096 `role:
undetermined` (with `sign` the role was signature); `gpg --encrypt --recipient
archive@acme.example` and `gpg --detach-sign -u release@acme.example` said "key not in the
files read" although `--quick-generate-key` for the same user id is in the tree (0.55.0,
archive and release-signing probes).

GnuPG manual, OpenPGP Key Management (saved under izvori/677-gpg): `--quick-generate-key
user-id [algo [usage [expire]]]`; usage is "a comma delimited list (or space delimited
list) of keywords: "sign" ..., "auth" ..., and "encr" for an encryption subkey ("encrypt"
can be used as alias for "encr")". A step joins a generated key only by the user id it
names (`-u`/`--local-user`, `-r`/`--recipient`); a step that names none uses the keyring's
default key and is not joined (the caution of row 660).
"""
import pytest

from qrp_mcp.scan import scan_directory


def _scan(tmp_path, lines):
    t = tmp_path / "repo"
    t.mkdir()
    (t / "keys.sh").write_text("#!/bin/sh\n" + "\n".join(lines) + "\n")
    return scan_directory(t)


@pytest.mark.parametrize("usage, role", [("encr", "key_establishment"),
                                         ("encrypt", "key_establishment"),
                                         ("sign", "signature")])
def test_the_usage_of_a_gpg_key_is_its_role(tmp_path, usage, role):
    r = _scan(tmp_path, [f"gpg --batch --quick-generate-key archive@acme.example rsa4096 {usage} 5y"])
    rows = [e for e in r["evidence"]["source_code"] if e["line"] == 2 and e["algorithm"] == "RSA"]
    assert rows and all(e["role"] == role for e in rows), rows


@pytest.mark.parametrize("step", ["gpg --batch --detach-sign --armor -u release@acme.example app.tgz",
                                  "gpg --local-user release@acme.example --sign app.tgz",
                                  "gpg --detach-sign --local-user=release@acme.example app.tgz"])
def test_a_signing_step_names_the_key_generated_for_its_user_id(tmp_path, step):
    r = _scan(tmp_path, ["gpg --batch --quick-generate-key release@acme.example rsa3072 sign 1y", step])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "gpg_sign"]
    assert s["key_algorithm"].startswith("RSA-3072, generated at keys.sh:2 by `gpg --quick-generate-key`")
    assert s["key_algorithm_basis"] == "generated_in"


def test_a_signing_step_without_a_user_id_is_not_joined(tmp_path):
    r = _scan(tmp_path, ["gpg --batch --quick-generate-key release@acme.example rsa3072 sign 1y",
                         "gpg --detach-sign app.tgz"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "gpg_sign"]
    assert s.get("key_algorithm_basis") != "generated_in"


@pytest.mark.parametrize("step", ["gpg --encrypt --recipient archive@acme.example backup.tar",
                                  "gpg -e -r archive@acme.example backup.tar"])
def test_an_encryption_step_names_the_key_generated_for_its_recipient(tmp_path, step):
    r = _scan(tmp_path, [step, "gpg --batch --quick-generate-key archive@acme.example rsa4096 encr 5y"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "gpg_encrypt"]
    assert "RSA-4096, generated at keys.sh:3 by `gpg --quick-generate-key`" in s["description"]
    assert "archive@acme.example" in s["description"]


def test_an_encryption_step_to_another_user_id_is_not_joined(tmp_path):
    r = _scan(tmp_path, ["gpg -e -r other@acme.example backup.tar",
                         "gpg --batch --quick-generate-key archive@acme.example rsa4096 encr 5y"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "gpg_encrypt"]
    assert "generated at" not in s["description"]


def test_a_sign_and_encrypt_step_signs_with_its_local_user(tmp_path):
    r = _scan(tmp_path, ["gpg --batch --quick-generate-key a@x rsa4096 encr 5y",
                         "gpg --batch --quick-generate-key b@x ed25519 sign 1y",
                         "gpg -se -r a@x -u b@x backup.tar"])
    (s,) = [s for s in r["evidence"]["ci_pipeline"] if s["command_type"] == "gpg_sign"]
    assert s["key_algorithm"].startswith("Ed25519, generated at keys.sh:3"), s["key_algorithm"]
