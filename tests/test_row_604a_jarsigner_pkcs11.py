"""Row 604 (a) (Louisa Lloyd room, 25.11.2026; probe linkedin-postove/2026-11-25/stai-2/proba/louisa,
0.54.0): `jarsigner -keystore NONE -storetype PKCS11 -providerClass sun.security.pkcs11.SunPKCS11 ...`
gave `key_location: "not determined from the line"`, while `cosign --key "pkcs11:..."` and
`openssl dgst -sign "pkcs11:..." -engine pkcs11` gave `pkcs11_token`.

jarsigner(1) (JDK 21, docs.oracle.com, saved 30.11.2026): "the keytool and jarsigner tools can operate
on the PKCS #11 token by specifying these options: -keystore NONE -storetype PKCS11"; "For the
Oracle PKCS #11 provider, providerName is of the form SunPKCS11-TokenName"; "-addprovider name
[-providerArg arg] Adds a security provider by name (such as SunPKCS11)"; `-providerClass` names
its class (sun.security.pkcs11.SunPKCS11). Each of these on a signing step now gives
`key_location: pkcs11_token`. Part (b), who triggers the signature (`triggered_by`), waits on a
decision and is not done.
"""

from __future__ import annotations

import pytest

from qrp_mcp.scan import scan_directory


@pytest.mark.parametrize("command", [
    "jarsigner -keystore NONE -storetype PKCS11 -providerClass sun.security.pkcs11.SunPKCS11 "
    "-providerArg /etc/pkcs11.cfg app.jar signer",
    "jarsigner -keystore NONE -storetype PKCS11 app.jar signer",
    "jarsigner -storetype pkcs11 -keystore NONE app.jar signer",
    "jarsigner -keystore NONE -storetype PKCS11 -providerName SunPKCS11-SmartCard app.jar signer",
    "jarsigner -keystore NONE -storetype PKCS11 -addprovider SunPKCS11 -providerArg token.cfg app.jar signer",
], ids=["providerClass", "storetype", "lowercase", "providerName", "addprovider"])
def test_a_pkcs11_keystore_is_a_token(tmp_path, command):
    (tmp_path / "sign.sh").write_text(command + "\n")
    steps = [s for s in scan_directory(tmp_path)["evidence"]["ci_pipeline"]
             if s.get("command_type") == "jarsigner"]
    assert steps and steps[0]["key_location"] == "pkcs11_token", steps


def test_a_file_keystore_is_not(tmp_path):
    (tmp_path / "sign.sh").write_text("jarsigner -keystore release.jks app.jar signer\n")
    steps = [s for s in scan_directory(tmp_path)["evidence"]["ci_pipeline"]
             if s.get("command_type") == "jarsigner"]
    assert steps and steps[0]["key_location"] != "pkcs11_token", steps
