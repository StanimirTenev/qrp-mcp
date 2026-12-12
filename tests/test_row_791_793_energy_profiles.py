"""Rows 791, 792 and 793 (12.12.2026), from the scan of ten public energy repositories with
0.57.0 (kritichna-infrastruktura/razuznavane-energetika/proba/skan): `evidence.protocols` held TLS
versions only; DLMS security suites, OCPP security profiles, ISO 15118, IEEE 2030.5, Modbus/TCP
Security and IEC 62351 were not named; the IEC 61850 SCL files (45 in libiec61850) and the DNP3
device profile XML were `files_skipped_by_type`; Josev's `create_certs.sh` sets prime256v1 for
ISO 15118-20 under its own "TODO Check correct version for ISO 15118-20" and nothing said that
-20 fixes secp521r1 and Ed448. Each spelling below gave nothing on 0.57.0.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from qrp_mcp.scan import scan_directory


def _scan(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_directory(tmp_path)


def _profiles(result):
    return [(r["path"], r["line"], r["profile"]) for r in result["evidence"]["protocols"]
            if r.get("profile")]


# --- 791: DLMS/COSEM ------------------------------------------------------------------------

@pytest.mark.parametrize("name, text, line, suite", [
    ("ciphering.c", '#include "dlms.h"\nvoid f(gxCiphering* t) {\n    t->suite = DLMS_SECURITY_SUITE_V1;\n}\n', 3, 1),
    ("enums.h", "/* DLMS */\ntypedef enum {\n    DLMS_SECURITY_SUITE_V2 = 2\n} DLMS_SECURITY_SUITE;\n", 3, 2),
    ("GXCiphering.py", "from gurux_dlms.enums import SecuritySuite\nself.securitySuite = SecuritySuite.SUITE_0\n", 2, 0),
    ("Settings.cs", "using Gurux.DLMS;\nclient.Ciphering.SecuritySuite = SecuritySuite.Suite1;\n", 2, 1),
], ids=lambda v: str(v)[:16])
def test_row_791_dlms_suite_is_a_profile(tmp_path, name, text, line, suite):
    result = _scan(tmp_path, {name: text})
    rows = [r for r in result["evidence"]["protocols"] if r.get("protocol") == "dlms"]
    assert [(r["line"], r["security_suite"]) for r in rows] == [(line, suite)]
    assert rows[0]["profile_algorithms"] and "enums.h" in rows[0]["profile_source"]


def test_row_791_dlms_suite_1_gives_ecdsa_and_ecdh_p256(tmp_path):
    result = _scan(tmp_path, {"c.c": '#include "dlms.h"\nt->suite = DLMS_SECURITY_SUITE_V1;\n'})
    rows = {(f["algorithm"], f.get("curve")) for f in result["evidence"]["source_code"]}
    assert {("ECDSA", "P-256"), ("ECDH", "P-256")} <= rows


def test_row_791_dlms_suite_0_is_symmetric_only(tmp_path):
    result = _scan(tmp_path, {"c.c": '#include "dlms.h"\nt->suite = DLMS_SECURITY_SUITE_V0;\n'})
    assert not [f for f in result["evidence"]["source_code"] if f["line"] == 2]


def test_row_791_dlms_comparison_is_a_reference(tmp_path):
    result = _scan(tmp_path, {"c.c": '#include "dlms.h"\nsize = suite == DLMS_SECURITY_SUITE_V2 ? 32 : 16;\n'})
    row = next(r for r in result["evidence"]["protocols"] if r.get("protocol") == "dlms")
    assert row["profile_basis"] == "reference"


def test_row_791_suite_word_outside_dlms_is_nothing(tmp_path):
    assert _profiles(_scan(tmp_path, {"a.py": "x = SecuritySuite.SUITE_1\n"})) == []


# --- 791: OCPP ------------------------------------------------------------------------------

@pytest.mark.parametrize("name, text, value", [
    ("ocpp/config.json", '{\n  "Security": {\n    "SecurityProfile": 1\n  }\n}\n', 1),
    ("ocpp/config-tls.json", '{\n  "Security": {\n    "SecurityProfile": 2\n  }\n}\n', 2),
    ("charge_point.cpp", "// OCPP 2.0.1\nprofile.securityProfile = 3;\n", 3),
    ("cp.py", "# ocpp\nsecurity_profile = 0\n", 0),
], ids=lambda v: str(v)[:16])
def test_row_791_ocpp_profile_is_a_profile(tmp_path, name, text, value):
    result = _scan(tmp_path, {name: text})
    rows = [r for r in result["evidence"]["protocols"] if r.get("protocol") == "ocpp"]
    assert [r["security_profile"] for r in rows] == [value]
    assert bool(rows[0].get("tls_not_established")) is (value < 2)


@pytest.mark.parametrize("text", [
    "// ocpp\nif (cfg.securityProfile == 1) {}\n",
    "// ocpp\nif (cfg.securityProfile != 2) {}\n",
    "// ocpp\nif (cfg.securityProfile >= 2) {}\n",
])
def test_row_791_ocpp_comparison_is_no_profile(tmp_path, text):
    assert _profiles(_scan(tmp_path, {"c.cpp": text})) == []


def test_row_791_security_profile_outside_ocpp_is_nothing(tmp_path):
    assert _profiles(_scan(tmp_path, {"k8s.yaml": "securityProfile: 1\n"})) == []


def test_row_791_ocpp_profile_in_tests_is_test_code(tmp_path):
    result = _scan(tmp_path, {"tests/ocpp/test_cfg.cpp": "options.security_profile = 1;\n"})
    row = next(r for r in result["evidence"]["protocols"] if r.get("protocol") == "ocpp")
    assert row["in_test_code"] is True


# --- 791: ISO 15118, IEEE 2030.5, Modbus Security, IEC 62351-3 -------------------------------

@pytest.mark.parametrize("name, text, profile", [
    ("enums.py", 'ISO_V2_13 = "urn:iso:15118:2:2013:MsgDef"\n', "ISO 15118-2"),
    ("protocol.hpp", 'constexpr auto DC = "urn:iso:std:iso:15118:-20:DC";\n', "ISO 15118-20"),
    ("sep.c", '#define NS "urn:ieee:std:2030.5:ns"\nconst char *ns = NS;\n', "IEEE 2030.5"),
    ("server.go", "var roleOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 50316, 802, 1}\n", "Modbus/TCP Security"),
    ("roles.py", 'MODBUS_ROLE = "1.3.6.1.4.1.50316.802.1"\n', "Modbus/TCP Security"),
    ("server.c", "iedServer = IedServer_createWithTlsSupport(&model, tlsConfig);\n", "IEC 62351-3"),
    ("client.c", "con = CS104_Connection_createSecure(host, port, tlsConfig);\n", "IEC 62351-3"),
], ids=lambda v: str(v)[:16])
def test_row_791_protocol_profile_is_named(tmp_path, name, text, profile):
    assert profile in {p for _, _, p in _profiles(_scan(tmp_path, {name: text}))}


def test_row_791_a_paid_profile_says_its_algorithms_are_not_stated(tmp_path):
    result = _scan(tmp_path, {"s.c": "s = IedServer_createWithTlsSupport(&m, cfg);\n"})
    row = next(r for r in result["evidence"]["protocols"] if r.get("profile") == "IEC 62351-3")
    assert row["profile_algorithms"] is None and "not stated in a public source" in row["description"]


def test_row_791_iso15118_20_fixes_p521_and_ed448(tmp_path):
    result = _scan(tmp_path, {"p.py": 'X = "urn:iso:std:iso:15118:-20:CommonMessages"\n'})
    row = next(r for r in result["evidence"]["protocols"] if r.get("protocol") == "iso15118")
    assert "Ed448" in row["profile_algorithms"] and "CharIN" in row["profile_source"]


def test_row_791_profiles_are_other_in_the_cbom(tmp_path):
    (tmp_path / "ocpp").mkdir()
    (tmp_path / "ocpp" / "config.json").write_text('{"SecurityProfile": 1}\n')
    (tmp_path / "dlms.c").write_text('/* dlms */\nt->suite = DLMS_SECURITY_SUITE_V2;\n')
    out = tmp_path.parent / (tmp_path.name + "-cbom.json")
    subprocess.run([sys.executable, "-c", "import sys; from qrp_mcp.server import main; "
                    "sys.argv[0] = 'qrp-mcp'; sys.exit(main())", "cbom", str(tmp_path),
                    "--out", str(out)], check=True, capture_output=True)
    by_name = {c["name"]: c for c in json.loads(out.read_text())["components"]}
    for name in ("OCPP security profile 1", "DLMS/COSEM security suite 2"):
        props = by_name[name]["cryptoProperties"]["protocolProperties"]
        assert props["type"] == "other"
        assert any(p["name"].endswith(":profile") for p in by_name[name]["properties"])


# --- 792: SCL and the DNP3 device profile --------------------------------------------------

_SCL = """<?xml version="1.0" encoding="UTF-8"?>
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4">
  <IED name="IED1">
    <AccessPoint name="AP1">
      <Server>
        <LDevice inst="LD0">
          <LN0 lnClass="LLN0" inst="" lnType="LLN0">
            <GSEControl name="gcbPlain" datSet="ds" appID="a1"/>
            <GSEControl name="gcbSigned" datSet="ds" appID="a2"
                        securityEnable="Signature"/>
            <SampledValueControl name="sv1" smvID="s" smpRate="80" nofASDU="1" securityEnable="None">
              <SmvOpts/>
            </SampledValueControl>
          </LN0>
        </LDevice>
      </Server>
      <GOOSESecurity name="gs1"><Subject commonName="x" idHierarchy="y"/></GOOSESecurity>
    </AccessPoint>
  </IED>
</SCL>
"""


@pytest.mark.parametrize("ext", [".icd", ".cid", ".scd", ".iid", ".ssd", ".sed"])
def test_row_792_scl_is_read(tmp_path, ext):
    result = _scan(tmp_path, {"model" + ext: _SCL})
    assert ("model" + ext) in result["files_read"]
    assert not (result["files_skipped_by_type"] or {}).get(ext)


def test_row_792_scl_security_settings(tmp_path):
    result = _scan(tmp_path, {"m.cid": _SCL})
    rows = [r for r in result["evidence"]["protocols"] if r.get("protocol") == "iec61850"]
    enable = [(r["line"], r["security_enable"], bool(r.get("protection_off")), bool(r.get("default_applied")))
              for r in rows if "security_enable" in r]
    assert enable == [(8, "None", True, True), (9, "Signature", False, False), (11, "None", True, False)]
    assert any("GOOSESecurity" in r["description"] for r in rows)


def test_row_792_a_file_of_an_scl_extension_that_is_not_scl_is_skipped(tmp_path):
    result = _scan(tmp_path, {"icon.ico": "x", "notes.cid": "not an SCL file\n"})
    assert "notes.cid" not in result["files_read"]


def test_row_792_dnp3_device_profile_xml_is_read(tmp_path):
    xml = ('<?xml version="1.0" encoding="utf-8"?>\n<DNP3DeviceProfileDocument schemaVersion="2.10.00" '
           'xmlns="http://www.dnp3.org/DNP3/DeviceProfile/November2014">\n</DNP3DeviceProfileDocument>\n')
    result = _scan(tmp_path, {"profile/opendnp3_profile.xml": xml})
    assert "profile/opendnp3_profile.xml" in result["files_read"]


def test_row_792_binary_dnp_frames_stay_unread(tmp_path):
    (tmp_path / "frame.dnp").write_bytes(bytes.fromhex("05641d4403000400830" "8e9c38100"))
    result = scan_directory(tmp_path)
    assert (result["files_skipped_by_type"] or {}).get(".dnp") == 1


# --- 793: profile against algorithm --------------------------------------------------------

_CERTS = """if [ $version == $ISO_2 ];
then
    ISO_FOLDER=iso15118_2
    EC_CURVE=prime256v1
else
    ISO_FOLDER=iso15118_20
    SHA=-sha256  # TODO Check correct version for ISO 15118-20
    EC_CURVE=prime256v1  # TODO Check correct version for ISO 15118-20
fi
"""


def test_row_793_p256_for_iso15118_20_is_a_mismatch(tmp_path):
    result = _scan(tmp_path, {"create_certs.sh": _CERTS})
    rows = [r for r in result["evidence"]["protocols"] if r.get("profile_mismatch")]
    assert [(r["line"], r["profile_named_at"]) for r in rows] == [(8, 6)]


def test_row_793_p256_for_iso15118_2_is_not(tmp_path):
    result = _scan(tmp_path, {"c.sh": "ISO_FOLDER=iso15118_2\nEC_CURVE=prime256v1\n"})
    assert not [r for r in result["evidence"]["protocols"] if r.get("profile_mismatch")]


def test_row_793_a_line_naming_both_parts_anchors_nothing(tmp_path):
    text = ("# a prime256v1 (ISO 15118-2) and a secp521r1 (ISO 15118-20) leaf share one root\n"
            "EC_CURVE=prime256v1\n")
    result = _scan(tmp_path, {"c.sh": text})
    assert not [r for r in result["evidence"]["protocols"] if r.get("profile_mismatch")]


def test_row_793_secp521r1_for_iso15118_20_is_not(tmp_path):
    result = _scan(tmp_path, {"c.sh": "ISO_FOLDER=iso15118_20\nEC_CURVE=secp521r1\n"})
    assert not [r for r in result["evidence"]["protocols"] if r.get("profile_mismatch")]


def test_row_793_a_comment_naming_both_curves_is_not(tmp_path):
    # EVerest Evse15118D20 ISO15118_chargerImpl.cpp: a comment under a line naming -20.
    text = ("    // because ISO 15118-20 depends on it.\n"
            "    // (ISO 15118-2 secp256r1 -> TLS 1.2, ISO 15118-20 secp521r1 / Ed448 -> TLS 1.3).\n"
            "    auto ssl = build_current_ssl_config();\n")
    result = _scan(tmp_path, {"charger.cpp": text})
    assert not [r for r in result["evidence"]["protocols"] if r.get("profile_mismatch")]
