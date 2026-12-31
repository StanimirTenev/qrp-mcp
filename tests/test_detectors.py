import os

import pytest
from pathlib import Path

from qrp_mcp.detectors import is_ci_config_file, is_iac_file, scan_iac_file, scan_repo, scan_source_file


def test_scan_repo_detects_source_algorithms_and_signing_commands(tmp_path: Path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "crypto.py").write_text(
        "from Crypto.PublicKey import RSA\n"
        "import hashlib\n"
        "digest = hashlib.md5(b'x').hexdigest()\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "hash.go").write_text(
        'import "crypto/sha1"\n',
        encoding="utf-8",
    )

    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "release.yml").write_text(
        "steps:\n"
        "  - run: gpg --detach-sign artifact.tar.gz\n"
        "  - run: cosign sign my-image:latest\n",
        encoding="utf-8",
    )

    result = scan_repo(tmp_path)

    assert result["files_scanned"] == {"source": 2, "ci_config": 1, "iac": 0, "config": 0, "certificate": 0}
    algorithms = {f["algorithm"] for f in result["source_code_findings"]}
    assert algorithms == {"RSA", "MD5", "SHA1"}

    command_types = {f["command_type"] for f in result["ci_pipeline_findings"]}
    assert command_types == {"gpg_sign", "cosign_sign"}


def test_scan_repo_excludes_vendor_and_git_dirs(tmp_path: Path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "lib.py").write_text("from Crypto.PublicKey import RSA\n", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config.py").write_text("hashlib.md5\n", encoding="utf-8")

    result = scan_repo(tmp_path)

    assert result["files_scanned"] == {"source": 0, "ci_config": 0, "iac": 0, "config": 0, "certificate": 0}
    assert result["source_code_findings"] == []


def test_scan_repo_no_findings_in_clean_repo(tmp_path: Path):
    (tmp_path / "main.py").write_text("print('hello world')\n", encoding="utf-8")

    result = scan_repo(tmp_path)

    assert result["files_scanned"] == {"source": 1, "ci_config": 0, "iac": 0, "config": 0, "certificate": 0}
    assert result["source_code_findings"] == []
    assert result["ci_pipeline_findings"] == []
    assert result["detected_algorithms"] == []


def test_is_iac_file_recognizes_terraform_and_kubernetes_manifests(tmp_path: Path):
    tf_file = tmp_path / "main.tf"
    tf_file.write_text('resource "tls_private_key" "example" {\n  algorithm = "RSA"\n}\n', encoding="utf-8")

    k8s_manifest = tmp_path / "secret.yaml"
    k8s_manifest.write_text("apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls-secret\n", encoding="utf-8")

    plain_yaml = tmp_path / "config.yaml"
    plain_yaml.write_text("some_key: some_value\nother_key: other_value\n", encoding="utf-8")

    assert is_iac_file(tf_file, tmp_path) is True
    assert is_iac_file(k8s_manifest, tmp_path) is True
    assert is_iac_file(plain_yaml, tmp_path) is False


def test_scan_iac_file_detects_algorithm_and_embedded_key(tmp_path: Path):
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(
        'resource "tls_private_key" "example" {\n'
        '  algorithm = "RSA"\n'
        "}\n"
        'variable "fallback_key" {\n'
        '  default = "-----BEGIN RSA PRIVATE KEY-----\\nMIIB...\\n-----END RSA PRIVATE KEY-----"\n'
        "}\n",
        encoding="utf-8",
    )

    algorithm_findings, embedded_key_findings = scan_iac_file(tf_file, "main.tf")

    assert [f["algorithm"] for f in algorithm_findings] == ["RSA"]
    assert len(embedded_key_findings) == 1
    assert embedded_key_findings[0]["path"] == "main.tf"


def test_scan_repo_detects_iac_findings_end_to_end(tmp_path: Path):
    (tmp_path / "main.tf").write_text(
        'resource "tls_private_key" "example" {\n  algorithm = "ECDSA"\n}\n', encoding="utf-8"
    )
    k8s_dir = tmp_path / "k8s"
    k8s_dir.mkdir()
    (k8s_dir / "tls-secret.yaml").write_text(
        "apiVersion: v1\n"
        "kind: Secret\n"
        "type: kubernetes.io/tls\n"
        "data:\n"
        "  tls.key: |\n"
        "    -----BEGIN PRIVATE KEY-----\n"
        "    MIIEvQ...\n"
        "    -----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    result = scan_repo(tmp_path)

    assert result["files_scanned"] == {"source": 0, "ci_config": 0, "iac": 2, "config": 0, "certificate": 0}
    assert {f["algorithm"] for f in result["iac_findings"]} == {"ECDSA"}
    assert len(result["embedded_key_findings"]) == 1
    assert result["detected_algorithms"] == ["ECDSA"]


def test_is_ci_config_file_recognizes_known_paths(tmp_path: Path):
    gh = tmp_path / ".github" / "workflows" / "ci.yml"
    gh.parent.mkdir(parents=True)
    gh.write_text("", encoding="utf-8")
    gitlab = tmp_path / ".gitlab-ci.yml"
    gitlab.write_text("", encoding="utf-8")
    regular = tmp_path / "main.py"
    regular.write_text("", encoding="utf-8")

    assert is_ci_config_file(gh, tmp_path) is True
    assert is_ci_config_file(gitlab, tmp_path) is True
    assert is_ci_config_file(regular, tmp_path) is False


# ZA-OPRAVYANE row 150: chmod 000 does not make a file unreadable on Windows, so the test
# cannot set up its case there; what it checks is not exercised, not passed.
@pytest.mark.skipif(os.name == "nt", reason="chmod cannot make a file unreadable on Windows")
def test_a_file_that_cannot_be_read_is_reported_not_counted_as_clean(tmp_path: Path):
    """A failed read must not look like a pass: it leaves the scanned count and shows up
    as unreadable, so "0 findings" can be checked against what was actually opened."""
    readable = tmp_path / "wallet.py"
    readable.write_text("from ecdsa import SECP256k1\n", encoding="utf-8")
    blocked = tmp_path / "secrets_helper.py"
    blocked.write_text("from ecdsa import SECP256k1\n", encoding="utf-8")

    before = scan_repo(tmp_path)
    assert before["files_scanned"]["source"] == 2
    assert before["unreadable_files"] == []

    blocked.chmod(0o000)
    try:
        after = scan_repo(tmp_path)
    finally:
        blocked.chmod(0o644)

    assert after["unreadable_files"] == ["secrets_helper.py"]
    assert after["files_scanned"]["source"] == 1, "an unopened file must not count as scanned"


def test_the_common_python_import_form_is_detected(tmp_path: Path):
    """`from ... asymmetric import rsa` is how Python actually writes it.

    The rules only reached the dotted `asymmetric.rsa`, so RSA, EC and DH were
    invisible in the library that is the most common way to use them: measured on
    certbot, five import lines and six calls, none of them reported. A rule that
    hides cryptography is the same defect as a rule that invents it.
    """
    source = tmp_path / "keys.py"
    source.write_text(
        "from cryptography.hazmat.primitives.asymmetric import dsa, rsa, ec, ed448\n"
        "from cryptography.hazmat.primitives.asymmetric import dh\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "curve = ec.generate_private_key(ec.SECP384R1())\n",
        encoding="utf-8",
    )
    found = set(scan_repo(tmp_path)["detected_algorithms"])
    assert {"RSA", "EC", "DH", "DSA", "Ed448"} <= found


def test_a_module_that_is_not_an_algorithm_is_not_reported(tmp_path: Path):
    """The import rule must not turn every name after `import` into a finding."""
    source = tmp_path / "typing_only.py"
    source.write_text(
        "from cryptography.hazmat.primitives.asymmetric import types\n",
        encoding="utf-8",
    )
    assert scan_repo(tmp_path)["detected_algorithms"] == []


def test_every_family_the_classifier_explains_has_a_rule_that_can_find_it():
    """The table and the rules must not disagree about what this tool covers.

    `list_algorithms` answering "yes, I know Ed448" while no rule could ever
    report it is a coverage claim the scan cannot honour -- the declared boundary
    and the real one have to be the same boundary.
    """
    from qrp_mcp.classifier import known_algorithms
    from qrp_mcp.detectors import ALGORITHM_PATTERNS

    detectable = {name for name, _, _ in ALGORITHM_PATTERNS}
    # The PPK rule reports the short name; the table carries the RFC alongside it
    # and the classifier resolves one to the other.
    detectable.add("PPK (RFC 8784)")
    missing = {a["family"] for a in known_algorithms()} - detectable
    assert not missing, f"claimed in the table, unfindable by any rule: {sorted(missing)}"


def test_ecdh_is_found_in_a_cipher_list_and_in_ssh_configuration(tmp_path: Path):
    """ECDHE in a cipher suite is the most common spelling of the family.

    Across OpenSSL, OpenSSH and certbot: 1329 mentions of ECDHE against 679 of
    bare ECDH, and 23 `ecdh-sha2-nistp` lines that carry no library call at all.
    """
    (tmp_path / "nginx.conf").write_text(
        "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n", encoding="utf-8")
    (tmp_path / "sshd_config").write_text(
        "KexAlgorithms ecdh-sha2-nistp256\n", encoding="utf-8")
    assert "ECDH" in scan_repo(tmp_path)["detected_algorithms"]


def test_nist_curve_config_names_are_found_and_do_not_catch_secp256k1(tmp_path: Path):
    """`prime256v1` is P-256 under the name TLS configuration writes.

    `ec.SECP256R1` was seen but the same curve as `prime256v1` in an
    `ssl_ecdh_curve` or an OpenSSL `Groups =` line was invisible -- found missing
    against the Olewinski et al. (ARES 2026) source-code ground truth. The second
    assertion is the collision check: secp256k1 is Bitcoin's curve and must stay
    ECDSA, so a rule that now finds the r1/v1 NIST names must not also claim it.
    """
    (tmp_path / "nginx.conf").write_text(
        "ssl_ecdh_curve X25519:prime256v1;\n", encoding="utf-8")
    (tmp_path / "openssl.cnf").write_text(
        "Groups = X25519MLKEM768:X25519:secp384r1\n", encoding="utf-8")
    assert "EC" in scan_repo(tmp_path)["detected_algorithms"]

    (tmp_path / "nginx.conf").unlink()
    (tmp_path / "openssl.cnf").unlink()
    (tmp_path / "wallet.go").write_text(
        "curve := secp256k1.S256()\n", encoding="utf-8")
    found = scan_repo(tmp_path)["detected_algorithms"]
    assert "ECDSA" in found
    assert "EC" not in found, "secp256k1 is Bitcoin's curve; it must not read as a NIST EC name"


def test_an_upper_case_extension_is_the_type_it_claims(tmp_path: Path):
    """A declared boundary the tool does not honour is not a boundary.

    OpenSSL carries thirteen files with upper-case extensions -- twelve .H and
    one .PL. They failed a case-sensitive membership test against a lower-case
    set, were skipped, and were then reported under `suffix.lower()` as .h and
    .pl: types this tool does claim. Three defects in one, and the third is the
    worst, because the lower-casing in the report concealed the case-sensitivity
    in the match.
    """
    (tmp_path / "PROLOGUE.H").write_text("RSA_new();\n", encoding="utf-8")
    (tmp_path / "Makefile.PL").write_text("use Crypt::RSA;\n", encoding="utf-8")
    (tmp_path / "main.YAML").write_text("apiVersion: v1\nkind: Secret\n", encoding="utf-8")
    result = scan_repo(tmp_path)
    assert result["files_skipped_by_type"] == {}, "a claimed type was reported as unclaimed"
    assert sum(result["files_scanned"].values()) == 3
    assert "RSA" in result["detected_algorithms"]


def test_no_unread_kind_is_one_the_tool_claims(tmp_path: Path):
    """The intersection of claimed extensions and unread kinds must be empty.

    This is the check that would have caught the thirteen. It is an invariant
    rather than a case: any future rule that skips a file whose type is claimed
    fails here, whatever the cause.
    """
    from qrp_mcp.detectors import SOURCE_EXTENSIONS, IAC_EXTENSIONS, CONFIG_EXTENSIONS
    (tmp_path / "a.H").write_text("x\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("x\n", encoding="utf-8")
    (tmp_path / "c.md").write_text("x\n", encoding="utf-8")
    claimed = SOURCE_EXTENSIONS | IAC_EXTENSIONS | CONFIG_EXTENSIONS | {".yaml", ".yml"}
    unread = set(scan_repo(tmp_path)["files_skipped_by_type"])
    assert not (unread & claimed), f"claimed and unread at once: {sorted(unread & claimed)}"


def test_rs256_reached_through_an_attribute_is_still_rsa(tmp_path):
    """`alg: jose.JWASignature = jose.RS256` — certbot's own default, missed.

    The JOSE pattern required quotes (`'RS256'`) or a known prefix
    (`Algorithm::RS256`, `SigningMethodRS256`). certbot reaches it as a dotted
    attribute, so `acme/challenges.py` and `acme/client.py` declare an RSA signature
    default that no rule saw.

    qscan's recall corpus labels exactly this shape under `aliased` —
    "jwt.sign algorithm 'RS256'" — so an external reference counts it. `RS256` is not
    an English word, unlike `RSA`, which is why a bare token is safe here and is not
    safe there.
    """
    src = tmp_path / "client.py"
    src.write_text(
        "import jose\n"
        "\n"
        "def post(self, url, obj, alg: jose.JWASignature = jose.RS256):\n"
        "    return self._post(url, obj, alg)\n",
        encoding="utf-8")
    findings = scan_source_file(src, "client.py")
    families = {f["algorithm"] for f in findings}
    assert "RSA" in families, f"jose.RS256 is an RSA signature algorithm, got {families}"


def test_an_rsa_key_reached_through_a_library_class_is_rsa(tmp_path):
    """`jose.JWKRSA.load(...)`, `jose.ComparableRSAKey(...)`, `SignatureAlgorithmOID.RSA_WITH_SHA1`.

    Found by the labeller re-run against 0.25 on certbot: `JWKRSA` is in 19 files and
    produced 0 occurrences, and it covered 13 of the 23 RSA candidates left. Each of these
    loads an RSA key or hands an RSA identifier to an API -- qscan's `uncommon` class
    (`x509.ParsePKCS1PrivateKey`) is the same shape. The key file's name on its own
    (`'rsa512_key.pem'`) and a symmetric JWK stay what they are.
    """
    for name, text in (
        ("dns_test_common.py", 'KEY = jose.JWKRSA.load(test_util.load_vector("rsa512_key.pem"))\n'),
        ("test_util.py", "    return jose.ComparableRSAKey(loader(\n"),
        ("ocsp_test.py", "        signature_algorithm_oid=x509.oid.SignatureAlgorithmOID.RSA_WITH_SHA1,\n"),
    ):
        src = tmp_path / name
        src.write_text(text, encoding="utf-8")
        families = {f["algorithm"] for f in scan_source_file(src, name)}
        assert "RSA" in families, f"{name}: {text.strip()!r} gave {families}"
    for name, text in (
        ("vectors.py", "KEY_PATH = test_util.vector_path('rsa512_key.pem')\n"),
        ("hmac.py", "key = jose.JWKOct(key=b'secret')\n"),
    ):
        src = tmp_path / name
        src.write_text(text, encoding="utf-8")
        families = {f["algorithm"] for f in scan_source_file(src, name)}
        assert "RSA" not in families, f"{name}: {text.strip()!r} is not RSA, got {families}"


def test_raw_rsa_is_found_on_a_line_of_its_own(tmp_path):
    """The four C spellings of RSA without padding -- the raw oracle that the 2026 forgery
    (Shea, Haller, Suhl, Heninger, Thome, ePrint 2026/2131) needs.

    0.26 found one of the four, `CKM_RSA_X_509`. 0.25 taught the ROLE of
    `RSA_private_encrypt` (signature), but a role is only ever put on a finding, and the
    detector knew the encryption pair (`RSA_public_encrypt`, `RSA_private_decrypt`) and not
    the signature pair -- so the line alone was invisible, and the README promised more than
    the code did. Said publicly under a post on 2026-09-28; this pins it.
    """
    for i, line in enumerate((
        "rv = RSA_private_encrypt(len, in, out, rsa, RSA_PKCS1_PADDING);",
        "n = RSA_public_decrypt(siglen, sig, out, rsa, RSA_PKCS1_PADDING);",
        "if (!RSA_padding_add_none(to, tlen, from, flen))",
        "int pad = RSA_NO_PADDING;",
    )):
        src = tmp_path / f"raw{i}.c"
        src.write_text(line + "\n", encoding="utf-8")
        families = {f["algorithm"] for f in scan_source_file(src, src.name)}
        assert "RSA" in families, f"{line!r} gave {families}"
    src = tmp_path / "sym.c"
    src.write_text("EVP_CIPHER_CTX_set_padding(ctx, 0); /* NO_PADDING for AES-CTR */\n",
                   encoding="utf-8")
    assert "RSA" not in {f["algorithm"] for f in scan_source_file(src, src.name)}


# Library API vocabularies found by the corpus of 2026-09-28: Jev labels over 140 public
# repositories (the 45 held out were not read), compared with 0.26. Each group is a whole
# vocabulary, not the one member the labeller hit. Case-sensitive on purpose: `rsaKey` and
# `dsaparams` are variable names, `RSAKey` and `DSAParams` are types.
LIBRARY_API_CASES = [
    ("RSA", "Java JCA types", "RSAPublicKeySpec spec = new RSAPublicKeySpec(n, e);"),
    ("RSA", "Java JCA types", "import java.security.interfaces.RSAKey;"),
    ("DSA", "Java JCA types", "DSAPrivateKey priv = (DSAPrivateKey) kp.getPrivate();"),
    ("DSA", "Java JCA types", "DSAParams params = key.getParams();"),
    ("DSA", "Bouncy Castle", "DsaKeyPairGenerator gen = new DsaKeyPairGenerator();"),
    ("RSA", "auth0 java-jwt", "Algorithm algorithm = Algorithm.RSA256(publicKey, privateKey);"),
    ("RSA", "auth0 java-jwt", "RSAKeyProvider provider = mock(RSAKeyProvider.class);"),
    ("ECDSA", "auth0 java-jwt", "Algorithm a = Algorithm.ECDSA384(key);"),
    ("ECDSA", "auth0 java-jwt", "ECDSAKeyProvider provider = new Provider();"),
    ("RSA", "WebCrypto names", "{ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }"),
    ("RSA", "WebCrypto names", 'alg = {"name": "RSA-PSS", "saltLength": 32}'),
    ("RSA", "Mbed TLS", "mbedtls_rsa_context *rsa = mbedtls_pk_rsa(pk);"),
    ("RSA", "Mbed TLS", "if (mbedtls_pk_get_type(&pk) != MBEDTLS_PK_RSA)"),
    ("RSA", "enum families", "$cfg = ['private_key_type' => OPENSSL_KEYTYPE_RSA];"),
    ("DSA", "enum families", "case OPENSSL_KEYTYPE_DSA:"),
    ("RSA", "enum families", "case TPM_ALG_RSASSA: return COSE_ALG_A;"),
    ("ECDSA", "enum families", "if (alg == TPM_ALG_ECDSA)"),
    ("DSA", "enum families", "case x509.DSAWithSHA256:"),
    ("ECDSA", "enum families", "case x509.ECDSAWithSHA384:"),
    ("RSA", "enum families", "if key.Type == KeyType.RSA {"),
    ("RSA", "Go types", "func sign(key *rsa.PrivateKey) {"),
    ("RSA", "Go types", "k, err := jwt.ParseRSAPrivateKeyFromPEM(pem)"),
    ("RSA", ".NET", "rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);"),
    ("RSA", "JWK key type", 'if obj.get("kty") != "RSA":'),
    ("RSA", "JWK key type", '"kty": "RSA",'),
]


@pytest.mark.parametrize("family,group,line", LIBRARY_API_CASES)
def test_a_library_api_names_its_algorithm(tmp_path, family, group, line):
    src = tmp_path / "lib.txt.py"
    src.write_text(line + "\n", encoding="utf-8")
    families = {f["algorithm"] for f in scan_source_file(src, src.name)}
    assert family in families, f"{group}: {line!r} gave {families}"


@pytest.mark.parametrize("line", [
    "rsaKey = load_key(path)",
    "rsakey = keys_wrapper.get()",
    "dsaparams = None",
    'label = "RSA"',
    "ssh_keys = ['id_rsa', 'id_dsa']",
    "KEYFILE = 'rsa_privkey.json'",
])
def test_a_name_without_an_operation_is_still_not_a_library_api(tmp_path, line):
    src = tmp_path / "names.py"
    src.write_text(line + "\n", encoding="utf-8")
    # Row 1163: `rsaKey` is an identifier that carries the family, in any file; it is no library API.
    families = {f["algorithm"] for f in scan_source_file(src, src.name) if f["evidence_kind"] != "identifier"}
    assert not families & {"RSA", "DSA", "ECDSA"}, f"{line!r} gave {families}"


def test_an_rsa_key_size_setting_is_an_rsa_declaration(tmp_path):
    """`rsa_key_size=2048` in a defaults module, and `--rsa-key-size` on the CLI.

    certbot's `constants.py` sets the project's default key algorithm and size in one
    assignment, and its CLI exposes the flag; neither was a finding. qscan's corpus
    has a whole `config` difficulty class for values of this kind
    (`diffie-hellman-group14-sha256 kex`), so a configuration value that names an
    algorithm is an occurrence by the external convention.
    """
    for name, text in (
        ("constants.py", "CLI_DEFAULTS = dict(\n    rsa_key_size=2048,\n)\n"),
        ("cli.py", 'add("security", "--rsa-key-size", type=int, metavar="N")\n'),
        ("Settings.cs", "public int RsaKeySize { get; set; } = 3072;\n"),
    ):
        src = tmp_path / name
        src.write_text(text, encoding="utf-8")
        findings = scan_source_file(src, name)
        assert "RSA" in {f["algorithm"] for f in findings}, f"{name}: {text.strip()!r}"


def test_a_finding_says_whether_it_sits_in_test_code(tmp_path):
    """Neither external reference answers this, so the scan declares it instead.

    Measured 2026-09-26: comparing this scanner against a calibrated classifier on
    certbot produced 42 disagreements, and **33 of them were in test code**. Both
    reference corpora that could settle it -- qscan's recall benchmark and the cryben
    corpus of Näther & Hirsch -- are 100% synthetic fixtures with no test/production
    distinction, so there is no external convention to follow.

    So the scan does not decide for the reader. It marks, the way coverage names what
    it did not open rather than quietly excluding it. A test fixture's RSA key is real
    RSA and belongs in the inventory; whether it belongs in *this* customer's migration
    plan is their call, and they can only make it if the document says which is which.
    """
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "signer.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=4096)\n",
        encoding="utf-8")
    (tmp_path / "tests" / "test_signer.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "FIXTURE = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
        encoding="utf-8")
    result = scan_repo(tmp_path)
    by_path = {f["path"]: f for f in result["source_code_findings"]}
    assert "src/signer.py" in by_path and "tests/test_signer.py" in by_path, by_path.keys()
    assert by_path["src/signer.py"]["in_test_code"] is False
    assert by_path["tests/test_signer.py"]["in_test_code"] is True

    declared = result["test_code"]
    assert declared["findings_in_test_code"] == 1
    assert declared["findings_in_other_code"] == 1
    assert "rule" in declared and "test" in declared["rule"].lower(), declared


def test_the_test_path_rule_reads_directories_by_the_same_shape_as_files():
    """.NET puts fixtures in `App.Tests/`, Go in `pkg/testdata/`, and neither is an
    exact name. Judging a directory only by an exact-match list missed both.

    The negatives matter as much: `src/latest/` and `a/protest/` end in `test` and are
    not test code, which is why the rule requires a separator or a capitalised `Test`.
    """
    from qrp_mcp.detectors import in_test_code
    for path in ("tests/x.py", "a/test/b.py", "App.Tests/X.cs", "My.UnitTests/A.cs",
                 "pkg/testdata/key.pem", "x_test.go", "foo.test.ts", "MyTest.java",
                 "conftest.py", "spec/a.rb"):
        assert in_test_code(path), path
    for path in ("src/signer.py", "src/latest.py", "src/latest/x.py", "a/protest/b.py",
                 "contest.py", "greatest.go", "lib/manifest.json"):
        assert not in_test_code(path), path
