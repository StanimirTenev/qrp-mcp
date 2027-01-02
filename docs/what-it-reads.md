# What it looks at

[Back to the README](../README.md) · [CHANGELOG](../CHANGELOG.md)

## Tools

| Tool | What it does |
| --- | --- |
| `scan_repo(path, level, profile)` | Scans a directory's source, CI/CD configs and infrastructure-as-code; returns findings, a summary, and the coverage block below |
| `export_cbom(path, level, subject_type, subject_identifier)` | The same reading as a CycloneDX 1.6 CBOM, with the coverage block inside it; the last two say what the document describes ([cbom.md](cbom.md)) |
| `compare_coverage(first, second)` | Whether two scans produced numbers that can be compared at all |
| `prove_closure(before, after)` | Which findings a change actually closed, from two saved scans of one tree — only if the two runs can be compared for it |
| `list_algorithms()` | The algorithm families the server recognises and how each is classified |
| `run_self_seeded_control(path, seed)` | Plants known lines into a temporary copy, scans it and says what the scan did with each: robustness on known patterns ([control.md](control.md)) |

## The table of kinds, in full

The README has the short form. A version beside an entry is the one that began to read it.

| Kind | Read as |
| --- | --- |
| Source code | C and C++, C#, Visual Basic and F#, Go, Rust, Java, Kotlin, Scala and Groovy, Swift (from 0.47.0: CryptoKit's `P256.Signing`/`.KeyAgreement`, `Curve25519.Signing`, the Security framework's `kSecAttrKeyTypeECSECPrimeRandom`, from 0.49.0 `kSecAttrKeyTypeRSA`, from 0.57.0 `kSecAttrKeySizeInBits` and a Secure Enclave key as `key_location: secure_enclave`; on Android from 0.57.0 `KeyProperties.KEY_ALGORITHM_EC`/`_RSA` with `setKeySize`, and StrongBox as `key_location: strongbox`), Python, JavaScript and TypeScript, Ruby, PHP, Perl, Solidity, Vyper, circom (from 0.55.0: circomlib's EdDSA verifiers and Baby Jubjub templates), Move and Cairo; from 0.57.0 the secp256k1 libraries by their calls (coincurve, secp256k1-py, `@noble/secp256k1`, k256, btcec), Rainbow (reported as broken) and ffjavascript's `buildBn128()` (BN254 pairing); from 0.59.0 secure-element and accelerator C calls (Microchip cryptoauthlib `atcab_*`, Espressif `esp_ds_sign`, STM32 `HAL_PKA_ModExp`, NXP SE05x `sss_asymmetric_*`, Mbed TLS `mbedtls_pk_verify`/`_sign` -- the family from what the same file names, else `unknown`) |
| Scripts | `.sh`/`.bash`/`.zsh`/`.ksh`, `.bat`/`.cmd`, PowerShell `.ps1`/`.psm1`/`.psd1` — algorithms, and signing commands as a pipeline's are (from 0.57.0 described as "Signing command in a script", with the key where the script generates it) |
| CI/CD pipelines | signing commands (`gpg --sign`, `--detach-sign`/`-b` and `--clearsign` (from 0.49.0), from 0.56.0 certificate signing with `openssl x509`/`ca`/`req -x509`, `cosign sign`, `signtool`, `jarsigner`, `codesign`, Secure Boot and kernel-module signing, firmware signing with `mkimage -k`/`-G`/`-K`, `binman sign` and `imgtool sign`, and from 0.47.0 keys in hardware: `tpm2_sign`, `pkcs11-tool --sign`, `openssl pkeyutl -sign`, and from 0.59.0 OpenWrt's build signing: `usign`, `ucert`, `signify` (Ed25519), `fwtool -S` and `apk mkndx --sign`, read in Makefiles too; a step in a test script is `source: repo_test_script`), with the key they name, `key_location` (`file`, `tpm`, `pkcs11_token`, `kms`, from the command, an `-engine`/`-provider pkcs11` or `tpm2`, a `pkcs11:` URI without its query or PIN, or cosign's `awskms://`/`gcpkms://`/`azurekms://`/`hashivault://`), and where that key is not a file the scan read, `key_algorithm`: the algorithm the line names (`-a sha256,rsa4096`) or "not determined: key not in the files read"; encryption to a public key (`gpg --encrypt`, `openssl smime`/`cms`/`pkeyutl -encrypt`, `age -r`), with the recipient key where it is in the tree |
| Infrastructure as code | Terraform/HCL (an `aws_kms_alias` and its `aws_kms_key` tie a composite signature declared beside KMS aliases to its two keys), Kubernetes manifests and Helm (`.tpl`, `.gotmpl`), Dockerfiles (including the crypto libraries a `RUN` installs) |
| TLS, SSH and VPN configuration | nginx, Apache, HAProxy, Caddy, Envoy, Istio, Traefik, Ingress-NGINX, Postfix, Dovecot, MySQL, PostgreSQL, Kafka, ZooKeeper, OpenVPN, WireGuard, strongSwan, OpenSSH (`sshd_config` and its variants), from 0.57.0 the key type an ACME client requests (Traefik `keyType`, lego, certbot) and DNSSEC signing settings of BIND (`dnssec-policy`), Knot and PowerDNS, `openssl.cnf` (keys, digest and protocol bounds), `java.security`, Vault, IBM MQ (`.mqsc`), AWS load-balancer policies, OPC UA; from 0.58.0 the smallest RSA key a TLS stack accepts (`key_size_floor`, weak below 2048: mbed TLS `rsa_min_bitlen`, libiec61850/lib60870, wolfSSL, `java.security` `RSA keySize <`, Go `rsa1024min=0`, the OpenSSL security level) and insecure legacy renegotiation allowed (mbed TLS, OpenSSL options and `Options`, Apache, GnuTLS, JSSE, SCHANNEL) |
| Old protocol versions in service settings (from 0.63.0) | vsftpd, Cyrus, Squid, SCHANNEL (`.reg`), WCF and Kestrel, Cassandra, RabbitMQ, Exim, GnuTLS priority strings, ProFTPD, Asterisk, OpenLDAP and Terraform; an enabled version, a forbidden one (`banned`), and the old ones a minimum still allows. A value given by a variable, and the default of a product where the setting is absent, are not read |
| XML settings (from 0.63.0) | Tomcat, Open Liberty, WildFly, WebLogic, WebSphere, Jetty, PAN-OS, pfSense and OPNsense, recognised by their content; any other `.xml` is a type the tool does not claim. Passwords and shared keys are not put in the output. Not read: PAN-OS decryption and GlobalProtect profiles |
| Security settings (from 0.63.0) | SSH protocol 1 key lines, wpa_supplicant and hostapd, `snmpd.conf`, `smb.conf`, IBM MQ's SSL 3.0 CipherSpecs; a value that is not understood is `setting_not_decoded` in `examined_partly` |
| Device configuration | FortiOS backups, Cisco IOS and Junos — read in part, and named as read in part with what was and was not read |
| Energy and OT protocols (from 0.58.0) | the security profile a protocol stack sets, with the algorithms the profile fixes and where that list comes from: DLMS/COSEM security suites 0–2 (suites 1 and 2 also as ECDSA/ECDH P-256/P-384), OCPP security profiles 0–3 (0 and 1: no TLS), ISO 15118-2/-20 by message namespace, IEEE 2030.5, the Modbus/TCP Security role OID, IEC 62351-3 connections (mz-automation); IEC 61850 SCL files (`.icd`, `.cid`, `.scd`, `.iid`, `.ssd`, `.sed`: GOOSE and sampled-value `securityEnable`, `GOOSESecurity`, `SMVSecurity`, `McSecurity`) and the DNP3 device profile XML. Where the profile's algorithms are only in a paid standard (IEC 62351), the row says so and lists none. DNP3 Secure Authentication is not recognised (no open-source implementation was found) |
| Firmware signing | U-Boot FIT image sources and device trees (`.its`, `.dts`, `.dtsi`, `.dtso`: `algo = "sha256,rsa3072"`), board `*_defconfig` files (`CONFIG_RSA=y`; `# CONFIG_… is not set` is a switch off) — by the algorithm rules only; MCUboot's `SIGN_EC256`/`SIGN_EC384` (ECDSA P-256/P-384) and `ENC_EC256` (ECIES-P256, read as ECDH P-256), and `ec-p256` as the value of a `SIGN_KEY_FILE`/`SIGNATURE_KEY_FILE` setting |
| Windows | `.reg` exports (SCHANNEL), `web.config`/`app.config`/`applicationHost.config`, MSBuild `.vcxproj`/`.props`/`.targets`, WiX `.wxs`, certreq `.inf`, `.snk` strong-name keys |
| Certificates and keys | PEM and DER (`.pem`, `.der`, `.crt`, `.cer`, `.key`, `.pub`, …), PEM inside any text file or source string, base64 certificates in a Kubernetes TLS Secret, `.p12`/`.pfx`, Java keystores, SSH keys (OpenSSH private keys by their key type; from 0.57.0 also `sk-ecdsa-sha2-nistp384@openssh.com`, `ssh-mldsa87-p384` and the composites' `-cert` lines), `authorized_keys`, `known_hosts`, OpenPGP keys and signatures, JWKS, BIND DNSSEC key and zone files, Apple `.plist`, Chromium vboot `.vbprivk` (`.vbpubk`/`.keyblock` named as not decoded), public keys written as byte arrays (MCUboot's `*-rs.txt`), from 0.49.0 private keys written as a C byte array in source, from 0.57.0 PEM written as adjacent C string literals and DER certificates as a C byte array, DKIM key records in zone files and IaC (RSA size from `p=`), and `.env` files (`.env`, `.env.production`), read as configuration for the private key they can hold |
| Manifests and lockfiles | the dependencies that bring cryptography in, by ecosystem (npm, PyPI, Cargo, Go, Maven/Gradle, NuGet, RubyGems, CocoaPods, SwiftPM, deb/apk/rpm in a Dockerfile) |
| Not read, on purpose | documentation (`.txt`, `.md`, `.rst`, `.pod`), binaries and images — counted and named, never silently left out |

## What it looks at

**Chain and wallet code** — `secp256k1`, `ecrecover`, ethers, web3, bitcoinjs, `ECPair`,
`btcec`, tweetnacl, `@solana/web3.js`, `solana_program`, `bls12-381`, blst, `@chainsafe/bls`,
BIP340/Taproot Schnorr. Solidity (`.sol`), Rust (`.rs`), Move and Cairo are scanned alongside
Python, Go, Java, Kotlin, Scala, Groovy, JS/TS, Ruby, PHP, C/C++/C# — headers included — PowerShell,
Perl and shell.
From 0.54.0 (unreleased) the calls of wallet and chain libraries are read in a file that imports the
library, under the name it is bound to, and a method only on a value the file got from it
(`libcalls.py`): go-ethereum `crypto`, ethers v5/v6, viem, web3.js, eth_account, eth_keys, alloy,
ethers-rs, tiny-secp256k1, bip32, ecpair, bitcoinjs `Psbt`, rust-secp256k1, python-bitcoinlib,
`@solana/keys`/`kit`/`web3.js`, solana-sdk, CometBFT, cosmjs, tss-lib, blst, herumi, py_ecc, noble
bls12-381, FROST, Algorand Falcon, RustCrypto slh-dsa -- with the curve where the library has one.
libsecp256k1's schnorrsig/extrakeys/musig functions and FROST over secp256k1 are Schnorr, not ECDSA.
In Solidity, OpenZeppelin's `P256`/`WebAuthn` (ECDSA P-256), `RSA.pkcs1Sha256`, `ECDSA.recover` and
`SignatureChecker` (secp256k1), the using-for `h.recover(sig)`, and the precompile addresses of a
`staticcall` (0x100 is RIP-7212 P256VERIFY); Solidity's comments are comments. Vyper (`.vy`) is
read, with `ecrecover`, `ecadd` and `ecmul`. A contract function's name -- a 4-byte selector's
signature, an ABI entry's `name` -- is an identifier, never algorithm evidence (row 580).
leanSig's generalized XMSS is its own research family, not XMSS; pyspx is round-3 SPHINCS+.
From 0.47.0 Swift (`.swift`) is read too, with Apple's names: CryptoKit's `P256`/`P384`/`P521`
`.Signing` (ECDSA, the curve from the name) and `.KeyAgreement` (ECDH), also under
`SecureEnclave.`, `Curve25519.Signing` (Ed25519; `Curve25519.KeyAgreement` is X25519), and the
Security framework's EC key type `kSecAttrKeyTypeECSECPrimeRandom` / `kSecAttrKeyTypeEC`. The size a
Security-framework key gets from `kSecAttrKeySizeInBits` on another line is not read, nor where the
key lives (Secure Enclave). Objective-C (`.m`) is still not read.
From 0.63.0 the hash calls of Perl (`Digest::*`) and of CryptoKit (`Insecure.MD5`, `Insecure.SHA1`,
`SHA256`...), Perl's `Crypt::OpenSSL::RSA` and `Crypt::PK::*`, PowerShell's `[...RSA]::Create(1024)`,
`[...]::new(...)` and `New-Object`, the cipher of `openssl enc -des3`, and python-rsa's `newkeys` are
uses, with the size where one is written, also as `1 << 10`, `0x400` or `2 * 1024`. A name imported
under another (`import RSA as Keys`, Rust `use rsa::RsaPrivateKey as Priv`) is followed whatever else
the file holds. A call of a function the file itself defines with an algorithm's name (`def md5(x)`)
is a mention (`own_function`), also where that function is a full MD5.

**Operations of a library's object** (JavaScript and TypeScript, Python, Rust, Go) — `p256.sign(m, k)`
names its algorithm in the import only. The documented operations of @noble/curves, @noble/ed25519,
tweetnacl, elliptic, node-forge, secp256k1, node-rsa, jsencrypt, eccrypto,
keypair, @noble/post-quantum, mlkem, libsodium-wrappers, openpgp (RSA) and ed25519; python-rsa, ecdsa,
pycryptodome, PyNaCl, libnacl and paramiko; rsa, ring, aws-lc-rs, ed25519-dalek, ml-kem, ml-dsa, fips203 and
fips204; Go's crypto packages and circl are followed from the import to the call: a renamed name, an object in a variable or a field, a typed
parameter. A parameter or a new value of the same name hides it, and `import type` brings nothing. Not
followed: an object from another file, or handed on without its type.

**Classical crypto anywhere else** — RSA, DSA, DH, ECDSA and elliptic-curve usage, plus MD5,
SHA-1, RC4 and DES/3DES. Not only through library calls: the names the protocols themselves use
(`ssh-rsa`, `rsa-sha2-512`, `ssh-dss`, key types such as `rsa-2048` and `RSA_4096`), the modern
OpenSSL 3 form where the algorithm is a string argument (`EVP_PKEY_Q_keygen(libctx, propq,
"RSA", bits)`, the `EVP_*_fetch` calls), and the hash idioms people actually write
(`hashes.MD5()`, `hashlib.new('md5')`, `MD5Init`, `<sha1.h>`, Go `sha1.Sum`). Since 0.26.0 also the
classes a key is loaded through (`jose.JWKRSA.load(...)`, `jose.ComparableRSAKey(...)`) and the
signature OIDs of Python's `cryptography` (`SignatureAlgorithmOID.RSA_WITH_SHA1`): certbot creates
its ACME account key as `jose.JWKRSA(...)`, and that line, with 28 more like it, was no finding.

Since 0.27.0 also RSA without padding -- `RSA_private_encrypt`, `RSA_public_decrypt`,
`RSA_padding_add_none`, `RSA_NO_PADDING`, the raw oracle the 2026 forgery of 1024-bit signatures
needs (ePrint 2026/2131); until then the four were found only when something else on the line
named RSA. And the type and enum vocabularies of the libraries that carry the algorithm in a name:
Java's `RSAPublicKeySpec`, `DSAPrivateKey`, `DSAParams`; auth0's `Algorithm.RSA256`; the WebCrypto
and JOSE names `"RSASSA-PKCS1-v1_5"` and `"RSA-PSS"`; Mbed TLS's `mbedtls_rsa_*` and
`MBEDTLS_PK_RSA`; `OPENSSL_KEYTYPE_RSA`, `TPM_ALG_RSA*`, `x509.DSAWithSHA256`, `KeyType.RSA`;
Go's `*rsa.PublicKey`; .NET's `RSASignaturePadding.Pss`; and a JWK's `"kty": "RSA"`. These are
case-sensitive: `rsaKey` is a variable, `RSAKey` is a type.

From 0.32.0 also OpenSSL's RSA signing calls — `RSA_sign`, `RSA_verify`, their
`_ASN1_OCTET_STRING` forms, `RSA_verify_PKCS1_PSS(_mgf1)`, `RSA_padding_add/check_PKCS1_PSS`,
`_PKCS1_type_1`, `_X931` and `RSA_PKCS1_PSS_PADDING` (names from `include/openssl/rsa.h`), with
role `signature`. A secure-boot verifier is often one `RSA_verify` against a key fused at
manufacture, and that line scanned as nothing (raised by Ken Camp).

**DNSSEC** (from 0.32.0, raised by Georgi Ivanov). The algorithm a zone is signed with, by its
IANA mnemonic as BIND (`dnssec-policy … algorithm rsasha256 2048`, `dnssec-keygen -a RSASHA256 -b
2048`), Knot (`algorithm: rsasha512`) and PowerDNS (`default-ksk-algorithm=rsasha1-nsec3-sha1`)
write it: `RSAMD5`, `RSASHA1`, `RSASHA1-NSEC3-SHA1`, `RSASHA256`, `RSASHA512` → RSA, with the size
where the line gives one; `DSA-NSEC3-SHA1` → DSA; `ECDSAP256SHA256`, `ECDSAP384SHA384` → ECDSA with
`curve` P-256 / P-384; `ED25519`, `ED448`, `MLDSA44` by their own rules. And by number (IANA
DNSSEC Algorithm Numbers, read 22 Oct 2026), only in the shape of a record — `DNSKEY`/`CDNSKEY`
`flags 3 alg`, `DS`/`CDS` `tag alg digest-type digest`, `RRSIG type alg`, and BIND's
`static-key`/`initial-key`/`static-ds`/`initial-ds` trust anchors: 1, 5, 7, 8, 10 RSA; 2 DH;
3, 6 DSA; 13, 14 ECDSA with the curve; 15 Ed25519; 16 Ed448; 17 SM2; 18 ML-DSA. A bare `8`
is a number, not RSA. ECC-GOST (12, 23) is GOST R 34.10 from 0.36.0 (before, it was left unnamed). `.zone` files are
read. From 0.53.0 a `.zone` file counts in the DNSSEC ecosystem only when it holds a DNSSEC record
(`DNSKEY`, `RRSIG`, `DS`, `NSEC`, `NSEC3`, `NSEC3PARAM`, `CDS`, `CDNSKEY`); an unsigned zone (an
`HTTPS` record with `ech=`, say) is still read, and is listed in `ecosystems.not_attributed` with
"here we may miss". Not read: PowerDNS's `ecdsa256`/`ecdsa384` as DNSSEC names — they are found as ECDSA by the
ordinary rule, without a curve, because the same word is a variable name in OpenSSH; a bare `DSA`
(algorithm 3) as a mnemonic; the `.private` files `dnssec-keygen` writes; zone files saved under
other names (`db.example`).

Where they came from, and what they did. An independent labeller read 34,967 chunks of
185 public repositories; 45 of them were set aside before labelling and not read while the rules
were written. Chunks where the labeller sees an algorithm named in the text and the scanner reports
nothing of that family: **1,068 → 967 (-9%) on the 140 the rules were written from, 167 → 155 (-7%)
on the 45 they had never seen.** The two move together, so the rules carry over rather than fit;
both are modest, because most of what remains is a bare word or a name without an operation, which
this tool does not count on purpose. The labeller is a model, not ground truth: these are counts of
disagreement, not recall.

**Cipher suites, decomposed** — `ECDHE-RSA-AES128-GCM-SHA256` is ECDH *and* RSA, and
`DHE-DSS-…` and `DES-CBC3-SHA` name families that reading the suite as one word never sees.
IANA `TLS_*` names are read the same way. A banned component is not a use: `!MD5` and `!3DES`
in a cipher list are exclusions, and they are treated as such (from 0.59.1 each is a row with
`evidence_kind: ban`, in code and in configuration, where before some were dropped unseen).

**Protocols and dependencies, counted without inventing an algorithm** — a pinned TLS version
(`MinVersion: tls.VersionTLS12`, `ssl_protocols`, `SslProtocols.Tls12`, `SSL3_VERSION`), an SSH
transport line, and a cryptographic library declared in `package.json`, `go.mod`,
`requirements.txt`, `Cargo.toml`, `pom.xml` or a `Gemfile`. These are real facts about a
repository and they are reported — in their own buckets, never in `detected_algorithms`. Each
carries a `basis`: `configured_protocol` or `declared_dependency`, never `observed_call`, because
an installed library is not a line of code that calls it. A version is not a verdict either:
TLSv1.0 is marked deprecated, and quantum vulnerability is not claimed from a version number,
since TLS 1.3 is vulnerable over X25519 and is not over X25519MLKEM768. `-SSLv3` in an
`SSLProtocol` line is a ban, and is recorded as one. Manifests are parsed structurally, so a
library named in a comment is not a dependency. The lockfiles read the same way: `package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `Pipfile.lock`, `poetry.lock`,
and since 0.43.0 .NET's `*.deps.json` (`libraries` entries of type `package`), NuGet's
`packages.lock.json` and `packages.<project>.lock.json`, Go's `go.sum` (the module lines, not the
`/go.mod`-only ones, which hash a go.mod consulted while resolving versions) and
`vendor/modules.txt` — the one file under `vendor/` that is read; the vendored code is not.

**Key sizes** — a size named on the line (`key_size=1024`, `rsa:1024`, `genrsa 1024`,
`GenerateKey(..., 1024)`, `-newkey rsa:3072`, `ssh-keygen -b 4096`, `rsa-key-size = 4096`,
`KeyPairGenerator.initialize(2048)`; for DSA and DH `key_size=`/`bits=`) travels with the family,
and only a size a modulus can have — `CKM_RSA_9796` is ISO/IEC 9796 padding, not a 9796-bit key —
so a weak RSA key is reported as weak rather
than as one more RSA. `algorithm_key_sizes` holds the **smallest** size seen per family — the
figure that answers *is anything weak here* — and `algorithm_key_sizes_observed` holds **every**
size seen, which is a different question and became the operational one when RSA-896 was factored
on a data-centre fleet: *where is RSA-1024 still in use?*

The size reaches the CBOM as one algorithm component **per observed size, curve or parameter
set** — `RSA-2048` apart from `RSA-4096`, `ECDSA-P-256` apart from `ECDSA-P-384`, `ML-KEM-768`
apart from `ML-KEM-1024` — each with its own occurrences and the number in
`cryptoProperties.algorithmProperties.parameterSetIdentifier`, the field whose own examples in the
schema are a key length and a digest length. The family's own component (`RSA`) holds only the
sightings that name no size, and is **not emitted** when there are none; a certificate's key, a
hybrid's half and a self-signed certificate's signature then point at the sized component. A
family whose name fixes the number carries it (MD5 128, SHA-1 160, SHA-224 224, DES 56,
X25519/Ed25519 256, X448 448, Ed448 456 — the key sizes a parsed key gets), and so does a TLS group
or SSH key exchange offered alone (`prime256v1` 256, `diffie-hellman-group14-sha256` 2048). Nothing
else gets a number: `rsa-sha2-256` names a hash, not a modulus, and a sizeless sighting stays
sizeless rather than inheriting a size seen elsewhere in the tree.

**Hybrids and composites** — the RFC 10024 TLS groups `X25519MLKEM768`,
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, OpenSSH 10's default `mlkem768x25519-sha256`,
and the composite certificate algorithms of draft-ietf-lamps-pq-composite-sigs such as
`id-MLDSA44-RSA2048-PSS-SHA256`. A hybrid holds if either half holds, so the post-quantum
scheme leads — and the classical half is carried in `also_present` rather than dropped, since
it is the component Shor breaks.

**Post-quantum schemes, by family** — ML-KEM, ML-DSA, SLH-DSA, Falcon (FN-DSA), NTRU,
Classic McEliece, BIKE, HQC, FrodoKEM, XMSS, and the stateful LMS/HSS of SP 800-208 that
CNSA 2.0 requires for firmware signing. The nine schemes NIST advanced to its third
additional-signatures round in May 2026 — FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA,
SQIsign, UOV — are recognised, the eight other than HAWK as candidates and HAWK as withdrawn
(below), and CROSS as dropped from that process.

Each carries the mathematical family it rests on (structured or unstructured lattice,
code-based, hash-based, isogeny-based, multivariate, symmetric-based) and where it stands:
standardised, selected, candidate, superseded, research, withdrawn, eliminated or broken. SIKE is reported
as broken and HAWK as withdrawn rather than counted as quantum-resistant — "post-quantum" is a
category, not an assessment.

**Only a published standard is `pqc_ready`.** A selected or candidate scheme — HQC, Falcon
(FIPS 206 not yet listed as published here), Classic McEliece, BIKE, FrodoKEM, NTRU including
OpenSSH's `sntrup761`, and the additional-signature candidates — is `pqc_pre_standard`: found,
post-quantum, and not counted as ready, because an implementation of today's specification need
not match the standard when it comes (FIPS 203's own 2023 draft differs from the final text).
Until 0.28.0 these counted as `pqc_ready`; raised in public by Bill Buchanan about HQC.

**Round-3 Kyber is not ML-KEM.** FIPS 203, Appendix C: ML-KEM uses a different Fujisaki-Okamoto
variant from the round-3 submission, and the two do not interoperate. Until 0.28.0 every Kyber
spelling was reported as standardised ML-KEM (raised by Mehrdad Daei). Now the identifiers round-3
code carries — `pqcrystals_kyber…`, `crypto_kem_…kyber…`, `PQCLEAN_KYBER…`, `pqcrypto.kem.kyber…`
and the `pqcrypto-kyber` crate, `OQS_KEM_alg_kyber_…`, CIRCL's `kem/kyber`, `pqc_kyber`, and the
draft hybrids such as `X25519Kyber768Draft00` — are family `Kyber`, status `superseded`,
`pqc_pre_standard`. **The word `kyber` alone** is reported the same way: it is the round-3 name
and also an old name people still use for ML-KEM, the line does not say which, and claiming a
standard for code that may not interoperate with it is the worse error. A line that names ML-KEM
as well (`ML-KEM (Kyber)`) resolves the old name and is ML-KEM only. Whether code that says
`pqcrystals_kyber` was updated to FIPS 203 under the old name is not visible from the name, and the
finding says so.

**A post-quantum name is not post-quantum code (from 0.45.0).** QCI's CBOM-Benchmark 2.6.6 has
PQC-washing decoys: `class MlkemSession`, `self.mlkem_key = ec.generate_private_key(ec.SECP256R1())`,
`def kyber_exchange(...)` over `exchange(ec.ECDH(), ...)`, and a Java `KeyPair mlKemKeyPair`
field. Until 0.45.0 those names gave ML-KEM and Kyber as calls at high, and the file alone read
`hybrid_partial` with ML-KEM `pqc_ready`. Now, for the post-quantum families only, a match that
is a piece of a name **the file itself defines** (a def, class, function, method, field,
`let`/`const`/`var`, a `self.`/`this.` assignment or a `NAME =` at the start of a line), outside
any string literal, is an `identifier` row — low, and a family whose every use is such a row is
`identifier_only`, not counted in `pqc_readiness`, `by_role` or the mandates. Its
`classification` is then `identifier_only`, not `pqc_ready` or `pqc_pre_standard`, everywhere the
finding leaves (`classification_if_used` says what it would be); a classical family read from
names alone keeps its class. It is settled per
family and file: where the same file also uses the family for real — a library call
(`ml_kem_768.generate_keypair()`, `mlkem.GenerateKey768()`), a string naming the algorithm
(`KeyEncapsulation("ML-KEM-768")`), a configuration value — every row keeps its kind, so an
implementation such as OpenSSH's `kexmlkem768x25519.c` reads as before. Not seen: a washing name
defined in one file and only used in another still reads as a use there.

**OpenSSH's experimental ML-DSA key is not the one that replaced it.** OpenSSH 10.4 shipped a
composite of ML-DSA-44 and Ed25519 as an experiment, as `ssh-mldsa44-ed25519@openssh.com`; 10.6
enabled the scheme without the suffix, and its release notes say keys generated with the
experimental support must be regenerated and/or removed. Until 0.30.0 both read as ML-DSA,
`pqc_ready`. Now the suffixed type — in a key or certificate file, or named in configuration such as
`HostKeyAlgorithms` — is family `ML-DSA-44-Ed25519 experimental`, status `superseded`,
`pqc_pre_standard`, and the ML-DSA rule does not count it a second time. The unsuffixed composite
stays ML-DSA and now names its classical half: `also_present: ["Ed25519"]`. Whether a given server
still accepts an experimental key is not visible from the file. On OpenSSH's own tree, four test
keys under `regress/` still carry the experimental type while the source uses the new name.

**The summary does not reassure past a broken scheme.** `summary.pqc_readiness` is one of
`broken_pqc_present` (a broken, withdrawn or eliminated post-quantum scheme is present — first,
whatever sits beside it), `hybrid_partial`, `hybrid_pre_standard` (classical beside post-quantum
schemes none of which is standardised), `mechanism_protected`, `classical_only`,
`pqc_pre_standard`, `pqc_ready` (every post-quantum scheme found is standardised and nothing
classical is), `no_quantum_vulnerable_detected`, `not_established` (one of the reassuring values,
withheld because the scan did not read or determine everything — from 0.34.0; from 0.63.0 also a value that rests on a
family whose use no row settles) or `unknown`. Until 0.28.0 a file holding only
SIKE read `no_quantum_vulnerable_detected` (raised by Larisa Ghazaryan). `pqc_pre_standard_count`
and `broken_pqc_count` sit beside `pqc_ready_count`, and `list_algorithms` answers with the same
classification a scan gives. From 0.35.0 `summary.by_role` gives the same value for key
establishment and for signatures apart, with the families in each (`none_found` for a part with
none). From 0.59.0 a part `undetermined` holds RSA and EC whose role was not read and public-key
families read only from a name; before, they were in no part, so a tree whose only RSA had no role
read `pqc_ready` for key establishment (rows 627, 446). The summary is counted from the same
`findings` as `total_findings` (row 799). From 0.54.0 (unreleased) pairing-based cryptography is a part of its own, `by_role.proof`,
present only where one is found: the family `Pairing` -- zk-SNARKs (Groth16, PLONK through
snarkjs or gnark), KZG commitments (c-kzg-4844, EIP-4844) and the EVM's curve and pairing
precompiles (0x06-0x08 BN254, 0x0a KZG, 0x0b-0x11 BLS12-381, read on a `staticcall`'s address),
with the curve where the name gives it (BN254, BLS12-381). Shor's algorithm computes the discrete
logarithms a pairing rests on; no replacement is named (rows 562, 563). Poseidon, keccak and
STARK/FRI are not pairings, and PLONK alone is not read. From 0.51.0 a verifiable random function is a third part, `by_role.vrf`,
present only where one is found: ECVRF (RFC 9381), its own family, through the Go libraries coname,
go-ecvrf and keytransparency's p256 and Rust's `vrf` crate, and RFC 9381's suite names
(`data/operations/vrf.toml`). It is quantum-vulnerable and no replacement is named for it: a
signature scheme does not replace a VRF (row 535). A call is read only in a file that imports the
library -- `vrf` alone is also virtual routing and forwarding -- and a method (`Prove`, `Verify`,
`Evaluate`, `ProofToHash`) only on a variable the file declares as that library's key, so
`ed25519.Verify(...)`, `cert.Verify(...)` and `policy.Evaluate(...)` are not the VRF's. An Ed25519
key beside a VRF call (`ed25519.PrivateKey` handed to `vrf.Prove`) stays an Ed25519 row under
`signature`: the scan does not follow a key into a call, and a key that also signs through a method
(`sk.Sign(...)`, which gives no Ed25519 call row) cannot be told from one that does not, so the part
errs toward counting it rather than reading `pqc_ready` (second re-review of 0.51.0, 19.11).

**The readiness is of what is used** (0.63.0). `use_counts` of each finding says how many of its rows are a use, a
mention and not established. A family with at least one use decides, as before: a key or a certificate in the tree, a
TLS group, an SSH or IKE list and a protocol setting are always one, but for a row of a C table of groups or TLS versions (0.64.0). A family that is only mentioned (`if alg ==
"RSA"`) decides nothing and is in no part of `by_role`. A family whose use no row settles does not make the tree
`classical_only` or `hybrid_partial`: beside something in use it adds nothing, and alone, or beside a reassuring
value, the readiness is `not_established`, `would_read` says what it would make of the tree, `because` names the family
with one place, and the part of `by_role` lists it under `use_not_established`. Where something in use has decided the
value and a post-quantum family is open beside it, the value stays and `readiness_open` says what it could read and names
the family with one place (`{"could_read": "hybrid_partial", "because": [...]}`); it is null otherwise. A mention, a
classical family or a hash in doubt never sets it. From 0.64.0 it also says, beside any value, that a key
encapsulation or a signature scheme runs (`crypto_kem_keypair(pk, sk)`) whose family only a comment names. The CBOM has it as `qrp:summary:readiness_open`, the Markdown page in
its first paragraph. A hash or a cipher in doubt is no doubt
here, because the question is of public-key and post-quantum algorithms. A list of defaults is a setting: an SSH algorithm
list or a TLS group list kept in the code is followed, through names, functions and files, to the option or the call that
takes it (`algorithms.kex` of ssh2, `KeyExchanges`, `SSL_CTX_set1_groups_list`, `CurvePreferences`, `ecdhCurve` and the like), and
its rows are then uses with the reason `offered`. A list that is compared, printed, refused or expected by a test is not.
Test code decides the readiness only where the rest of the tree uses no public-key or post-quantum cryptography; where it would have changed the value,
`test_code_set_aside` says what it would have read. A TLS server without a group does not hold back `hybrid_partial` where the
hybrid is SSH's, or where the open places are parts of a program that hands on a hybrid group list; the question is then in
`tls_question_open`. A call that takes a key and no algorithm (`openssl_pkey_derive`, `privateDecrypt`, `EVP_PKEY_derive`) settles
that the tree establishes keys: `by_role.key_establishment` is then `not_established` and never `none_found`, and
`decided_by_the_key` lists the calls.

**A public-key operation whose algorithm the file does not name** (0.63.0): `Signature.getInstance(algorithm)`,
`key.sign(data)`, a private key that is loaded. It is a row of `public-key algorithm not settled by the file`, and it is
neither `classical_only`, since the algorithm could be ML-DSA, nor nothing. Where nothing in use decides, or the value is a
reassuring one, the readiness is `not_established`; `readiness_not_established` gives the reason, one place and in `places`
their number. The part of `by_role` follows what the call does: signing and checking a signature are `signature`, agreeing,
encrypting and decrypting are `key_establishment`, and a call that makes, loads or reads a key shows no role and is
`undetermined`. A value that another row decides stays, and `readiness_open` holds the places beside it (`could_read` is
the value itself where they could not change it). A line where only the hash is named (`key.sign(OpenSSL::Digest::SHA256.new,
data)`) counts too where the `symmetric` section saw the signature and no public-key algorithm is named within three lines; with `--no-symmetric` the scan does not know of it.
On the finding `quantum_vulnerable` and `weak_key` are null, and on the CBOM's component `qrp:quantum_vulnerable` is
`not_established` and `qrp:operations` lists what the calls do. Test code is asked only where nothing else answers.

**A Noise protocol name** (0.63.0) handed to a call (`Builder::new("Noise_NKpsk0_25519_ChaChaPoly_BLAKE2s".parse()?)`,
or through a constant of the same file) is a use of X25519 or, with `448`, of X448, by section 8 of the
[specification](https://noiseprotocol.org/noise.html). A name in a comment, a message or a comparison has no row, and neither
has one with another curve or with several DH names (`25519+Kyber1024`).

The counts (`quantum_vulnerable_count` and the
others) stay counts of the listed `findings`, and the gates count as before ([the gate](gate-and-suppression.md)).

**Which module implements it, where the file says.** Validation belongs to a module, not to an
algorithm, and `@noble/post-quantum` and Go's `crypto/mlkem` used to give identical findings
(raised by Jesone Sam). Now a line that uses a family carries `provider` when the file names the
module unambiguously — `@noble/post-quantum`, the Go standard library (`"crypto/mlkem"`),
Cloudflare CIRCL, liboqs, pqcrypto, PQClean, the pq-crystals reference code, Bouncy Castle,
BoringSSL (`MLKEM768_…`, `MLDSA65_…`, `KYBER_…`) and OpenSSL 3 (`EVP_PKEY_Q_keygen`,
`EVP_PKEY_CTX_new_from_name`, `EVP_KEM_fetch`…) — and each finding lists its `providers`. The
module is usually named on the import line and used on another, so a call line takes the module
its file imports for that family; two modules in one file and none on the line leave it absent.
An unknown provider is **absent, never guessed**: a header such as `<openssl/evp.h>` is shared by
OpenSSL, BoringSSL and LibreSSL and names no one. What is named is the API, not the build — a fork
that keeps the API reads the same — and **nothing here claims CMVP or FIPS 140-3 validation**.
From 0.47.0 the Rust crates too: RustCrypto (`ml_kem::`, `ml_dsa::`, `slh_dsa::`) and libcrux
(`libcrux_ml_kem::`, and the C names extracted from it such as OpenSSH's
`libcrux_ml_kem_mlkem768_portable_generate_key_pair`); and Go's `crypto/mlkem` names give the
parameter set (`GenerateKey768`, `NewEncapsulationKey1024`, `DecapsulationKey768`…), which a line
naming only the function did not.

**Android Keystore keys** (from 0.47.0, row 484). The `getInstance(KEY_ALGORITHM_EC, "AndroidKeyStore")`
line names the family; the use and the curve are in the `KeyGenParameterSpec.Builder(...)` that
initialises it, up to its `build()`. Where the file holds exactly one builder, its `PURPOSE_SIGN`,
`PURPOSE_VERIFY` or `PURPOSE_ATTEST_KEY` read as a signature, `PURPOSE_AGREE_KEY` as key
establishment, `PURPOSE_ENCRYPT`/`DECRYPT`/`WRAP_KEY` as encryption, and a mix as undetermined
(`key_use_in_block`, then `role`); an EC key takes the curve from `ECGenParameterSpec("secp384r1")`
or `setKeySize(384)`. Where the builder sets neither (a variable or a non-NIST curve gives no
curve at all), the curve is P-256 and `curve_basis` says it is a default: the
developer documentation says only "an algorithm-specific default", and the value is AOSP's
`EC_DEFAULT_KEY_SIZE = 256` in AndroidKeyStoreKeyPairGeneratorSpi.java. Two builders in one file
are not paired. Not read: `setIsStrongBoxBacked`, so where the key lives (StrongBox, TEE).

From 0.32.0 (raised by Paul J. Lilly, extending a point Solahuddin Shamsuddin made): Python's
`cryptography` is a provider too (`pyca/cryptography`, by `from cryptography.hazmat…`), and **a
version pinned in a manifest is joined to the provider whose package it is**: `cryptography==44.0.0`
in requirements.txt gives every line that imports it `provider_pin: {"package": "cryptography",
"version": "44.0.0", "pinned_in": "requirements.txt:1"}`, and the finding `provider_pins`. Read
from `requirements.txt` (`==` only) and `go.mod`, from the nearest manifest above the file, for
pyca/cryptography, Cloudflare CIRCL and pqcrypto. A range (`>=42`) is a request, not a version, and
gives nothing; two pins that disagree at the same level give nothing. `pyproject.toml`, `Pipfile`
and the lockfiles are not read for this. "Pinned" is what the manifest asks for, not what is
installed.

And **OpenSSL's FIPS provider, activated in `openssl.cnf`**, is `evidence.fips_provider`, one item
per line that brings it in, from OpenSSL's `config(5)` and `fips_module(7)`: `.include
…/fipsmodule.cnf`, `fips = <section>` in the section `providers =` names (when that section's
`activate` is yes/on/true/1, or the section is in the included file), and `default_properties =
fips=yes` or the deprecated `fips_mode = yes`. Each says "FIPS provider activated in
openssl.cnf:8 … Activated in configuration, not validated". Every finding whose provider is
OpenSSL 3 then carries `fips_provider_configured_in` — the same ML-KEM line read "OpenSSL 3"
whether it ran through the FIPS provider or the default one. Which process loads which
configuration file is not in the files, and is not claimed; neither is validation.

**Isogeny key exchange in no standardisation process: MIKE, CSIDH, CTIDH.** Until this release
code doing either read as having no post-quantum cryptography at all (raised by John Preuß
Mattsson). Matched by the implementations' own identifiers — MIKE's `mike_keypair(` /
`mike_exchange(`, `MIKE_BUILD_TYPE` and the other CMake options, its six primes (`p308_633` …),
the `mike_rs` crate, `from mike.mike import`, `tensor-MIKE/mike_*`; CSIDH/CTIDH as `csidh`,
`ctidh`, `highctidh`, `secsidh`, CIRCL's `dh/csidh` — and reported with status **`research`**,
`pqc_pre_standard`: not ready, and not broken. The SIKE attack does not carry over (it needs the
torsion-point images MIKE and CSIDH do not publish). CSIDH-512 is below its claimed level against
quantum attack (Peikert; Bonnetain–Schrottenloher), which the finding says — a cost estimate, not
a classical break. **The word `mike` alone never matches**: it is a person, the MkDocs versioning
tool on PyPI, and MIKEY (RFC 3830); `import mike` cannot be told apart from MkDocs and is not read
as MIKE either. Through the classifier API `MIKE` matches only as the whole value.

**Merkle Tree Certificates are named, never counted as post-quantum.** The three OIDs IANA
assigned on 28 Sep 2026 (`1.3.6.1.5.5.7.6.67`, `.1.38`, `.25.3`), Cloudflare's experimental arc
`1.3.6.1.4.1.44363.47` (in dotted and Go integer-list form), the draft's ASN.1 names
(`id-alg-mtcProof`, `MTCProof`, `MTCLogEntry`, `MerkleTreeCertEntry` …) and the BoringSSL and
Chrome identifiers (`X509_V_FLAG_USE_MTC_DRAFT_PLANTS_05`, `NID_alg_mtcProof_draft`,
`MTCAnchor`, `kVerifyMTCs`, `verify-mtcs`) give family `MTC`, classification `unknown`. They live
in CA, TLS-library and browser code, not in an origin's configuration, and a hit means "this
code issues or verifies MTCs" — the authentication rests on the CA's and the cosigners' signature
algorithms, and the leaf keeps an ordinary key (ECDSA-P256 in Cloudflare's experiment). So it
is neither `pqc_ready` nor a mechanism, and stays out of `pqc_readiness`. Trust Anchor IDs
(`TLSEXT_TYPE_trust_anchors`, `0xca34`) are a prerequisite, not MTC, and are not matched; nor is
`merkle` alone. Raised by Delta Li.

**Certificates and keys** — `.pem`, `.der`, `.crt`, `.cer`, `.cert`, `.csr`, `.key`, `.pub`,
`.p12`, `.pfx`, and from 0.35.0 the Java keystores `.jks` and `.keystore`. Algorithms are resolved from the object identifiers inside the DER and from
PEM labels and OpenSSH key types, and private key material is reported separately. This does
not parse X.509: it matches the object identifiers already in the classifier against the bytes.
A file that is not a certificate but contains an identifier's bytes **is** reported, and the
finding says so — "observed in the file; the file was not decoded as a certificate". An earlier
version of this paragraph promised that a malformed certificate yields nothing; an independent
analysis put a valid RSA identifier into arbitrary bytes and got a finding, which is what the
code measures. For a certificate register — issuer, validity, the device — this tool is the wrong
instrument and says so: that data comes from a structural parser or an external inventory.

From 0.32.0 an EC key's **curve is named** from its named-curve identifier — P-256
(`1.2.840.10045.3.1.7`), P-384 (`1.3.132.0.34`), P-521 (`1.3.132.0.35`) from RFC 5480 §2.1.1.1,
secp256k1 (`1.3.132.0.10`) from SEC 2 v2.0 — as `curve` and `key_size` on the EC finding. Before,
the curve identifier was swallowed by `id-ecPublicKey`, and a P-384 key read as "EC".

From 0.49.0 an **ssh.com SSH2 private key** (`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`, four
dashes; OpenSSH keeps one as `regress/rsa_ssh2.prv`) is read: the family from the blob's key type
(`if-modn{...}` RSA, `dl-modp{...}` DSA) and, for an unencrypted RSA key, the size of its
modulus; an encrypted one says `key_unread: password_protected`. Until 0.48.0 the file was
`type_not_claimed`.

From 0.45.0 an **OpenSSH private key** (`-----BEGIN OPENSSH PRIVATE KEY-----`) names its
family: the openssh-key-v1 format (OpenSSH `PROTOCOL.key`) keeps the public key in the clear
ahead of the encrypted part, so the key type (`ssh-ed25519`, `ecdsa-sha2-nistp384`, `ssh-rsa`
with its modulus size, the `sk-` variants) is read even when the key has a passphrase. Until then
it was "Embedded private key material" with no family. A **base64 certificate in a Kubernetes
TLS Secret** (`tls.crt: LS0tLS1CRUdJTi...`, the base64 of a PEM block) is decoded and parsed
at the line of the value; until 0.45.0 the file was read and gave nothing. Both from QCI's CBOM-Benchmark 2.6.6 (rows 467,
469). From 0.63.0 a **private key** there is a row too (`private key in a Kubernetes Secret`): any
base64 value of a Secret's `data`, whatever its name, that decodes to a key, in YAML or JSON, with
its family and size. The value is never quoted. The empty frame of a key gives none; a manifest
inside a Markdown file is not read.

From 0.33.0 an RSA key's **size** is read the same way, from its public key: the modulus in a
SubjectPublicKeyInfo whose algorithm is `rsaEncryption` (RFC 3279 §2.3.1, RFC 8017 A.1.1) and in
an `RSA PUBLIC KEY` block, as `key_size` on the RSA finding, so it reaches `algorithm_key_sizes`
and the CBOM. Before, a certificate's RSA key was named and never sized. An issuer's RSA
signature on a certificate whose own key is EC gets no size — the issuer's key is not in it — and
a private key is not read for its size. On certbot the smallest RSA size becomes 512 bits (test
certificates in `acme/…/testdata`, checked with `openssl x509 -text`); on OpenSSH nothing moves.

And **a private key recoverable from its public key is a finding of its own**, under
`evidence.weak_keys` ("private key recoverable"), with the curve and the scalar: every
uncompressed EC public point the scan can locate is compared with k·G for every k ≤ 256. The
eight keys in a post of 22 Oct 2026 all had k < 256, one of them 4·G on P-384, and before this
release that certificate scanned exactly like one with a random key (raised by Bill Buchanan;
the check is Israr Ahmed's). Where the point is located, without parsing X.509: a DER BIT STRING
`00 04 X Y` of the key's curve size (SubjectPublicKeyInfo in a certificate, a public key, SEC 1
`EC PRIVATE KEY`, PKCS#8) and OpenSSH's `nistp256/384/521` encoding (a `.pub` line, an
`openssh-key-v1` private key file). P-256, P-384, P-521 and secp256k1; curve parameters from SEC 2
v2.0, agreeing with RFC 5903 §3. **Not checked**: compressed points, keys inside encrypted
containers (PKCS#12, encrypted PEM), other curves (brainpool, Ed25519 and X25519 keys), points
quoted in source code or in a `known_hosts`/`authorized_keys` line read as configuration, and any
scalar above 256 — the bound is the finding's, and a key with scalar 257 is not reported.
From 0.40.0 the bound is said where the check ran, found or not (row 154): `weak_key_check`
gives `bound: 256`, the number of EC public keys compared and "checked up to 256", and the CBOM
carries `qrp:weak_key_check:bound`. Where no EC public key was read it is `null`.
Debian's weak OpenSSL keys and ROCA are a different family of weak key and are not checked. The
table is built once per curve (four curves: 39 ms) and a key costs a lookup: on OpenSSH's 130 key
and certificate files the check took 3 ms. In the CBOM each weak key is a
`related-crypto-material` component, `EC key on P-384 with private scalar 4`.

**Configuration** — `nginx.conf`, `sshd_config`, `openssl.cnf`, `swanctl.conf`, `.ini`,
`.toml`, `.properties`, `.hcl`, `.json`, and any YAML that is not a manifest. This is where a TLS or SSH hybrid
group is chosen: `X25519MLKEM768` and `mlkem768x25519-sha256` are almost never strings in code.
IKE proposal syntax is read here too — `ecp384` is NIST P-384, `modp2048` is group 14.
From 0.32.0 also `.zone` files, and the DNS size budget of a BIND configuration: `max-udp-size`
(the largest UDP response BIND sends) and `edns-udp-size` (the buffer it advertises for responses
it receives) are protocol assets with `protocol: "dns"`, `udp_setting` and `udp_size`. Both
default to 1232 bytes (BIND 9 ARM); a file with a `dnssec-policy` that does not set
`max-udp-size` gets that default as an asset with `default_applied: true`, at the
`dnssec-policy` line.

**OPC UA SecurityPolicies.** Each of the 30 SecurityPolicy URIs in the OPC Foundation profile
database (UACore 1.05, read 7 Oct 2026) names the algorithms it rests on — RSA, ECDSA+ECDH,
Ed25519/X25519, Ed448/X448 or RSA with finite-field DH; SHA-1 for Basic128Rsa15 and Basic256 —
and no post-quantum one exists. A URI (`http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256`)
or a stack's own identifier — .NET `SecurityPolicies.X`, open62541 `UA_SecurityPolicy_X(` /
`UA_ServerConfig_addSecurityPolicyX(`, asyncua `SecurityPolicyType.X_Sign…` and
`set_security_string("X,…`, Milo/node-opcua `SecurityPolicy.X`, gopcua `SecurityPolicyURIX`,
Node-RED `"secpol"` — gives those families, and the policy itself as a protocol asset
(`protocol: "opcua"`) with `policy_status` and `deprecated`: ten are `Deprecated` in the database
(Basic128Rsa15, Basic256, the six un-suffixed ECC policies and two interim names). For the six ECC
ones the .NET stack disagrees (`IsDeprecated = false`) and the asset says so; a policy without the
attribute is "not marked deprecated", not "released". Stack-only names (`Https`, `Basic192` …) are
named with no algorithm claimed. A bare `Basic256Sha256` or `None` never matches. **`.xml` and
`.json5` are read only when the file contains a SecurityPolicy URI** — a .NET `*.Config.xml`, an
open62541 `*.json5` — and declared as `claimed_types.config_when_naming_opcua_security_policy`;
every other XML stays `type_not_claimed`, so coverage on trees without OPC UA does not move.
Raised by Ogochukwu Friday Ikwuogu.

**AWS load-balancer TLS policies, and the one you get by writing none.** An `ELBSecurityPolicy-…`
name — Terraform `ssl_policy`, CloudFormation `SslPolicy`, CDK `elbv2.SslPolicy.X` — is read
against the 45 policies on AWS's ALB and NLB pages: every one offers classical (EC)DHE (`ECDH`),
the 13 `…PQ-2025-09` ones add hybrid ML-KEM, and those with RSA key-transport suites name `RSA`;
the policy is a protocol asset with `allows_versions`, `post_quantum` and `deprecated` (TLS 1.0 or
1.1 allowed). **A Terraform `aws_lb_listener`/`aws_alb_listener` or a CloudFormation
`AWS::ElasticLoadBalancingV2::Listener` that serves HTTPS or TLS and names no policy gets
`ELBSecurityPolicy-2016-08`**, AWS's documented default for the CLI, CloudFormation, the CDK and
the API (Terraform sends none) — TLS 1.0–1.2, RSA key transport, no post-quantum group — with
`default_applied: "default applied because ssl_policy is absent"`, `basis: provider_default` and
evidence kind `default`. The console default is a PQ policy; that difference is the point (raised
by Vladimir Mikhalev, whose probe — explicit `2016-08`, and no `ssl_policy` — gave 0 findings
both ways until this release). Only a top-level `protocol` counts: the `redirect { protocol =
"HTTPS" }` inside an HTTP listener does not make it an HTTPS listener, and `ssl_policy = var.x` is
not absent. An unknown name, and CDK `LEGACY` (on neither AWS page), claim no algorithm; from
0.38.0 an unknown `ELBSecurityPolicy-*` name set as a listener's policy is named as a TLS asset
with `policy_known: false`, so the listener does not drop out.

**IKEv2 fragmentation, where the configuration carries post-quantum.** An ML-DSA signature lands
in IKE_AUTH, and draft-ietf-ipsecme-ikev2-pqc-auth makes RFC 7383 fragmentation a MUST for it;
RFC 9370 puts additional key exchanges in IKE_INTERMEDIATE so they can be fragmented. So where a
strongSwan, Libreswan, Cisco, FortiOS, Junos or OpenBSD iked configuration carries a post-quantum
family, a protocol asset (`protocol: "ike"`) names `fragmentation` — `enabled`, `disabled`, the
value as written, or `not_found` in the files read — and `fragmentation_default` as each product
documents it: strongSwan yes since 5.5.1, Libreswan yes (5.4), FortiOS enable (7.6.6), Junos
enabled, iked `nofragmentation`. A file rarely carries the version, so a default is said as
documented, never as what the box does. **Cisco's is "default not confirmed"**: IOS XE and ASA
document opposite defaults and the platform is not in the file. FortiOS's numeric `set addkeN 36`
is read as ML-KEM (35–37), and 1080–1094 as Kyber, FrodoKEM, BIKE and HQC. Raised by Saqib Ahmad.

**Quantum-resistant mechanisms, not only algorithms** — RFC 8784 mixes a postquantum preshared
key into IKEv2 key derivation, so a tunnel resists a quantum adversary with no post-quantum
algorithm present. A scanner matching algorithm names cannot see that by construction, and
would report a protected deployment as `classical_only`. PPK is matched by the directives that
switch it on and classified as `quantum_resistant_mechanism` — deliberately not `pqc_ready`,
because a preshared key is not ML-KEM. Whether it holds depends on the entropy of the key and
on out-of-band distribution, neither of which is visible in a file, and the finding says so.
From 0.49.0 (row 526) a PPK whose secret is written in a swanctl.conf `secrets` block
(`ppk<suffix> { secret = 0x... }`, hex, `0s` base64 or a string) is committed key material in
`evidence.embedded_keys` (`type: strongSwan PPK secret`, `key_material: shared secret`, its size
where the value is hex or base64); its value is never quoted, at any `--level`. The CBOM names it
a `secret-key`. The PPK finding says `ppk_source`: the place in the files read, or "not in the
files read". Where the secret comes from otherwise -- a secrets file outside the tree, a plugin,
a QKD key management entity (an ETSI GS QKD 014 client) -- is not read.

**CI/CD pipelines** — signing commands such as `gpg --sign`, `cosign sign`, `signtool`,
`jarsigner`, `codesign`. From 0.32.0 also Secure Boot, kernel-module and IMA/EVM signing, each
from its own manual: `sbsign`, `pesign -s`/`--sign`, `kmodsign`, `evmctl sign`/`ima_sign`/
`sign_hash` and the kernel's `scripts/sign-file`; and signing commands in any `.sh` file, not
only in the pipeline files — a pipeline often only calls the release script. A step that names
its key (`openssl dgst -sign KEY`, `-inkey KEY`, `--key KEY`, signtool's `/f FILE`, the key
argument of `kmodsign` and `sign-file`) carries `signing_key`: the path, `in_tree` — whether the
scan read a key or certificate file there, from the tree's root or the script's directory — and
the families it found in it. A path written with a variable is left alone. From 0.47.0 (row 482)
`tpm2_sign`, `pkcs11-tool --sign`/`-s` and `openssl pkeyutl -sign` are signing steps too, and every
step carries `key_location`: `tpm` (tpm2_sign, or `-engine`/`-provider tpm2`), `pkcs11_token`
(pkcs11-tool, `-engine`/`-provider pkcs11`, or an RFC 7512 `pkcs11:` key URI), `kms` (cosign's
`awskms://`, `gcpkms://`, `azurekms://`, `hashivault://`), `file` (a path), or "not determined from
the line" (a keyring, a keystore, a variable, `k8s://`, `env://`). From 0.49.0 (row 519) a
source row on a KMS SDK call carries `key_location: kms` too: boto3's KMS parameters
(`SigningAlgorithm=`, `EncryptionAlgorithm=`, `KeyAgreementAlgorithm=`, `KeySpec=`) in a file that
makes a boto3 `kms` client, or an Azure Key Vault algorithm enum in a file that imports its
cryptography client; the CBOM tags the occurrence `[key: kms]`. azure-keyvault-keys' lower-case
members (`SignatureAlgorithm.rs256`, `.ps256`, `.es256`, `.es256_k`) are read as RSA and ECDSA. A key URI is named as written,
without its query and any `pin-value`/`pin-source` attribute, so a PIN is not copied into
`signing_key`. tpm2_sign's `-s/--scheme` and pkcs11-tool's
`-m/--mechanism` give `key_algorithm` (`ECDSA, named on the line (ECDSA-SHA256)`). In the CBOM the steps
are still only counted. Raised by Ken Camp. Whether a trust anchor can be rotated in the field is
not in any file and is not inferred: that is the platform owner's statement.

**Infrastructure as code** — Terraform and Kubernetes key algorithms, and private key material
committed by mistake.

**Build files, includes, test recipes and key inventories** — `Makefile`, `CMakeLists.txt`,
`.in`, `.cmake` (a build file enumerates which algorithms a tree implements at all), `.inc`
(the assembly and C fragments of implementations — OpenSSL keeps its ML-DSA there), `.t` (Perl
test recipes: tests are code, and skipping them quietly is exactly what this tool argues
against), and `known_hosts` / `authorized_keys`, where the key type is named on every line.

**Not read, on purpose** — documentation: `.txt`, `.md`, `.pod`, `.rst`. Measured across five
real repositories, reading them would have added more than 11,000 "findings" from help texts
and changelogs. An algorithm mentioned in prose is not a deployment. The boundary is pinned by
a test, so it is a declared scope rather than a silent skip — the same standard this tool asks
of others. Binaries and images are not read either.

**Accidents of the alphabet are not findings** — a match inside a long hexadecimal or base64
run does not count. A NIST test vector in OpenSSH spells `ed448` inside its message bytes.

Real run against [OpenZeppelin's contracts](https://github.com/OpenZeppelin/openzeppelin-contracts)
(711 files, about five seconds):

```json
{
  "detected_algorithms": ["ECDSA", "RSA"],
  "summary": {
    "quantum_vulnerable_count": 2,
    "pqc_ready_count": 0,
    "highest_severity": "high",
    "pqc_readiness": "classical_only"
  }
}
```

### Smaller readings added in 0.45.0

- **`openssl.cnf` settings** (row 464): `default_bits` in `[req]` is the RSA size `openssl req`
  uses when none is given (req(1)), `default_md` the signing digest (req(1), ca(1); named only
  where it is a digest reported elsewhere: sha1, md5, md4, md2, sha224), and `MinProtocol` /
  `MaxProtocol` the lowest / highest TLS version allowed (SSL_CONF_cmd(3)). `.cnf` files only.
- **`sshd_config` and `ssh_config` variants** (row 468): `sshd_config_pq`,
  `sshd_config.bastion`, `ssh_config-prod`, `bastion.sshd_config` are read as the file they are.
  OpenSSH's manual pages (`sshd_config.5`, `ssh_config.0`) are not configuration and stay
  `type_not_claimed`.
- **MD5 quoted alone** (row 466): `digest("MD5", data)`, `AUDIT_DIGEST = "md5"` — as SHA-1
  quoted alone already was. A longer string (`"md5sum"`, a message) is not.
- **The blind-spot audit of 0.48.0** (row 528): AWS KMS `RSASSA_PSS_SHA_*` and
  `RSASSA_PKCS1_V1_5_SHA_*` are RSA; `ECC_SECG_P256K1` is secp256k1, no longer P-256; Google Cloud
  KMS's `CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256` (and its RSA members) and Swift's
  `kSecAttrKeyTypeRSA` are uses, not "named but not used"; an RSA size is read from
  `RSA_generate_key(1024, ...)`, paramiko `RSAKey.generate(1024)`, cfssl's one-line
  `{"algo": "rsa", "size": 1024}` and Swift's `kSecAttrKeySizeInBits: 1024`, so a 1024-bit key
  reaches `weak_count`; a private key written as a C byte array (`{0x30,0x77,...}` in a `.h` or
  `.c`) whose DER parses is in `embedded_keys`; gpg signs with `-b`/`--detach-sign`,
  `--clearsign` and a short-option cluster, after other options.
- **secp256k1** (rows 458, 460, 461): pyca's `ec.SECP256K1()` now carries the curve and 256 bits
  (python-ecdsa's `SECP256k1` already did); a line naming two curves names none. ethers,
  btcec, bitcoinjs-lib, ECPair, ecrecover and the JSON-RPC signing calls carry secp256k1 too;
  `web3` alone does not (@solana/web3.js signs with Ed25519). `eth_keys` and `eth_account` are
  named as ECDSA (secp256k1).
- **A default beside an environment read** (row 440):
  `mech = os.environ.get("HSM_SIGN_MECH", "RSA-PSS")` keeps the RSA finding — the default is
  what runs when nothing is set — and is now also a place in `chosen_outside_files` with
  `default`, `default_family` and `overridable: true` (Python `os.environ.get`/`os.getenv`,
  Node `process.env.X || "..."` / `?? "..."`, shell `${X:-...}`). A default that names no
  algorithm (`us-east-1`) is not a place.
  From 0.47.0, in a `CMakeLists.txt` or `*.cmake` file `${name}` is a CMake variable, set in the
  build, and is not a place; `$ENV{name}` is (row 505).
  From 0.54.0 (row 560) the same holds for each documented placeholder default:
  - Spring's `${name:default}`, in YAML, `.properties` and `@Value`;
  - the shell's `${p:-w}`, `${p-w}`, `${p:=w}` and `${p=w}`;
  - Compose's `${VAR:-d}` and `${VAR-d}`.

  `:?`, `?`, `:+` and `+` give no default. In a shell script `${X:w}` is a substring, so it is not
  read as Spring's form there.
- **gpg key generation** (row 557, 0.54.0): the algo string of `--quick-generate-key`,
  `--quick-gen-key` and `--quick-add-key` (rsa[N], dsa[N], elg, ed25519, cv25519, ed448, cv448 and
  the ECC curves) is read, with its size and curve. So are `--default-new-key-algo` and the
  `--generate-key --batch` parameter file (`Key-Type`, `Key-Length`, `Key-Curve`). `default`,
  `future-default`, `-` and `pqc` name no family.
- **Where a Python module is reached from** (row 554, 0.54.0): an occurrence inside a module of the
  tree carries `reached_from`. That is up to ten places in other files read that import the
  top-level function or class it is in and call it, or the import line where no call is seen. It
  also carries `reached_from_count`, and `reached`, which says the list is static and can be short:
  a call through another name, a re-export or `importlib` is not followed. It also says a place can
  be wrong: an import is matched by name, so `import jwt` meant for an installed module, beside a
  local `jwt.py` of the same name, links the local file.
- **A JOSE token with no verified signature** (row 594, 0.54.0): the family `JWT-unverified`,
  classified `deprecated_weak`, severity high and not quantum vulnerable. It covers an Unsecured
  JWS (`alg: none`) accepted or made, and a token read without verifying its signature, in these
  libraries: PyJWT, python-jose, jsonwebtoken, jose (panva), Nimbus, jjwt and golang-jwt. A JWT
  algorithm setting set to `none` counts too. `none` counts only inside an algorithm setting or
  argument.
  A library is read through any name the file binds it to (named import, alias, destructured
  require), and `jws` is in the class. A decode that a verification follows in the same block
  carries `verified_after`: the row says the line reads the token unverified, not that the token is
  accepted unverified. Such a row is a SARIF `note`, not a `warning`. Where every `JWT-unverified`
  row carries `verified_after`, the finding is low with `verified_after_only: true` and is not
  counted in the summary (`weak_count`, `highest_severity`); one row without it keeps it high.
  From 0.49.0 (row 528, audit #7) a JOSE name as the default (`os.environ.get('JWT_ALG',
  'ES256')`, `process.env.JWT_ALG || 'RS256'`) is a place too: RS/PS = RSA, ES = ECDSA, EdDSA.
- **Which environment reads are places** (row 528, audit #6). Until 0.49.0 only the variable on
  the left decided: `JWT_ALG = os.getenv("JWT_ALG")` was a place and `ALG2 = os.environ["JWT_ALG"]`
  was not, and Go's `os.Getenv` never was. From 0.49.0 the name of the environment variable read
  decides as well (`os.environ[...]`, `os.getenv`, `getenv`, Go `os.Getenv`/`os.LookupEnv`,
  `System.getenv`, `Environment.GetEnvironmentVariable`, `process.env.X`), by the same setting
  words (cipher, curve, kex, groups, a `*_ALG`/`*_ALGORITHM`, key size, TLS version); a variable
  that holds a secret or a location (`*_KEY`, `*_SECRET`, `*_FILE`, `*_PATH`, `*_URL`) is not one.
- **Signing done elsewhere** (row 528, audit #17, decided 17.11): a signature made by a remote
  service or an agent is a place in `chosen_outside_files` with `kind: remote_signing` and
  `key_location` (`kms`, `vault`, `ssh_agent`): boto3 KMS `sign(KeyId=...)` without an algorithm
  written on the line, Google Cloud KMS `asymmetric_sign`, HashiCorp Vault `transit/sign/` by an
  HTTP or client write and hvac `transit.sign_data`, paramiko ssh-agent `sign_ssh_data`. No family
  is claimed. A KMS call that writes the algorithm (`SigningAlgorithm='ECDSA_SHA_256'`) is a row,
  as before. Not read for this: other SDKs, Azure Key Vault without an algorithm, a signing
  service behind a URL of its own.
- **A time-stamp from an authority** (row 536, 0.51.0). An RFC 3161 request is a place with
  `kind: remote_timestamp` and `key_location: tsa`: the authority signs the token with its own key
  and algorithm, outside the files. Read: `openssl ts -query` (not `-reply`, which signs with a
  local key, nor `-verify`, nor `-query -in req.tsq`, which prints a request made before),
  rfc3161ng `RemoteTimestamper(...)`, Bouncy Castle `.generate(...)` on a variable declared as a
  `TimeStampRequestGenerator` (not TimeStampTokenGenerator, the authority's own signing), .NET
  `Rfc3161TimestampRequest.CreateFromData` / `CreateFromHash` (the hash read inside the call). The hash of the request's messageImprint is chosen here, by the requester, and
  the place says it as `hash_choice` -- `sha256` from `-sha256` or `hashname='sha256'`,
  `TSPAlgorithms.SHA256`, `HashAlgorithmName.SHA384` -- a digest name from a fixed list only. Only where the whole request was read and none
  is written does it say `default of the OpenSSL in use` (openssl-ts(1): SHA-256 in 3.0, SHA-1 in
  1.1.1) or `default of the rfc3161ng in use`; no version's default is assumed. A hash written as a
  variable or any other name is `set in the request, not read as a value`; a call that goes on past the lines read says
  so. `hash_choice` never carries source text. A weak hash there (`-sha1`) is said as written; it is not
  a finding. No family is claimed.

### Which library, and which version of it

`qrp-mcp algorithms` lists the families this version detects, and `qrp-mcp algorithms NAME` the
libraries and calls it reads for a family, a library or part of a call (from 0.63.0).

The table is generated from the catalogue of closed operations (`src/qrp_mcp/data/operations`) by
`scripts/gen_library_table.py`; a test fails when the two differ.

- *Version read* is the version in the address of the documentation each spelling was read from.
  "Not stated" is an address without one; "branch" and "latest" are pages that move.
- *Operations closed* counts the documented spellings of that library tested one by one.
- *Operations not closed* are the other operations known for that ecosystem, with no spelling from
  this library in the catalogue. The library may not have the operation at all, and rules outside
  the catalogue may still read it.
- There is no percentage: the catalogue does not hold how many calls each library documents, so
  there is no denominator to divide by.

<!-- library-table: generated by scripts/gen_library_table.py; do not edit -->

| Library or tool | Ecosystem | Version read | Operations closed (spellings) | Operations not closed |
|---|---|---|---|---|
| .NET | CI | not stated | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| .NET | NET | not stated | `apiname` 71, `keysize` 38, `rng_source` 4, `sign` 21, `symhash` 25 | `ciphers`, `external`, `keyfile`, `protover`, `tlsgroups`, `usectx` |
| @noble/post-quantum | JS | 0.8.1 | `apiname` 9 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| actions/attest | CI | branch main | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| algorand/falcon | Go | branch main | `pqc` 3 | `apiname`, `external`, `sign`, `vrf` |
| alloy-signer | Rust | latest | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| alloy-signer-local | Rust | latest | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| Android | Java | not stated | `keysize` 3, `tlsend_android` 4 | `apiname`, `ciphers`, `encrypt`, `external`, `keyfile`, `pqc`, `protover`, `symhash`, `tlsend` |
| anza-xyz/kit | JS | branch main | `apiname` 3 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| apache/couchdb | services | commit 6e5ad2a | `protover` 1 | none known |
| apache/maven-site | Java | commit 7c9eeca | `external` 3 | `apiname`, `ciphers`, `encrypt`, `keyfile`, `keysize`, `pqc`, `protover`, `symhash`, `tlsend` |
| Apple codesign | CI | not stated | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| Apple CryptoKit | Swift | not stated | `symhash` 6 | `external`, `keysize` |
| ark-bn254 | Rust | latest | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| arkworks-rs/groth16 | Rust | branch master | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| auth0/node-jsonwebtoken | JS | branch master | `sign_unverified` 5 | `apiname`, `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| Bash | CI | not stated | `external_placeholder` 2 | `apiname`, `encrypt`, `external`, `keysize`, `sign`, `symhash`, `usectx` |
| bitcoinjs/bip32 | JS | branch master | `apiname` 2 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| bitcoinjs/tiny-secp256k1 | JS | branch master | `apiname` 5 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| bnb-chain/tss-lib | Go | branch master | `apiname` 2 | `external`, `pqc`, `sign`, `vrf` |
| Bouncy Castle (Java) | Java | branch main, not stated | `apiname` 67, `keysize` 1 | `ciphers`, `encrypt`, `external`, `keyfile`, `pqc`, `protover`, `symhash`, `tlsend` |
| brianloveswords/node-jws | JS | branch master | `sign_unverified` 2 | `apiname`, `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| C standard library | C | not stated | `rng_source` 1 | `apiname`, `ciphers`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `sign`, `tlsgroups`, `usectx` |
| C++ standard library | C | not stated | `rng_source` 2 | `apiname`, `ciphers`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `sign`, `tlsgroups`, `usectx` |
| Caddy | nginx | not stated | `tlsend` 1, `tlsgroups` 5 | `ciphers`, `external`, `keysize`, `pqc`, `usectx` |
| cisco/hash-sigs | C | branch master | `pqc` 11 | `apiname`, `ciphers`, `external`, `keyfile`, `keysize`, `protover`, `sign`, `tlsgroups`, `usectx` |
| cisco/node-jose | JS | commit 37db9e5 | `keysize` 2 | `apiname`, `encrypt`, `protover`, `sign`, `usectx` |
| cloudflare/cfssl | PKI | branch master | `keysize` 2 | `keyfile`, `pqc` |
| com.nimbusds:nimbus-jose-jwt | Java | 9.37.3 | `sign_unverified` 2 | `apiname`, `ciphers`, `encrypt`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `symhash`, `tlsend` |
| Consensys/gnark | Go | branch master | `apiname` 4 | `external`, `pqc`, `sign`, `vrf` |
| cosmos/cosmjs | JS | branch main | `apiname` 1, `sign` 1 | `encrypt`, `keysize`, `protover`, `usectx` |
| Crypt::OpenSSL::RSA | Perl | not stated | `keysize` 1, `symhash` 2 | `apiname` |
| Crypt::PK::DH | Perl | not stated | `keysize` 2 | `apiname`, `symhash` |
| Crypt::PK::DSA | Perl | not stated | `keysize` 1 | `apiname`, `symhash` |
| Crypt::PK::ECC | Perl | not stated | `keysize` 1 | `apiname`, `symhash` |
| Crypt::PK::Ed25519 | Perl | not stated | `apiname` 2 | `keysize`, `symhash` |
| Crypt::PK::Ed448 | Perl | not stated | `apiname` 2 | `keysize`, `symhash` |
| Crypt::PK::RSA | Perl | not stated | `keysize` 1 | `apiname`, `symhash` |
| Crypt::PK::X25519 | Perl | not stated | `apiname` 2 | `keysize`, `symhash` |
| Crypt::PK::X448 | Perl | not stated | `apiname` 2 | `keysize`, `symhash` |
| curl/curl | C | commit b1ef0e1 | `protover` 11 | `apiname`, `ciphers`, `external`, `keyfile`, `keysize`, `pqc`, `sign`, `tlsgroups`, `usectx` |
| Digest | Perl | not stated | `symhash` 3 | `apiname`, `keysize` |
| Digest::file | Perl | not stated | `symhash` 3 | `apiname`, `keysize` |
| Digest::HMAC_MD5 | Perl | not stated | `symhash` 3 | `apiname`, `keysize` |
| Digest::HMAC_SHA1 | Perl | not stated | `symhash` 3 | `apiname`, `keysize` |
| Digest::MD2 | Perl | not stated | `symhash` 4 | `apiname`, `keysize` |
| Digest::MD4 | Perl | not stated | `symhash` 4 | `apiname`, `keysize` |
| Digest::MD5 | Perl | not stated | `symhash` 4 | `apiname`, `keysize` |
| Digest::MD5::File | Perl | not stated | `symhash` 9 | `apiname`, `keysize` |
| Digest::Perl::MD5 | Perl | not stated | `symhash` 3 | `apiname`, `keysize` |
| Digest::SHA | Perl | not stated | `symhash` 7 | `apiname`, `keysize` |
| Digest::SHA1 | Perl | not stated | `symhash` 5 | `apiname`, `keysize` |
| Digest::SHA::PurePerl | Perl | not stated | `symhash` 7 | `apiname`, `keysize` |
| digitalbazaar/forge | JS | commit e64c76b | `keysize` 3 | `apiname`, `encrypt`, `protover`, `sign`, `usectx` |
| Docker Compose | CI | not stated | `external_placeholder` 4 | `apiname`, `encrypt`, `external`, `keysize`, `sign`, `symhash`, `usectx` |
| eccrypto | JS | 1.1.6 | `apiname` 5 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| eclipse-mosquitto/mosquitto | services | commit a196c2b | `protover` 6 | none known |
| ed25519 | JS | 0.0.5 | `apiname` 3 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| ed25519-dalek | Rust | 2 | `apiname` 3 | `keysize`, `pqc`, `protover`, `vrf` |
| elliptic | JS | 6.6.1 | `apiname` 10 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| eth-account | Py | stable | `apiname` 6 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| ethereum/c-kzg-4844 | JS | branch main | `apiname` 3 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| ethereum/eth-keys | Py | branch main | `apiname` 1 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| ethereum/py_ecc | Py | branch main | `apiname` 1 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| ethereum/RIPs | Solidity | branch master | `sign` 1 | `pqc` |
| ethers | JS | not stated | `apiname` 7 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| ethers-signers | Rust | latest | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| fips203 | Rust | 0.4.3 | `apiname` 3 | `keysize`, `pqc`, `protover`, `vrf` |
| fips204 | Rust | 0.4.6 | `apiname` 3 | `keysize`, `pqc`, `protover`, `vrf` |
| github.com/cloudflare/circl | Go | not stated | `apiname` 2 | `external`, `pqc`, `sign`, `vrf` |
| github.com/cometbft/cometbft | Go | not stated | `sign` 2 | `apiname`, `external`, `pqc`, `vrf` |
| github.com/ethereum/go-ethereum | Go | not stated | `apiname` 8 | `external`, `pqc`, `sign`, `vrf` |
| github.com/golang-jwt/jwt | Go | not stated | `sign_unverified` 3 | `apiname`, `external`, `pqc`, `sign`, `vrf` |
| GnuPG and Libgcrypt | C | not stated | `apiname` 6 | `ciphers`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `sign`, `tlsgroups`, `usectx` |
| GnuPG and Libgcrypt | CI | not stated | `keysize_gpg` 13, `sign` 3 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| GnuTLS | C | not stated | `apiname` 20, `protover` 7 | `ciphers`, `external`, `keyfile`, `keysize`, `pqc`, `sign`, `tlsgroups`, `usectx` |
| Go standard library | Go | not stated | `apiname` 21, `external` 4, `pqc_standalone` 8, `rng_source` 6 | `pqc`, `sign`, `vrf` |
| Go toolchain | Go | not stated | `external` 11 | `apiname`, `pqc`, `sign`, `vrf` |
| golang.org/x/crypto | Go | not stated | `apiname` 3 | `external`, `pqc`, `sign`, `vrf` |
| google/keytransparency | Go | branch master | `vrf` 2 | `apiname`, `external`, `pqc`, `sign` |
| gradle/gradle | Java | commit 5d44b26 | `external` 8 | `apiname`, `ciphers`, `encrypt`, `keyfile`, `keysize`, `pqc`, `protover`, `symhash`, `tlsend` |
| grafana/grafana | services | commit b587018 | `protover` 2 | none known |
| HAProxy | nginx | 3.0 | `tlsend` 5, `tlsgroups` 4 | `ciphers`, `external`, `keysize`, `pqc`, `usectx` |
| haproxy/haproxy | services | commit f2b9791 | `protover` 15 | none known |
| hashicorp/consul | services | commit cddc618 | `protover` 4 | none known |
| herumi/bls-eth-go-binary | Go | branch master | `apiname` 2 | `external`, `pqc`, `sign`, `vrf` |
| Hyperledger Fabric CA | PKI | latest | `keysize` 2 | `keyfile`, `pqc` |
| iden3/circomlib | circom | commit 8852c3b | `apiname` 4, `sign` 4 | none known |
| iden3/snarkjs | CI | branch master | `apiname` 3 | `encrypt`, `external`, `keysize`, `sign`, `symhash`, `usectx` |
| iden3/snarkjs | JS | branch master | `apiname` 2 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| io.jsonwebtoken:jjwt-api | Java | 0.12.6 | `sign_unverified` 4 | `apiname`, `ciphers`, `encrypt`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `symhash`, `tlsend` |
| Java SE (JCA) | CI | 21 | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| Java SE (JCA) | Java | 21, branch jdk-21+35 | `apiname` 124, `external` 7, `keysize` 52, `rng_source` 11 | `ciphers`, `encrypt`, `keyfile`, `pqc`, `protover`, `symhash`, `tlsend` |
| jedisct1/libsodium.js | JS | branch master | `apiname` 1 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| jsencrypt | JS | 3.5.4 | `apiname` 5 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| kem | Rust | 0.3.0-pre.0 | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| kjur/jsrsasign | JS | commit 46a6461 | `keysize` 2 | `apiname`, `encrypt`, `protover`, `sign`, `usectx` |
| Kubernetes | PKI | not stated | `keyfile` 2 | `keysize`, `pqc` |
| kubernetes/website | services | commit 81debb7 | `protover` 5 | none known |
| leanEthereum/leanSig | Rust | branch main | `pqc` 1 | `apiname`, `keysize`, `protover`, `vrf` |
| Legrandin/pycryptodome | Py | branch master | `apiname` 10 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| liboqs | C | not stated | `pqc` 677 | `apiname`, `ciphers`, `external`, `keyfile`, `keysize`, `protover`, `sign`, `tlsgroups`, `usectx` |
| Libreswan | IPsec | not stated | `ike` 19 | `keysize`, `symhash` |
| libsodium | C | not stated | `apiname` 15 | `ciphers`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `sign`, `tlsgroups`, `usectx` |
| libsodium | JS | not stated | `apiname` 5 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| lighttpd | services | not stated | `protover` 4 | none known |
| Linux (man-pages) | C | not stated | `rng_source` 4 | `apiname`, `ciphers`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `sign`, `tlsgroups`, `usectx` |
| M2Crypto | Py | latest | `keysize` 4 | `apiname`, `encrypt`, `external`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| Mbed TLS | C | 3.6.2, commit 107ea89, commit 5e146ad | `apiname` 33, `keysize` 9, `protover` 14 | `ciphers`, `external`, `keyfile`, `pqc`, `sign`, `tlsgroups`, `usectx` |
| minisign | CI | not stated | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| ml-dsa | Rust | 0.1.0-rc.2, 0.1.3 | `apiname` 3 | `keysize`, `pqc`, `protover`, `vrf` |
| ml-kem | Rust | 0.2 | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| mlkem | JS | 2.3.1 | `apiname` 3 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| MongoDB | services | not stated | `protover` 4 | none known |
| mtrojnar/stunnel | services | commit 1c06022 | `protover` 5 | none known |
| nats-io/nats.docs | services | commit f115bec | `protover` 4 | none known |
| nginx | nginx | not stated | `tlsend` 18, `tlsgroups` 8 | `ciphers`, `external`, `keysize`, `pqc`, `usectx` |
| node-forge | JS | 1.6.0 | `apiname` 9 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| node-rsa | JS | 2.1.0 | `apiname` 6 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| Node.js | JS | not stated | `rng_source` 2 | `apiname`, `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| nodejs/node | JS | commit cf6b5c2 | `keysize` 28 | `apiname`, `encrypt`, `protover`, `sign`, `usectx` |
| notaryproject/notaryproject.dev | CI | branch main | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| NuGet | NET | not stated | `sign` 1 | `apiname`, `ciphers`, `external`, `keyfile`, `keysize`, `protover`, `symhash`, `tlsgroups`, `usectx` |
| NumPy | Py | stable | `rng_source` 1 | `apiname`, `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| openpgp | JS | 6.4.0 | `apiname` 1 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| OpenSC/OpenSC | CI | branch master | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| OpenSSH | CI | not stated | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| OpenSSH | SSH | not stated | `ssh` 69 | `keyfile`, `keysize`, `pqc` |
| OpenSSL | C | 3.0, branch master, commit 4ec9ca5 | `apiname` 40, `ciphers` 270, `keysize` 46, `protover` 48, `rng_source` 4 | `external`, `keyfile`, `pqc`, `sign`, `tlsgroups`, `usectx` |
| OpenSSL | CI | 3.0, 3.5 | `sign` 2, `symhash` 27 | `apiname`, `encrypt`, `external`, `keysize`, `usectx` |
| OpenSSL | PKI | 3.0 | `keyfile` 5 | `keysize`, `pqc` |
| OpenSSL | nginx | 3.5 | `tlsgroups` 8 | `ciphers`, `external`, `keysize`, `pqc`, `tlsend`, `usectx` |
| OpenVPN/openvpn | OpenVPN | branch master | `tlsgroups` 4 | `ciphers` |
| OpenZeppelin/openzeppelin-contracts | Solidity | branch master | `sign` 13 | `pqc` |
| panva/jose | JS | branch main, commit 58bb92a | `keysize` 1, `sign_unverified` 2 | `apiname`, `encrypt`, `protover`, `sign`, `usectx` |
| Paramiko | Py | stable | `keysize` 2 | `apiname`, `encrypt`, `external`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| paramiko/paramiko | Py | branch main | `apiname` 5 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| paulmillr/noble-curves | JS | 1.9.7, branch main | `apiname` 16 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| paulmillr/noble-ed25519 | JS | branch main | `apiname` 8 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| petertodd/python-bitcoinlib | Py | branch master | `apiname` 1 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| PHP | PHP | not stated | `rng_source` 4 | `apiname`, `keysize`, `protover` |
| pip | Py | stable | `external` 4 | `apiname`, `encrypt`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| postgres/postgres | services | commit 6304632 | `protover` 8 | none known |
| PowerShell | NET | not stated | `keysize` 4, `sign` 1, `symhash` 1 | `apiname`, `ciphers`, `external`, `keyfile`, `protover`, `tlsgroups`, `usectx` |
| processone/docs.ejabberd.im | services | commit f9e9545 | `protover` 2 | none known |
| prometheus/prometheus | services | commit 7086161 | `protover` 8 | none known |
| ProtonMail/go-ecvrf | Go | branch master | `vrf` 2 | `apiname`, `external`, `pqc`, `sign` |
| pyca/cryptography | Py | latest | `keysize` 6 | `apiname`, `encrypt`, `external`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| pyca/pynacl | Py | branch main | `apiname` 7 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| PyCryptodome | Py | not stated | `keysize` 3 | `apiname`, `encrypt`, `external`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| PyJWT | Py | stable | `sign_unverified` 1 | `apiname`, `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| pyOpenSSL | Py | latest | `keysize` 1 | `apiname`, `encrypt`, `external`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| Python packaging | Py | latest | `external` 3 | `apiname`, `encrypt`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| Python standard library | Py | not stated | `external` 7, `rng_source` 7 | `apiname`, `encrypt`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| python-rsa | Py | not stated | `keysize` 1 | `apiname`, `encrypt`, `external`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| redis/redis | services | commit 74b289a | `protover` 5 | none known |
| ring | Rust | 0.17 | `apiname` 4 | `keysize`, `pqc`, `protover`, `vrf` |
| rsa | Rust | 0.9.8 | `apiname` 5 | `keysize`, `pqc`, `protover`, `vrf` |
| Ruby OpenSSL gem | Ruby | commit e3c236b | `encrypt` 9, `keysize` 47, `sign` 21 | `apiname`, `protover` |
| RubyCrypto/rbnacl | Ruby | commit 5204e97 | `apiname` 13 | `encrypt`, `keysize`, `protover`, `sign` |
| rust-bitcoin/rust-secp256k1 | Rust | branch master | `apiname` 3 | `keysize`, `pqc`, `protover`, `vrf` |
| rzcoder/node-rsa | JS | commit becc9f6 | `keysize` 2 | `apiname`, `encrypt`, `protover`, `sign`, `usectx` |
| saltstack/libnacl | Py | branch master | `apiname` 4 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| secp256k1 | JS | 5.0.2 | `apiname` 5 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| setuptools | Py | latest | `external` 4 | `apiname`, `encrypt`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| sigstore/cosign | CI | branch main | `sign` 2 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| sigstore/gh-action-sigstore-python | CI | branch main | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| slh-dsa | Rust | latest | `pqc` 1 | `apiname`, `keysize`, `protover`, `vrf` |
| solana-foundation/solana-web3.js | JS | branch maintenance | `apiname` 2 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| solana-keypair | Rust | latest | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| sphincs/pyspx | Py | branch master | `pqc` 2 | `apiname`, `encrypt`, `external`, `keysize`, `protover`, `sign`, `symhash`, `usectx` |
| Spring | Java | not stated | `external_placeholder` 2 | `apiname`, `ciphers`, `encrypt`, `external`, `keyfile`, `keysize`, `pqc`, `protover`, `symhash`, `tlsend` |
| strongSwan | IPsec | latest | `ike` 35 | `keysize`, `symhash` |
| supranational/blst | Go | branch master | `apiname` 4 | `external`, `pqc`, `sign`, `vrf` |
| supranational/blst | Rust | branch master | `apiname` 1 | `keysize`, `pqc`, `protover`, `vrf` |
| sybrenstuvel/python-rsa | Py | branch main | `apiname` 6 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| tlsfuzzer/python-ecdsa | Py | branch master | `apiname` 8 | `encrypt`, `external`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| tpm2-software/tpm2-tools | CI | branch master | `sign` 1 | `apiname`, `encrypt`, `external`, `keysize`, `symhash`, `usectx` |
| travist/jsencrypt | JS | commit a0ae319 | `keysize` 1 | `apiname`, `encrypt`, `protover`, `sign`, `usectx` |
| trbs/rfc3161ng | Py | branch master | `external` 2 | `apiname`, `encrypt`, `keysize`, `pqc`, `protover`, `sign`, `symhash`, `usectx` |
| tweetnacl | JS | 1.0.3 | `apiname` 11 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| varnish/hitch | services | commit c5c2e75 | `protover` 5 | none known |
| vyperlang/vyper | Vyper | branch master | `apiname` 2, `sign` 1 | none known |
| Web Crypto (MDN) | JS | not stated | `rng_source` 2 | `apiname`, `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| wevm/viem | JS | branch main | `apiname` 4 | `encrypt`, `keysize`, `protover`, `sign`, `usectx` |
| Windows (CNG, CryptoAPI, SignTool) | NET | not stated | `apiname` 30, `keysize` 12, `sign` 1, `symhash` 1 | `ciphers`, `external`, `keyfile`, `protover`, `tlsgroups`, `usectx` |
| WireGuard | IPsec | not stated | `ike` 2 | `keysize`, `symhash` |
| witnet/vrf-rs | Rust | branch master | `vrf` 2 | `apiname`, `keysize`, `pqc`, `protover` |
| wolfSSL | C | commit bdd6231, not stated | `apiname` 33, `keysize` 5, `pqc` 52, `protover` 20 | `ciphers`, `external`, `keyfile`, `sign`, `tlsgroups`, `usectx` |
| yahoo/coname | Go | branch master | `vrf` 2 | `apiname`, `external`, `pqc`, `sign` |

190 rows, 2757 spellings. 166 more come from standards (RFC, IANA, PKCS#11, YAML) and 15 have no documentation source.

<!-- library-table: end -->

### Very long lines

A test-vector line can carry tens of thousands of hex digits. Until 0.25.0 every pattern searched
through such a run before the match was thrown away as sitting inside a blob, and the cost grew
with the square of the run's length: one 9,272-digit ML-DSA vector took 2.8 s for the 48 patterns,
and a scan of BoringSSL (12,921 lines over 2,000 characters) did not finish. Now the inside of a
blob is blanked before searching — positions and the blob's edge characters stay — and BoringSSL
takes 18 minutes. On nine corpora (certbot, OpenSSH, Vault, OpenSSL, curl, Mbed TLS, wolfSSL,
s2n-tls, rustls) every piece of evidence is identical before and after.

### Readings added in 0.46.0

- **Composite ML-DSA** (RFC 10073, rows 477, 478): the 18 OIDs `1.3.6.1.5.5.7.6.37`-`.54`, their
  names (`id-MLDSA65-ECDSA-P256-SHA512`) and labels (`COMPSIG-MLDSA65-ECDSA-P256-SHA512`) in code
  and configuration. Each is one `hybrid_names` entry with its ML-DSA parameter set and its
  traditional half (RSA size, curve, Ed25519 or Ed448), beside the two family rows.
  From 0.47.0 (row 489), a composite in a file that also writes KMS aliases (`alias/...`) carries
  `kms_keys`: each alias resolved through a Terraform `aws_kms_alias` (`name`, `target_key_id`) to an
  `aws_kms_key` whose key spec is one of the halves, by place, and under `not_linked` each alias that
  does not resolve, with why. The name of an alias is never read as its algorithm; readiness is
  unchanged.
- **Post-quantum OIDs as numbers**: ML-DSA `2.16.840.1.101.3.4.3.17`-`.19` and HashML-DSA
  `.32`-`.34`, SLH-DSA `.20`-`.31` and `.35`-`.46`, ML-KEM `2.16.840.1.101.3.4.4.1`-`.3`; and the
  classical rest of the arc, `.3`-`.16` (DSA, ECDSA, RSA with SHA-2/SHA-3), as OpenSSL's
  `objects.txt` names them. An OID one component under
  `1.3.6.1.5.5.7.6` or `2.16.840.1.101.3.4.3` that the table does not hold is listed in
  `oids_not_known` with "an OID this version does not know"; what it names is not read.
- **Public-key encryption in scripts and pipelines** (row 479): `gpg -e`/`--encrypt`,
  `openssl smime -encrypt` and `openssl cms -encrypt` (recipients positional or `-recip`),
  `openssl pkeyutl -encrypt -inkey`, `age -r`/`-R`. A `ci_pipeline` row with role
  `key_establishment` and `hndl_exposed: true`; the recipient key's families only where it is a
  file the scan read. A commented line, `openssl enc` and `gpg -c` (a passphrase) are not here, nor
  `gpg -r X` without `-e`. The readiness summary is over families and does not read these rows.
- **Cipher suites by name** (rows 465, 475): see [The CBOM it emits](cbom.md).

### Random number generators (`rng_source`, 0.52.0; rows 531, 539)

Context, not findings: the section `randomness` is built after the findings fingerprint and outside
`evidence`, so it moves neither the findings, their fingerprint, a baseline, `prove_closure`, a gate
nor the exit code.

- **Rows** (`randomness.calls`): one row per generator API on a line (a line repeating `rand()`
  is one row), with its `ecosystem`, `class` and the catalogue's name for it (`api`). `weak`: Python `random` (its functions and `random.Random`) and
  `numpy.random`; Go `math/rand` and `math/rand/v2`; Java `new java.util.Random(...)` (with
  `java.util.Random` or `java.util.*` imported, or the qualified name), `ThreadLocalRandom.current()`,
  `Math.random()`; JavaScript `Math.random()`; C `rand()`, `srand()`, `rand_r()`, C++
  `std::mt19937`/`std::mt19937_64`; .NET `new Random(...)`, `Random.Shared`; PHP `rand()`,
  `mt_rand()`, `srand()`, `mt_srand()`. `csprng`: `secrets`, `os.urandom`, `os.getrandom`,
  `random.SystemRandom`; `crypto/rand`; `new SecureRandom()`, `getInstanceStrong()`,
  `getInstance("<standard name>")` other than SHA1PRNG (the name is kept); `crypto.getRandomValues`,
  Node's `crypto.randomBytes`, `randomFill(Sync)`, `randomInt`, `randomUUID`; `getrandom()`,
  `arc4random*`, OpenSSL `RAND_bytes`/`RAND_priv_bytes` and `EVP_RAND_fetch` with `CTR-DRBG`,
  `HASH-DRBG` or `HMAC-DRBG`; `RandomNumberGenerator`, `RNGCryptoServiceProvider`; `random_int()`,
  `random_bytes()`. `check`, with `why`: `std::random_device` (`may_be_a_prng`),
  `getInstance("SHA1PRNG")` with or without a provider (`sha1prng_with_setseed` where its file calls
  `setSeed`, otherwise `sha1prng_seed_not_ruled_out`: its seed decides its output, and a `setSeed`
  in another file is not ruled out), `setSeed(<literal>)` or `new SecureRandom(<literal>)`
  (`fixed_seed`), `new SecureRandom(seed)` with the seed in a variable (`seed_supplied`),
  `getrandom(..., GRND_NONBLOCK)` (`may_return_before_the_pool_is_initialised`: with the flag it
  returns -1 with EAGAIN instead of blocking until the pool is initialised; without it, `csprng`),
  `getInstance("<a name outside the JDK's standard names>")` (`algorithm` and `why`:
  `not_a_standard_name`, a third party's generator the JDK's documentation does not settle),
  `getInstance(<a variable>)` and `EVP_RAND_fetch(ctx, <a variable>, ...)`
  (`algorithm_chosen_at_run_time`), Go's `NewChaCha8`
  (`strong_type_in_a_package_not_for_security`), Node's `crypto.pseudoRandomBytes`
  (`deprecated_alias`). A seed written as a literal is `seed: "literal"`. Names resolve through the
  file's own imports (Python aliases and from-imports, Go import aliases); a comment line is skipped
  and string contents are blanked before matching. Every field except `path` and `excerpt` holds a
  value from a closed list. The 48 spellings, each with its page, the words quoted from it and a
  test, are `data/operations/rng_source.toml`.
- **Places to check** (`randomness.places`): a `weak` or `check` row with an anchor in its file. An
  anchor is a public-key call row the scan reports (`public_key_operation`), which may be a key
  generation, a signature or a key exchange, not told apart. It can also be the row's value
  assigned on its line to a name whose words include key, seed, nonce or iv (`assigned_to_name`).
  `link_scope` is `same_line`, `same_function` (a Python `def` by indentation; the innermost brace
  block opened after `)` or `=>`, a heuristic) or `same_file`. `link` is always `co-location`: the
  value is not followed. `anchors` names up to three, nearest first, and `anchors_count` how many
  the file holds. A `csprng` row is never a place.
- **FIPS 203/204** (`randomness.pqc_requirements`): an ML-KEM or ML-DSA call row whose call draws
  randomness, with a generator of any class in the same function or on the same line. The
  operation (`operations`: `keygen`, `encapsulate`, `sign`) is read from the names called on the
  row's line, or on the name that line assigns (`kem = oqs.KeyEncapsulation(...)`, then
  `kem.generate_keypair()`), a heuristic on names. A row whose operation is not read that way, or
  reads as decapsulation, verification or a parameter name, names no requirement: verify-only and
  decapsulation-only code, and a table that only names the algorithm (in the corpus, smallstep's
  mapping of ML-DSA parameter sets to COSE identifiers), give no entry. ML-KEM key generation and
  encapsulation carry FIPS 203 §3.3 (p. 16, PDF p. 25), quoted, with the minimum security strength
  per parameter set: 128/192/256 bits for ML-KEM-512/768/1024. ML-DSA key generation carries the
  seed ξ of FIPS 204 §3.6.1 (p. 12, PDF p. 22; shall: 192 bits for ML-DSA-65, 256 for ML-DSA-87;
  ML-DSA-44 shall 128, should 192), and signing the hedged `rnd` (should). There is one entry per
  function, family and parameter set, on its first row. A seeded call (`_seeded`, `_derand`) is
  read as the operation it names, so an entry can still sit where the seed is not fresh (OpenSSH's
  composite ML-DSA-44/Ed25519 signing expands its key with `keypair_seeded` from the stored seed, and
  gets the seed ξ beside `rnd`). `generators` names up to three, nearest first, with
  `generators_count`. The requirement is named, not checked.
- **Not read** (`randomness.not_read`, `randomness.counts`): entropy at boot, VM and container
  entropy, an HSM's or PKCS#11 token's generator, a generator injected at run time, a seed from
  configuration or the environment, statistical quality. The counts are `calls_seen`,
  `calls_classified`, `calls_seen_not_classified` (a called name with a randomness word that no
  spelling classifies), `by_class` and `chosen_at_run_time`.
- **Ecosystem status**: `rng_source` is in `operation_closure` but never counts toward an ecosystem's
  status or `where_to_look`. Almost every tree calls a generator, so counting it could only raise a status
  while other operations of the same ecosystem stay open and untested.
- **CBOM**: `qrp:randomness:calls`, `:places`, `:pqc_requirements` (with `operations`, and its meaning
  in `:pqc_requirements_meaning`), `:not_read` and the counts, without excerpts. A `drbg` component appears for `EVP_RAND_fetch` with a named DRBG, and for nothing else (`CTR_DRBG`,
  `Hash_DRBG`, `HMAC_DRBG`). A weak generator is never a component.
- **Not covered**: Rust's `rand` crate, Ruby, Swift, Kotlin's `kotlin.random`, Python docstrings, a
  method on a generator variable (`r.Int63()`, `rng.nextInt()`), commons-lang `RandomUtils`,
  `SplittableRandom`, C `random()`/`drand48()`, OpenSSL `RAND_pseudo_bytes`, PHP's Randomizer
  engines, libsodium, mbedTLS. No entropy is estimated and no statistical test is run. Unchanged:
  `SecureRandom.getInstance("SHA1PRNG")` still gives its SHA-1 row in `evidence` ("SHA-1 named in a
  compound name").
- **Prior art, credited**: Bandit B311, gosec G404, FindSecBugs `PREDICTABLE_RANDOM`, .NET CA5394
  and Semgrep's rules flag weak generators by pattern. CodeQL's insecure-randomness queries follow a
  weak generator by data flow to sensitive use, and Sonar S2245 reports one in a security context
  (crypto imports or key-related names nearby, a co-location heuristic described here, not
  reused). No code or keyword list is taken from any of them.

### Readings added in 0.58.0

- **Energy and OT protocol profiles** (rows 791, 793): a protocols row per place a stack sets or
  names its protocol's security profile, with `protocol` (`dlms`, `ocpp`, `iso15118`,
  `ieee2030.5`, `modbus`, `iec62351`, `iec61850`), `profile`, `profile_algorithms` (what the
  profile fixes) and `profile_source` (where that list was read). In the CBOM it is a protocol of
  type `other`; CycloneDX 1.6 and 1.7 have no type for these protocols.
  - DLMS/COSEM security suites, `DLMS_SECURITY_SUITE_V0`..`V2` and `SecuritySuite.SUITE_0`..`2`
    (`Suite0`..`2`), in a file that names DLMS or Gurux: suite 0 AES-GCM-128 and AES-128 key wrap,
    suite 1 adds ECDSA and ECDH on P-256 with SHA-256, suite 2 is AES-GCM-256 with ECDSA and ECDH
    on P-384, SHA-384 and AES-256 key wrap (GuruxDLMS.c `enums.h`). Suites 1 and 2 also give the
    ECDSA and ECDH rows of their curve: a declaration where the suite is assigned, defined or a
    `case` label, a reference where it is compared (`profile_basis`).
  - OCPP security profiles, a `SecurityProfile` / `security_profile` / `securityProfile` given a
    literal value (not compared) in a file that names OCPP or under a path that does: 1 HTTP Basic
    without TLS, 2 TLS with Basic, 3 TLS with client certificates (OCA, OCPP Security Operations
    Guide, January 2026); 0 is no OCPP profile (libocpp reads it as no authentication and no TLS).
    0 and 1 carry `tls_not_established`. The TLS suites of 2 and 3 are not fixed by the profile.
  - ISO 15118 by the message namespace a stack offers (`urn:iso:15118:2:2013:MsgDef`,
    `urn:iso:std:iso:15118:-20:...`): -2 is TLS 1.2 with ECDH(E)-ECDSA AES-128-CBC SHA-256 suites
    and secp256r1; -20 is TLS 1.3 with mutual authentication, ECDSA secp521r1 and Ed448 (CharIN,
    Implementation guide for TLS with ISO 15118, 18.04.2026).
  - IEEE 2030.5 by `urn:ieee:std:2030.5:ns`: the suite TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 (EPRI's
    reference client); the curve is not stated in that source and is not given.
  - Modbus/TCP Security by its role OID `1.3.6.1.4.1.50316.802.1`: TLS 1.2 or later with an RSA
    key exchange suite required (R-39 of the Modbus specification).
  - IEC 62351-3 by the mz-automation calls that build such a connection
    (`IedServer_createWithTlsSupport`, `IedConnection_createWithTlsSupport`,
    `CS104_Connection_createSecure`, `CS104_Slave_createSecure`): `profile_algorithms` is null;
    the tables are in the paid standard.
  - Not recognised: DNP3 Secure Authentication. No open-source implementation was found, and its
    algorithms are in IEEE 1815-2012, which is withdrawn and paid.
  - **Profile against algorithm** (row 793): a P-256 curve set within the 12 lines after a line
    naming ISO 15118-20 (the name may be the author's comment), before a line naming ISO 15118-2,
    is a row with `profile_mismatch: true`. A line naming both parts, or secp521r1/Ed448, anchors
    nothing. It is a reading of nearby lines, not of the program's flow.
- **SCL and DNP3 device profiles** (row 792): IEC 61850-6 SCL files (`.icd`, `.cid`, `.scd`,
  `.iid`, `.ssd`, `.sed`, recognised by `<SCL`) and the DNP3 device profile XML
  (`DNP3DeviceProfileDocument`) are read as configuration. In SCL (schema 2007B4) each
  `GSEControl` and `SampledValueControl` is a row with its `securityEnable` (None, Signature,
  SignatureAndEncryption); an absent attribute is the schema's default None and says
  `default_applied`; None is `protection_off` -- the messages carry no IEC 62351-6 authentication
  or encryption. `GOOSESecurity`, `SMVSecurity` and `McSecurity` are rows too. The device profile's
  own security section is not interpreted (its schema was not read). A `.dnp` file that is not XML
  (opendnp3's 93 fuzzing frames) stays unread and named.
- **Minimum accepted RSA key size** (row 789): `basis: key_size_floor`, `key_size_floor` in bits
  (0: no floor) and `weak_floor` below 2048. mbed TLS `rsa_min_bitlen`, libiec61850/lib60870
  `minKeyLengthInBits = N` and `TLSConfiguration_setMinimumKeyLength`, wolfSSL
  `SetMinRsaKey_Sz` and `WOLFSSL_MIN_RSA_BITS`, `java.security` `RSA keySize < N`, Go
  `rsa1024min=0`, and the OpenSSL security level rows (level 1: 1024). A floor below 2048 set by a
  literal also gives an RSA row of that size where the line has no RSA row, so the RSA finding says
  that such keys are accepted. A floor read from a variable is not read.
- **Insecure renegotiation** (row 790): `basis: insecure_renegotiation`. mbed TLS
  `MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION`, OpenSSL `SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION` /
  `SSL_OP_LEGACY_SERVER_CONNECT` (also Python, Node and Ruby constants) and `Options =
  UnsafeLegacyRenegotiation` / `UnsafeLegacyServerConnect`, Apache `SSLInsecureRenegotiation on`,
  GnuTLS `%UNSAFE_RENEGOTIATION`, JSSE `sun.security.ssl.allowUnsafeRenegotiation=true`, SCHANNEL
  `AllowInsecureRenegoClients`/`Servers` = 1. Clearing the option, a `#define` and a comment give
  nothing.
- **Left out of the build** (row 788): `no-<alg>` on OpenSSL's Configure line, `-DOPENSSL_NO_<alg>`,
  `#define OPENSSL_NO_<alg>`, `--disable-<alg>` and `--without-<alg>` are a removal (`ban`), not a
  use. `#ifndef OPENSSL_NO_RSA` is a guard and stays as it was.
- **Several values on one line** (row 794): a line naming several curves (an EC, ECDSA or ECDH
  row) or several parameter sets of one post-quantum family is one row per curve or set; before,
  the row took the first curve named, or none. RSA sizes are not split (the smallest is kept).
- **Framework secrets** (row 795): ASP.NET `<machineKey>` `validationKey`/`decryptionKey` written
  as hex (not `AutoGenerate`), with the `validation`/`decryption` algorithm; Django/Flask
  `SECRET_KEY`, Flask `secret_key`, Rails `secret_key_base`, Laravel `APP_KEY` written literally.
  Each is an `embedded_keys` row with `key_material: "shared secret"`; a value from the
  environment, a template or under 16 characters is not.

### Readings added in 0.60.0

- **Names that are not uses** (rows 977, 978, 985, 778, 781): a string that is only a key or
  certificate file's path (`"config/certs/ca_ecdsa.pem"`, `.pem .crt .cer .der .key .p12 .pfx .jks
  .pub .csr .p8 .pk8`, source code only) is `not_a_use_rule: file_name_in_a_string`; a YAML line
  whose value is prose (a block scalar's text, a plain value that reads as a sentence; not under
  `run`, `script` and the like) is a comment; a YAML or TOML file shaped as another scanner's rules
  (Semgrep `pattern*:`, a `match:` list of `call:`/`ref:`/`import:`, gitleaks/trufflehog `[[rules]]`
  with `regex`, `stopwords`, `keywords`) is `detection_rule`; a package's own name in its own
  package.json, package-lock.json, typedoc.json, jsr.json or bower.json (`name`, repository URL, a
  self-link `"x": "."`) is `own_package_name`. In the CBOM none of these is an occurrence: they are
  in the component's `qrp:named_not_used` (location, line, rule, context, operation).
- **Post-quantum reference code** (rows 982, 987, 984, 983): a file that defines, declares or
  `#define`s one of libsodium's bare `crypto_sign_*` names implements the NIST/SUPERCOP API, and
  there those names are not Ed25519; a bare `KYBER_*` name under an `ml-kem`/`mlkem` directory or
  in PQClean's ML-KEM namespace is ML-KEM; OpenSSL's EC names are read in capitals only
  (`EC_POINT_mul`, not `ec_point_t` or `EC_POINT_ENCODED_BYTES`), SageMath's `EllipticCurve(...)` in
  a Python file that does not import pyca is not the Java class, and a project's own lower-case
  `ec_*` names count as EC only beside other EC evidence; a CryptoAPI provider type
  (`PROV_RSA_FULL`, ...) in a file with no key operation (CryptGenKey, CryptImportKey,
  CryptSignHash, CryptEncrypt, ...) is not a use.
- **Go's crypto/des** (row 980): the import, `des.BlockSize`, `des.KeySizeError` (and RustCrypto's
  `WeakKeyError`) are the package's; in a file that builds triple DES only they are not single DES.
- **Definitions are not calls** (row 782): a JavaScript/TypeScript `function x(...)` and any line of
  a `.d.ts` are `declaration`.
- **One key, one CBOM component** (row 981): an EC row on a line that uses ECDSA or ECDH is that
  key's curve; the CBOM writes no EC component for it (the scan keeps the row).
- **The CBOM's headline** (row 976): `metadata.properties` has `qrp:summary:pqc_readiness`,
  `qrp:summary:by_role` and, where set, `qrp:summary:readiness_not_established`.
- **Each sized row's status** (row 776): a row with a key size of RSA, DSA, DH or EC carries
  `key_size_status` and, below the minimum, `weak_key: true`.
- **Declared versions** (row 779): a pom.xml `<version>`, a Gradle `group:name:version` and an exact
  package.json version are `version`; a property or a range stays `requested`. pom.xml and Gradle
  packages outside the table are in `dependencies_not_in_table`.
- **A DER private key in an unclaimed file** (row 775(a)): a file of at most 64 KiB that starts with
  a DER private key (PKCS#8 or traditional, unencrypted) is read as that key.
- **Compiled copies** (row 780): rows under the `outDir` of a tsconfig*.json that sets `rootDir`
  carry `in_build_output` (CBOM: `[build output]`); `build_output` names the directories.
- **Postfix** (row 773): `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` are group settings
  (postconf(5)); main.cf and master.cf are the ecosystem Postfix.
- **TLS 1.3 off** (row 772): a protocol row whose line strikes TLS 1.3 out, or sets the versions
  without it (nginx `ssl_protocols`, Apache `SSLProtocol` without `all`, HAProxy `ssl-max-ver`),
  says `post_quantum_key_exchange: not_negotiable`; `summary.tls13_off` names the places.

### Readings added in 0.59.2

- **C integer literals** (row 974): the value of a `#define` that row 959 reads, and a literal in
  `#if`, is read as C reads it -- octal (`0644`, `00`), hex, binary (`0b1`), any u/l suffix, in
  parentheses. `08`, `0x`, an expression or another macro is "value not determined": the line stays
  `conditional`. 0.59.1 stopped the whole scan (exit 2) on `#define MODE 0644`. A switch is off by a
  decimal zero only (`#define X 0`); `#define CKK_RSA 0x00000000UL` is a code, not a switch.
- **A file the preprocessor pass cannot read** keeps its rows without `build_state` and is named
  under `build_state_not_read` (path and the class of the error); the other files go on.
- **A default under its own `#ifndef`** (row 963): `#ifndef CONFIG_X / #define CONFIG_X 0 /
  #endif` decides `#if CONFIG_X` only where nothing else in the tree sets `CONFIG_X` (an sdkconfig
  `=y`, `add_compile_definitions(CONFIG_X=1)`, a `#define` in another file); there the line is
  `conditional`.

### Readings added in 0.59.1

Four forms found by the prior-art probe for the paper "Available is not ready" (rows 959-962):

- **`#if MACRO` decided by the file** (row 959): a bare name in `#if`/`#elif` is the value the
  same file `#define`s for it -- `#define USE_LEGACY 0` makes the lines under `#if USE_LEGACY`
  `off`, a `1` makes them `active`. Only where every `#define` of the name in the file is the same
  number, outside any condition but the name's own `#ifndef` (the file's default; a builder's
  `-DUSE_LEGACY=1` is not in the files), before the `#if`, and never `#undef`'d. Otherwise the line
  stays `conditional`, as does `#if MACRO == 1`.
- **A PKCS#11 constant's definition is an offer, for every family** (row 960): `#define
  CKM_RSA_PKCS 0x00000001UL`, an enum member `CKK_EC = 3,`, a `const`/`static final` `CK?_` name
  in Java, C#, Go, Rust or Python -- the row says `offered: constant`. Before, only a post-quantum
  family's constant did. The finding stays; a classical family is not set aside by it (readiness
  sets aside post-quantum families only, as before); the constant passed to a `C_*` call stays a use.
- **A struck-out cipher-string entry is a ban of its family** (row 961): `"HIGH:!MD5:!RSA"` and
  `"ALL:-RSA"`, in code and in configuration (`ssl_ciphers`, `SSLCipherSuite`), are rows with
  `evidence_kind: ban` (`ban list`, `removal list` for `-X`). Before, RC4 and 3DES were bans and
  MD5 and RSA were not read at all. A use on the same line stays a use (`!aRSA:ECDHE-RSA-…`).
- **A negative word in a message bans nothing** (row 962): `wpa_printf(MSG_DEBUG, "Unsupported
  ML-KEM variant")`, `ESP_LOGE(TAG, "Unsupported ECDSA curve")` were bans. The text of a log or
  error message -- `printf`/`fprintf`/`printk`/`puts`/`syslog`, `wpa_printf`, `ESP_LOGx`, Zephyr's
  `LOG_ERR`, `pr_err`/`dev_err`, `WOLFSSL_MSG`, strongSwan's `DBGn`, `raise X("...")`,
  `throw new X("...")`, Go's `errors.New`/`panic` -- or a sentence in a string is read as text
  (`comment`), and a denial word in it governs nothing. A rejection test's expected message
  (`match='Unsupported ...'`) still does.

### Readings added in 0.59.0

- **Preprocessor state** (row 910): each line of a C or C++ file has a `build_state` -- `off`
  (`#undef X`, `#define X 0`, under `#if 0`), `conditional` (under `#ifdef X`/`defined(X)` where
  nothing in the tree sets X, or a condition that is not computed) or `active` -- and an inactive
  line its `build_gate`. A Kconfig block (`default y` active, `default n` off, no default or
  `default y if ...` conditional, `depends on`/`visible if` lines conditional) and a CMake `if()`
  on one variable get the same. "Set in the tree": an active `#define`, `#cmakedefine`, `-DX`,
  `AC_DEFINE`, a CMake definition or option, `CONFIG_X=y` in a `*.config`, `*.conf`, `defconfig`
  or `sdkconfig`, a Kconfig `default y`. `#ifndef OPENSSL_NO_RSA`, `#if 1` and include guards stay
  active; `#ifndef X_NO_Y` is off where the same file defines `X_NO_Y`.
- **Not built by default, only offered** (rows 892, 852, 851): a post-quantum family with no active
  line, or whose every active line only offers it (`offered`: `constant`, `file_scope`,
  `function_header`, `parameter_set_not_in_standard`, `declared_only`, `display_text`,
  `word_list`), keeps its finding with
  `not_built_by_default` or `available_not_ready` and is left out of `pqc_readiness` and
  `by_role`. `broken_pqc_count` leaves such a family out too.
- **Only declared or shown** (rows 1017, 892): `declared_only` is a variable set to one string
  literal whose name no file the scan read refers to, or only a print or log call to the console
  (`print(alg, file=f)` writes a file: a use);
  `display_text` is the value of a display key (`label`, `title`, `caption`, `description`,
  `tooltip`, `placeholder`, `help`, `message`, `text`, a display name) in a dict, a JSON object
  or a keyword argument; `word_list` is an element of a list whose name selects no algorithm
  (`words`, `stopwords`) and that nothing reads, but for a loop that only prints and, for a list of
  words, a membership test. A display key read back in a call that selects
  (`KeyEncapsulation(row["label"])`) stays a use, and so does an uppercase constant or a C `#define`
  of a string that another file reads. A `.vue`, `.svelte` or `.astro` file is not scanned, but a
  name in one counts as read. `alg: str = "ML-KEM-768"` is a value, not a type annotation.
  Read in Java, Kotlin, Scala, C#, TypeScript and JavaScript (JSX included), Go, Python, Swift, Rust, PHP, Ruby and
  C function bodies. An attribute, a class field, a parameter's default, a list named `groups` or
  `kems`, a configuration value, and a name that occurs anywhere else outside a comment stay uses.
- **Switched off** (rows 835, 857, 874, 902, 703, 658): `#undef X`/`#define X 0` for a switch,
  CMake `-DX=OFF`, `set(X OFF)`, `option(X ... OFF)`, `option(X "...")`,
  `cmake_dependent_option(X ... OFF ...)`, `#define X_NO_Y 1`/`-DX_NO_Y=1`, Botan
  `--disable-modules=`, a map entry set to false, `!X`/`:-X` in a cipher string written in code,
  crypto-policies `NO-<alg>` -- a ban, rule `switch off`. A Kconfig `help` text is a comment.
- **`SSL_OP_NO_<version>`** (row 915): the version is `banned` and not in `deprecated_protocols`.
- **Build signing** (rows 912, 737): `usign`, `ucert`, `signify` (Ed25519), `fwtool -S`, `apk mkndx
  --sign`, in scripts, `.mk` files and Makefiles; a step in a test script is `repo_test_script`.
- **C calls without the algorithm's name** (rows 641, 636): cryptoauthlib, `esp_ds_sign`, STM32
  PKA, NXP SE05x, `mbedtls_pk_verify`/`_sign`; the family from what the same file names, else a
  row "key family not settled by the file", class `unknown`. `initEccLib(x)` is a lead
  `injected_implementation` (row 784).
- **`defconfig` and `.config`** (row 913 a) are read as `*_defconfig`.

### Readings added in 0.62.0: rows 885, 787, 816, 1019

- **A private-key header without a body** (row 885) -- `placeholder="-----BEGIN RSA PRIVATE
  KEY-----..."`, a template's `{{ .Values.key }}`, a regular expression -- is not a key. Base64
  after the header is, on the line, in the strings joined to it or on the lines beneath; one cut
  short says `key_unread: block_not_whole`, medium.
- **Rust's inline tests** (row 787): a line inside an item under `#[cfg(test)]`, or another `cfg`
  that cannot hold without `test`, `#[test]`, `#[x::test]` or `#[bench]`, and a file such a
  `mod name;` brings in, has `in_test_code: true`. `cfg(any(test, ...))` and `cfg(not(test))` do not.
- **A template of a known file** (row 816) -- `*.sample`, `*.example`, `*.dist`, `*.template`,
  `*.tmpl` over a type the scan reads -- is read as that file. Its algorithms are rows with
  `not_a_use_rule: template` and in no finding; its settings are listed by kind and line in
  `templates`, not in `evidence`. A post-quantum headline beside one that names cryptography is
  withheld. A private key in one that parsed stays an `embedded_keys` row (`in_a_template`).
  A Jinja file (`nginx.conf.j2`, `*.jinja`) and a folder called `templates/` are not that: what they
  hold is what a deployment runs once its values are filled in, so they are read as the
  configuration they render and their rows are findings, in the CBOM and for the gate.
- **A word in a list, a description or a name** (row 1019): `not_a_use_rule` is `word_list`
  (`stopwords = ["and", "ecdsa"]`), `display_text` (Terraform's `description` and `error_message`,
  a display key in code, JSON, YAML or TOML) or `name_of_a_text` (`rsaToken = "user-session"`, a
  PEM marker only compared, `fn helper(rsa_config: &str)` that only prints or hashes it). What
  else the line says, or a call that reads the word back, keeps the row.
- **A code of a place** (0.63.0): `place_code` is a quoted code of two or three letters, alone or after a country's
  (`('KZG', 'KZG (Kitzingen)')`, `"FR-RC4"`), in a table with at least twenty others of the same length in the same
  place, no more than a fifth of them a word of cryptography. The table decides, not the file's name.
  `ciphers = ["RC4", "DES"]`, a long list of algorithms, `case "RC4":` and `"ECDHE-RSA-RC4-SHA"` stay. Unquoted codes
  (CSV) and codes joined without a separator (`DEKZG`) are not looked at.

### Readings added in 0.64.0: rows 1172, 1173

- **PostgreSQL** (row 1173): `ssl_groups` (18) and `ssl_ecdh_curve` (before 18) are group settings as nginx's is.
- **NTPsec** (row 1172): `tlsecdhcurves` of an `nts` line is a group setting, in `ntp.conf` and the files it includes. Without it
  no group is named: the default is the TLS library's.

## Calls over several lines, and keys followed in a file (rows 1016, 1018)

- **A call written over several lines** (up to 12) is also read as if it were on one: its size, curve,
  parameter set and role are the whole call's. A longer one, and the definition of a function, are
  read line by line (`statements.py`).
- **Ruby's OpenSSL gem** (`rubypkey.py`, `.rb` files): keys made or loaded by `OpenSSL::PKey` -- by class,
  by the name given to `generate_key`, `generate_parameters` or `new_raw_*_key`, written there or
  reaching it through a constant, hash, loop or parameter of the file -- and `sign`, `verify`, `derive`,
  `dh_compute_key`, `dsa_sign_asn1`, `encapsulate` on them. `PKey.read(...)` names no family, and a key
  the file gives two families is not followed.
- **C** `EVP_PKEY_derive*` takes the family of the one key type its function, or else its file, names.
- **OpenPGP armor** is read by its first line in `.key`, `.pub` and `.pem` files, and inside code,
  JSON and YAML. A `.txt` file or one without an extension is still not opened for it.

## A name handed to an operation, and keys inside strings (0.63.0)

- **A name with one value, handed to the operation that takes it**: `#define DIGEST EVP_sha1()` and
  `EVP_Digest(m, n, out, &len, DIGEST, NULL)`. The second line gets its own row, and its description says where
  the value came from: `read through the macro DIGEST (line 5)`, or `(algs.h:5)` for another file, read only
  where the tree gives the name one value. Read for macros, constants, variables of the same block, function
  pointers, a field of one C struct, and an entry of a Java enum that reaches `getInstance`; only into
  operations each library documents (OpenSSL, liboqs, Mbed TLS, wolfSSL, the JCA, PyJWT, ruby-jwt,
  jsonwebtoken, golang-jwt, hashlib, `node:crypto`). Not read: an entry picked out of a table by an index, and
  a name handed on through a function of the tree's own (`EVP_Digest(.., pick(DIGEST), ..)`).
- **Objects made from an imported type**: RustCrypto (`ed25519-dalek`, `p224` to `p521` and `k256`,
  `x25519-dalek`, `x448`, `rsa`), PyNaCl with aliases, Go's `nacl/box` and `nacl/sign`, dcrec's `secp256k1`, and
  the standard library's packages under a dot import (`. "crypto/md5"`).
- **A public key in a string of the code** (a PEM block, whole or shortened): a row with the family and, where
  the key is whole, its size or curve. Who checks with the key is not on that line: `consumer_not_seen`.
- **The algorithm in the brackets of a documented call** is a use, read from the call and not from the line:
  signing and checking a token (ruby-jwt, jsonwebtoken, jose, PyJWT, python-jose, Authlib, joserfc, golang-jwt,
  java-jwt, jjwt, .NET `SigningCredentials`, firebase/php-jwt), Tink's `generateNew`, `NewHandle` and
  `new_keyset_handle`, Go's `crypto/hpke`, CIRCL's `kem/hybrid`, `kem/schemes` and `sign/schemes`, Bouncy Castle
  without `new` (Kotlin), the PSA API, `SSL_CTX_set1_group_ids` with an array of the file, and a .NET class
  under a `using` alias. The library has to be imported in the file, and the name has to stand where the library
  reads it: an algorithm in the payload, in another option or in a function of the file's own is no use. An
  algorithm looked up by name (`schemes.ByName`) is a use where the scheme it gives is operated on.
- **A key as PEM handed to a loader of the same file** is a use (`key_material`); without a loader it stays
  `consumer_not_seen`.

## Whole operations closed in 0.62.0 (row 1015)

Ruby has an ecosystem of its own (it was counted under PHP). The catalogue holds six more pairs; what
each covers and leaves out is in its `scope`, repeated in every scan as `ecosystems.present[].closed_scope`.

- **Ruby** (`.rb`, `.rake`): key generation (`keysize`), signatures (`sign`), key agreement and public-key
  encryption (`encrypt`) of the OpenSSL gem, `PKCS7.sign`, OCSP and `create_timestamp` among them; and
  RbNaCl (`apiname`): `PrivateKey`, `Box`, `SimpleBox.from_keypair`, `SealedBox`, `GroupElement` as X25519,
  `SigningKey` and `VerifyKey` as Ed25519.
- **Java, chosen outside the line** (`external`): `System.getProperty`, `System.getenv().get`,
  `Integer.getInteger` and `Security.getProperty` beside `System.getenv`; Gradle's map notation, version
  catalogs (`*.versions.toml`) and `gradle.lockfile`. An `<exclusion>` in a pom.xml is not a dependency.
- **OpenSSL cipher strings in C** (`ciphers`): every keyword and suite of openssl-ciphers(1) that names a
  public-key algorithm or a weak cipher or MAC, `SSL_CONF_cmd` as a setting, and the sigalgs lists.

Also: a C# `using X = System.Security.Cryptography.RSA;` is followed to `X.Create(...)`; a Java, Kotlin or
Scala name that is an element of a list with one value is read, one of several is not. The start of a
key and dots between PEM markers is `block_not_whole` in Terraform and Kubernetes files too (row 885).
