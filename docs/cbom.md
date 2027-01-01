# The CBOM it emits

[Back to the README](../README.md) · [CHANGELOG](../CHANGELOG.md)

## The CBOM it emits

`export_cbom` produces a CycloneDX 1.6 document, validated against the published schema; from
0.20.0 `qrp-mcp cbom PATH --out FILE` writes the same document to a file. Three things travel in
it that a component list alone cannot say:

- `compositions.aggregate` — `incomplete` where files were not examined (from 0.46.0 also where a
  file was left out by its directory's name, `vendor/` or `dist/`; `.git` is not counted), and `unknown` where
  the tool cannot account for its own reading. Reading every file is *not* enough for
  `complete`: that word claims every asset present was found, which is the second axis, and
  only a held control licenses it. The document used to say `complete` on the strength of the
  denominator alone; comparing against other scanners showed findings missed inside files that
  had been read.
- `properties` — the whole coverage block. It travels there because the root object is
  `additionalProperties: false` and the format has no field for it; the awkwardness is the point
  rather than something to hide.
- `evidence.occurrences` — file, line and matched text for every asset.

A policy or an IKE configuration is a `protocol` component whose `qrp:` properties carry what it
says — `qrp:security_policy` and `qrp:policy_status` (OPC UA, protocol type `other`, which is
CycloneDX's word for a protocol it has no name for), `qrp:policy`, `qrp:allows_versions`,
`qrp:post_quantum` and `qrp:default_applied` (AWS), `qrp:product`, `qrp:fragmentation` and
`qrp:fragmentation_default` (IKE) — because the matched text is masked by default and cannot carry
them.

From 0.39.0 an RSA, DSA, DH or EC component carries `qrp:key_size` (never left out:
`undetermined` where no size was read) and `qrp:classical_status` with
`qrp:classical_status_source`; RSA and EC components carry `qrp:role`, one per occurrence;
from 0.47.0 RSA, EC, ECDSA, EdDSA and DSA components carry `qrp:operation` (`sign`, `verify`,
`encrypt`, `decrypt`, or `not read`), one per occurrence;
post-quantum KEM and signature components too (`keygen`, `encapsulate`, `decapsulate`, `sign`,
`verify`, or `not read`); and from 0.47.0 a component with a curve that is a default rather than
written in the file (an Android Keystore EC key) `qrp:curve_basis`, one per occurrence;
ML-KEM components `qrp:negotiation`, one per occurrence; and a family compiled only under a build
switch nothing in the tree defines, `qrp:not_enabled` (see *From 0.39.0*).

Where the scan named the module, an algorithm component carries `qrp:providers` (a JSON array)
and `qrp:provider_validation`, which says that validation is not claimed and has to be checked
against the CMVP list for the deployed version. `certificationLevel` is never written: it states
a validation, and nothing in a file establishes one. From 0.32.0 the same component carries
`qrp:provider_pins` (a JSON object, provider → "version (manifest:line)") where a manifest pins
the provider's package, and `qrp:provider_configuration` where an `openssl.cnf` in the tree
activates the FIPS provider for a component whose provider is OpenSSL 3. A DNS size-budget asset
carries `qrp:udp_setting`, `qrp:udp_size` and, for BIND's default, `qrp:default_applied`; a weak
EC key is a `related-crypto-material` component with `qrp:curve`, `qrp:scalar` and `qrp:bound`.
From 0.47.0 (row 502) each key found is its own `related-crypto-material` component, in place of
one "Embedded private key material" for all of them: `relatedCryptoMaterialProperties.type`
`private-key` (from `evidence.embedded_keys`) or `public-key` (a public-key PEM that parsed, row
503), `size` where it is a number, `algorithmRef` to the algorithm component with an occurrence at
the key's file and line, of its family, where there is exactly one, and `qrp:curve`. A private key
that did not parse keeps the name "Embedded private key material" and says why in
`qrp:key_unread`. The bom-ref is `private-key:<path>-<line>-<hash>` or `public-key:<path>-<line>-<hash>` (8 hex of the exact place, so two files whose names slug alike stay apart).
From 0.47.0 (row 495) an RSA component whose occurrence encrypts a named value with OAEP carries
`qrp:wraps`, one entry per occurrence (`null` where the line wraps nothing): `what` (`symmetric
key` or `not read`), `name` (masked below `full`), `key_size` and `assigned_at` where the file
assigns the name once with a recognised generator, and `basis`.

Output is deterministic where it matters. The serial number is derived from the two pins and a
digest of what was found, so the same code over the same corpus that finds the same things gets
the same serial, and a different result gets a different one. From 0.43.0 the target path is not
part of it, and `metadata.component` is named by the directory's own name with the commit as its
`version`: one commit scanned at two places, or on two machines, is one document. From 0.47.0
`qrp:coverage:corpus:target` is that name too, not the absolute path (row 487), and
`qrp:coverage:corpus:target_basis` says where the path is: the scan result's
`coverage.corpus.target`. Each evidence
file carries `qrp:sha256_crlf_as_lf` beside its raw hash, the same for a CRLF and an LF checkout. From 0.59.0
`qrp:coverage:corpus:content_digest` is the corpus digest with CRLF folded to LF (the scan result's
`coverage.corpus.content_digest_crlf_as_lf`), and `qrp:coverage:corpus:content_digest_basis` says so
and where the raw one is (row 749); before, it was over the raw bytes, so a Windows checkout of the
same commit gave another digest. The `hashes` of a cited file with CRLF, the `.git` count and the
component's name are not folded: two machines can still give two documents. A row whose public-key
family the file does not settle (Mbed TLS `mbedtls_pk_verify` in a file naming both RSA and EC) is
the component `crypto:unknown` with primitive `unknown`. The whole CBOM is
byte-identical across two runs over one unchanged tree: the timestamp is the tree's commit time
(or `SOURCE_DATE_EPOCH`, or absent when neither exists), and the read window stays in the scan
result's `coverage.window`, named in the CBOM rather than carried.

From 0.64.0 `qrp:coverage_fingerprint:sha256` stands beside `qrp:findings_fingerprint:sha256`: the SHA-256 of the
files, directories and links that were not read, or not wholly, with the reasons. Its rules are in the scan result
(`coverage_fingerprint.rules`).

## A TLS protocol, its groups and its suites (from 0.46.0)

A TLS version a file pins (`ssl_protocols TLSv1.3`, `MinProtocol`) is linked to the groups and
cipher suites **the same file** sets, in the schema's own fields, so a reader that skips `qrp:`
properties can resolve the key exchange (rows 465, 475):

- `protocolProperties.cipherSuites[]` — each suite the file enables, `name` its IANA name where
  OpenSSL's table gives one (openssl-ciphers(1), "CIPHER SUITE NAMES", OpenSSL 3.6.5:
  `ECDHE-RSA-AES128-GCM-SHA256` is `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`), and `algorithms` the
  bom-refs of the families it names (ECDH, RSA, 3DES, ...).
- One more entry of `cipherSuites[]`, under the name of the version, with the bom-refs of the TLS groups,
  which belong to no suite: a hybrid such as `hybrid:x25519mlkem768` (whose `dependencies` point at its two
  halves) and each classical group offered alone (`tls-group:x25519-offered-alone`). And one property
  `pkic:profile:keyExchangeSupported` per group, with its IANA name (`secp256r1` for nginx's `prime256v1`).
  Until 0.62.0 the groups stood in `cryptoRefArray`, which says what is in use; a setting says what is
  offered (row 1027).

The rules: the link is by file, and `qrp:linked_by` says so; it does not say which group or suite a
connection negotiates. A hybrid (a TLS 1.3 group) goes to TLS 1.3 or an unversioned pin, a
classical group to every version. A TLS 1.3 suite (`TLS_AES_*`, `TLS_CHACHA20_POLY1305_SHA256`)
goes to TLS 1.3 only and the others to the other versions, because nginx's `ssl_ciphers` and
OpenSSL's `CipherString` do not set TLS 1.3 suites. A commented-out setting, an entry struck out
with `!` or `-`, and a selector (`HIGH`, `EECDH+aRSA`) are not suites; Go's `tls.TLS_...` and
Envoy's `[A|B]` are read as the suites they name. Only plain version pins are linked (a version
Apache enables by `SSLProtocol all` counts; an AWS policy, a listener or a switch does not, and a
forbidden version is never linked), and a ref is written only where its
component is in the document. Two files that pin the same version with different groups are two
components; a pin with nothing to link keeps the ref it had. The scan result carries the same
suites, by name and as written, in `cipher_suites`.

**Not claimed:** a file with two `server` blocks links both blocks' groups to both pins; a group or
suite set in one file and a version in another are not joined; a TLS version that no file pins
has no protocol component to carry its groups.

## The stage and the subject (from 0.62.0)

`metadata.lifecycles` is `[{"phase": "pre-build"}]` in every CBOM (row 1013): the scan reads files
and runs no build. `build-gap`, the one command that takes a build's output, writes no CBOM. The
tool does not check what kind of directory it is given: pointed at a publish folder or at a server's
`/etc`, it still writes `pre-build`.

What the document describes is the person's to say; the scanner never guesses it (row 1014).
Without the options the document says nothing about it.

| | CLI (`qrp-mcp cbom`, `qrpscan cbom`, `qrpscan cbom-of`) | `export_cbom` | In `metadata.component` |
| --- | --- | --- | --- |
| type | `--subject-type product\|deployment\|service\|system` | `subject_type` | property `pkic:profile:subjectType` |
| identifier of a product | `--subject-identifier pkg:...` (a package URL) | `subject_identifier` | `purl` |
| identifier of the others | `--subject-identifier tag:...` (a tag URI, RFC 4151) | `subject_identifier` | property `pkic:profile:subjectIdentifier` |

These are the places the PKI Consortium's Interface Disclosure Baseline reads (pkic/cbom, rules P3,
P5 and P6). A wrong pair, an identifier without a type or a malformed identifier is refused before
the scan and before a file is written (exit 2). A type without an identifier is accepted: the
profile asks for it in a rule of its own (P5), and P3, which then fails, also lets a product be
identified by a manufacturer's part number, which these options do not carry. The package URL is
taken in its canonical spelling (`pkg:npm/%40angular/core`, not `pkg:npm/@angular/core`). A document
with a subject has another serial number than the same scan without one.

## A policy and the algorithms it fixes (from 0.62.0)

A protocol whose name fixes its algorithms links to them in `protocolProperties.cipherSuites`
(row 1012), each suite by its name and the rest under the name of the policy: what it can offer. They do not
stand in `cryptoRefArray`, which the PKI Consortium's CBOM profile reads as in use; a scan of source does not
show that. Before 0.62.0 an OPC UA policy was a name with nothing under it.

| Protocol component | Linked to | Source of the link |
| --- | --- | --- |
| OPC UA SecurityPolicy, the 30 of the profile database | signature, encryption, key agreement, key derivation, cipher, MAC and their hashes | the policy's conformance units in the OPC Foundation profile database (`opcua.UNITS`) |
| AWS `ELBSecurityPolicy-*` | `cipherSuites` with their algorithms; the hybrid groups of a `PQ` policy | AWS, "Ciphers by policy" (`aws_tls.SUITES`) |
| DLMS/COSEM security suites 0-2, ISO 15118-2 and -20, IEEE 2030.5 | the algorithms or suites of `qrp:profile_algorithms` | as in `qrp:profile_source` |
| SSH, IKE | the algorithm components found on the component's own lines | the line |
| a TLS version a file pins | the groups and suites the same file sets (above) | the file |

From 0.63.0 (row 1028) a protocol other than TLS also declares what it supports in the PKI Consortium
profile's own properties, one per algorithm, by the names of the components it links to:
`pkic:profile:keyExchangeSupported` and `pkic:profile:authenticationSupported` ("Services and other protocols
have no `cipherSuites`. They declare the supported sets as repeated properties", pkic/cbom,
`docs/methodology/mapping-cyclonedx-spdx.md` at `216dc19e`). An SSH or IKE key exchange has the name the line
offers it under (`curve25519-sha256`). An OPC UA policy without a key agreement names its RSA encryption; the
two PubSub policies and `None` have no such property; every OPC UA policy has `pkic:profile:protocol` "OPC UA",
because the type `other` states no protocol. The `cipherSuites` entries stay.

`qrp:linked_by` says which of these it is, and `qrp:algorithms` on an OPC UA policy gives each role
in the database's own words. Policy `None` has an entry without algorithms and `qrp:algorithms`
`none`; a name outside the database has no entry and `not established`.

**An algorithm that is only implied is marked.** Where the document has no component for it from
the scan itself, one is added: bom-ref `implied:...`, `qrp:basis` `implied_by_protocol`,
`qrp:seen_in_source` `false`, `qrp:implied_by` (a JSON array of the protocols) and
`qrp:implied_source`; `qrp:family` names the public-key family where there is one. It has no
`evidence`, no `qrp:classification` and no place in `compositions`, and it does not exist in the
scan result: the findings, the summary, the counts and the exit code are what they were. A reader
who counts components should leave out `qrp:basis` `implied_by_protocol`. Where the scan did see the
algorithm, there is one component, the scan's own: the suites link to it, and `qrp:implied_by` and
`qrp:implied_source` on it say which policies fix it too. Its places are only those the scan found.

**Not linked**, because no source read here fixes the algorithms: a TLS version or listener on its
own, a TLS switch or minimum key size, a public-key pin, OCPP profiles, Modbus/TCP Security (it
requires "an RSA key exchange suite" and does not name one), IEC 62351 (its tables are paid), an
AWS policy outside the table, FortiOS defaults, IBM MQ channels, DNS settings, and a line that
does not do what the profile it names fixes (`qrp:profile_mismatch`). An AWS policy's certificate
decides RSA or ECDSA signatures, so neither is linked; its classical curves are not either, because
AWS lists them for Application Load Balancers only.

## Other document properties added in 0.46.0

- `qrp:named_but_not_used:lines` (row 473) — a JSON array: every line of a family the inventory
  does not count (named but not used, or read only from identifiers), with `location`, `line` and
  the `rule` that closed it: `removal list` (OpenSSH `-ssh-rsa`, `Groups = DEFAULT:-X448`, a
  `Disable-Tls*` cmdlet, from 0.47.0 an Mbed TLS `#define MBEDTLS_REMOVE_3DES_CIPHERSUITES`), `ban list` (`!` entries, a denial list or block, `java.security`
  disabled algorithms), `switch off` (`USE_ML_KEM_768 = False`), `comment`, `identifier`, and from 0.64.0
  `call_of_unproven_family` (`crypto_kem_keypair(pk, sk)` where only a comment names the family). The scan
  result has it as `named_but_not_used_lines`; `named_but_not_used` stays the list of families. A
  cipher-list exclusion such as `!RC4` made no row before and makes none now, so it is not listed.
- `qrp:oids_not_known` (row 477) — an OID one component under `1.3.6.1.5.5.7.6` or
  `2.16.840.1.101.3.4.3` that this version has no entry for: "an OID this version does not know".
- `qrp:layer_disagreements` (row 472) — see [What a TLS line does not establish](tls.md).
- `qrp:evidence:public_key_encryption_commands` (row 479) — encryption to a public key in a
  script, apart from `qrp:evidence:ci_signing_commands`, which counts signing steps only.
- `qrp:evidence:signing_commands` (row 500) — each signing step counted by
  `qrp:evidence:ci_signing_commands`: its place, command, the key it names (`signing_key`) and,
  where that key is not a file the scan read, `key_algorithm` -- the algorithm the line names
  (`binman sign -a sha256,rsa4096`) or "not determined: key not in the files read"; from 0.47.0
  `key_location` (row 482) -- `file`, `tpm`, `pkcs11_token`, `kms` or "not determined from the line".

A composite ML-DSA signature (RFC 10073: `id-MLDSA65-ECDSA-P256-SHA512`, its label
`COMPSIG-MLDSA65-ECDSA-P256-SHA512` or its OID `1.3.6.1.5.5.7.6.45`) is one `combiner`
component with `cryptoFunctions` `keygen`, `sign`, `verify`, its `oid`, `qrp:prehash`, and
`dependencies` to the ML-DSA and the traditional component (rows 477, 478). Where its file
writes KMS aliases, `qrp:kms_keys` says which Terraform `aws_kms_key` each half was tied to through
an `aws_kms_alias`, or why an alias was not (row 489, from 0.47.0).

## What kind of place a finding sits in

Two things about a match are not the match itself, and both now travel with it — in the
scan result and in the exported CBOM.

**Evidence kind.** `scan_repo` grades every match: `call`, `declaration`, `import`,
`reference`, `ban`, `comment`, and `default` -- a value the provider applies because the file
wrote none (an AWS listener with no `ssl_policy`), counted as in use, never as a comment or a
ban. Comment evidence is kept out of the inventory: a sentence that names an algorithm is
not a use of it. (An earlier version of this paragraph gave precision figures here with the
two tools swapped; the measured figures are under "Measured on a corpus this project did not
write" below.) The exported document
used to drop that grade, so a sentence about certificates reached an auditor looking
exactly like a signature: **78 of 465 occurrences on certbot (17%) and 1174 of 7142 on
OpenSSH (16%)**, including 493 ML-DSA and 429 ML-KEM mentions in OpenSSH, which is a lot
of prose to present as post-quantum adoption. An occurrence whose evidence is a comment
now says `[comment]`.

From 0.45.0 an occurrence whose evidence is an identifier row (a family read from a name,
`RSAUtil`, `mlkem_key`) says `[identifier]` in the same place: `qrp:evidence_kind` is a list on the component, which no consumer filters an
occurrence by (row 470). A family whose every use is an identifier row carries
`qrp:identifier_only: true` on its component, as the scan result carries `identifier_only` on the
finding (row 463); a post-quantum one also has `qrp:classification: identifier_only` instead of
`pqc_ready` / `pqc_pre_standard`, with `qrp:classification_if_used` beside it. A default
written beside an environment read is listed in the document's
`qrp:chosen_outside_files:overridable_defaults` (a JSON array of place, default, family; row 440).
From 0.54.0 a component also carries these:
- `qrp:standalone_pqc`: the places where ML-KEM stands with no classical half (row 555);
- `qrp:reached_from`: for each occurrence another file read imports and calls, a
  `{"path:line": [places]}` object (row 554);
- an Android `<pin-set>`: its own protocol component, "TLS public-key pin (SHA-256)" (row 556).
- `qrp:verified_after_only`: `JWT-unverified` where every row is a decode a verification follows
  in the same block; the summary does not count it (row 594).

From 0.63.0 the CBOM keeps what the scan knows of each place (rows 1043, 1030):

- `qrp:occurrence_evidence` on every component with occurrences: a JSON array, one object per occurrence in
  order, with the fields its row has: `evidence_kind`, `not_a_use_rule`, `build_state`, `offered`,
  `in_a_template`, `in_test_code`, `in_build_output`, `provider`, `possible_algorithms`, `verified_after`,
  `setting`, `proposal`, `ike_group`, `post_quantum_key_exchange`, `baseline_state`, `use`, `use_reason`. A field that is absent
  was not found.
- A place that is not the code doing the thing says so in `additionalContext` as well: `[build: conditional]`,
  `[offered: file_scope]` (and the other shapes), `[template]`, beside `[identifier]` and `[test]`. A place without a tag is plain code in plain code.
- **An occurrence is a place where the algorithm is used** (row 1031). A place that names the
  algorithm and does not use it is in `qrp:named_not_used` of its component: `location`, `line`, `rule`,
  `context`, `use_reason` (a comparison, a type, a text ...), and `operation`, `build_gate` or `names`
  where there is one. `rule` is `mention`; `build_off` for a line the build leaves out (`#if 0`);
  `unused_constant`; `ban` for a line that takes the algorithm out (`#undef LIBSSH2_ED25519`, `!SSLv3`, so
  also for a protocol that is forbidden); or the rule that closed a comment. The list has the first 50
  places, `qrp:named_not_used:count` the number of all of them; where that is more, `qrp:named_not_used:not_listed`
  stands before the list and says how many are missing from it.
- **A place whose use is not established** (a table, a default, an argument passed on: the file does not
  settle it) is in `qrp:not_established` of its component: `location`, `line`, `context`, `use_reason`, and `operation` or `build_gate` where there is one, the first 50, with the
  whole number in `qrp:not_established:count` and, where the list is cut, `qrp:not_established:not_listed` before it. It is not said to be unused. Where every place of the
  component is in doubt, it has no `evidence.occurrences`, and `qrp:use: not_established` says so. The row
  alone decides, not what another file holds. `use` and `use_reason` of every occurrence are in `qrp:occurrence_evidence`. The scan result
  keeps all rows with their label; `--fail-on`, the Markdown page, SARIF and the baseline count
  them as before and say the undecided ones apart.
- The reason `consumer_not_seen` is for a family that a file only imports, defines or passes on: something
  reads that name, and the scan did not see what it does with it. A name nothing in the files read refers to
  stays in `qrp:named_not_used`.
- **A name on the line is not always a use of what it names.** From 0.63.0 these are places in `qrp:named_not_used`, each with its own `use_reason`:
  `library_arithmetic` (field, limb and point arithmetic of a cryptography library copied into the tree) and
  `library_bytes` (reading and writing the bytes of a key or a signature): such a function takes no key, or does nothing with it. The documented
  operations of the library (create a key, sign, verify, agree, recover, encapsulate) stay uses. `another_algorithm` is the
  library's own SHA-256 or HMAC under a prefix that says a curve; `method_table` (`RSA_meth_*`, `EC_KEY_METHOD_*`) and `extra_data`
  (`*_get_ex_new_index`); `declaration` (a prototype, the definition of `arc4random`); `lookup` (the table of curve
  names is read); `text`; `stored` (a key type compared or kept); `unsigned_token` (`alg` of a token that nothing in the file signs, in a test; elsewhere it is not established);
  `settings_object` (a property that gives back settings); `file_name` (a path in the settings of a linter or a coverage tool). Where a family has no
  other place in the tree, the first five of these reasons are in `qrp:not_established`, so the family is not lost. A certificate that a test
  writes inside a longer text (`test_data`) or in a field of a record (`field`), with no call in the file that takes it, is not established either. A hexadecimal
  literal (`ed448c02`) is a number: its row stays with the rule `number` and makes no finding.
- **One line has one answer.** Where a line is an occurrence of a family in one component (`RSA key transport`) and undecided in
  another of the same family (`RSA`), the use stands and the second list leaves it out; `qrp:used_on_the_same_line:count` says how many.
- A component whose places are all named and not used stays, with its classification and without
  `evidence`. To count what is in use, count the components with `evidence.occurrences` and without
  `qrp:use`.
- The rows of `evidence.source_code` and `evidence.iac` can be counted in the document: the occurrences, the
  places not established (with `qrp:used_on_the_same_line:count`) and the named places of the algorithm components, the document's own `qrp:named_not_used` (a family with
  nothing but comments and bans has no component) and `qrp:evidence:ec_rows_on_a_key_line` (the curve of a
  key on the line of its ECDSA or ECDH row).
- A library stands for the package, so the manifest that declares it is its occurrence.
- From 0.63.0 a library has the `version` a lockfile states or a line pins, and a package URL (`purl`,
  package-url/purl-spec) with it. A range is not a version, so neither is given. A Maven package
  whose group is not stated, a Go module a `replace` line swaps and a package of a Linux distribution have
  no URL. Several versions installed according to the lockfiles are a component each; `go.sum`, which keeps
  versions no longer used, and manifests that disagree stay one component with `qrp:versions_pinned`.
- `dependencies` holds, beside the halves of a hybrid (`dependsOn`), what the code takes from a declared library
  (`provides`): the algorithms of the rows whose `provider` is that package, or whose symbol a Python file
  imports from it. What a library can do besides is only in `qrp:implements`.
- `scope: excluded` stands on every kind of component whose places are all test code: also a protocol, a
  key and a library.
- `qrp:available_not_ready`: the family is only offered, not used, so the summary does not count it.
- A component of one parameter set, curve or key size says its provider, version pin, places and build states
  from its own rows. The classification is the family's. The family's own component, where it stands beside
  them, speaks for the rows left to it; only its `qrp:build_states` counts the whole family.

From 0.63.0 hashes, MACs, ciphers, key derivation, password functions and random generators are
components too, one per variant: `AES-256-GCM`, `3DES-CBC`,
`HMAC-SHA-256`, `PBKDF2-HMAC-SHA-256`. Each place is proven by its import and its syntax
(`qrp:proof`), and the use it has is in `qrp:roles`. MD5, SHA-1, DES, 3DES and RC4 had a component
already: a place both name is one occurrence, and `qrp:proof:places_already_listed` holds the proof.
What was not read is in `qrp:symmetric:not_read`. The findings, the summary, the readiness and the
gates are the same with them and without. `--no-symmetric` (`symmetric: false` in the MCP tools)
leaves them out.

What a variant says stands in the schema's own fields: `parameterSetIdentifier`, `mode`, `padding`,
`cryptoFunctions`, `oid`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`.

- Names follow the CycloneDX cryptography registry, except `PBKDF2-HMAC-<digest>` (there `PBKDF2-<digest>`).
- A size, a mode or a digest the code does not say is not written. Those places stay in the general
  component (`AES`, `AES-GCM`, `HMAC`), which can stand beside the variants. No place is in two of them. A
  line that names several variants is in the component of what they share, with `[variants: ...]` in its
  occurrence.
- The size can come from the key (`os.urandom(32)`, `aes.NewCipher(make([]byte, 32))`,
  `KeyGenerator.init(256)`) and the digest from a name, if every assignment in that scope agrees.
- An identifier and a level come from one table with its sources; `qrp:standard` on the component names
  the source of each. Where the standard gives no number (MD5, SHA-1, DES, 3DES, RC4, a hybrid),
  `not_stated` in that property says what it says instead. **A level is a maximum**: that of an HMAC or a
  key derivation holds for a key at least as strong, and PBKDF2 and the password functions have none,
  because a password sets theirs.
- `ChaCha20-Poly1305` has no identifier: the name also covers `chacha20-poly1305@openssh.com`, another
  construction than the one RFC 8103 registers.
- `qrp:family` on a variant is the algorithm's name without its size, mode and digest.

**An asset that is only named** (`Pairing` in a comment, no place that uses it) has `scope: excluded` and
a `description` that says so, for a reader who does not know `qrp:named_not_used`. It keeps all else.
Not one that an asset in use points to. `scope: excluded` also stands on what only test code uses; the
description tells the two apart.

⚠️ A banned algorithm is not marked, it is **absent**: `!RC4` in a cipher list never
becomes a component. What the line forbids is not inventory; what it enables is.

**Test code.** A finding says whether it sits in test code, and the scan declares the
rule it used:

```json
"test_code": {
  "rule": "a path component named test/tests/testing/spec/specs/fixtures/testdata, or a file named test_*, conftest, *_test, *.test.*, *Test, *Tests, *_spec, *.spec",
  "meaning": "whether the finding sits in test code; named, not excluded",
  "findings_in_test_code": 144,
  "findings_in_other_code": 301
}
```

Components whose every sighting is test code also carry the **standard** field —
`component.scope: "excluded"`, which the schema has defined since 1.6 as documenting
"component usage for test and other non-runtime purposes". ⚠️ v0.18.0 shipped the per-occurrence
marker and no scope at all, which was a private spelling of a field the standard already had.

⚠️ And the honest measurement of that field: on certbot, **not one of the 31 components is
confined to test code** — every family that appears in a fixture also runs in production. At
component granularity `excluded` almost never fires on a real repository, which is exactly why
the per-occurrence marker is not redundant: `scope` is a property of the component, `[test]` is
a property of one sighting, and 144 of 445 findings need the second.

Those are certbot's real numbers: **almost a third of its findings are in fixtures.**
Nothing is dropped — a fixture's RSA key is real RSA. Whether it belongs in a particular
migration plan is the reader's call, and they can only make it if the document says which
is which. Occurrences in test code carry `[test]`, and a comment inside a fixture carries
both.

⚠️ **There is no external convention for this, which is why it is declared rather than
decided.** The two public corpora that could settle it — qscan's recall benchmark and the
cryben corpus of Näther & Hirsch — are 100% synthetic fixtures with no test/production
distinction. The rule here is a path convention, not a fact, so it is printed with the
numbers it produced; a reader who disagrees with the rule can see exactly what it caught.

## How sure the scan is of each occurrence

Every occurrence carries `confidence` — `high`, `medium` or `low` — and `confidence_basis`, the
reason in words. It is derived from what the scan read, not from a score it makes up:

- **What the line is.** A call, a parsed certificate or key, the value of a setting the scan
  parsed (a cipher list, a TLS group, a protocol version): `high`. A declaration or reference in
  source code, a protocol version named by a constant: `medium`. An import, a type in a Go
  function signature, a declared package: `low` — the line names the algorithm and does not use it.
- **Whether the family was read whole or inferred.** A family read from a piece of an identifier
  (`EC_KEY_free`), from an object identifier in a file that was not decoded, through a properties
  file, or through an alias, a constant in another file or literals concatenated on the line is
  one step lower. The fallback of a `getProperty` lookup, read because no properties file in the
  tree sets the key, is `low` whatever the line. From 0.47.0 so is a family read from the name of
  a certificate or key file a TLS setting loads (nginx `ssl_certificate[_key]`, Apache
  `SSLCertificate[Key]File`, HAProxy `crt`): `ssl_certificate /etc/nginx/certs/mldsa65_srv.crt;`
  gives ML-DSA (parameter set 65, from the name) at `low`, not `medium`, and the row carries
  `named_in_a_path: true`. The name is someone's label for the file, not the file.
- Comments and bans are `low` and are not uses anywhere. The role is **not** an input. A row
  with a role is one that carries the `role` field (`signature`, `key_establishment` or
  `undetermined`). On Cryben, comments and bans left out, rows with one were 27/31 on a truth line
  and rows without one 42/45 (39/43 in release E), so it separated nothing. Counting only a known
  role (`signature`, `key_establishment`) gives 13/13 against 56/63: 13 rows, too few to build on.

It travels in the scan JSON, in SARIF (`rank` 90 / 60 / 30 and `properties.confidence`; `level`
stays the severity) and in the CBOM: CycloneDX 1.6 gives an occurrence no properties, so each
component carries `qrp:confidence`, a JSON array with one level per occurrence in the order of
`evidence.occurrences`. The coverage block counts the occurrences per level and carries the
measured precision of each level, so the figure travels with the document it describes.

**Precision by confidence level, measured on Cryben and the OWASP Benchmark 1.2, 25.10.2026**
(release E; comments and bans left out). The low row was re-measured on 26.10.2026 on 0.37.0's
detection; the high and medium rows did not move:

| level | Cryben (authors' truth, a row on a truth file:line) | OWASP Benchmark crypto + hash, with `benchmark.properties` | pooled |
|---|---:|---:|---:|
| high | 60/60 | 348/348 | **1.000** (408 rows) |
| medium | 2/3 | 73/73 | **0.987** (76) |
| low | 7/13 | — | **0.538** (13) |

On OWASP a row is graded when its family is one of the Benchmark's weak families for the case's
category: right when the case is true. On the OWASP subset **without** `benchmark.properties`
(the 2026-10-25 06-propusnato layout) the 27 `getProperty` fallbacks to `AES/ECB` are all wrong
— the property file sets AES/CCM — which is why a fallback is `low` (it was `medium` in release
E as first measured; the table above has no fallback row and did not move when it changed).

⚠️ What the table is not. Both corpora were used to choose the mapping, so it is a regression
figure, not a blind one. The medium and low buckets on Cryben are small (3 and 13 rows), OWASP is
Java only and separates nothing (every graded row there is right), and Cryben's truth does not
label Go signature lines, which decides part of `low`. 3 of the 7 right low rows are identifier
rows, which round 3 added, and a row is right when it sits on a truth line, whatever its family:
two of the three, `ec.dsa_sign_asn1` and `ec.dsa_verify_asn1` in `cinv-ruby-0014.rb`, say DSA
where Ruby's method on an EC key is ECDSA. Three other tools in this class print a confidence,
and none publishes its precision. Scored the same way on Cryben (05-novi-merki, 25.10.2026): CryptoScan 1.5.0 `HIGH` 0/10, `MEDIUM` 69/122, `LOW` 2/27; qScan 0.12.0 `high`
30/33, `medium` 11/11 (inverted); PostShor 0.1.0 one bucket, 27/40.
