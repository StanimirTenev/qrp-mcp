# Gate, mandates and suppression markers

[Back to the README](../README.md) · [CHANGELOG](../CHANGELOG.md)

This page gathers what the [CHANGELOG](../CHANGELOG.md) says about the gate and the markers, in
one place. The CHANGELOG entry named beside each item is the full text.

## Mandates and the gate

- `--mandate NAME` gives each quantum-vulnerable occurrence its dated clause and
  `hndl_exposed`. With `--lead-months N` the run exits 1 when a deadline falls inside the lead
  time (0.37.0).
- From 0.48.0 NAME is also one of ten other documents, each read from the authority's own text;
  the sentences each date comes from are quoted in the comments of `profiles.DATED_MANDATES`:

  | NAME | document | the date the gate counts | said, not counted |
  |---|---|---|---|
  | `eu-pqc-roadmap` | NIS Cooperation Group roadmap v1.1 (11.06.2025) | 2035-12-31, not stand-alone (medium risk) | 2030 for high-risk use cases; software and firmware upgrades quantum-safe by default |
  | `uk-ncsc` | NCSC timelines v1.0 (20 March 2025) | 2035-12-31, all systems | 2031 highest-priority migrations; 2028 discovery and plan (milestone) |
  | `ca-cccs` | ITSP.40.111 v5 (29 May 2026); ITSM.40.001 (23 June 2025) | by algorithm: 2035-12-31 without a post-quantum scheme; 2030-12-31 for DSA, P-224 and RSA/FFC below 3072 bits | 2031 high priority systems of GC departments; X25519 and X448 are not among its curves (`not_in_document`, no date) |
  | `au-ism` | ASD ISM, September 2026 | 2030-12-31 for DH, ECDH, ECDSA, RSA, and for ML-KEM-768 and ML-DSA-65 | EdDSA and DSA are not approved at all (`not_in_document`, no date) |
  | `nl-rqs` | Rijksbrede Quantumstrategie (5 oktober 2026), central government | 2035-12-31 | 2030 high risk; 2030 software and firmware quantum-safe by default |
  | `se-ncsc` | NCSC Sweden national recommendations (27 maj 2026) | 2035-12-31 | 2030 for information sensitive more than ten years ahead |
  | `jp-gov` | Cabinet Secretariat interim report (November 2025), government bodies | 2035-12-31 ("in principle") | roadmap in FY2026 (milestone) |
  | `sg-csa-cii` | CSA Quantum-Safe Handbook V1 (16 Jul 2026), CII owners only | 2031-12-31 | plan by 31 Mar 2027; new CII systems quantum-safe ready from 1 Jan 2028 (milestones) |
  | `in-dst` | DST / National Quantum Mission Task Force report (May 2026), a recommendation | 2033-12-31 (enterprises) | 2029 for CII; 2030 high-priority systems |
  | `de-bsi` | BSI TR-02102-1 2026-01; Leitlinie zur Umstellung auf PQC (11 September 2026) | by role: 2031-12-31 key agreement alone, 2035-12-31 classical signatures | 2030 very high protection (key agreement) and high-risk use cases; inventory by end of 2026 (milestone) |

  A date for a class of system the scan cannot see (high-risk, highest priority, CII) is in the
  clause's `earlier_if` and the block's `conditional`, with `counted_by_gate: false`, as the
  federal dates of `nist-ir-8547` are. Organisational dates (a plan, an inventory) are in the
  block's `milestones`. Where the document's date is for the classical scheme used alone, the
  classical half of a hybrid on the same line is `composite_allowed` with no date; where the
  document does not say, `composite_not_addressed`, with no date either. Only the curve in the
  hybrid's own name is its half (from 0.64.0); where the same group is offered alone beside it, the
  clause repeats its dates in `also_offered_alone`. Where a line shows no
  role and the document dates the roles differently (`de-bsi`), both dates are given and the
  earlier is the deadline, with a `note`. "By 2030" is read as the end of 2030. None of these is
  law for everyone who picks it: each block says whom the document addresses (`addresses`).
- From 0.48.0 every mandate block says how old its reading of the document is: `read_on_age_days`
  counted to `as_of`, `stale_after_days` (180) and `stale`. Past 180 days the block carries
  `stale_because` with the document's URL, and the command line says it on stderr. It does not
  change the gate or the exit code. It is counted to `--as-of`, not to the clock, so a run with the
  same `--as-of` gives the same bytes.
- From 0.49.0 (row 523) `--mandate il-boi | ch-finma | hk-hkma | sg-mas` names a sector's duty with
  no date for code: Bank of Israel letter 202501 (an initial plan within a year of the letter),
  FINMA Guidance 05/2026 (a PQC roadmap by mid-2027), HKMA circular B1/15C (full sectoral
  readiness by 2030) and MAS consultation paper P019-2026 (proposed migration dates; a
  consultation, `in_force: false`). The block has `kind: "sector_duty"`, the `sector`, each duty
  quoted (`duties[].quote`), `read_on` and `stale` like every mandate, `in_scope: 0` and `gate:
  "not_applicable"`: no occurrence gets a clause and the gate never counts it. A span the document
  gives ("within a year", "mid-2027") is said as written, not turned into a day. HKMA's `url` is
  null: the circular's own address was not recorded when it was read.
- From 0.49.0 (row 524) a mandate whose document address and hash were both recorded when it was
  read carries `documents` (url, sha256 as downloaded, read_on): eu-pqc-roadmap, ca-cccs, nl-rqs,
  se-ncsc, jp-gov, in-dst, de-bsi, il-boi, sg-mas. A scan says `document_changed: "not_fetched"`;
  it makes no network call. `qrp-mcp mandate-check NAME --document FILE ...` compares copies you
  downloaded (without `--document` it lists the documents with a `curl` for each) and says
  `document_changed` true, false or not_fetched; exit 1 when one changed. A changed hash says the
  bytes changed, not that a deadline moved. From 0.55.0 (row 529) the block and `mandate-check`
  also say the converse: an unchanged hash, like `stale: false`, says the copy is the one read,
  not that it is still in force. A later letter or guidance that supersedes it, or a new reading
  of the same text, is not seen. Only PDFs, and from 0.64.0 the data file of NIST's page, are
  recorded: an HTML page changes its bytes without a change to its text.
- `--mandate nist-ir-8547` follows NIST's page
  [Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) of 30 December
  2026, which supersedes the dates of IR 8547 and SP 800-131A (0.64.0, row 1171). The name stays; the
  old dates (2030, 2035) stand in `superseded`. The dates are copied from NIST's data file by
  `tools/nist_transitions.py` and depend on the algorithm, the curve or size, and the use:

  | For signing and new keys | Deprecated | Disallowed |
  | --- | --- | --- |
  | P-224, P-256, Ed25519, K-/B-233 and -283 | now | after 2027-12-31 |
  | K-/B-409 and -571 | now | after 2032-12-31 (planned) |
  | RSA from 2048 bits, P-384, P-521, Ed448, DH in the groups of RFC 3526 and RFC 7919 from 2048 bits | after 2028-12-31 | after 2032-12-31 (planned) |
  | DSA; RSA key transport with PKCS #1 v1.5; DH with FIPS 186-type parameters (IKE groups 23 and 24) | | now |
  | RSA and DH below 2048 bits, curves below 224 bits, IKE group 22 | | since March 2019 (SP 800-131A Rev. 2) |

  Verifying a signature and recomputing an old key become `legacy_use` where the table says
  disallowed. NIST gives no day for what is in force already: the clause carries the day of the
  page's last update and says so in `date_as_written`.
- The gate counts the deprecation date (the first day a use is no longer acceptable), named in
  `gate_counts` and `next_gate_deadline` beside `next_deadline`. So P-256, Ed25519 and DSA fail it
  today, verifying included: whether what a line verifies was signed in time is not known to the scan.
- Where the line does not show the use, the stricter date is taken and `by_use` has each. Where it
  does not show the size, the curve, the group or the padding, the clause is `not_established` with
  every `possible` date and no deadline. The latest of them is certain and counts
  (`at_the_latest`). Until then the gate reads `not_established`, the place is in
  `dates_not_established`, the exit code is that of a pass, and `--strict` fails.
- What NIST's file does not name (X25519, X448, secp256k1, brainpool, pairing) is `no_entry`, with the
  general rule that reaches it quoted in `rules`, and the gate counts that rule's date. For X25519 and
  X448 it is the file's record for key agreement not conforming to SP 800-56A. That these curves fall
  under it is our reading: NIST's file lists the curves of SP 800-56A without them.
- `--mandate nist-ir-8547` also says, in `federal_high_value_assets` on each clause and on the
  block, the federal dates by role from section 4 of the final text (EO 14412, OMB M-26-15 as
  IR 8547 states them): key establishment by 2030-12-31, digital signatures by 2031-12-31, for
  federal high value assets and high impact systems (FIPS 199 high) only. A clause whose role
  was not read gives both (`pqc_by_role`). It is a condition the scan cannot check, so the gate,
  `deadline` and `next_deadline` do not count it (`counted_by_gate: false`) (0.47.0). The page of
  30.12.2026 does not mention these systems or dates (`on_the_page`).
- A line that only verifies or decrypts (`operation`, see
  [the role of a line](closure-and-profiles.md)) gets `legacy_use` in its `nist-ir-8547` clause,
  and the block counts such lines in `verify_or_decrypt_only`. The line trips the gate like any
  other (0.47.0).
- A gate over files that were not read is not a pass: `gate` reads `not_established` and
  `gate_not_established_because` gives the count; the exit code of that case stays 0 (0.41.0).
- Nor is a gate whose document dates symmetric or hash algorithms, which the gate does not judge
  (0.49.0, row 527): `cnsa-2.0` (AES-256, SHA-384/512, already required), `au-ism` (AES-128/192,
  SHA-224/256, HMAC-SHA256 not approved beyond 2030), `ca-cccs` (SHA-224, SHA3-224 and HMAC keys
  under 128 bits by the end of 2030) and `nist-ir-8547` (SHA-1 and the 112-bit standards, 2030, which
  the page of 30.12.2026 keeps). Their block
  carries `symmetric` -- `status: not_established`, `evaluated: false`, what the document dates
  and its words (`document_says`) -- and a gate that would pass reads `not_established` with that
  reason; a fail stays a fail and the exit code is unchanged. The other documents date public-key
  cryptography only and pass as before.
- `--min-coverage PERCENT` (with `--mandate` or `--fail-on`) makes it a failure: when fewer than PERCENT of the
  files present were read (`coverage.scope.coverage_pct`), the gate is `fail`, exit 1, and
  `gate_failed_because` says how many files were not read. It measures files opened; a file read
  only in part counts as opened (`read_in_full_pct` is reported beside it, see
  [coverage](coverage.md)). Command line only (0.41.0, 0.42.0). Where a folder could not be entered,
  or a link out of the tree was not followed, how many files there are is not known: there is no
  percentage, and any minimum above 0 fails.
- `left_out_before_counting` on the gate says how many files sit under a directory left out by its
  name (`build/`, `target/`, `vendor/`, ...). They are in no percentage and do not move the gate.
- `--profile` (CLI) and `profile` (the `scan_repo` tool) choose whose words fill the
  `replacement` and the profile notes; see [closure, replacements and profiles](closure-and-profiles.md).

## `--fail-on new` and `--fail-on weak` (0.63.0)

Both read the finished result, exit 1 and name the places on stderr (five) and in the result's
`fail_on` block (twenty, with the whole count). The option can be given twice.

- `weak`: a use that is broken or too short today -- a family classified `deprecated_weak`, a key
  below the classical minimum for its family, an EC key whose private half is recoverable, a
  private key or shared secret in the tree, a protocol version that is enabled and deprecated. A digest declared `usedforsecurity=False` and a
  token verified on a later line do not count.
- `new`: a use of a finding that `--baseline` (or `baseline` in `.qrp.toml`) does not hold: weak as
  above, broken by a quantum computer, or a signing or public-key encryption command in a pipeline or
  script. A new post-quantum use does not trip it and is counted.
- Neither counts a suppressed row, test code, a file read as a template (`*.sample`, `*.example`,
  `*.dist`, `*.template`, `*.tmpl`; a Jinja `*.j2` and a file in `templates/` hold what a deployment
  runs, and count), a row no build holds (`build_state: off`: a line under `#if 0`; a key written
  there still counts), or a row that is not a use (a comment, a ban, an identifier). `not_counted` says how many were set aside, and why.
- A baseline says what it was made from (`scope`): the scanned directory's place in its repository
  and the configured excludes. With `--fail-on new`, a baseline that cannot be read, says no scope
  (written before 0.63.0), has another scope, or names no file of this tree is an error: exit 2.
  Write it again with `--write-baseline`.
- A baseline is keyed by the line's text. A line edited in place, or a rule of a later version that reads
  more, gives a new row: write the baseline again with the version the gate runs.
- An entry of a baseline says `weak` where its row was weak that day. A row that is weak now and was
  not then is new, though its line reads the same (a constant fell from 4096 to 1024): `because`
  says `not weak at the baseline`. A baseline written before 0.63.0 answers without this.
- Nothing found over files that were not read is `gate: not_established`; exit 0. So is nothing found beside a public-key
  operation whose algorithm the file does not name: no gate can judge it, `not_counted.algorithm_not_named` counts the
  places and `gate_not_established_because` names them. A mandate says the same, with `algorithm_not_named` beside `in_scope`.
  A signature of which only the hash is named counts here too, except for `--fail-on new`: a baseline does not hold it.

## What a pass did not judge, and `--strict` (0.63.0)

A `--mandate` or `--fail-on` gate that passes says in one line on stderr, and in `not_judged` of the
result, what it did not judge. The exit code stays 0.

```
qrp-mcp: passed, not judged: 12 file(s) were not read; 1 file(s) not decoded (k.pem); 40 file(s) in folders left out by name (vendor/, build/); 2 row(s) of test code that would have failed; 1 key size(s) not determined (keys.py:3) (--strict fails on this)
```

- Folders left out by name (`vendor/`, `build/`, `node_modules/`, ...; `.git` is not the tree), files
  not read, and files read and not decoded: a broken `k.pem`, a JSON nested too deep.
- Rows of test code that `--fail-on` would have failed on in product code.
- RSA, DSA, DH and EC uses in product code whose line gave no key size (`key_size=int(BITS)`, a size
  from the environment). A line that only signs or verifies gets its key from another and is not
  counted.
- Public-key operations in product code whose algorithm the file does not name (`algorithms_not_named`).
- `--strict` makes any of these exit 1. Text for people (`.md`, `.rst`, `LICENSE`), pictures, fonts and
  files such as `.gitignore` run nothing and are not counted here; they stay in `coverage` as not read.
  A `.txt` counts: keys are left in notes.

## `.qrp.toml`

Read from the scanned tree unless `--no-config`: profile, level, exclude, baseline, mandate,
lead_months. The command line wins. On Python 3.10 `tomli` is a dependency, so the file is read
there too (0.37.0). `--min-coverage`, `--fail-on` and `--strict` are not read from it.
`--lead-months` on the command line without a `--mandate`, there or in the file, is an error, and so is a negative one.

## Suppression markers

```
# qrp:ignore RSA <reason>
# qrp:ignore-next-line RSA until=2027-06-30 owner=j.doe <reason>
```

- `qrp:ignore <family> <reason>` suppresses that family on its line, `qrp:ignore-next-line` on the
  next one. A suppressed row is listed and counted, never dropped; a marker without a family and
  a reason does not apply and is listed in `markers_not_applied` (0.37.0).
- `until=YYYY-MM-DD` and `owner=<name>` may stand anywhere after the family. Through that day the
  marker suppresses and the suppression carries both; after it the occurrence is back in
  `evidence` and the marker is in `markers_not_applied` with "expired on <date>" (a SARIF
  notification on its line). A `until=` that is not a date does not apply. The date is compared
  with the day the scan runs (0.42.0).
- A reason that calls itself temporary ("temporary", "for now", "interim") with no `until=` still
  applies and is listed in `suppressed.markers_flagged` (and `coverage.suppressed.markers_flagged`):
  it cannot expire (0.42.0).

## Baselines and SARIF

`--write-baseline` / `--baseline` mark rows new or baselined, with the counts in
`coverage.baseline`. `qrp-mcp scan PATH --format sarif` writes SARIF 2.1.0; every file not read
is a notification with its reason (0.37.0).
