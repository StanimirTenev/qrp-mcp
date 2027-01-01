# qrp-mcp

<!-- mcp-name: eu.quantumreadiness/qrp-mcp -->

[![StanimirTenev/qrp-mcp MCP server](https://glama.ai/mcp/servers/StanimirTenev/qrp-mcp/badges/score.svg)](https://glama.ai/mcp/servers/StanimirTenev/qrp-mcp)

**Open-source CBOM scanner for source code. It finds the cryptography a quantum computer would break
(RSA, ECDSA, DH and the rest), offline, writes a CycloneDX CBOM, and says what it did not read.**

It reads a local directory and lists the families that fall to a large quantum computer (RSA, ECDSA,
Ed25519, DH, BLS, Schnorr and the rest), the hashes and ciphers beside them, what is weak today, what is post-quantum already,
and the commands that sign in your pipelines. Beside that it lists every file it did not read, with
the reason, in the result itself, where an auditor can check it.

| Who you are | First command, in your project | What you get |
|---|---|---|
| Developer | `uvx qrp-mcp scan . --format markdown --out what-first.md` | One page, grouped by what to do: weak now, key establishment, certificates, signatures, not established. Each group with its places, the replacement and the document it comes from; then what was not read, with the reason |
| Security team | `uvx qrp-mcp cbom . --out cbom.json` | A CycloneDX 1.6 CBOM with the coverage of the scan inside it |
| Compliance | `uvx qrp-mcp scan . --mandate eu-pqc-roadmap --out result.json` | The dated clause of the document you name beside each quantum-vulnerable place, and the next deadline; exit 1 when one has passed |
| CI | `uvx qrp-mcp scan . --fail-on weak --out result.json` | Exit 1, with the places on stderr, when the scan sees product code use something broken or too short today ([what it lets through](#in-ci)) |
| AI agent user | `uvx qrp-mcp`, as an MCP server ([Quick start](#quick-start)) | Six tools for your agent: scan, CBOM, algorithm list, comparison of two scans, proof of closure, control |

**Everything runs on your machine.** No network calls, no account, no API key, nothing uploaded. A
test in the repository enforces it. The only process it starts is a local `git`, to pin what it
read, with the scanned repository's own hooks and filters disarmed.

**Platforms.** Python 3.10 or later. It is developed and tested on Linux. On Windows and macOS each
release runs the Rust core's tests and a comparison of the two engines, not the whole test suite;
that the scan runs nothing from the tree it reads is tested on Linux only.

**Listed in:** [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=eu.quantumreadiness/qrp-mcp) · [Claude plugin directory](https://claude.com/plugins/qrp) · [PKI Consortium CBOM tooling registry](https://pkic.github.io/cbom/tooling#qrp-mcp) · [CycloneDX Tool Center](https://cyclonedx.org/tool-center) · [Glama](https://glama.ai/mcp/servers/StanimirTenev/qrp-mcp) · [awesome-pqc](https://github.com/AppliedPQC/awesome-pqc) · [awesome-mcp-servers (TensorBlock)](https://github.com/TensorBlock/awesome-mcp-servers/blob/main/docs/security.md) · [Santander PQCTools](https://github.com/Santandersecurityresearch/PQCTools/blob/main/CADI.md)  
**Install from:** [PyPI](https://pypi.org/project/qrp-mcp/) · Rust core on [crates.io](https://crates.io/crates/qrpscan)

![qrp-mcp 0.63.0 scanning certbot at 56ee049: the verdict, how many places are a use, the signature families, and the files it did not read](https://raw.githubusercontent.com/StanimirTenev/qrp-mcp/main/docs/media/scan-certbot.gif)
*The real output of `qrp-mcp scan` 0.63.0 on certbot at `56ee049`, read back with `jq` and drawn frame by frame from that recording; the 13 s scan is shortened, Python's library warnings are off.*

## Install

| You have | Do this |
|---|---|
| [`uv`](https://docs.astral.sh/uv/) | Nothing: `uvx qrp-mcp ...` fetches and runs it |
| Python and `pip` | `python -m venv venv`, activate it, then `pip install qrp-mcp`. The command is `qrp-mcp` |
| A wheel somebody gave you | The same, with `pip install ./qrp_mcp-<version>-py3-none-any.whl`. `pip` still fetches the dependencies unless you have them too (`--no-index --find-links DIR`) |
| Your own program, in Python, Rust, Go, Node.js, C, C++ or Java | An [example](https://github.com/StanimirTenev/qrp-mcp/tree/main/examples) to copy |
| `qrpscan` or `qrpscan.exe` | It is the [Rust core](#the-rust-core) as one program: `qrpscan scan DIR --out result.json` and `qrpscan cbom DIR --out cbom.json`. It needs no Python and has only these two commands |

Below, `uvx qrp-mcp` and `qrp-mcp` are the same command.

## Quick start

Add it to your MCP client:

```json
{
  "mcpServers": {
    "qrp": {
      "command": "uvx",
      "args": ["qrp-mcp"]
    }
  }
}
```

Without `uv`, use the path of the installed `qrp-mcp` as `command` and leave `args` empty. Then ask
your agent:

> Scan ~/code/my-protocol for quantum-vulnerable cryptography.

### As a Claude Code plugin

The same server, packaged with a skill, so there is no config file to edit:

```
/plugin marketplace add StanimirTenev/qrp-mcp
/plugin install qrp@quantumreadiness
```

Then `/qrp:pqc-scan` in any project. The plugin needs [`uv`](https://docs.astral.sh/uv/) on your PATH.

### Without an agent: write the result to a file

```
uvx qrp-mcp scan ~/code/my-service --out result.json
```

For a folder with one Python file, one nginx file and a `.txt`, trimmed:

```text
"verdict": "This scan read 2 of 3 files (66.67%); the remaining 1 (1 of 1, by extension
            — .txt — being 100.0% of them) is listed with a reason."
"summary": { "total_findings": 4, "quantum_vulnerable_count": 2, "pqc_ready_count": 1,
             "weak_count": 1, "pqc_readiness": "hybrid_partial", ... }
```

**What the file quotes.** `--level` says what the quoted line of each place carries: `masked` (the
default) stars out everything but the algorithm name, `full` keeps the line, `trimmed` leaves it
out. File names and line numbers stay in all three. So do the subject and issuer names of
certificates, and the reasons written in `qrp:ignore` comments: read the file before you send it.

**Two digests are printed.** The first is the SHA-256 of the written bytes; the file holds its read
times, so it differs on every run. `findings sha256` is the fingerprint of the findings alone: the
same on every run and at every level that finds the same. Its rules are in the output
(`findings_fingerprint`). It says the result repeats, not that it is complete. `coverage_fingerprint`, in the
scan, the CBOM and SARIF, is the same for what was not read and why: two scans with the same value left out
the same files, by their paths (`.git` is not counted).

### The commands

| Command | What it does |
|---|---|
| `scan DIR` | The result as JSON; `--format sarif` or `--format markdown` for the others |
| `cbom DIR` | The same reading as a CycloneDX 1.6 CBOM. `--subject-type` and `--subject-identifier` say what it describes; the scanner does not guess it ([the CBOM][docs-cbom]) |
| `closure BEFORE AFTER` | What a change closed, from two saved scans of one tree |
| `algorithms [NAME]` | The families this version knows; for a family, a library or part of a call (`ML-KEM`, `openssl`, `EVP_PKEY_RSA`), the calls it reads. It scans nothing |
| `control DIR --seed N` | Plants known uses and non-uses into a temporary copy, scans it and says which it found ([the control](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/control.md)) |
| `build-gap SCAN DIR` | Which cryptographic packages of a build the source scan did not name ([source against build](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/build-gap.md)) |
| `mandate-check NAME` | Whether a copy of a mandate's document you downloaded is still the one that was read |

Every command has `--help`. `control` and `build-gap` show **robustness on known patterns**. They
say nothing about what else your tree contains, and they do not make the coverage claim stronger.

`closure` compares only runs that can be compared, and names both inputs by their SHA-256. A finding
that only got a `qrp:ignore` comment is suppressed, not closed.

### Mandates

`--mandate NAME` gives each quantum-vulnerable place the dated clause of one document: `cnsa-2.0`,
`nist-ir-8547`, `eu-pqc-roadmap`, `uk-ncsc`, `ca-cccs`, `au-ism`, `nl-rqs`, `se-ncsc`, `jp-gov`,
`sg-csa-cii`, `in-dst`, `de-bsi`. The run exits 1 when a deadline has passed. `--lead-months N`
moves that forward: exit 1 when a deadline falls within N months; it needs `--mandate`.
`--min-coverage PERCENT` fails the run when fewer files were read; it needs `--mandate` or `--fail-on`.

`il-boi`, `ch-finma`, `hk-hkma` and `sg-mas` are duties of a sector with no date for code: the
result quotes them and the gate never counts them. What the gate cannot judge is said beside it:

- A date for a class of system the scan cannot see (high-risk, highest priority, federal high value
  assets) is stated and not counted.
- `cnsa-2.0`, `au-ism`, `ca-cccs` and `nist-ir-8547` also date AES or SHA sizes. The gate does not
  judge those: where it would pass, it says `not_established`, with the exit code of a pass.
- `nist-ir-8547` gives the dates of NIST's page Transition Timelines (30 December 2026), which supersede
  IR 8547's 2030 and 2035: P-256, Ed25519 and DSA fail the gate today. Where a line does not show the
  size or the curve, the gate says `not_established` and names the line; `--strict` fails on it.
- Each block says how old its reading of the document is, and says so on stderr past 180 days. An
  unchanged hash says the copy is the one that was read, not that it is still in force.

All of them, with their dates and sources: [gate, mandates and suppression][docs-gate-and-suppression].

### In CI

`--fail-on weak` exits 1 when product code uses something broken or too short today: MD5, SHA-1,
RC4, a key below the minimum, an enabled old protocol version, a private key in the tree. `--fail-on
new` exits 1 on a use the baseline does not hold. Write the baseline once and commit it:

```
uvx qrp-mcp scan . --write-baseline .qrp-baseline.json --out result.json
```

A baseline that cannot be read or was made with another scope is an error (exit 2).

A pass is a statement about what the scan saw. One line on stderr, and `not_judged` in the result, say
what it did not judge: files not read, folders left out by name, test code, key sizes not determined, a
public-key operation whose algorithm the file does not name. `--strict` fails on those. These pass, exit 0:

- Suppressed rows, test code, and templates by their ending: `.sample`, `.example`, `.dist`,
  `.template`, `.tmpl`. A `.j2` file, or a file in a folder called `templates`, is read as what it
  configures and does trip the gate.
- Test code goes by the path: a folder or file named like a test (`tests/`, `spec/`, `test_x.py`,
  `XTest.java`).
- Folders left out by name (below), and files that were not read.
- A key whose size the scan could not determine, and a call it does not read.
- A line no build holds (`#if 0`). `#ifdef X` does trip the gate: a build can set X.

The repository is also a GitHub Action. It puts the results in the Security tab, and its step exits
0 on findings; the last step here is the gate:

```yaml
name: qrp-mcp
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: StanimirTenev/qrp-mcp@v0.64.0
        id: qrp
        with:
          path: "."               # default; SARIF locations are relative to it
          level: masked           # default; full or trimmed
          output: qrp-mcp.sarif   # default
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.qrp.outputs.sarif }}
          category: qrp-mcp
      - name: Fail on a new finding
        run: >-
          uvx "qrp-mcp>=0.63.0" scan .
          --baseline .qrp-baseline.json --fail-on new --out qrp-mcp.json
```

Every file not read is in the SARIF as a tool execution notification with its reason. Code scanning
reads locations from the repository root, so keep `path` at `.` when uploading.

## What it reads

The full list of rules, file types and limits is in
[What it looks at](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/what-it-reads.md).

| Kind | Read as |
| --- | --- |
| Source code | C and C++, C#, Visual Basic and F#, Go, Rust, Java, Kotlin, Scala and Groovy, Swift, Python, JavaScript and TypeScript, Ruby, PHP, Perl, Solidity, Vyper, circom, Move and Cairo. Not every call of every library: `qrp-mcp algorithms NAME` lists the ones it reads |
| Scripts and CI/CD | Shell, batch and PowerShell; the commands that sign, or encrypt to a public key, with the key they name and where it lives. Where the key is not a file the scan read, the row says so |
| Infrastructure as code | Terraform, Kubernetes manifests, Helm, Dockerfiles |
| TLS, SSH, VPN and service settings | Web servers, proxies, mail servers, databases, message brokers, OpenSSH, OpenVPN, WireGuard, strongSwan, DNSSEC signing, `openssl.cnf`, `java.security`, AWS load-balancer policies, OPC UA; the XML of Tomcat, Open Liberty, WildFly, WebLogic, WebSphere and Jetty, recognised by its content |
| Device configuration | FortiOS, Cisco IOS and Junos, PAN-OS, pfSense and OPNsense: read in part. What a FortiOS, IOS or Junos file holds that was not read is named |
| Energy and OT protocols | DLMS/COSEM, OCPP, ISO 15118, IEEE 2030.5, Modbus/TCP Security, IEC 62351 and IEC 61850, by the security profile that is set. Where a profile's algorithms are only in a paid standard (IEC 62351), the row says so and lists none. DNP3 Secure Authentication is not recognised |
| Firmware signing | U-Boot FIT sources and device trees, board `defconfig` files, MCUboot |
| Windows | Registry exports, .NET and IIS configuration, MSBuild, WiX, certreq, strong-name keys |
| Certificates and keys | PEM, DER, PKCS#8, PKCS#12, Java keystores, SSH and OpenPGP keys, JWKS, DNSSEC keys and zones, keys inside source, `.env` files and Kubernetes Secrets (certificates and private keys in their base64 values). What needs a password is named as locked |
| Manifests and lockfiles | The dependencies that bring cryptography in, by ecosystem |
| Not read, on purpose | Documentation (`.txt`, `.md`, `.rst`, `.pod`), binaries and images: counted and named |

The table with every format and setting is [in the docs][docs-what-it-reads-table].

**Folders left out.** These are left out by their name and are not in the percentage: `.git`,
`node_modules`, `venv`, `.venv`, `__pycache__`, `dist`, `build`, `target`, `.tox`, `.pytest_cache`,
`.mypy_cache`, `.ruff_cache`, and `vendor` at the root or beside a package manifest. The verdict says
how many files each one held, `.git` excepted, and `files_excluded_before_counting` names them. There is
no option to include them: scan such a folder on its own. `exclude` in `.qrp.toml` leaves out more.

**Counted, or named with a reason.** Every other file is read, unreadable, of a type the tool does
not claim, or a link not followed; the four add up to `files_present`. Three limits:

- "Read" means opened and decoded as text. It does not mean that every call in it was understood.
- Where a folder cannot be entered, how many files there are is not known: `coverage_pct` is null.
- On Windows a file with a reserved device name (`con.py`) is counted, and named as unreadable.

**A name is not a use.** Each row says `use`, `mention` or `not_established`, and why. A comparison, an
import, a type, a comment, a ban (`!MD5`, `OPENSSL_NO_RC4`) or a line left out of the build is not a
use; the CBOM names it in `qrp:named_not_used`. Where the file does not settle it, the row says
`not_established`, and the CBOM keeps the place apart in `qrp:not_established`. A post-quantum name that is only declared, listed or
shown does not make a tree ready.

- A public-key row is a `use` where the scan saw the operation (signs, verifies, agrees on a key, makes or loads one,
  or a setting or key in service): `use_reason` is `operation`, or `use_shown_by` names what showed it.
- A constant (`ALG = "RS256"`) is a mention; the line that takes it is the use, and `used_at` points there.
- A signing call whose algorithm the file does not name (`Signature.getInstance(algorithm)`) is a row too:
  `public-key algorithm not settled by the file`. The headline says `not_established` for it, not "no signatures".
- The headline (`pqc_readiness`) rests on uses outside test code, unless only the tests use public-key cryptography. `readiness_open` says what it could read
  instead, where places are not settled.

The label comes from the form of the code and can be wrong:

- a call of the project's own wrapper around a library is often missed; the line inside the wrapper is often the row;
- a function whose body the scan cannot follow is `not_established`, though it may well be a use;
- the name of an algorithm in a variable that is then called (`$fn = 'md5'; $fn($x)`) is a mention.

**Hashes and ciphers.** The library calls for hashes, MACs, ciphers, key derivation, password functions
and random generators are in `symmetric` and in the CBOM. They change no finding. One thing
counts in the readiness and with `--strict`: a signature of which only the hash is named, since its
public-key algorithm is not known. `--no-symmetric` leaves them out. A project's own implementation is not recognised as one.

**Limits of single readings.** A TLS setting says what is offered, not what a connection negotiates. A
line that verifies or decrypts carries `operation`; that is no exemption from a date. Where a key is
generated is shown, not whether that step survives a fault. The name of a certificate file is a label,
not its algorithm. Where an Android key lives is read only where StrongBox is requested. ECIES and AES
key wrap under a DH-derived key are not read.

**Files it writes.** The file of `--out`, a baseline when asked, and a cache of compiled rules in
`~/.cache/qrp-mcp` (off with `QRP_MCP_CACHE=0`). `control` also writes a temporary copy.

## How it adapts

The unit of work is the operation, not the line. For each pair of operation and ecosystem (signing in
.NET, key sizes in Java) the package carries a catalogue of the documented spellings, each with the
page it comes from, the words quoted from it, and a test. `operation_closure` in the result lists the
pairs. It says what this version was tested against, not what your code contains.

- `ecosystems` says for each ecosystem in your tree whether it is `closed`, `partially_closed` or
  `not_closed`, with "here we may miss" where it is not closed. `where_to_look` puts the open places in
  one list, production code first.
- `randomness` lists the random number generators the code calls. A weak one near a key operation is a
  place to check. The link is that they stand together: no value is followed, no entropy is
  estimated, and none of it is a finding.
- A maintainer tool in the repository re-reads the cited pages and proposes new spellings. A person or
  an agent confirms each one, with a source and a test. The scan itself is deterministic and offline;
  nothing is learned at run time.

A spelling the documentation does not list, or a page the catalogue does not cite, can still be missed.
More: [How it adapts](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/how-it-adapts.md). Why the operation and not the line: *Close the operation, not the line*,
[doi:10.5281/zenodo.24336932](https://doi.org/10.5281/zenodo.24336932) (`CITATION.cff` has the reference).

[![The scanner's fix list as a network: gaps come in families of the same operation](https://raw.githubusercontent.com/StanimirTenev/qrp-mcp/main/docs/media/gap-network-cover.png)](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/media/gap-network.mp4)
*34 s: the fix list drawn as a network, and why closure is by operation.*

```mermaid
flowchart TD
    R["Your repository, on your machine, at a commit"] --> Q["qrp-mcp — offline, zero network calls"]
    Q --> F["Found<br/>file:line and family"]
    Q --> N["Not read<br/>each file with its reason"]
    F --> J["scan --out result.json"]
    N --> J
    J --> O["CBOM (CycloneDX 1.6)<br/>SARIF<br/>closure: what a change closed"]
```

## Why this matters for chains and wallets

Bitcoin and Ethereum authenticate with **ECDSA over secp256k1**. Solana, Cardano and Polkadot
use **Ed25519**. Ethereum's consensus layer aggregates with **BLS12-381**. Taproot adds
**Schnorr**. All four rest on the hardness of discrete logarithms, and all four fall to the same quantum
algorithm: **once a public key is exposed, the private key becomes derivable.** Reused addresses,
on-chain public keys and long-lived validator keys are where that exposure already exists.

This is no prediction about dates. It is an inventory question: *which of my code paths sign with what?*

## Measured

The scanner was run on open-source code of critical infrastructure: energy and OT, telecom, embedded and
IoT, network and VPN, finance and payments, each tree pinned to a commit. Paper and data:
[doi:10.5281/zenodo.25512417](https://doi.org/10.5281/zenodo.25512417).

Every measurement, with its date, version and method, and the counts of lines read by hand, is in
[How it is measured](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/measurement.md). No recall or precision figure is cited here as current.

## Documentation

- [What it looks at](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/what-it-reads.md) — the rules, file types and formats, and their limits
- [What the coverage block says](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/coverage.md) — `coverage_pct`, `read_in_part`,
  `read_in_full_pct`, `examined_partly`, concentration
- [The CBOM it emits](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/cbom.md) — CycloneDX 1.6 fields, the kind of place a finding sits in,
  how sure the scan is of each occurrence
- [What a TLS line does not establish](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/tls.md) — TLS places, classical groups and SSH key
  exchanges offered on their own
- [Gate, mandates and suppression markers](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/gate-and-suppression.md) — `--mandate`,
  `--min-coverage`, `.qrp.toml`, `qrp:ignore` with `until=` and `owner=`
- [Closure, replacements and profiles](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/closure-and-profiles.md) — whether a fix closed it,
  what to replace it with, national profiles, the role of an RSA or EC line
- [The control](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/control.md) — `qrp-mcp control`, what it plants, the
  `self_seeded_control` block and its fields
- [Source against build](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/build-gap.md) — `qrp-mcp build-gap`, what it reads
  from a build, what it never reads, what K and J are
- [How it is measured](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/measurement.md) — the measurements, the corpora, what an outside
  review found, what is still missing
- [How it adapts](https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/how-it-adapts.md) — the catalogue of closed operations, random number
  generators, the sections that say where the scan may miss
- [CHANGELOG](https://github.com/StanimirTenev/qrp-mcp/blob/main/CHANGELOG.md) — what changed in each version, newest first
- [Security policy](https://github.com/StanimirTenev/qrp-mcp/blob/main/SECURITY.md) — how to report a vulnerability privately.
  0.52.1 fixes a scanned tree running its own code in the readers (0.37.0 to 0.52.0); update to it

## What it is not

A **free inventory tool**, not a readiness assessment. It does not tell you that you are about to be
hacked. It tells you what you are using. It deliberately does not do:

- risk scoring or prioritisation,
- migration planning: a `replacement` names what a finding becomes, not when or in what order,
- network or host scanning, or reading a system certificate store,
- reading documentation, binaries or images; `build-gap` reads only the name tables a toolchain wrote
  into a build, never its code,
- tracking change over time: `closure` compares two scans you give it, and nothing keeps a history,
- a verdict on symmetric cryptography, hashes, MACs and key derivation: they are listed, not judged,
  except MD5, SHA-1, DES, 3DES and RC4, which are findings where the scan reads the call,
- random number generation as a finding: the generators are listed in `randomness` as context, and the
  entropy behind them and the quality of a seed are not read. A file holding nothing else gives no
  finding, and the output says so in `coverage.claims.out_of_scope_by_design`,
- properties of the implementation: constant time, zeroization of secrets, side channels and the
  generated code a compiler makes from the source. A `zeroize()` call, an inlining attribute or a build
  profile (`opt-level`, target) is not reported,
- which OpenSSL or other TLS library a base image carries: `FROM alpine:3.12` or
  `FROM ubuntu:16.04` says nothing about the OpenSSL inside it (only `nginx:1.24.0` is known); a
  package a `RUN` line installs is a dependency row with its version,
- the algorithm of a signature made by a KMS, Vault or an agent: such a call is a place in
  `chosen_outside_files` (`kind: remote_signing`), not a family,
- the algorithm a time-stamping authority signs an RFC 3161 token with: the request is a place
  (`kind: remote_timestamp`) that says the hash the request chose (`hash_choice`),
- fetching keys from a QKD key management entity (an ETSI GS QKD 014 client) or judging where a
  postquantum preshared key comes from beyond the files read.

The scanner has no DORA profile. The paid layer is the
[DORA cryptography report](https://quantumreadiness.eu/dora-report/), made from the scanner's masked
output; the first one is free for EU financial entities. Nothing here is crippled to push you there.

## The Rust core

`crates/qrpscan` is a Rust port of the repository scan and the CBOM, not of the MCP server, closure or
control. It is there for speed and is meant to give the same result. The qrp-mcp version it follows is `PORT_OF` in
`crates/qrpscan/src/lib.rs`; `crates/qrpscan-py` is its Python extension. See
[crates/qrpscan/README.md](https://github.com/StanimirTenev/qrp-mcp/blob/main/crates/qrpscan/README.md).

Installed with `pip install "qrp-mcp[rust]"`, it reads the tree for a plain scan or CBOM: the tools
`scan_repo` and `export_cbom`, and `scan` / `cbom` with no option but `--out`, `--level`,
`--no-symmetric`, `--no-config`, `--fail-on weak`, `--format markdown` or the subject of a CBOM. A profile
other than nist, a `.qrp.toml`, a baseline, any other option, or a `qrpscan` built for another qrp-mcp version runs the Python scan. Where the core fails on a tree,
the Python scan reads it and `coverage.instrument.engine_fallback` says so. `coverage.instrument.engine`
(in the CBOM, `qrp:coverage:instrument:engine`) names the engine that ran. `QRP_ENGINE=python` forces
the Python scan.

## Related projects

Open source, from the author of qrp-mcp.

| Project | What it does |
|---|---|
| [qrpscan](https://github.com/StanimirTenev/qrp-mcp/tree/main/crates/qrpscan) | The same scan in Rust: one program, a library to embed ([crates.io](https://crates.io/crates/qrpscan)) or a Python module ([PyPI](https://pypi.org/project/qrpscan/)) |
| [qrpcore](https://github.com/StanimirTenev/qrp-mcp/tree/main/crates/qrpcore) ([crates.io](https://crates.io/crates/qrpcore)) | The core under qrpscan: walks a tree, accounts for every file, reads text and DER. It holds no rules |
| [ShorList](https://github.com/shorlist/shorlist) | An open catalogue of the forms cryptography takes in code, to test any scanner against; anyone can add rows |

## License

Apache-2.0.

[docs-cbom]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/cbom.md
[docs-closure-and-profiles]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/closure-and-profiles.md
[docs-gate-and-suppression]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/gate-and-suppression.md
[docs-measurement]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/measurement.md
[docs-tls]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/tls.md
[docs-what-it-reads]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/what-it-reads.md
[docs-what-it-reads-table]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/what-it-reads.md#the-table-of-kinds-in-full
