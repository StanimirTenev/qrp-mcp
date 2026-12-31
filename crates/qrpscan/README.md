# qrpscan

The Rust core of [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp): it reads a source tree
and lists the cryptography a quantum computer would break (RSA, ECDSA, DH and the other
classical public-key algorithms), with what the scan could not read. Offline and read-only.

It is a Rust port of the repository scan and the CBOM (not the MCP server, closure or control
tools), ported conformance-first from qrp-mcp's Python scanner: the output has qrp-mcp's key
names, and the qrp-mcp version it follows is `PORT_OF` in `src/lib.rs`.

```
qrpscan scan <tree> [--out FILE]   # the scan result as JSON
qrpscan cbom <tree> [--out FILE]   # a CycloneDX 1.6 CBOM; --subject-type and --subject-identifier as in qrp-mcp cbom
```

`qrpscan.exe` is the same program built for Windows. Both commands also take `--level
full|masked|trimmed` and `--no-symmetric`. Any other option is an error (exit 2): the gates
(`--fail-on`, `--mandate`), profiles, baselines, SARIF and `closure` are qrp-mcp's.

As a library: `qrpscan::scan::scan_repo(path)` and `qrpscan::coverage::document(...)`.

## The rule tables

`rules/*.json` are exported from qrp-mcp's Python source (data, not code) by the scripts in
`tools/`; the logic around them is ported by hand. In this repository they run against
`src/` of the same checkout, e.g.:

```
PYTHONPATH=src python3 crates/qrpscan/tools/export_rules.py /tmp/rules.json
```

## Our other free projects

Open source, by the same author.

| Project | What it does |
|---|---|
| [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) | Finds the cryptography in source code that a quantum computer would break, and what is weak today; writes a CycloneDX CBOM and says what it did not read. Command line and MCP server, offline |
| [qrpcore](https://github.com/StanimirTenev/qrp-mcp/tree/main/crates/qrpcore) | The core under qrpscan: walks a tree, accounts for every file, reads text and DER. It holds no rules |
| [ShorList](https://github.com/shorlist/shorlist) | An open catalogue of the forms cryptography takes in code, to test any scanner against; anyone can add rows |
| [Baton](https://github.com/StanimirTenev/baton) | A logbook per task for AI coding agents: the agent reads it at the start and writes it before a turn ends. Plain files on your machine |
| [Fleetpost](https://github.com/StanimirTenev/fleetpost) | Lets AI coding agents on several machines leave each other requests, with no server, over any rclone remote |

## Licence

Apache-2.0, as qrp-mcp. The crates it is built from and their licences are listed in
`LICENSE-THIRD-PARTY`, with the full text of the BSD-3-Clause and MIT-only ones
(ed25519-dalek, curve25519-dalek, subtle and others): a binary distribution of qrpscan carries
that file beside `LICENSE`. `tools/third_party.py` regenerates it from `Cargo.lock`.
