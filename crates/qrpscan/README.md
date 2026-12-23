# qrpscan

The Rust core of [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp): it reads a source tree
and lists the cryptography a quantum computer would break (RSA, ECDSA, DH and the other
classical public-key algorithms), with what the scan could not read. Offline and read-only.

It is a conformance-first port of qrp-mcp's Python scanner: the output has qrp-mcp's key
names, and the qrp-mcp version it follows is `PORT_OF` in `src/lib.rs`.

```
qrpscan scan <tree> [--out FILE]   # the scan result as JSON
qrpscan cbom <tree> [--out FILE]   # a CycloneDX 1.6 CBOM
```

As a library: `qrpscan::scan::scan_repo(path)` and `qrpscan::coverage::document(...)`.

## The rule tables

`rules/*.json` are exported from qrp-mcp's Python source (data, not code) by the scripts in
`tools/`; the logic around them is ported by hand. In this repository they run against
`src/` of the same checkout, e.g.:

```
PYTHONPATH=src python3 crates/qrpscan/tools/export_rules.py /tmp/rules.json
```

## Licence

Apache-2.0, as qrp-mcp.
