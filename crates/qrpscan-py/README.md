# qrpscan

The Rust core of [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) as a Python module: `qrpscan.scan_repo(path)` returns the scan result as a `dict`,
with qrp-mcp's key names. It lists the cryptography in a source tree (RSA, ECDSA, DH and the rest, hashes and ciphers),
each place with its file and line, and names the files it did not read. Offline and read-only.

```python
import qrpscan

result = qrpscan.scan_repo("path/to/project")
```

`excerpt` in each row is the line as it stands in the file, secrets included: leave it out of what you store or send.

Most people want [qrp-mcp](https://pypi.org/project/qrp-mcp/): `pip install "qrp-mcp[rust]"` installs this module and uses
it by itself.

## Related projects

Open source, from the author of qrp-mcp.

| Project | What it does |
|---|---|
| [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) | Finds the cryptography in source code that a quantum computer would break, and what is weak today; writes a CycloneDX CBOM and says what it did not read. Command line and MCP server, offline |
| [qrpcore](https://github.com/StanimirTenev/qrp-mcp/tree/main/crates/qrpcore) ([crates.io](https://crates.io/crates/qrpcore)) | The core under qrpscan: walks a tree, accounts for every file, reads text and DER. It holds no rules |
| [ShorList](https://github.com/shorlist/shorlist) | An open catalogue of the forms cryptography takes in code, to test any scanner against; anyone can add rows |

Apache-2.0.
