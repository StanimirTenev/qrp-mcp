# Use the scanner from your own program

Every example takes a folder. `tests/test_examples.py` runs each one whose language is installed; the Rust one, which
downloads its crates, with `QRP_EXAMPLES_RUST=1`.

| Language | How it calls the scanner | You need |
|---|---|---|
| [Python](python/main.py) | in the process, the module `qrpscan` | `pip install qrpscan` |
| [Rust](rust/src/main.rs) | in the process, the crate `qrpscan` | [crates.io](https://crates.io/crates/qrpscan) |
| [Go](go/main.go), [Node.js](node/main.mjs) | runs the program, reads its JSON | `qrpscan` on the PATH |
| [C and C++](c/main.c), [Java](java/Main.java) | runs the program, keeps its CycloneDX CBOM | `qrpscan` on the PATH |

`qrpscan` on the PATH: `cargo install qrpscan`, or for Windows the signed `qrpscan.exe` from the
[releases](https://github.com/StanimirTenev/qrp-mcp/releases). Any other language works like Go or Java: start
`qrpscan scan DIR --out FILE` or `qrpscan cbom DIR --out FILE` and read the file. There is no C library to link against yet.

On [project/](project) the first four print:

```
keys.py:4 RSA
keys.py:5 SHA-256
read 1 of 2 files
```

- **Exit code.** 0: the scan finished, whatever it found. Anything else: there is no result.
- **A row is a use** only where `use` is `"use"`. The others are `mention` and `not_established`: show the last ones too, for
  a person to look at.
- **Say what was not read.** `coverage.not_examined` lists it with the reason; the count in the last line is the short form.
- **Quoted lines.** The program writes them masked. The Python module and the Rust crate give the line as it stands, secrets
  included: mask or drop `excerpt` before you store or send a result.

For a pipeline, use [qrp-mcp](../README.md#in-ci): it has the gates, the baselines and SARIF.
