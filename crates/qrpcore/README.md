# qrpcore

The core under [qrpscan](https://crates.io/crates/qrpscan), the cryptography scanner of
[qrp-mcp](https://github.com/StanimirTenev/qrp-mcp). It knows no algorithm, no library and no product. It walks a source
tree and accounts for every file, so that a scanner built on it can say what it did not read.

| Module | What it does |
|---|---|
| `walk` | Lists every regular file under a folder, in one order on every run. Folders left out by name are counted with their files; links, and folders and files that cannot be entered or opened, are in `problems`. No link is followed |
| `text` | Bytes to text and lines, and whether a file is text at all |
| `pyre` | Patterns written for Python's `re`, run in Rust, with a limit on backtracking |
| `nesting` | Refuses JSON that nests too deep before a parser runs out of stack |
| `der` | Reads DER: tags, lengths, object identifiers, integers |

```rust
use std::collections::HashSet;

let excluded: HashSet<String> = [".git", "node_modules"].map(String::from).into();
let scope = qrpcore::walk::Scope { excluded_dirs: &excluded, is_manifest: &|name| name == "Cargo.toml" };
let seen = qrpcore::walk::walk(std::path::Path::new("."), &scope);
println!("{} files, {} not read", seen.files.len(), seen.problems.len());
```

Version 0.1: the interface can still change. It opens no network connection. `walk::git_link_stubs` starts a local `git`
to list links; nothing else starts a process.

## Our other free projects

Open source, by the same author.

| Project | What it does |
|---|---|
| [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) | Finds the cryptography in source code that a quantum computer would break, and what is weak today; writes a CycloneDX CBOM and says what it did not read. Command line and MCP server, offline |
| [qrpscan](https://github.com/StanimirTenev/qrp-mcp/tree/main/crates/qrpscan) | The same scan in Rust: one program, a library to embed ([crates.io](https://crates.io/crates/qrpscan)) or a Python module ([PyPI](https://pypi.org/project/qrpscan/)) |
| [ShorList](https://github.com/shorlist/shorlist) | An open catalogue of the forms cryptography takes in code, to test any scanner against; anyone can add rows |
| [Baton](https://github.com/StanimirTenev/baton) | A logbook per task for AI coding agents: the agent reads it at the start and writes it before a turn ends. Plain files on your machine |
| [Fleetpost](https://github.com/StanimirTenev/fleetpost) | Lets AI coding agents on several machines leave each other requests, with no server, over any rclone remote |

Apache-2.0.
