# With cdxgen: an SBOM and a CBOM in one document

[Back to the README](../README.md) · [the CBOM](cbom.md)

**Draft.** The cdxgen step was not run on the machine where this page was written: cdxgen is not
installed there. The other steps were run on [paramiko](https://github.com/paramiko/paramiko) at
`0e9ccb9`, with a small hand-written SBOM of its declared dependencies in place of cdxgen's.

cdxgen writes the SBOM: the packages a project is made of. qrp-mcp writes the CBOM: the
cryptography its code and configuration use, and what was not read. qrp-mcp does not merge
documents; the public [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli) does.

## The steps

1. The SBOM, with cdxgen, as CycloneDX 1.6. **Not verified here**; the options are from its README:

   ```
   cdxgen -o sbom.json --spec-version 1.6 .
   ```

2. The CBOM:

   ```
   uvx qrp-mcp cbom . --out cbom.json
   ```

3. One document. Keep `--output-version v1_6`, the version of the CBOM:

   ```
   cyclonedx merge --input-files sbom.json cbom.json --output-file merged.json --output-format json --output-version v1_6
   ```

4. With CycloneDX CLI 0.33.1, remove the states it adds. A key or certificate with no `state` in the
   CBOM is written as `"state": "null"`, which the CycloneDX schema refuses (`convert` alone does the
   same). Save this as `drop_null_state.py` and run `python drop_null_state.py merged.json bom.json`:

   ```python
   import json, sys

   def clean(node):
       if isinstance(node, dict):
           return {k: clean(v) for k, v in node.items() if not (k == "state" and v == "null")}
       return [clean(v) for v in node] if isinstance(node, list) else node

   with open(sys.argv[1], encoding="utf-8") as f:
       document = clean(json.load(f))
   with open(sys.argv[2], "w", encoding="utf-8") as f:
       json.dump(document, f, indent=2, ensure_ascii=False)
   ```

5. Validate it:

   ```
   cyclonedx validate --input-file bom.json --input-format json --input-version v1_6 --fail-on-errors
   ```

## What came out on paramiko

| | SBOM (stand-in) | CBOM | Merged, after step 4 |
|---|---|---|---|
| Components | 3 | 117 | 122 |
| of them with `cryptoProperties` | 0 | 57 | 57 |
| Places in the evidence | 0 | 723 | 723 |
| Component properties | 0 | 499 | 499 |
| Document properties | 0 | 214 | **0** |
| `metadata.lifecycles` | none | `pre-build` | **none** |
| Valid against CycloneDX 1.6 | yes | yes | yes (before step 4: no, 24 errors) |

The 122 are the 120 of both files and the subject of each.

## What the merge loses, and what it does not join

- **The coverage.** The CBOM carries what was read and what was not as properties of the document,
  and the merge drops them, with the lifecycle phase. Keep `cbom.json` beside the merged file and
  send both: the merged file alone does not say which files were not read.
- **The same package twice.** `cryptography` stands once from the SBOM with its package URL and once
  from the CBOM (`dependency:pypi-cryptography`), which holds the place it was declared at. The merge
  did not join them. Count packages by package URL.
- **The project twice**, once as each document's subject. Before you build on the merged file, look at which one your reader takes as the subject.
- The hierarchical merge (`--hierarchical --name NAME --version VERSION`) was run too, with the same
  losses and the same step 4. It puts each document's components under its own subject.
