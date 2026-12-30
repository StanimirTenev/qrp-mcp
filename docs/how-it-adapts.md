# How it adapts

[Back to the README](../README.md) · [CHANGELOG](../CHANGELOG.md)

**An adaptive post-quantum readiness scanner.** It closes operations against a catalogue of their
documented spellings, each with a test, says in its output which (operation, ecosystem) pairs are
closed, and carries its coverage and limits inside the CBOM. A maintainer tool in the repository
re-reads the documentation and proposes new spellings, which enter only with a source and a test.

"Adaptive" means one thing here: the operations in the scanner's catalogue are tested against the
documentation of the libraries and formats the catalogue cites, and a maintainer tool re-reads that
documentation for spellings the catalogue does not hold yet. The scan itself stays deterministic
and offline. Nothing is learned at run time, and no rule enters the scanner without a source and a
test.

- **An operation is closed, not a line.** For each of its (operation, ecosystem) pairs, the
  package carries a catalogue of the documented spellings (`src/qrp_mcp/data/operations/*.toml`),
  each with the page it comes from and the words quoted from it. Every spelling is a test: it is
  written to a file, scanned, and expected on its line (`tests/test_operation_closure.py`). A spelling can carry `variants`, the same spelling with its free parts (a variable,
  setting or receiver name) changed, each its own test. `qrp-mcp algorithms` lists what your version reads, and
  `operation_closure` in the result has the count for each pair. What each version added is in the
  [CHANGELOG](../CHANGELOG.md).
- **`randomness`: the generators the code calls, as context.** Each generator API called on a line
  is a row in one of three classes, from the generator's own documentation: `weak` (a non-cryptographic
  PRNG: Python `random` and `numpy.random`, Go `math/rand` and `math/rand/v2`,
  `java.util.Random`, `ThreadLocalRandom`, `Math.random`, C `rand`/`srand`, `std::mt19937`,
  `System.Random`, PHP `rand`/`mt_rand`), `csprng` (a named cryptographic generator: `secrets`,
  `os.urandom`, `crypto/rand`, `SecureRandom`, `crypto.getRandomValues`, `getrandom`,
  `arc4random`, `RAND_bytes`, `RandomNumberGenerator`, `random_int`) or `check` (a call its
  documentation does not settle by itself: `std::random_device`, SHA1PRNG with `setSeed`, a
  literal seed into a CSPRNG API, Go's ChaCha8, a generator named in a variable). A `weak` or
  `check` row in the same line, function or file as a public-key operation the scan reports, or
  assigned to a name that says key, seed, nonce or iv, is a **place to check** with its
  `link_scope`. The link is co-location: no value is followed from the generator to the key, and
  a place is not a verdict. Where ML-KEM or ML-DSA has a generator in the same function, the
  section names the FIPS 203 (3.3) or FIPS 204 (3.6.1) requirement, quoted with its page and the
  minimum strength per parameter set, and says it is named, not checked. `not_read` says what a
  code scan cannot know (entropy at boot, VM and container entropy, an HSM's generator, a generator
  injected at run time, a seed from configuration, statistical quality); no entropy is estimated
  and no test is run. None of this is a finding: it moves neither the findings, their
  fingerprint, a gate nor the exit code. In the CBOM it is `qrp:randomness:*` properties, and a
  `drbg` component where the DRBG family is named on the line, nowhere else (OpenSSL's
  `EVP_RAND_fetch(..., "CTR-DRBG", ...)`). Pattern rules for weak generators are already free and
  widespread (Bandit B311, gosec G404, FindSecBugs, CA5394, Semgrep), and CodeQL and Sonar S2245
  link a weak generator to sensitive use. This section carries the class from each generator's
  documentation, the FIPS requirement beside ML-KEM and ML-DSA, and what is not read, in the same
  output as the inventory.
- **`operation_closure`** in the result lists those pairs, with `spellings_count` and the
  catalogue version. It says what this version was tested against, not what your code contains.
  It does not enter the findings, their fingerprint, a gate or the exit code.
- **`ecosystems`, `angles`, `chosen_outside_files.leads`, `where_to_look`.** These sections
  are read from the finished result and change no row of it:
  - `ecosystems` names every ecosystem among the files read, with the rule that put it there, and
    says `closed`, `partially_closed` or `not_closed` against the catalogue, with "here we may
    miss" where it is not closed; from 0.53.0 `not_attributed` counts and lists the files read
    that no rule puts in any ecosystem, with the same "here we may miss" (also in the CBOM);
  - `angles` sets dependency, code and configuration against each other: "declared, not seen",
    "seen, not declared", and `not_compared` where the imports of an ecosystem are not read (Go,
    Rust, Java, .NET, Ruby, PHP);
  - `leads` follows an `include`, a key file path or a key path read from the environment to the
    files read, and says where each one ends (`followed`, `outside_the_tree`, `not_found`,
    `templated`, `read_at_run_time`, `pattern_not_followed`, ...). Nothing new is opened, so a lead
    adds no finding;
  - `where_to_look` puts the three in one list, production code first.

  `operation_closure` and these four sections are in the scan JSON, the `scan_repo` tool and
  `scan --out`. The SARIF does not carry them; the CBOM carries only `not_attributed`.
- **Self-tuning, for the maintainer.** `tools/catalogue_refresh.py` is in the repository, not in
  the installed package, and is run by hand. It fetches each page the catalogue cites (or reads a
  saved copy with `--pages`), looks for names with that page's own pattern, and writes what the
  catalogue does not hold as candidates. Each candidate is an expected-failure test
  (`tests/test_operation_candidates.py`). Every page also carries a positive control (a name the
  catalogue knows, which must be read) and a negative one (a name that exists nowhere, which must
  not be). A page where the negative control is read is named as not discriminating, and its
  candidates are not run.

**The boundary.** Self-tuning proposes; a person or an agent confirms, with a source and a
quotation, and after that a candidate becomes a closure test. An ecosystem
is closed when the catalogue holds every operation in which a gap has been recorded for it. A spelling the
documentation does not list, or a page the catalogue does not cite, can still be missed.

Why the operation and not the line, and what waiting for the first report costs, is set out in
*Close the operation, not the line: a closure savings formula for maintaining a
cryptographic-inventory scanner*, version 1.0, Zenodo,
[doi:10.5281/zenodo.24336932](https://doi.org/10.5281/zenodo.24336932). `CITATION.cff` in this
repository gives the same reference.
