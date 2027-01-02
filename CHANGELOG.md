# Changelog

What changed in each version of qrp-mcp, newest first. Each entry says what was wrong, how it
was found, and what is not claimed. Changes before 0.33.0 are described where the behaviour
is, in the [docs](docs/) ("From 0.28.0 ..."); the tag of every version is on GitHub.

## 0.64.0 (unreleased)

Fewer rows that only look like a use, and names that were missed. Python and Rust changed together.

### What you will notice when you upgrade

- **NIST's dates changed, and `--mandate nist-ir-8547` with them** (row 1171). On 30 December 2026 NIST published
  [Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), which supersedes the dates of
  IR 8547 (2030 and 2035 for everything) and SP 800-131A. The dates now depend on the algorithm, the curve or size
  and the use, and are copied from NIST's data file by a script. The mandate keeps its name; the old dates are in
  `superseded`.
  - **The gate fails today, without `--lead-months`, on what passed before:** P-224, P-256 and Ed25519 (deprecated now,
    disallowed after 2027), binary curves, DSA, RSA key transport with PKCS #1 v1.5 (the `AES128-SHA256` kind of TLS
    suite) and DH with IKE groups 23 and 24. Lines that only verify count too.
  - RSA from 2048 bits, P-384, P-521, Ed448 and safe-prime DH: deprecated after 2028, disallowed after 2032 (planned).
  - X25519, X448, secp256k1, brainpool and pairing have no entry at NIST. The clause says `no_entry` and quotes the general
    rule that reaches them. The gate fails today on X25519, X448, secp256k1, pairing, brainpool below 384 bits and every
    brainpool key agreement; a brainpool signature from 384 bits has the dates of its strength. That reading is ours.
  - ES256, ES384 and ES512 name their curve (RFC 7518, 3.4: P-256, P-384, P-521), and ES256K is secp256k1 (RFC 8812).
    Not claimed: the curve of the same names in COSE, where RFC 9053 leaves it open; a line that says COSE or WebAuthn stays without one.
  - Where the line does not show the size, curve, group or padding, no date is invented: `not_established` with every
    `possible` date, and the place in `dates_not_established`. The exit code stays 0; `--strict` makes it 1. Once the last
    possible date has passed the gate fails on such a line, and its `status` still says `not_established`.
  - Hybrids such as X25519MLKEM768 stay allowed.

  *To do:* run the gate once before you upgrade a pipeline that uses this mandate. Where it turns red on P-256 or
  Ed25519, plan the change for 2027; to record the lines you accept meanwhile, use the suppressions in
  [gate and suppression](docs/gate-and-suppression.md). Add `--strict` if an unread size must not pass.
  If you read the JSON: a `nist-ir-8547` clause may now have no `deadline`, `deprecated_after` or `disallowed_after`
  (then `at_the_latest` or `possible` is there), a line that only verifies has `legacy_use_after` instead of
  `disallowed_after`, and `status` has three new values, `no_entry`, `not_established` and `legacy_use`. The block's
  `document` and `url` are NIST's page. DSA and pairing, which had no clause, have one.
- **The replacements cite the new dates** (row 1171), without a mandate too: a new source `NIST Transition Timelines`
  beside IR 8547. SHA-224, SHA3-224 and AES-ECB quote the page instead of the 2024 draft of SP 800-131A Rev. 3.
  *To do:* nothing, unless you compare the text of replacements.
- **Fewer names of somebody's own read as a setting** (row 1169). `group: demo-mldsa-precheck` in a GitHub workflow,
  and the same in Kubernetes, TOML and Gradle files, read as ML-DSA in use and could make a project `pqc_ready`. A value
  with a word that belongs to no algorithm's name is now `not_established`, or a mention where the key only shows text.
  Found by Motohiro Suzuki (Quantum Security Verification, QSV).
  In a GitHub workflow the key decides: `concurrency` and its `group`, and the `name` of the workflow or a job, are never
  a cryptographic setting, whatever they say. The constants of AWS, Google Cloud, Azure, Android, PKCS #11, TPM, DNSSEC, SSH,
  W3C, Arm's PSA Crypto API and YubiKey's PIV tool are the algorithm's names (`ECC_SECG_P256K1`, `CKM_RSA_PKCS`); they are in `data/official_names.json` with their sources.
  Not claimed: elsewhere a name made only of algorithms' words (`group: mldsa-fast` in another file), or one whose last part
  behind a dot is an algorithm's (`group = "org.demo.mldsa44"`), still reads as a setting, and a new standard's name that is in no list reads `not_established` until it is added.
  *To do:* nothing; if a readiness of `pqc_ready` rested on such a name, it changes.
- **A line is judged by itself** (row 1163). A comment, a list of names or a label elsewhere in the file no longer
  decides whether an operation is seen. Names of algorithms in files without other cryptography are now listed, and a few
  of them as a use that is none: `dsa.load_dsa(samdb)` in Samba is a directory service.
  *To do:* a project in which only such a name stands may read `not_established`, where nothing was found before.
- **The profile `eu-eccg` follows version 3.0 of the EUCC guidelines on cryptography** (December 2026, row 742):
  ML-KEM and FrodoKEM are to be combined with a classical mechanism, and ML-DSA does not stand alone;
  SLH-DSA (levels 3 and 5), LMS, HSS and XMSS may.

- **Code behind a closed comment, and an assignment through a pointer, are code** (rows 1136, 1137). In languages with
  `/* */`, `/* why */ k = RSA_new();`, a line on which a longer comment closes before code, and `*out = RSA_new();` were
  read as comments: the use was missing from the inventory. So was the command of a shell's default branch,
  `*) openssl genrsa 2048 ;;`. The same words in a comment stay a mention.
  What a string or a regular expression holds opens no comment: behind `` `/api/*` `` in Go or `/\/*$/` in JavaScript the
  code of the file read as a comment, in part in 0.63.0 too. In Go, JavaScript, TypeScript, Java, Kotlin, Scala, C, C++, C#,
  Rust, Swift, PHP, Dart, Groovy and F# the strings, regular expressions and comments are now told apart over the whole file.
  Where that reading fails, the scan goes on with the file as it stands and says so: `examined_partly` names the file with the
  reason `literals_not_read`, or, where a later pass met it, `passes_not_finished` and the verdict say it without the name.
  Not claimed: that every form of these languages is known. Whether a `/` is a division or begins a regular expression is told
  by what stands beside it, and can be read wrongly.
  Not claimed either: code put into a string. A call in `` `${md5(x)}` `` of JavaScript, `"${...}"` of Kotlin and Scala, `"{$f(md5($x))}"`
  of PHP, `"$(openssl dgst -md5 f)"` of a shell, or a Python f-string or C# string with another string or format nested in it is listed as a mention, so `--fail-on weak`
  passes on it, and in Ruby's `"#{...}"` it may not be listed. 0.63.0 does the same.
  A call with an argument in a string that goes over several lines (`MD5('x')` on the second line of an `INSERT`) stays a use in PHP, `@"..."`
  of C# and `R"(...)"` of C++, as in 0.63.0, and is one in every `"..."` of Rust; so is a sentence there that writes `MD5('x')`. In all four
  `HASHBYTES('MD5', x)`, `STANDARD_HASH(x, 'MD5')`, `digest(x, 'sha1')` and their like are uses, a name in quotes that another function takes is
  `not_established`, and `md5()` with nothing in it is a mention.
  Not claimed: SQL in a string on one line, in `r#"..."#` of Rust, `"""` of C#, or the strings of Python, JavaScript, Go, Java, Kotlin, Scala
  and Swift is a mention in `source_code`, as in 0.63.0, so `--fail-on weak` passes on it; where the string holds a whole statement, `symmetric`
  lists the call as a use (`SQL md5`). Changed: a call in a `$@"..."` of C# that stands behind a string nested in it (`{F("k")}`) was a use and may be a mention.
  A TLS version set behind a comment now reads as the same line does without one: still a use, `medium` instead of `high`,
  without the name of the setting.
  Not claimed: a pointer assignment with a space after the star (`* out = ...`) or a quoted string before the `=`
  (`*map["rsa"] = RSA_new();`) still reads as a comment line.
  *To do:* expect new uses in C, C++, C#, Go and Rust; a gate on new findings may report them once.
- **New: `coverage_fingerprint`**, beside `findings_fingerprint`, in the scan, the CBOM and SARIF: the SHA-256 of
  the files that were not read, or not wholly, with the reasons. Two people can see that two scans left out the same
  files without comparing the lists. Every file of a folder left out by name counts, also behind the 50 that are listed
  (`paths_not_listed_sha256`). A link counts by its path, not by where it points, and `.git` does not count. It does not say
  that the files that were read are the same.
  *To do:* nothing.

### Corrected

- With `--mandate`, a curve beside a hybrid in the same list is not its classical half, only the one in the hybrid's own name is
  (row 1180). In
  `X25519MLKEM768:X25519:prime256v1:secp384r1` the ECDH findings of P-256 and P-384 were `composite_allowed`, without a date.
  The same held for SSH (`mlkem768x25519-sha256` beside `ecdh-sha2-nistp256`) and for a strongSwan proposal beside a hybrid one.
  Where the half is offered alone too, its clause has the dates of that group in `also_offered_alone`. And every row of
  `tls_groups` and `ssh_kex` has a clause: `prime256v1` and `secp384r1` in OpenVPN, Postfix, HAProxy and Traefik had none.
  And a hybrid that only the comment of the line names excuses nothing:
  `X25519PrivateKey.generate()  # replace with X25519MLKEM768` was `composite_allowed`, and has its date.
  Not claimed: a hybrid in some messages (`X25519PrivateKey.generate() or fail("use X25519MLKEM768")`), in a URL on the line, or
  in the comment of a Caddyfile still gives `composite_allowed`. The class and its key on one line
  (`class X25519MLKEM768: k = X25519PrivateKey.generate()`) have a date.
  *To do:* the gate may fail today on a P-256 that was not dated before. It was offered before, too.
- PostgreSQL 18 renamed `ssl_ecdh_curve` to `ssl_groups`, and the new name was not read as a list of TLS groups (row 1173). It is
  now: each group, which one is offered alone (`tls_groups`) and the note where TLS ends. `P-256` there is a use.
  A curve behind a ` #` on the line of a group setting is no offer and has no date, under both names and in nginx, HAProxy's
  `ssl-default-bind-curves` and `ssl-default-server-curves`, and OpenVPN; it is a mention where it has a row:
  `ssl_ecdh_curve = 'X25519'  # not prime256v1` offered P-256 too. A `#` inside quotes begins no comment.
  Not read: the comment behind `curves` on a `bind` or `server` line of HAProxy, and OpenVPN's `;`. What they name is offered.
  Not read: `ALTER SYSTEM SET` in a `.sql` file, a type the scanner does not claim (`type_not_claimed` in the coverage).
- NTPsec's `nts tlsecdhcurves X25519MLKEM768:X25519:P-256` is read as a list of TLS groups (row 1172), alone or among other options of
  the line. X25519 and ML-KEM were `not_established`, and P-256 was not found. An `ntp.conf` without the option says nothing of groups.
- `qrp:standard` in the CBOM cites NIST IR 8547 as published in October 2026, as the mandate does; it named the initial public draft
  (row 1177). The category it explains, 0, is the same.
- OpenSSL's names `dh_1024_160`, `dh_2048_224` and `dh_2048_256` (IKE groups 22, 23, 24) are read where a group is set by
  name, in C and on the command line (row 1171). Handed over in a parameter list (`OSSL_PARAM_construct_utf8_string`) the
  name is only a mention, as `ffdhe2048` is; the mandate counts both.
- The algorithm of HMAC and `hashlib.new` is read from the argument that chooses it, not from the key or the
  message (row 1161). The MD5 in `hashlib.sha256(b"md5")` is a mention.
- A joined name such as `"sha" "384"` is no longer SHA-1 (row 1162).
- `sha256RSA` and the other names Windows and .NET use are read (row 1166).
- The body of `if False:`, `while False:`, `if (false) {` and `while (false) {` (and of 0) cannot run. It stays listed as a mention,
  with the reason `cannot_run` (row 1165), unless something in it may be reached from elsewhere, such as a label or a function.
  It stays a use in Ruby, the shells and Objective-C, and in a file that is a template, has markup of JSX, or has a quote or a
  bracket without its other. Not claimed: that dead code is found. What stands behind `return`, `raise` or `break` is a use in every
  language: a cell of a notebook behind `raise SystemExit` is run by itself.
- In Python a name that is given another function before the call is a mention, `bound_again` (row 1165). A parameter with the name
  of an imported function is `not_established`; a name given anew behind the function that calls it, from an
  attribute, a parameter or a call, or in a file with `from x import *`, settles nothing and stays a use.
- `"git_commit_signature_hash": "sha1"` beside a `git_commit` names the hash of a signature, not of the object, and is a use again.
- A letter that is not ASCII, some characters before a name, stopped `qrpscan`: exit 2 and no document. `openssl genrsa 2048 # ключ за rsa`
  in a `.sh` file and `ключ = rsa-2048` in an `.ini` file did it in 0.63.0. The Python engine was not affected.
  And a file that stops a pass now costs that file alone: it is named under `claimed_but_not_decoded`, the message stands on stderr, and the
  scan is made again without it. Not claimed: for every step; one that looks at the whole tree at once still ends the scan with exit 2.
- A constant whose name holds a letter that is not ASCII (`ALG_ключ = "ES256"`) was not found in the other files that use it: the use in
  `jwt.encode(p, k, algorithm=ALG_ключ)` was missing. It reads as any other name now. Both engines, 0.63.0 too.
- Both engines read `İ` and `ı` beside a name alike, and `ssh-keygen -t` with such a letter in the word.
- In Python, `_PADDING = padding.PKCS1v15()` at the top of a file and `self._key.sign(m, _PADDING, h)` in a method that is itself called `sign`
  (the same with `verify`, `encrypt` and `decrypt`) is a use of RSA at the call. Read only where the name is given once, outside of any function, and
  `padding` comes from `cryptography`. Not read: some names, such as `_PAD` or `_PKCS1V15`, one given with a type (`_PADDING: Final =`), and
  a key that a call returns (`cert.public_key().verify(...)`); the padding stays `not_established`, as in 0.63.0.
- In Swift `#"""#` is a string that holds one quote. What stood behind it, up to the next such string, was read as its text: a use there
  was missing, in 0.63.0 too.
- The Rust engine ran out of stack on a literal of about a megabyte on one line, and its document then said that a pass had not
  finished. Both engines give the same document there again.
- PHP: `openssl_pkey_get_public`, `openssl_pkey_get_private` and their older names read a key, and the line that hands a certificate
  to an `openssl_` function is the use of its algorithm, whether the certificate stands on one line or on twenty.
- A call of the NIST API (`crypto_kem_keypair(pk, sk)`, `crypto_sign_open`, `OQS_KEM_keypair`, as PQClean, pqm4 and SUPERCOP
  have it) was a mention where only a comment of the file names its family. The call runs, so it is now `not_established`,
  and `family_named_by` says what named the family. The same call commented out, over several lines too, has no row.
  In the CBOM it stands under `qrp:named_not_used` with its operation, and in `named_but_not_used_lines` with a rule of its own,
  `call_of_unproven_family`. The readiness stays `unknown`, as before, since the family itself is not proven;
  `readiness_open` says that the call runs, and what the tree could read with it.
- A row of a C table about groups or versions, `{NID_X25519, SSL_GROUP_X25519, "X25519", "x25519"},`, offers nothing: in `tls_groups`
  and `protocols` it is `not_established`. A list that is handed to `SSL_CTX_set1_groups` and the like stays a use, also where it is
  written into the call in braces. Other braces inside braces read as such a row too: `std::array<int, 2> k = {{TLS1_VERSION, 0}};`,
  a pair in a map, a profile in an array of them.
- A certificate in a raw or verbatim string (`R"(...)"`, `@"..."`, `r#"..."#`) is a use where the string is handed to what loads it,
  by name or written into the call. Not read: one written into JavaScript's `new X509Certificate(...)` stays `not_established`.
- The scripts of a web page that stands in a string or heredoc of PHP, C, C++ or C# are read as code, and the rest of the page is not.
- In C# a call in the body of a method that returns `object` is a use; it was a mention, in 0.63.0 too.
- The mode of a cipher is followed through a field that is assigned once: `self.alg = AES(key)` (row 1164).
- A key that spells out the parameters of its curve gets the curve's name, the same with every supported version of
  `cryptography` (row 1160).
- An SSH key file of a composite type (`ssh-mldsa87-p384`, `ssh-mldsa44-ed25519`) has both halves in the CBOM, ML-DSA with
  its parameter set; it had `ML-DSA` alone (row 1138). `ssh-mldsa44` and `ssh-mldsa65` keys name their set.
  *To do:* a tree whose only key is such a composite reads `hybrid_partial`, as `authorized_keys` with the same key did.
- `secp256k1_elgamal_encrypt` and its neighbours are ElGamal over secp256k1, not ECDSA (row 1106), and a struct named
  `EcPair` is no cryptography (row 1107). In Go, `S256().ScalarMult(...)` is the curve, as `elliptic.P256()` is, and
  `GenerateSharedSecret` of btcec and dcrec is ECDH alone; both were ECDSA in use (row 1114).
  Not claimed: that such a multiplication is a key agreement; the line does not show it.
- ElGamal in a longer name is no longer said to come from Go's openpgp packages (row 1108).
- `mldsa87-p384` and `mldsa87_p384` name ECDSA P-384 beside ML-DSA-87, in `ssh-keygen -t`, in a `HostKey` path and in C
  (row 1139). The classical half was missing.
  *To do:* where only ML-DSA-87 was listed for such a key, the readiness may change to `hybrid_partial`.
- The hash that names a Git object beside its id in a JSON record is a mention (`recorded_id`), not a setting.
- The tests now also compare which files each engine names as not read, and the reasons (row 1011; asked by John
  Bommeraveni Joseph).

## 0.63.0 (2026-12-31)

More is found, and every row says whether it is a use. Rows from external tests, from a check of our CBOM
against the PKI Consortium's published profile, and from our own probes. Python and Rust changed
together.

### What you will notice when you upgrade

- **Hashes and ciphers are listed by default, and the CBOM grows.** Library calls for hashes, MACs, ciphers,
  key derivation, password functions and random generators are in the new section `symmetric` and are
  components of the CBOM. A file with one SHA-256 and one AES-GCM call had no component; it has two. No
  finding or fingerprint changes with them. A signature of which only the hash is named does count in the readiness
  and with `--strict`; `--no-symmetric` drops it.
  *To do:* nothing, or `--no-symmetric` (`symmetric: false` in the MCP tools) for the shorter document.
- **Each row says `use`, `mention` or `not_established`, with `use_reason`** (row 1031), and a mention is no
  occurrence in the CBOM. `if (alg === 'RSA-OAEP')` was one; it is now in `qrp:named_not_used` of its
  component, as are a line left out of the build and a forbidden version (`-SSLv3`). The component stays,
  without `evidence`.
  A row that is `not_established` is no occurrence either: it stands in `qrp:not_established` of its component, and a
  component without any other place has `qrp:use: not_established`.
  *To do:* if you count occurrences, expect fewer; to count what is in use, count the components that have
  `evidence.occurrences`, and read `qrp:not_established` as the list to look at by hand.
- **The headline rests on what is used.** `pqc_readiness` and `readiness_by_role` read `classical_only` for a network
  inventory because of an airport's code, and for an Android application because a workflow names `~/.ssh/id_rsa`. A
  family that is only mentioned decides nothing now; one whose use no row settles makes the readiness
  `not_established`, and `readiness_not_established.because` names it with a place. `findings` and the counts stay, and
  each finding says in `use_counts` how many of its rows are a use, a mention and not established.
  Where `classical_only` stands beside a post-quantum family whose use is open, `readiness_open` names it and says what
  the value could read.
  *To do:* if you act on `classical_only`, treat `not_established` as open: look at the places it names.
- **Test code no longer decides the headline** where the rest of the tree uses public-key or post-quantum cryptography; `test_code_set_aside` says
  what it would have read. A TLS server without a group no longer holds back the answer about SSH: `tls_question_open`
  names it.
- **A TLS server without a group reads `not_established`, though another has one** (row 1058). Two nginx servers
  pin TLS 1.3, one of them sets `X25519MLKEM768`: 0.62.0 read `hybrid_partial`, 0.63.0 reads
  `not_established` and names the other server.
  *To do:* set the group on the server that `readiness_not_established.because` names.
- **`coverage_pct` may be null** (row 1035), where a folder could not be entered or a link leaves the tree. It
  was 100.0 over the files that were seen, and `--min-coverage 100` passed; now it fails.
  *To do:* accept null in whatever reads the number; `coverage_pct_not_established` says why.
- **`--fail-on weak` and `--fail-on new`**: exit 1, with the places on stderr. `new` needs a baseline that says
  what it was made from, and one written by an earlier version does not: exit 2.
  *To do:* write the baseline again with `--write-baseline`.
- **An option `qrpscan` does not take is an error** (row 1055): exit 2 and no file. `qrpscan scan DIR
  --fail-on weak` ran without the gate and exited 0. (`qrp-mcp` refused unknown options already.)
  *To do:* use `qrp-mcp` for gates, profiles, baselines and SARIF.
- **A PKCS#12 file that opens without a password gives its private key** (row 1024), as a row and in
  `embedded_keys` (`PKCS#12 private key`). Before, only its certificate was reported.
  *To do:* treat it as a key in the tree; `--fail-on weak` does.
- **The groups of a TLS version are in `cipherSuites`, no longer in `cryptoRefArray`** (row 1027): a setting
  says what is offered, not what is in use. Each group is also a property
  `pkic:profile:keyExchangeSupported`, by its IANA name.
  *To do:* read the entry of `cipherSuites` under the version's name.
- **`--strict` fails on a public-key operation whose algorithm the file does not name**, such as
  `Signature.getInstance(algorithm)`. `--fail-on` and `--mandate` say `not_established` there instead of `pass`.
  Before, such a line was in the evidence and in no summary.
  *To do:* a pipeline with `--strict` can turn red; look at the places under **Not established**.
- **On such a finding `quantum_vulnerable` and `weak_key` are `null`**, not `false`. The CBOM component is named
  `public-key operation, algorithm not named`, and `qrp:quantum_vulnerable` is `not_established`.
  *To do:* accept null in whatever reads these two fields.
- **A public-key row says `use` only where the operation was seen**: `use_reason` is `operation`, or `use_shown_by` names
  what showed it. A name without one is `not_established`, most often with `no_operation_seen`, and stays in every output.
  *To do:* expect fewer occurrences in the CBOM and more in `qrp:not_established`.
- **A constant is a mention, and the line that takes it is the use.** `ALG = "RS256"` said `use`; now `jwt.encode(..., ALG)`
  does, and the row of the constant points to it with `used_at`.
  *To do:* a gate that stores line numbers will see them move.
- **A command line in a string is a use only where the file runs it.** In a message it is a mention; returned from a
  function that the file does not run, or kept for another file, it is `not_established`.
- **A role that only test code names reads `not_established`**, not `classical_only`, where product code uses public-key
  or post-quantum cryptography. Where only the tests do, they still decide.
- **Each role in `summary.by_role` has `readiness_open`** where rows without proof could change its answer, with the number
  of places.

New rows and new names move the findings fingerprint, the baselines and the SARIF fingerprints: some keys and
dependencies that did not change read as new, and a code scanning service may close their alerts and open them again.
Compare against a baseline made with 0.63.0. A file with nothing but mentions has no `file:` component any more.

- **A gate that passes says what it did not judge**, on one line of stderr and in `not_judged`: files not read,
  folders left out by name, test code that would have failed, key sizes not determined. The exit code stays 0.
  *To do:* nothing, or `--strict` to fail on those. A README, a picture or a licence does not count.
- **A run that breaks exits 2, not 1**, so a pipeline can tell a crash from a failed gate.
- **One CBOM component per variant**: `AES-256-GCM`, `HMAC-SHA-256`, `3DES-CBC`, as `RSA-2048` was. `crypto:3des`
  or `crypto:aes` is gone where every place says more. An algorithm that is only named has `scope: excluded`.
  *To do:* read `qrp:family` if you look for the general name.
- **A library is a component per installed version**, with its package URL from the lockfile, and names the
  algorithms it could tie to it (`dependencies.provides`).

### New commands and options
- `--strict`, and `--min-coverage` with `--fail-on` alone.
- `scan --format markdown`: one page, grouped by what to do first.
- `algorithms [NAME]`: the families this version knows, and the calls it reads for a family, a library or
  part of a call. It exits 1 for a name it does not know.
- `--symmetric` / `--no-symmetric`, on `scan` and `cbom`.

### Found now, and not before
- **Old protocol versions in service settings** (row 1020): vsftpd, Cyrus, Squid, SCHANNEL in `.reg`, WCF and
  Kestrel, Cassandra, RabbitMQ, Exim, GnuTLS priority strings, ProFTPD, Asterisk, OpenLDAP, Terraform. A
  minimum gives the old versions it still allows: `min_tls_version = "TLS1_0"` is TLS 1.0 and TLS 1.1.
- **XML settings** (row 1022): Tomcat, Open Liberty, WildFly, WebLogic, WebSphere, Jetty, PAN-OS, pfSense and
  OPNsense, recognised by their content. Any other `.xml` is still not read. Passwords and shared keys in
  these files are not in the output, at any level.
- **Security settings** (row 1021): SSH protocol 1 keys, WEP, TKIP and OWE, SNMP users, Samba's LANMAN, NTLMv1
  and SMB 1, the SSL 3.0 CipherSpecs of IBM MQ. A security setting whose value is not understood is named as
  `setting_not_decoded`, and the file as read in part.
- **What locks a key, and more keys** (rows 1023, 1024): the DES, 3DES, RC2 and RC4 of an encrypted PEM,
  PKCS#8 or OpenSSH key; Java keystores, `.jceks` included; MD2 signatures; the size of a DSA SSH key;
  X9.42 parameters; curves such as secp160r1.
- **A JCA call whose algorithm the file does not settle** (row 1025) is a row with `possible_algorithms`, for
  example RSA and EC out of an array. None is picked. `String a = "DSA"; if (b) a = "RSA";` was read as DSA.
- **Pairing-friendly curves by name** (row 1044): BLS12-381, BW6-761, MNT4-298 and others.
- **Ruby's `Digest::MD5`** (row 1056).
- **A use far into a very long line, in the Rust core** (row 1036). An RSA key generation after 300,000
  characters gave no row; now it does.

- **Uses through an imported type, an alias or a constant**: `ed25519_dalek`, `p256`, PyNaCl under another name, a C
  macro handed to an OpenSSL call, `@noble/curves` (row 1075). They were named, and said not to be used.
- **Weak calls in Perl, Swift and PowerShell, and `openssl enc -des3`**; key sizes written `1 << 10`, `0x400` or
  `2 * 512`; `rsa.newkeys(512)`; private keys in the base64 values of a Kubernetes Secret.
- **One spelling no longer hides another**: `RSA as Keys` with 1024 bits was missed when the file also spelled out RSA.
- **Protocol versions in C and in service settings, and key sizes in JavaScript** (row 1015): OpenSSL, curl, Mbed TLS,
  GnuTLS, Redis, MongoDB, stunnel and others.
- **Name-based UUIDs** (row 1077): version 3 is MD5 and version 5 is SHA-1, listed with the role `identifier`.
- **A public key written in a string**, PEM or `ssh-rsa`, is a row.
- **The algorithm in the brackets of a documented call is a use**: signing and checking a JWT in seven languages,
  Tink keysets, Go's `crypto/hpke` and CIRCL's KEMs by name, Bouncy Castle from Kotlin, the PSA API, a renamed
  import of `node:crypto`, a call broken over two lines, a .NET class under an alias, and a PEM key handed to a
  loader of its file. These rows were there, and read `not_established`.

- **A default list in the code is a use** (`use_reason: offered`): the key exchanges an SSH client offers, or the group
  list handed to a TLS library. A client with `mlkem768x25519-sha256` first read `classical_only`; it is `hybrid_partial`.
- **A call that agrees on a key or unwraps one says that keys are established.** `none_found` is not said beside it, and
  `decided_by_the_key` lists the calls whose algorithm only the key tells.
- **A call that works with a key is a use, also where the file does not say which algorithm**: `openssl_sign`,
  `EVP_PKEY_derive`, `tls.LoadX509KeyPair`, `jwt.Parse` with a key function, `SSL_CTX_use_PrivateKey_file`, nginx's
  `ssl_certificate_key`. They gave no row. Now they give `public-key algorithm not settled by the file`, and the
  description says what the call does. Such a row is not weak, and not new against a baseline.
- **Known calls of more libraries**: micro-ecc, OpenSSL's group and DH settings, frost, rcgen, ssh2 and its forks,
  node-forge certificates, jwx, .NET certificate keys, Bouncy Castle's factories, python-ecdsa.

### Fixed
- **BLS12-381 used as a curve is not a BLS signature** (row 1044): `bls12381.PairingCheck` is `Pairing`; a
  signing call stays `BLS`.
- **The owner of a module is not an algorithm** (row 1048): `github.com/x448/float16` is not X448.
- **3DES inside a word** (row 1049): `group3DestinationCreated` is not 3DES. And `des.NewTripleDESCipher` is
  3DES only; it also gave a row of DES.
- **A commented-out command in YAML is no command** (row 1057).
- **What the CBOM says of one variant is its own** (row 1043). ML-KEM-768 from one library and ML-KEM-1024 from
  another each carried both providers.
- **Protocols other than TLS declare what they support** (row 1028): an OPC UA policy or an SSH line has
  `pkic:profile:keyExchangeSupported` and `authenticationSupported`.
- **Each occurrence carries what the scan knows of it** (row 1030), in `qrp:occurrence_evidence`.
- **`closure`: a file moved into `build/` is not removed** (row 1038). It is `moved_out_of_scope`, with where it
  is now.
- **A damaged PEM file no longer stalls the Python scan** (row 1037): 2,000 `BEGIN CERTIFICATE` lines without an
  end took 15 seconds on our machine, and now take under two.
- **Both engines say the same of these keys and certificates** (row 1024): a certificate that signs itself with
  SHA-1 is checked by Python too, a hash has no key size, and an RSA key with an even exponent is no key.

- **`--fail-on new` sees a key that became weak** where only a constant changed (4096 to 1024).
- **`closure` and `--baseline` never count a finding as closed because it got a `qrp:ignore` comment.**
- **One file cannot end the scan**: JSON and property lists that nest deeper than 127 are named as not decoded, and an
  error in one file costs that file alone. A PKCS#12 file that asks for more than a million rounds is not opened.
- **An algorithm that is both seen and fixed by a policy is one component**, not two.
- **OIDs and security levels in the CBOM's own fields**, each from a named standard (`qrp:standard`); where the standard
  gives no number, the component says so.
- **Your own `md5()` or class `SHA256` is not the library's** (C++, Java, C#, Python and others).
- **A protocol version that is compared, listed by name or logged is no setting** (row 1074): `if (v == TLS1_VERSION)`.
- **An SPDX document is a report** (row 1076), as a CycloneDX one was: its `"algorithm": "SHA256"` lines were rows.
- **A long cipher list, or thousands of hash calls in one file, no longer slows the scan**, and a very long line with
  random number calls no longer takes gigabytes in the Rust core.
- **A `qrpscan` of another version is named on stderr** when it is not used; it was skipped in silence.
- **SARIF: only a use is a `warning`.** A mention and a row whose use is not established are `note`.
- **A code of a place is not an algorithm**: `KZG` is the airport of Kitzingen and `FR-RC4` a town, in a table of such
  codes. netbox had the assets `Pairing` and `RC4` from them.
- **A sentence in a Python docstring is no random generator, and `-Filter *.sha1` computes no hash.**
- **A template inside a template in JavaScript** (`` `${links ? `...` : ''}` ``) turned all code after it into text:
  `createHash('sha256')` further on was missed.
- **An algorithm handed to the class above is a use** where that class gives it to the JCA: `super(pass,
  "PBEWithMD5AndDES")`. So is one kept in a constant and handed to a JWT library by its name in PHP, Java, C# and
  TypeScript, one in a Django settings dictionary (`SIMPLE_JWT`), and a key of the Stellar SDK.
- **A copy of a cryptography library in the tree is read by what each function does.** Field and point arithmetic, the
  reading and writing of keys, and the library's own SHA-256 are named and not used: `secp256k1_sha256_finalize` was
  ECDSA. Creating keys, signing, verifying and key agreement stay uses.
- **Tables of functions (`RSA_meth_*`), a prototype of `arc4random`, a stored key type and the `alg` of a token nobody
  signs are no uses, and the digits `ed448c02` are not Ed448.**
- **A scan no longer lets Git LFS write into `.git`** (row 1084). `git status` runs the filters of your own git
  configuration, and Git LFS leaves temporary files. Where a tracked file passes through such a filter, status is not
  run: `dirty` is null and `dirty_not_checked` says why.
- **A line has one answer in the CBOM**: an occurrence is not listed as undecided for the same family.
- **The Markdown page and the `--fail-on` message count the places in use first**, the unsettled beside them.
- **A long line with a character outside ASCII is no longer slow.** One accented letter in a minified file had each
  rule read the whole line by a slow engine. A repository with such scripts took 354 seconds in the Rust core on our
  machine, and now takes 22, with the same output.
- **A list of the CBOM that is cut at 50 says so** in a property before it, `qrp:not_established:not_listed` or
  `qrp:named_not_used:not_listed`; only the count told.
- A certificate, public key, JWK, recorded message or table of numbers that stands as text in the code no longer says
  `use`. A private key in deployed code still does.
- A function's declaration without a body is a mention on public-key rows.
- A call that a test expects to be refused is `not_established` (`expected_to_be_refused`); a structure that is only built
  has `only_built`.
- FROST over secp256k1, and a call that names `schnorr`, are Schnorr, not ECDSA.
- An empty libsecp256k1 structure and `secp256k1_context_create` are no use of ECDSA.
- The DES row beside a triple DES call (`DES_ede3_cbc_encrypt(..., (DES_cblock *)iv, DES_ENCRYPT)`) is a mention.
- The finished value of a hash that is handed on is no second use of the hash.
- A PHP call right after `<?php`, on the same line or the next, is no longer missed.
- The settings of python3-saml, php-saml, MicroProfile JWT, SmallRye JWT, Elasticsearch's JWT realm and Authelia count as
  proof of use. A private key written in a deployed
  source or settings file is in use; one written in the code of tests or examples is `not_established`. A key file of
  its own says `use` wherever it lies.
- A Noise protocol name handed to a call is a key establishment with X25519 or X448.
- Go 1.24 and later offers X25519MLKEM768 by itself, so `crypto/tls` without `CurvePreferences` no longer makes key
  establishment read `classical_only`.
- `prove_closure` no longer reports RSA as closed when the same file now has a public-key operation without a named
  algorithm; it is `changed`, with `now_algorithm`.
- A comment behind an nginx directive offers no TLS group.
- The page counts lists of certificate authorities apart from the program's own weak places.

### Still open
Each was run on this version.
- Not every `use` is one, and not every use is found: calls of a project's own wrappers around a library are often missed.
- What a TLS library offers by itself is read for Go only, and only in the answer for key establishment.
  A program on rustls that sets no groups gives no row, though recent versions offer a hybrid one, so the headline can
  say less than the program does.
- The word `"sha1"` as a made-up commit or version in a Ruby test (`previous_version: "sha1"`) says `use`.
- `not_established` is common in libraries that wrap others behind templates or tables. It means that the file does not
  settle it, not that the algorithm is unused.
- The name of an algorithm in a variable that is then called (PHP `$fn = 'md5'; $fn($x)`) is a mention, and passes the gate.
- `--fail-on weak` passes a key whose size it cannot determine: one from the environment, and an RSA key under 512 bits.
  stderr says so, and `--strict` fails.
- `mvnw`, `gradlew` and other scripts without an ending are not read.
- The names in a certificate and the reason of a `qrp:ignore` are in the output at every level. At `--level full`
  a Squid line with a cipher is quoted whole, its password included.
- A minimum TLS version that a Terraform variable gives is not reported.

## 0.62.0 (2026-12-26)

Named is not used, and a CBOM that says what it is. Rows from an external test of 0.61.1, from a
check of our CBOM against the PKI Consortium's published profile, and from our own probes. Each was
reproduced first and is pinned by tests that fail on the code before it, in the Python engine and
in the Rust core.

**Verdicts can change in both directions.** A tree whose only post-quantum evidence was a name
that is declared, listed or shown was `hybrid_partial` or `pqc_ready`; it is not any more. A tree
where the algorithm reaches the call through a typed variable (`alg: str = "ML-KEM-768"`) can now
count where it did not. Before and after, for a tree with an RSA key generation and this line, which
nothing reads:

    label = "ML-KEM-768"
    0.61.1: hybrid_partial                0.62.0: classical_only, the row marked `offered`

Findings fingerprints and baselines move on trees with such lines, and where a call written over
several lines is now read as a call. Compare against a baseline made with 0.62.0.

### Named is not used
- **A post-quantum name that is only declared, listed or displayed** (rows 1017, 892) is a row with
  `offered`, and does not raise readiness: `declared_only`, `display_text`, `word_list`.
- **A word in a list, a description or a name** (rows 1019, 778): `stopwords = ["and", "ecdsa"]`,
  Terraform's `description`, a label. The row stays, `confidence: low`, with `not_a_use_rule`; it is in
  no finding. An allow-list that configures cryptography (`algorithms=["ES256"]`, TLS and SSH lists)
  is still a use.
- **A private-key header without a body** (row 885) is not a key. A key cut short is
  `key_unread: block_not_whole`, medium, and no longer "key material parsed".
- **Rust's inline tests** (row 787): code under `#[cfg(test)]`, `#[test]` and the like has
  `in_test_code: true`. `cfg(not(test))` and `cfg(any(test, ...))` do not.
- **Templates of configuration files** (row 816): `*.sample`, `*.example`, `*.dist`, `*.template` and
  `*.tmpl` over a known type are read, and listed in `templates`. They are in no finding.
  `.env.example` and `Dockerfile.template` were read before as what runs; their findings are gone
  from the headline.

### The CBOM says what it is
- **Lifecycle phase** (row 1013): `metadata.lifecycles` is `pre-build`.
- **Subject** (row 1014): `--subject-type product|deployment|service|system` and
  `--subject-identifier` (a package URL for a product, a tag URI for the others). The scanner does not
  guess them; a wrong pair is refused before anything is written.
- **Protocols point to their algorithms** (row 1012): OPC UA security policies, SSH, IKE, DLMS,
  ISO 15118, IEEE 2030.5 and AWS TLS policies name them in `cipherSuites`: what can be offered, not what is in
  use. A component that no line names
  and only the policy implies has `qrp:basis` = `implied_by_protocol` and no occurrence; it is in no
  finding and changes no verdict, but a reader that counts components will count it.
  On open62541 `1957c06`, 25 of 27 protocol components now point to an algorithm (0 before); policy
  `None` and the general TLS entry do not.

### Read more of the same
- **Ruby's OpenSSL gem and RbNaCl** (row 1018).
- **A call written over several lines** (row 1016) is read as one, up to 12 lines, in the
  languages whose calls the scanner reads.
- **C#** `using X = ...RSA;` aliases; **Java** names out of a list with one value.
- **OpenPGP armor** by its first line, not its extension (row 865); **ethers v5** through `utils`
  (row 894).
- **Six operations closed** (row 1015): key size, signing and key agreement with Ruby's OpenSSL gem,
  RbNaCl's names, Java's dependencies (Maven, Gradle and its version catalogue and lockfile), and
  OpenSSL's cipher strings in C. Each entry has its source and a
  test, and each scope says what it leaves out.
  Ruby is now its own ecosystem in the catalogue.

### What is not claimed
- Of ten file-and-family pairs that an external test of 0.61.1 found missing, five are still
  missing. In four of them the name is built at run time, and that is not read.
- A list with a neutral name that nothing reads (`names = ["RSA"]`) still counts as a use.
- The CBOM does not conform to the PKI Consortium's profile by itself: some of its rules ask for
  facts that only the producer knows.
- The two engines do not agree everywhere. On 185 public repositories they gave the same rows and findings in 168; in the other
  17 they differ on some keys and certificates (the size of a certificate's key beside SHA-1, the confidence
  of an EC key, an encrypted PKCS#12). The same differences are in 0.61.1; none is new.
- Speed: a call over several lines is read twice, in pieces and whole. Against 0.61.1 the Rust core took
  8 % longer on open5gs, 18 % on certbot, 25 % on open62541 and 39 % on jPOS (3.3 s to 4.6 s; best of three, one
  machine); the Python engine 6 to 21 % on the same four.

## 0.61.1 (2026-12-24)

Two defects of the Rust core (qrpscan 0.61.0) found the day 0.61.0 was released. Python's results
do not change. Each is pinned by a fixture in `crates/qrpscan/tests/fixtures/` that the Rust tests
(`tests0611.rs`) and `tests/test_engine.py` (both engines, every level, scan and CBOM) scan; with
qrpscan 0.61.0 the twelve engine comparisons on them fail, with this release they pass.

- **The Rust core panicked on keycloak and wolfSSL** (row 1009). Two rules look a fixed number of
  characters back from a match (`createECDH("` before an ECDSA name; `ecdh.`/`elliptic.` before a
  TLS group). Python counts characters; the port counted bytes, so on a line of Turkish (keycloak's
  `messages_tr.properties`) or Japanese (wolfSSL's `doc/dox_comments/header_files-ja/ssl.h`) the
  window could start inside a character, and slicing there panicked; `scan_repo` raised
  `PanicException` and the whole scan failed. Both windows are now characters, as in Python. Two
  such slices were found by the panics and a search of the crate for the same shape; others of
  another shape are not excluded.
- **A failing Rust core no longer fails the scan.** Where `qrpscan.scan_repo` raises (a panic
  included), the Python engine reads the tree, a line on stderr says so, and
  `coverage.instrument.engine_fallback` names the core and the type of what it raised (not the
  message: a panic's message can quote a line of the tree). `engine` is then `python`.
- **Brainpool and Ed448 self-signatures are checked in Rust** (row 1008). `cryptography` verifies
  a self-signed certificate on brainpoolP256r1/P384r1/P512r1 and with Ed448; the port had neither,
  so it said `self_signature_not_checked: algorithm_not_verifiable_here` and the certificate's
  ECDSA signature row lost its key size and curve (`undetermined`; open62541's
  `tests/encryption/ecc_certificates.h:184` and `:335`, 256/384 in Python). The Brainpool curves
  now have their arithmetic (RFC 5639 constants, checked on their generators and orders; not added
  to the small-scalar check, which reads the four curves Python reads); Ed448 verification comes
  from RustCrypto's `ed448-goldilocks` (pinned `=0.14.0-pre.15`, a pre-release). Points and private
  keys on Brainpool curves are now checked on the curve too, as OpenSSL checks them.

## 0.61.0 (2026-12-24)

A batch agreed on 23.12.2026: the output should be a function of the tree, not of the interpreter
or the `cryptography` that run qrp-mcp; two rows from LinkedIn (989, 991); four suspects found by
the Rust port (qrpscan) while it matched 0.60.0 line for line. Each change was reproduced first and
is pinned by a test that fails without it (`test_batch061_*`, `test_row_989_*`, `test_row_991_*`);
each fix was then taken out and its tests seen to fail.

### Not a function of the tree (batch items 1 and 2)

- **A file's suffix by qrp-mcp's own rule.** `pathlib.PurePath.suffix` changed in Python 3.14
  (`dsset-example.com.` has the suffix `.` there and none in 3.12; `..x` none there and `.x` in
  3.12), so the coverage of a tree with such a name differed by interpreter. Measured on 0.60.0
  over the 7281 trees the Rust port's harness takes from this suite: Python 3.14 against 3.12, one
  tree differed (that one). Every suffix and stem now goes through `qrp_mcp.pathname`, which keeps
  3.12's rule on every interpreter; a test refuses a new `.suffix`/`.stem` in the source.
- **Post-quantum keys and certificate names do not follow the installed `cryptography`.** Over the
  same trees, `cryptography` 51.0.1 gave the output of the reference 50.0.1 on every tree and
  45.0.4 another on 16, all ML-DSA: the key unread (`body_not_a_key`), the signature named
  `id-ml-dsa-87` for `ML-DSA-87`, the self-signature unchecked. And 50.0.1 itself read an ML-KEM-512
  key as `body_not_a_key` and ML-KEM-768/1024 as `family_not_named`, because it loads only those
  two. Now: a certificate's signature name comes from a copy of 50.0.1's table
  (`data/oid_names.json`); an ML-KEM, ML-DSA or SLH-DSA key in a SubjectPublicKeyInfo or PKCS#8 is
  named by its AlgorithmIdentifier and the size of its key field (FIPS 203, 204, 205; the seed,
  expandedKey and `both` forms of RFC 9881 and 9935), and a field of no standard size is
  `body_not_a_key`. The structure is read, nothing is verified. A self-signature still needs the
  algorithm to be checked; where it is not, `self_signature_not_checked` says why
  (`composite_signature`, `algorithm_not_verifiable_here`) instead of a bare `null`, in the scan
  and in the CBOM (`qrp:selfSignatureNotChecked`). A PEM block indented in a YAML scalar or with
  trailing spaces is read the same way. Measured after: 45.0.4 against 50.0.1 differs on 4 trees,
  in the self-signature check only. Not changed: the `cryptography>=43.0` requirement.
  Measured on 0.61.0 over the same trees: 49.0.0 and later give the reference output on every
  tree; older releases differ only where an ML-DSA certificate's self-signature cannot be
  checked, and say so. The floor stays at 43.0 because cryptography 49.0.0 has no wheels for
  Intel macOS and 32-bit Windows.

### Rows

- **A certificate says whether it is a CA** (row 989). `is_ca` (true, false, or null with
  `is_ca_not_stated`: `no_basic_constraints`, `extensions_unreadable`) and `path_length` in the
  certificate record; `qrp:isCA` and `qrp:pathLenConstraint` in the CBOM. Three states: a
  certificate without basicConstraints says nothing. No trust-programme dates are attached: the
  programmes' own announcements were not read.
- **The preprocessor state reaches the CBOM** (row 991). `qrp:build_state` (one per occurrence;
  "not evaluated" where the row is in no file the pass reads) and `qrp:build_gate` where an
  occurrence is not active, and the family's `qrp:build_states` counts and
  `qrp:not_built_by_default`. Found on the way: `build_gate` quotes the directive, and the masked
  and trimmed levels left it as written in the scan result; it is now masked as an excerpt (its
  line kept) and, trimmed, reduced to the line number.

### Suspects from the Rust port

- **A docstring or a block comment sets nothing.** The per-line setting rules (protocols, TLS
  groups, static RSA, cipher suites, SSH key exchange, IKE proposals, policy names, switches,
  DNSSEC records) refused a line that starts with a comment marker but had no docstring state:
  this suite's own docstring (`Ruby's `ctx.ciphers =`. OpenSSL: "TLS_RSA_WITH_AES_128_CBC_SHA
  AES128-SHA"`) gave a static RSA key exchange row. Lines that begin inside a docstring or a block
  comment are refused too, by the walk the source rows already use: a triple-quoted string opened
  on its assignment line (`CONF = """`) is still configuration, one whose `"""` stands alone on
  its line reads as documentation, as it did for the source rows.
- **`ecdhCurve` is a TLS group setting as a whole word.** `iso20_ecdhCurveType_X448 = 1`, an enum
  member in EVerest's ISO 15118-20 headers, carried a TLS-place note and lost its ECDH row.
- **No `confidence_basis: "None"`.** IaC key rows and the RFC 8784 `ppk =` row have no evidence
  kind and printed its absence; they now say how the row was found is not recorded (level
  unchanged).

### The Rust core, optional

- **`qrp-mcp[rust]`** installs `qrpscan` 0.61.0, the Rust port of the repository scan and the
  CBOM (`crates/qrpscan`; its Python module is `crates/qrpscan-py`). Installed, it reads the tree
  for `scan_repo` and `export_cbom` and for `qrp-mcp scan` / `qrp-mcp cbom` with no option but the
  path, `--out`, `--level` and `--no-config`; the level and the CBOM are applied in Python, as to
  the Python result. Everything else runs the Python scan: a profile other than nist, a
  `.qrp.toml`, a baseline, an output file inside the tree, a `qrpscan` ported from another
  release (its `PORT_OF` is not this version), and the control, closure, build-gap and
  mandate-check commands. `QRP_ENGINE=python` forces the Python scan. Without the extra, the
  Python scan runs as before.
- **The engine is named in the output, for the Python scan too.** `coverage.instrument.engine`
  is `"python"` or `"qrpscan 0.61.0"`; in the CBOM it is the property
  `qrp:coverage:instrument:engine`. A 0.61.0 result without the extra therefore has one key more
  than a 0.60.0 one. The rest of the instrument block is qrp-mcp's own whichever engine ran;
  closure and compare_coverage do not read the new key.

## 0.60.0 (2026-12-22)

The rows are from the fix list (ZA-OPRAVYANE 976-987, from a LinkedIn reply and from scans of eight
public academic repositories -- BF-CBOM, ciphersift, PQClean, pqm4, MAYO-C, the-sqisign, CamBench,
Crypto-API-Rules -- and the open "apply" rows 772-782). Each was reproduced on 0.59.2 first and is
pinned by a test named `test_row_NNN_*` that fails there; each fix was then taken out (by reverting
its code, or for the detection rows by removing the one call or pattern) and its tests seen to fail.

### Changed defaults

- **A name that is not a use is no longer a CBOM occurrence** (row 977). A comment, a sentence or a
  log message in a string (`System.out.println("RSA and ECDSA keys are rotated nightly")`) was in
  the component's `evidence.occurrences`, told apart only by `[comment]` at the front of
  `additionalContext`; a consumer that counts occurrences -- BF-CBOM's normalizer does, one record per
  occurrence -- counted it as a use (its log-message decoy, in all three languages). It is now in the
  component's `qrp:named_not_used` (location, line, rule, context, operation). The scan result is not
  changed by this; `[identifier]` occurrences (row 470) stay occurrences.
- **One key, one component** (row 981, CBOM only). `ecdsa.GenerateKey(elliptic.P256(), ...)` was two
  components on the same line, `EC-P-256` and `ECDSA-P-256`. An EC row on a line that uses ECDSA or
  ECDH is that key's curve; no EC component is written for it. The scan keeps both rows.

### Post-quantum reference code read as classical (rows 982, 987, 984, 983)

- **SPHINCS+'s NIST API is not libsodium** (row 982). PQClean's `crypto_sign_seed_keypair` (sign.c,
  nistapi.h; 120 rows) was Ed25519, call/high, and a library of post-quantum schemes came out
  `signature: hybrid_partial`. A file that defines, declares or `#define`s one of the bare
  `crypto_sign_*` names libsodium shares with the NIST/SUPERCOP API implements it, and there those
  names are not Ed25519. A caller (with sodium.h), PHP's and PyNaCl's spellings, and
  `crypto_sign_ed25519_*` are as before.
- **`KYBER_*` names in ML-KEM code are ML-KEM** (row 987). PQClean's and pqm4's ML-KEM keep the
  reference code's `#define KYBER_N 256`; about 2,300 rows (PQClean) and 563 (pqm4) were the
  superseded family Kyber. A bare Kyber name under an `ml-kem`/`mlkem` directory or in PQClean's
  ML-KEM namespace is ML-KEM; a round-3 Kyber identifier (row 8) stays Kyber anywhere.
- **SQIsign's curve arithmetic is not classical EC** (row 984). OpenSSL's EC names sat under
  IGNORECASE, so `ec_point_t` read as `EC_POINT_`; `EC_POINT_ENCODED_BYTES` read as a function;
  SageMath's `EllipticCurve(Fp2, ...)` read as the Java class; and SQIsign's own `ec_curve_t`,
  `ec_copy_point` carried EC. OpenSSL's names are read in capitals, `EC_POINT_` functions only,
  `EllipticCurve` in Python only beside a pyca import, and a lower-case `ec_*` name only beside
  other EC evidence. On the-sqisign 230 EC rows go and the signature role is SQIsign alone.
- **A CryptoAPI provider type for random bytes is not RSA** (row 983). `CryptAcquireContext(&ctx,
  NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)` before `CryptGenRandom` (PQClean, MAYO-C,
  SQIsign) gave RSA. In a file with no key operation (CryptGenKey, CryptImportKey, CryptExportKey,
  CryptGetUserKey, CryptSignHash, CryptVerifySignature, CryptEncrypt, CryptDecrypt) a provider type
  (Microsoft Learn, "Cryptographic Provider Types") is not a use.

### Named, not used (rows 978, 985, 778, 781, 782)

- **A key file's name in a string** (row 978): `String certPath = "config/certs/ca_ecdsa.pem";` (the
  file is not there) was ECDSA, declaration, medium -- BF-CBOM's cert-path decoy. In source code a
  string that is only such a path is `not_a_use_rule: file_name_in_a_string`. A TLS or build setting
  that loads the file (rows 491, 501) is a configuration and keeps its finding. On OpenSSH's
  regress tests 30 rows such as `sshkey_load_public(test_data_file("ecdsa_1.pub"), ...)` change
  kind the same way; the families stay, from the key files themselves.
- **Prose in YAML and other scanners' rules** (rows 985, 778): a `notes: >` text naming
  "ECDSA-secp521r1 ... DESede" was ECDSA/EC/3DES, call/high, with the key size 521 from the text; a
  gitleaks stop word `"ecdsa",` was ECDSA use; ciphersift's rule files gave 2,381 uses. A YAML value
  that is prose is a comment (not under `run`, `script` and the like), and a YAML/TOML file shaped
  as detection rules (Semgrep, a `match:` list of `call:`/`ref:`, gitleaks/trufflehog) is
  `detection_rule`. Not changed: dictionaries of names that are not detection rules (BF-CBOM
  analysis/data, its adapters' `dictionary:`), code snippets kept in YAML (BF-CBOM mutation/catalog),
  and ciphersift's dependency rules (`- package:` lists, 184 rows) -- telling a catalogue of names
  from a configuration needs a decision.
- **A package's own name** (row 781): package.json `"name": "bitcoinjs-lib"`, its repository URL, the
  self-link `"bitcoinjs-lib": "."` and typedoc.json's name were secp256k1 use, high. They are
  `own_package_name`; a dependent declaring the package is as before.
- **Definitions are not calls** (row 782): `export declare function initEccLib(eccLib:
  TinySecp256k1Interface ...)` in a `.d.ts`, and a JS/TS `function x(...)`, are `declaration`. An
  error's text (`throw new Error(...)`) was already a message from 0.59.1 (row 962).

### Smaller rows

- **Go 3DES is not DES** (row 980): `crypto/des`'s import, `des.BlockSize` and `des.KeySizeError`
  (and RustCrypto's `WeakKeyError`) are not single DES in a file that builds triple DES only.
- **The CBOM carries the headline** (row 976; Motohiro Suzuki): `qrp:summary:pqc_readiness`,
  `qrp:summary:by_role` and `qrp:summary:readiness_not_established` in `metadata.properties`.
- **Each sized row says its own status** (row 776(1)): `key_size_status`, and `weak_key: true` below
  the minimum (RSA-1024 on one line, RSA-3072 on the next). `evidence.weak_keys` keeps its meaning (a
  key recoverable from its public key). The severity scale (776(2)) is a decision and is not changed.
- **Declared versions** (row 779 (1), (2)): Maven `<version>`, Gradle `g:a:v` and an exact npm version
  are `version`; `${prop}` and `^9.0.2` stay `requested`. pom.xml and Gradle packages outside the table
  (jPOS) are in `dependencies_not_in_table`. (3), PKCS#11 settings as `key_location: hsm`, is not done.
- **A DER private key at the start of an unclaimed file** (row 775(a)): `fw/blob.dat` (RSA-1024, then
  other bytes) was `type_not_claimed`; it is read as the key. A key in the middle of a firmware image
  (775(b)) is a decision.
- **Compiled TypeScript copies** (row 780): rows under a tsconfig `outDir` (with `rootDir`) carry
  `in_build_output`, tagged `[build output]` in the CBOM. Nothing is removed or recounted.
- **Postfix** (row 773): `tls_eecdh_auto_curves` and `tls_ffdhe_auto_groups` (postconf(5), read
  22.12.2026) are group settings, so `X25519 prime256v1` is "offered alone"; main.cf is Postfix.
- **TLS 1.3 off** (row 772): a protocol row whose line strikes TLS 1.3 out or sets the versions
  without it says `post_quantum_key_exchange: not_negotiable`; `summary.tls13_off` names the places.
  The hybrid groups are defined for TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05; draft-ietf-tls-hybrid-design-16
  section 1.4); neither forbids TLS 1.2 in words. `pqc_readiness` is not changed by it (row 626).

### Not in this release

Rows 979 (symmetric cryptography is out of scope by design; a flag for it is a decision) and 986 (the
word "broken" for NIST-eliminated schemes; a decision, with row 776(2)); the batch-2 rows 920-958.

### Measured

- Tests: 9387 passed, 14 skipped, 12 xfailed, 531 xpassed on the code of this release, run in three
  disjoint parts; the four tests that hold the plugin and the Action to the version on PyPI pass after
  the pin commit (0.59.2: 9224). The new tests were red on 0.59.2 (the controls in them pass on both);
  each fix was then taken out and its tests seen to fail, and put back.
- Five existing tests were changed with a changed default, said in each: the `[comment]` occurrence
  (`test_comment_is_not_use`, `test_cyclonedx`), the operation of a not-a-use row
  (`test_row_494_kem_operations`), the EC component on an ECDSA/ECDH line
  (`test_cbom_primitive_follows_the_role`), and `qrp:summary:by_role` beside `qrp:role` (`test_roles`).
- The eight academic repositories, 0.59.2 -> 0.60.0 (`scan --level full`): PQClean signature role
  Ed25519+Falcon+ML-DSA+SLH-DSA -> Falcon+ML-DSA+SLH-DSA, 1,726 rows Kyber -> ML-KEM, no RSA; pqm4 563
  rows Kyber -> ML-KEM; the-sqisign signature EC+SQIsign -> SQIsign, 230 EC rows gone; MAYO-C no RSA;
  ciphersift 4,553 -> 2,172 rows counted as uses (its rule files); BF-CBOM 1,149 -> 1,108; CamBench
  392 -> 385; Crypto-API-Rules unchanged (0). The three PQ libraries' readiness is now
  `not_established` (it would read `pqc_pre_standard`; not all files were read), where it was
  `hybrid_*`.
- BF-CBOM's micro exam, scored by BF-CBOM's own normalizer and ground truth: Java 8, Python 7, Go 8 of
  14 call sites, as in 0.59.2 (the misses are symmetric algorithms, out of scope); decoys hit 2 -> 0 in
  each language (log-message, cert-path).
- OpenSSH (7fe3b24) and certbot (56ee049), as in README "Measured": files read 742/873 and 850/1,250,
  findings 78 and 41, weak 55 and 28 -- the same as 0.59.2; the coverage figures cited do not move.
  OpenSSH's regress tests have 30 rows whose kind changes (a key file's name in a string), no row
  added or removed.
- Corpus regression (185 public repositories, a model's labels): disagreement with the model the same
  as 0.59.2 in both splits (395/71 and 260/34). This is disagreement with a model, never recall or
  precision.

## 0.59.2 (2026-12-21)

**0.59.1 stopped the scan on octal numbers in `#define`; upgrade.** A C or C++ file with
`#define MODE 0644` (an octal number, or a malformed one such as `08`) made `qrp-mcp scan` exit 2
with `invalid literal for int() with base 0: '0644'` and no result, for the whole tree. 0.59.0 was
not affected. Found the same day, while carrying 0.59.1 over to the other implementations, and
reproduced on 0.59.1 as a failing test first (`tests/test_row_974_c_integer_literals.py`). Two rows
only (ZA-OPRAVYANE 974, 963); everything else waits for batch 2.

- **C integer literals are read as C reads them** (row 974). Row 959 (0.59.1) handed the value of a
  `#define` to Python's `int(x, 0)`, which refuses a leading zero. The value of a `#define`, and a
  literal in `#if`, is now read as octal (`0644`, `00`), hex, binary (`0b1`), with any u/l suffix,
  in parentheses. Anything else -- `08`, `0x`, an expression, another macro -- is "value not
  determined": the line stays `conditional`, and the scan goes on. A switch is still off only by a
  decimal zero (`#define X 0`); a hex zero is a code (`#define CKK_RSA 0x00000000UL`) and stays what
  it was.
- **A file the preprocessor pass cannot read no longer ends the scan.** Its rows keep no
  `build_state` and the file is named under `build_state_not_read` with the class of the error (not
  its message, which may quote the file). The field is absent when every file was read.
- **The same shape in other readers**, found by scanning the test tree with every number replaced
  by `²` and by a 4,400-digit run: a key size that `str.isdigit()` accepts and `int()` refuses
  (keytool `-keysize ²`, a Python `key_size=`), and a number past Python's 4,300-digit limit
  (`setKeySize(…)`, `KeyPairGenerator.initialize(…)`, an IKE group), stopped the scan the same way,
  in 0.59.0 too. Those reads now take a decimal of fewer than ten digits or nothing.
- **A default under its own `#ifndef` decides only where the tree sets the name nowhere else**
  (row 963, a defect of row 959 found after 0.59.1). `#ifndef CONFIG_X / #define CONFIG_X 0 /
  #endif` then `#if CONFIG_X` was `off` even where the tree sets `CONFIG_X=y` in an sdkconfig,
  `add_compile_definitions(CONFIG_X=1)`, or `#define CONFIG_X 1` in another file; it is now
  `conditional` there. An unconditional `#define` decides as before.

### Measured

- Tests: 9224 passed, 14 skipped, 12 xfailed, 531 xpassed (0.59.1 with row 963: 9169, one of them a timing test that failed under load and passed
  alone; +55
  in the new file; 38 of its first 48 were red on 0.59.1 with row 963, the rest are controls). Each part of the fix was reverted once to see its
  tests fail.
- Corpus regression (185 public repositories, a model's labels): the output is the same as 0.59.1's
  in all 185; disagreement with the model unchanged (395/71 and 260/34). This is disagreement with a
  model, never recall or precision.
- The 18 trees of the "Available is not ready" measurement: verdict, `readiness_by_role`, families
  and every source row's `build_state` the same as 0.59.1. Row 963 moves no row in them.

## 0.59.1 (2026-12-21)

Four rows (ZA-OPRAVYANE 959-962), released on their own ahead of batch 2 so that the measurement
for the paper "Available is not ready" runs on a released version with correct build-state counts.
All four were found by the prior-art probe for that paper (a fixture of the forms, `forms.c` and
`twins.c`, and three embedded trees, hostap, esp-idf and wolfSSL), each reproduced on 0.59.0 first
as a test that fails there (`tests/test_rows_959_962.py`, 14 of 27 red on 0.59.0; the other 13 are
controls that must not move and pass on both). Each fix was reverted once to see its tests fail.

- **`#if MACRO` is decided by the value the same file `#define`s** (row 959). `#define USE_LEGACY
  0` then `#if USE_LEGACY` was `conditional`; the lines under it are now `off` (a `1` makes them
  `active`, `#if !USE_LEGACY` reads the same value). Only where every `#define` of the name in the
  file is the same number, outside any condition but the name's own `#ifndef` (the file's
  default, as row 835 reads `#ifndef XMLSEC_NO_MLDSA`), before the `#if`, and never `#undef`'d;
  otherwise, and for a comparison (`#if X == 1`), the line stays `conditional`. **Not claimed:** a
  builder's `-DUSE_LEGACY=1` overriding the file's default is not seen; nothing outside the file
  is read for the value.
- **A PKCS#11 constant's definition is an offer, for every family** (row 960). `#define
  CKM_RSA_PKCS 0x00000001UL` was an active RSA declaration; only a post-quantum `CKM_ML_KEM` was
  `offered: constant`. The definition of a `CK?_` constant -- a C `#define`, an enum member, a
  `const`/`static final` in Java, C#, Go, Rust or Python -- now says `offered: constant` whatever
  the family. The finding stays (row 135), the constant passed to `C_EncryptInit` stays a use, and
  a classical family is not set aside by it: readiness sets aside post-quantum families only, as
  in 0.59.0.
- **A struck-out cipher-string entry is a ban of its family** (row 961). In `"HIGH:!MD5:!RC4:!3DES:!RSA"`
  RC4 and 3DES were bans and MD5 and RSA were not read at all. Every `!X` and `-X` entry is now a row
  with `evidence_kind: ban` (`ban list`, `removal list` for `-X`), in code and in configuration
  (`ssl_ciphers`, `SSLCipherSuite`), where `!MD5` was dropped unseen. A use on the same line stays a
  use (`!aRSA:ECDHE-RSA-AES128-GCM-SHA256` keeps RSA). **Changed:** `test_api_corpus`'s Apache line
  now holds that the struck-out names are not uses; before, they were not rows at all.
- **A negative word in a message bans nothing** (row 962). `wpa_printf(MSG_DEBUG, "OpenSSL:
  Unsupported ML-KEM variant: %d")` (hostap `crypto_openssl.c:5862`), `ESP_LOGE(TAG, "Unsupported
  ECDSA curve")` and `ESP_LOGW(TAG, "Not write disabled ECDSA curve mode")` (esp-idf
  `psa_crypto_driver_esp_ecdsa.c:535`, `secure_boot.c:335`) were bans, and counted as "banned". A
  denial word inside the text of a log or error message, or of a sentence in a string, now governs
  nothing -- not its line and not the block a line opens; a rejection test's expected message
  (`match='Unsupported ...'`) still does. The loggers whose strings are read as text (row 423) gain
  C's and the embedded SDKs' -- `printf`/`fprintf`/`printk`/`puts`/`syslog`, `wpa_printf`,
  `ESP_LOGx`, Zephyr's `LOG_ERR`, `pr_err`/`dev_err`, `WOLFSSL_MSG`, strongSwan's `DBGn` -- and an
  error's message (`raise X("...")`, `throw new X("...")`, Go's `errors.New` and `panic`). **Changed
  default:** an algorithm named in such a message is a `comment`, not a call: on hostap 22 lines
  that were active calls are messages, on wolfSSL 33 (`WOLFSSL_MSG("wc_ecc_new_point_ex failed")`).
  `sprintf`/`snprintf` build a string that may be used and are not among them.

### Measured

- Tests: 9165 passed, 14 skipped, 12 xfailed, 531 xpassed (0.59.0: 9138 passed; +27 the new file).
- Corpus regression (185 public repositories, a model's labels): disagreement with the model is
  unchanged in both splits (395/71 and 260/34). The output differs from 0.59.0 in 21 repositories,
  each by a named change of this list: row 962 in 20 (log and error messages read as text, and
  denial words in a sentence -- a Pester `It '... denied ...' {`, a JS `test('... must not ...')`,
  ssh-audit's policy changelog -- no longer banning the block or line around them), row 960 in one
  (Pkcs11Interop, 160 constants). Rows 959 and 961 move no repository of the corpus. This is
  disagreement with a model, never recall or precision.
- The 8 embedded trees of the 0.59.0 batch (esp-idf, zephyr, swupdate, esp-pqc, strongSwan, wolfSSL,
  hostap, sdk-nrf): no headline verdict and no `pqc_ready`/`pre_standard`/`broken` count moves. What
  moves is which lines are counted where: "ban list" lines esp-idf 31 -> 24, wolfSSL 49 -> 25,
  hostap 7 -> 6, strongSwan 2 -> 0; `off` lines wolfSSL 360 -> 424, esp-pqc 18 -> 29; declared
  (`offered` constant/file scope/function header) strongSwan 544 -> 732, wolfSSL 1933 -> 1964.
- Time, one after another on an idle machine: strongSwan 24.8 s -> 23.6 s, wolfSSL 77.7 s -> 78.1 s,
  hostap 26.9 s -> 26.8 s.

### Not in this release

- The same four rows in the Rust port (qrpscan, the shield), qrp-dora and the ShorList catalogue
  follow in a separate step (ZADANIE-POPRAVKI-NAVSYAKADE). Batch 2 (rows 929-958) is not here.

## 0.59.0 (2026-12-18)

The rows are from the fix list (ZA-OPRAVYANE 504-915, batch 1 of a plan for the open rows). Each
was reproduced on 0.58.0 first and pinned by a test that fails there (the tests marked `batch059`;
the controls -- what must not move -- pass on both). Most of the batch comes from scans of public
embedded, router and IoT trees (esp-idf, zephyr, swupdate, hostap, sdk-nrf, esp-pqc, wolfSSL,
OpenWrt, cryptoauthlib, obuspa, strongSwan), where 0.58.0 read post-quantum readiness off code
that is switched off or only declared.

Closed: rows 627, 636, 658, 703 (the `MLDSA65: false` remainder), 737, 752, 753, 754, 755, 783,
784 (the `initEccLib` remainder), 799, 835, 851, 852, 857, 874, 902, 910 (hostap stays, with 892),
915. In part: 446 (see below), 641, 749, 892, 912, 913 (a). Not done: 504, 765.

### Switched off, or only offered, is not a use (rows 910, 835, 851, 852, 857, 874, 892, 902, 915, 658, 703)

- **The C preprocessor state of a line** (row 910). Every line of a C or C++ file now has a
  `build_state`: `off` (`#undef X`, `#define X 0`, under `#if 0`), `conditional` (under `#ifdef X`
  or `defined(X)` where nothing in the tree sets X, or under a condition that is not computed) or
  `active`; an inactive line also says which directive decided it (`build_gate`). "Set in the
  tree" means an active `#define`, `-DX`, `#cmakedefine`, `AC_DEFINE`, a CMake option, a Kconfig
  `default y`, or `CONFIG_X=y` in a `defconfig`, `.config`, `sdkconfig` or `prj.conf`. Kconfig
  blocks (`default n`, no default, `depends on`) and CMake `if()` on one variable get the same
  state. `#ifndef OPENSSL_NO_RSA`, `#if 1` and include guards stay active.
- **A post-quantum family with no active line** stays a finding, with `build_states` and
  `not_built_by_default`, and is set aside from `pqc_readiness` and `by_role`. On esp-idf the only
  post-quantum family (HSS/LMS, both lines `#undef MBEDTLS_LMS_C`) made the tree `hybrid_partial`;
  it is now `classical_only`. zephyr and swupdate move the same way.
- **Available is not ready** (rows 892, 852, 851). An active post-quantum line that only offers the
  algorithm says `offered`: a constant (`#define CKM_ML_DSA 0x...`, a Java/C#/Go/Python/TS
  constant not used elsewhere in its file), a line at file scope in C (a prototype, an enum or
  struct member, a table row, `ULONGDEF(...)`), a C function's header line, or a parameter set
  that is not in the standard (`ML-KEM-9999`). A family whose every active line is offered keeps
  its finding with `available_not_ready` and is set aside from readiness. A call in a function
  body, a switch (`#define WOLFSSL_HAVE_MLKEM`, `PSA_WANT_ALG_ML_DSA 1`, sdkconfig `=y`) and a
  configuration line stay a use. **Changed default (row 852, stenly's decision):** the PKCS#11
  header's `CKM_*`/`CKA_*`/`CKP_*` defines are still findings (row 135), but no longer make a tree
  post-quantum ready. On strongSwan HSS/LMS, XMSS and SLH-DSA came only from `pkcs11.h`; readiness
  now rests on ML-KEM and ML-DSA, which strongSwan implements.
- **A switch turned off is a ban** (`evidence_kind: ban`, rule `switch off`): `#undef X` and
  `#define X 0` where X has a switch's shape; CMake `-DX=OFF`, `set(X OFF ...)`,
  `option(X "..." OFF)`, `option(X "...")` and `cmake_dependent_option(X ... OFF ...)` (rows 874,
  902); `#define X_NO_Y 1` and `-DX_NO_Y=1` beyond `OPENSSL_NO_` (row 835), and an `#ifndef X_NO_Y`
  in the same file that defines it; Botan's `--disable-modules=`; a map entry set to false
  (`{"TLS_RSA_WITH_...": False}`, Go `mldsa.MLDSA65().String(): false` -- row 703); `!X` and `:-X`
  in a cipher string written in code (row 857, `"DEFAULT:!ECDH"`; a shell default `${T:-ed25519}`
  is not one); `NO-SHA1` in a crypto-policies line (row 658). A Kconfig `help` text is a comment.
- **`SSL_OP_NO_<version>`** (`ssl.OP_NO_<version>`) marks that version `banned` (row 915). On
  obuspa `SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2)` listed SSLv2 in `deprecated_protocols`; it
  does not now. Clearing the option is not a ban.
- **`broken_pqc_count`** counts a family that is not built by default or only offered as set aside,
  so a switched-off CROSS no longer makes esp-pqc `broken_pqc_present`. This is the one place set
  aside lowers a warning.

### The summary counts the listed findings (rows 799, 783, 627, 446)

- `summary.quantum_vulnerable_count`, `by_role` and `readiness_not_established` are computed from
  the same `findings` as `total_findings` (row 799: a DSA finding marked quantum-vulnerable gave
  `quantum_vulnerable_count: 0`). A classical public-key family read only from identifiers is now
  counted as vulnerable and moves the headline; it is never counted as ready. A post-quantum family
  read only from identifiers stays set aside (row 463).
- **`by_role.undetermined`** and **`readiness_by_role.undetermined`** are a new part: RSA and EC
  whose role was not read, and a public-key family read only from a name. Before, they were in no
  part, so a tree whose only RSA had no role read `pqc_ready` for key establishment (rows 627,
  446). Row 446 asked to count them in both parts; that was tried and turned a curve check of an
  ECDSA key (row 703) and the classical half of an IKE hybrid (row 522) into key establishment, so
  the part is its own. `role_not_determined` now names DSA, DH and ECDSA read only by name as well.
  A hash or cipher named only by an identifier has no role.
- Row 783's premise was not what happened: DH from a test fixture was in both the count and
  `by_role` (classical test-only families are counted); the family outside the count was an EC
  read only from identifiers. It is now counted and in `undetermined`.
- **The headline moves towards reassurance in one case:** a tree whose only finding is a hash named
  by an identifier (`int md5_digest_len`) read `unknown` and now reads
  `no_quantum_vulnerable_detected`.

### Signing at build time (rows 912, 737)

- **OpenWrt's build signing** gave no row in the whole tree. Now `usign -S/-G/-V`, `ucert -A/-I`
  and `signify -S/-G/-V` are Ed25519 rows and signing steps (`usign_sign`, `ucert_sign`,
  `signify_sign`, `key_algorithm_basis: the_tool`); `fwtool -S` is a step that appends the
  signature file the nearest earlier usign/ucert step wrote (`basis: signature_file`); `apk mkndx
  --sign`/`--sign-key` is a step whose key is the one generated in the same file
  (`EC prime256v1 (P-256)` from `openssl ecparam`). Makefiles (`Makefile`, `makefile`,
  `GNUmakefile`) are read for steps as `.mk` files are. Sources were read for each tool; minisign
  is not given Ed25519 (it signs with SLH-DSA unless `-E`), and RouterOS was not verified and is
  not read.
- **A signing step in a test script** outside a CI file says `source: repo_test_script`, not
  `repo_ci_pipeline` (row 737).

### Secure elements and C libraries without the algorithm's name (rows 641, 636, 784)

- C calls are read in `libcalls` without an include: Microchip cryptoauthlib (`atcab_sign`,
  `atcab_verify_extern`, `atcab_genkey` -> ECDSA/EC P-256, `atcab_ecdh` -> ECDH P-256), Espressif
  `esp_ds_sign` (RSA; the size only where the file sets one `ESP_DS_RSA_N`), STM32
  `HAL_PKA_ModExp` (RSA), and NXP SE05x `sss_asymmetric_sign/verify_digest` and Mbed TLS
  `mbedtls_pk_verify`/`mbedtls_pk_sign` (row 636), whose family is the one the same file names.
  Where the file names none or several, the row is "public-key signature, key family not settled
  by the file", class `unknown`: one more in `total_findings`, not vulnerable, not moving
  readiness; in the CBOM it is a component `crypto:unknown` with primitive `unknown`.
- **An injected ECC library is a lead** (row 784's remainder): `initEccLib(x)` in code (not its
  definition, not `initEccLib(undefined)`) is a `where_to_look` lead `injected_implementation`.
  Every result's `chosen_outside_files.leads` now lists that rule.

### The scanner itself (rows 752, 753, 754, 755, 749)

- **Speed** (row 752): the swanctl tokenizer took quadratic time on a long run without `{`; one
  84 KB JSON file in bitcoinjs-lib took 94 s. The section name now has a left boundary, and a file
  is read for PPK secrets only if it holds both `secrets` and `ppk`. bitcoinjs-lib: 110 s -> 4 s,
  the output the same.
- **Windows** (rows 753, 754, 755): git's output is read as UTF-8 with `surrogateescape` (a linked
  file with a non-ASCII name was read as a certificate under cp1251); linked TLS and trust-store
  paths are joined as POSIX paths; a lead's path is matched by case on every platform.
- **The CBOM's corpus digest** (row 749): `coverage.corpus` gains `content_digest_crlf_as_lf`, a
  digest with CRLF folded to LF, beside the raw `content_digest`. In the CBOM
  `qrp:coverage:corpus:content_digest` is now the folded one, with `content_digest_basis` saying
  so. **Changed default** for whoever compares CBOM digests across versions. Not closed: the
  `hashes` of a cited file with CRLF, the count of `.git` entries, the component's name from the
  folder, and linked files -- one tree can still give two CBOMs on Linux and Windows.

### defconfig and .config (row 913, part a)

- `defconfig` (the exact name) and `.config` (Kconfig's output) are read as `*_defconfig` is;
  hostap's two `defconfig` files were `type_not_claimed`. Other `*.config` names are not. Build output folders
  and UCI files without an extension are not in this release.

### FrodoKEM parameter sets (pull request #16, by draqsanuro369)

- A FrodoKEM line records its parameter set as ML-KEM does: `"976-AES"`, `"1344-SHAKE"`,
  `"eFrodoKEM-1344-SHAKE"` from liboqs strings, macros and functions, PQClean namespaces and
  oqs-provider group names; two sets on one line are a row each. Merged on 13.12.2026; it is in
  the Python scanner only, not in the qrpscan port.

### Measured

- Tests: 9134 passed, 14 skipped, 12 xfailed, 531 xpassed on the release's code; the four tests
  that hold the plugin and the Action to the release on PyPI pass once they are pinned.
- Corpus regression (185 public repositories, a model's labels): disagreement with the model is
  unchanged in both splits (395/71 and 260/34). Apart from the new fields (`build_state`/`build_gate`
  on rows in 7 repositories, `by_role.undetermined` in 93 of 185, `readiness_by_role.roles_differ`
  turning true in 10), the output differs from 0.58.0 in 21 repositories, each by a named change of
  this list: the summary of rows 799 and 783 or a ban of
  rows 874/857/703 in 15; Makefile and test-script signing steps, a NIST curve name, `mbedtls_pk`
  and `initEccLib` in 7 (two repositories are in both); FrodoKEM parameter sets in one
  (oqs-provider). This is disagreement with a model, never recall or precision.
- Time: the preprocessor pass costs wolfSSL 66 s -> 77 s (+17 %) and hostap 24 s -> 26 s (+10 %)
  against 0.58.0; bitcoinjs-lib, which did not finish in 120 s, takes 4 s.

### Not in this release

- Row 504 (U-Boot's libavb ML-DSA), row 765 (the role on the row) and row 505's `create_rsa_pair`.
- hostap stays `hybrid_partial`: functions named `ml_kem` in function bodies, and the test
  configurations that set `CONFIG_IEEE8021X_AUTH`, hold it (rows 892, 910; next batch).
- Whether a cracen driver in sdk-nrf is compiled (CMake `target_sources` under `if()`) is not
  modelled.
- STM32 `HAL_PKA_ECDSASign`'s curve; RouterOS certificates; minisign `-E`.
- Rows 926 (`HAL_PKA_ModExp` named RSA) and 927 (`ucert -A` given Ed25519) were found while
  porting this batch and are open.

## 0.58.0 (2026-12-12)

The rows are from the fix list (ZA-OPRAVYANE 736, 784, 788-795), each reproduced on 0.57.0 first and
pinned by a test named `test_row_NNN_*` that fails on 0.57.0 (the new tests were run against a frozen
copy of 0.57.0 and fail there; the negative cases -- what must stay silent -- pass on both). The
headline is energy and OT protocols. It comes from a scan of ten public energy repositories
(libiec61850, lib60870, opendnp3, GuruxDLMS.c, Gurux.DLMS.Python, EVerest, ecog-io/iso15118,
citrineos-core, the EPRI IEEE 2030.5 client, openleadr-python) with 0.57.0. In that scan
`evidence.protocols` held TLS versions only, and the substation configuration files were never
opened.

### Energy and OT protocol profiles (rows 791, 792, 793)

- **Security profiles** are protocols rows: `protocol`, `profile`, `profile_algorithms` (what the
  profile fixes) and `profile_source` (where that list was read). They cover DLMS/COSEM security
  suites 0-2 (GuruxDLMS.c `enums.h`) and OCPP security profiles 0-3 (OCA, OCPP Security Operations
  Guide, January 2026; 0 and 1 have no TLS and say `tls_not_established`). They also cover
  ISO 15118-2/-20 by message namespace (CharIN TLS implementation guide, 18.04.2026), IEEE 2030.5
  (TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8), the Modbus/TCP Security role OID, and IEC 62351-3
  connections built by the mz-automation stacks. DLMS suites 1 and 2 also give the ECDSA and ECDH
  rows of their curve (P-256, P-384). In the CBOM each profile is a protocol of type `other`:
  CycloneDX 1.6 and 1.7 have no type for these protocols.
- **Not invented:** where a profile's algorithms are only in a paid standard (IEC 62351), the row
  names the profile, `profile_algorithms` is null, and the description says the algorithms are not
  stated in a public source this scan read. The P-256 curve of IEEE 2030.5 is not given: the
  source read names only the suite. DNP3 Secure Authentication is not recognised. No open-source
  implementation was found (opendnp3 has none), and IEEE 1815-2012 is withdrawn and paid.
- **SCL and the DNP3 device profile are read** (row 792). IEC 61850-6 SCL files (`.icd`, `.cid`,
  `.scd`, `.iid`, `.ssd`, `.sed`, by their `<SCL` root) were `files_skipped_by_type`: 46 in
  libiec61850. They are now configuration. Each GOOSE and sampled-value control block is a row
  with its `securityEnable`. An absent attribute is the schema's default None (SCL 2007B4,
  `SCL_IED.xsd`) and says so. None means `protection_off`: no IEC 62351-6 authentication or
  encryption. In libiec61850 all 22 control blocks in the 46 files are None, every one by
  default (no `securityEnable` written). The DNP3 device profile XML (`DNP3DeviceProfileDocument`, opendnp3's
  `profile/opendnp3_profile.xml`) is read as configuration; its security section is not
  interpreted. The row said the `.dnp` files were device profiles. They are not: opendnp3's 93
  `.dnp` files are binary DNP3 frames for fuzzing, and they stay unread and named.
- **Profile against algorithm** (row 793): P-256 set in the branch that names ISO 15118-20 is a
  row with `profile_mismatch: true`, because -20 fixes secp521r1 and Ed448. Josev's and EVerest's
  `create_certs.sh` set `EC_CURVE=prime256v1  # TODO Check correct version for ISO 15118-20`.
  The rule reads nearby lines (12, ended by a line naming -2), not the program's flow.

### TLS policies (rows 789, 790)

- **Minimum accepted RSA key size** (`basis: key_size_floor`, `key_size_floor`, `weak_floor`).
  Spellings: mbed TLS `rsa_min_bitlen`; libiec61850/lib60870 `minKeyLengthInBits = N` and
  `TLSConfiguration_setMinimumKeyLength`; wolfSSL `SetMinRsaKey_Sz` and `WOLFSSL_MIN_RSA_BITS`;
  `java.security` `RSA keySize < N`; Go `rsa1024min=0`; and the OpenSSL security level rows of
  0.55.0, which gain the floor of their level. A literal floor below 2048 also gives an RSA row of
  that size where the line has no RSA row. The RSA finding then says such keys are accepted. On
  libiec61850 (`hal/tls/mbedtls3/tls_mbedtls.c:897`, `minKeyLengthInBits = 1024`) the RSA
  finding moves from RSA-2048 to RSA-1024, weak. A floor read from a variable is not read.
- **Insecure (legacy) renegotiation allowed** (`basis: insecure_renegotiation`). Spellings:
  mbed TLS `MBEDTLS_SSL_LEGACY_ALLOW_RENEGOTIATION` (libiec61850 and lib60870 set it); OpenSSL
  `SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION` and `SSL_OP_LEGACY_SERVER_CONNECT` (also as Python,
  Node and Ruby constants) and `Options = UnsafeLegacy...`; Apache `SSLInsecureRenegotiation on`;
  GnuTLS `%UNSAFE_RENEGOTIATION`; JSSE `allowUnsafeRenegotiation=true`; SCHANNEL
  `AllowInsecureReneg*` = 1. Clearing the option, a `#define` and a comment give nothing.

### Detection

- **Left out of the build is not a use** (row 788): OpenSSL `./Configure no-ml-dsa no-ml-kem
  no-slh-dsa no-rc4`, `-DOPENSSL_NO_<alg>`, `#define OPENSSL_NO_<alg>` and autoconf
  `--disable-`/`--without-` are a removal. On google/longfellow-zk these flags were the only
  ML-KEM lines of the tree, and they made key establishment `hybrid_partial`.
- **Several curves or parameter sets on one line** (row 794): `ACCEPTED_CURVES = {"secp384r1":
  ec.SECP384R1, "secp256r1": ec.SECP256R1}` gave P-384 alone; the same dictionary over two lines
  gave both. Now each curve (NIST, by OID, secp256k1, Brainpool) of an EC/ECDSA/ECDH row, and each
  parameter set of a post-quantum row (`["ML-DSA-44", "ML-DSA-87"]`), is a row of its own, in every
  language, and the weaker curve reaches `algorithm_key_sizes`. **Changed default:** until now
  a line naming two curves gave its row no curve at all (rows 129, 458), except where one rule
  had set the first. RSA sizes are not split: a line
  naming two keeps the smallest, as before.
- **Framework secrets written in configuration** (row 795): an ASP.NET `<machineKey>` whose
  `validationKey`/`decryptionKey` is a hex key (not `AutoGenerate`) gave nothing at all; now each
  is an embedded key (`key_material: "shared secret"`) with its size and the algorithm
  `validation`/`decryption` names (HMAC-SHA256, AES, ...). Also Django/Flask `SECRET_KEY`, Flask
  `secret_key`, Rails `secret_key_base` and Laravel `APP_KEY` written literally (16 characters or
  more, not read from the environment), without an algorithm, which is not stated where the
  secret is. A symmetric secret is not a quantum finding; its finding says so, and to rotate it.
  The finding of such a key used to be worded as a PPK's: only the PPK's says PPK now. Spring
  `jwt.secret` and other frameworks are not read.
- **secp256k1 packages** (row 784): `tiny-secp256k1` (ECDSA, Schnorr) and `bip32` (ECDSA) are in
  the npm library table.
- Row 736: no `SyntaxWarning` on Python 3.12+ (a docstring escape).

### Not in this release

- Rows 772-783 and 785-787 of the fix list (TLS 1.3 off and post-quantum groups; Postfix groups;
  keys in unknown files; weak lines; scanner configuration files; Maven versions; build output,
  own package name, string literals and test code in the role summary; Falcon parameter sets;
  `#[cfg(test)]` in Rust). They are left for the next batch.
- Row 784's second half (naming an injected implementation, `initEccLib`) is not done.
- Sources. The energy profiles' sources were read on 11.12.2026 for the energy research, and
  `SCL_IED.xsd` (2007B4, the `securityEnable` default) on 12.12.2026. The TLS setting names of rows
  789 and 790 (mbed TLS, OpenSSL, wolfSSL, GnuTLS, JSSE, Apache, SCHANNEL, Go) were written from
  each project's documented API. They were not re-read for this release; only the libiec61850 and
  lib60870 lines were seen in code.
- The energy profile rules ran on the ten repositories above. Because the corpus regression has no
  energy repository, they were checked by hand there; no other measurement is claimed.

## 0.57.0 (2026-12-08)

The rows are from the fix list (ZA-OPRAVYANE 704-735), each reproduced on 0.56.0 first and pinned
by a test named `test_row_NNN_*` that fails on 0.56.0 (the fix was then taken out and the new test
seen to fail, and put back). Each row has a small probe tree on which 0.56.0 was silent or wrong;
no row turned out to work already (parts did: Caddy's `key_type`, libsecp256k1 in C).

### Changed default: more directories count as test code (row 726)

`regress/`, `regression/`, `unittest/` and `unittests/` are now test directories, as `test/`,
`tests/` and `testdata/` were: findings under them say `in_test_code: true`. Found on OpenSSH
(V_10_0_P1), whose tests live under `regress/` -- the signing commands of
`regress/unittests/sshsig/mktestdata.sh` counted as outside test code. On that tree the count of
evidence rows in test code moves from 564 to 1,375 of 6,775; no row is added or removed by this
part. Not checked: in machine-learning code `regression/` can be a model, not a test; the rule is
path shape, a convention and not a fact, and is reported as such (`TEST_PATH_RULE`).

A signing step in a script that is not a CI configuration file is now described as "Signing
command in a script" instead of "CI/CD signing command"; its `source` stays `repo_ci_pipeline`
(a new value would change the schema and is left to a decision).

### Detection

- **secp256k1 by the library** (rows 735, 713): coincurve, secp256k1-py, `@noble/secp256k1`,
  k256 and btcec (ECDSA and Schnorr) calls give ECDSA, Schnorr or ECDH with curve secp256k1 in a
  file that imports the library; `secp.schnorr.*` and k256's schnorr/ecdh modules are not read as
  ECDSA. coincurve and secp256k1 (PyPI) and `btcec/v2` (Go) join the dependency table. Found on
  a probe where `keys.py` called coincurve and the scan said nothing on that line.
- **OpenSSH key types** (rows 734, 729): `ssh-mldsa44-ed25519` (and its `-cert`) is the Ed25519
  half of an ML-DSA composite, as `ssh-mldsa87-p384` was already the P-384 half. Key files of the
  types OpenSSH added on 05.12.2026 decode: `sk-ecdsa-sha2-nistp384@openssh.com` (P-384),
  `ssh-mldsa87-p384` (ML-DSA with its ECDSA half), the composites' `-cert` lines and their
  openssh-key-v1 private keys. Before, nine files of OpenSSH's own test data were
  `claimed_but_not_decoded`.
- **Signing steps in a script** (rows 724, 725): a backslash-continued command is one step, and a
  step whose key is generated in a file the scan read says that key (`key RSA, generated at
  ...:26 by ssh-keygen -t`) instead of "not visible". On OpenSSH this added two steps (`:39`,
  `:41` of mktestdata.sh, security-key ECDSA and Ed25519); findings 72 -> 74.
- **TLS hybrids** (row 711): SecP256r1MLKEM512, MLKEM512X25519 and MLKEM1024X448 from the IANA
  TLS Supported Groups registry are hybrids with their halves. `MLKEM768X448` is not in the
  registry (checked 08.12.2026) and is not added.
- **DNSSEC** (row 720): BIND `dnssec-policy`, Knot policy and PowerDNS `default-*-algorithm` put a
  configuration under the DNSSEC ecosystem; before, `named.conf` was `ecosystems.not_attributed`.
- **Post-quantum** (rows 723, 712): Rainbow is recognised and reported as broken (Beullens,
  ePrint 2022/214); sign/verify on a post-quantum signature line sets `operation` as it does for
  RSA and ECDSA.
- **Pairing** (row 721): ffjavascript's `buildBn128()` is the BN254 pairing.
- **Indirection** (row 715): a JCA name passed through a String parameter with one literal in the
  file is resolved; a key size read from the environment (`KEY_BITS`, a modulus size) is a place
  in `chosen_outside_files`.
- **Key attributes** (row 710): Apple's `kSecAttrKeySizeInBits` and Secure Enclave token,
  Android's `KeyProperties.KEY_ALGORITHM_EC`/`_RSA` with `setKeySize` and StrongBox;
  `key_location` gains the values `secure_enclave` and `strongbox`.
- **Embedded roots of trust** (row 717): a PEM written as adjacent C string literals, and a DER
  certificate as a C byte array, are parsed as certificates. The joining of adjacent literals
  without `+` applies to every PEM block read in text.
- **DKIM** (row 718): DKIM key records (zone files, Terraform) with the RSA size from `p=`, and
  the signer's algorithm setting (OpenDKIM). Before, there was no DKIM rule at all.
- **ACME** (row 708, partly): Traefik `keyType` (file, flag, environment), lego and certbot
  key-type settings.

### Corpus regression

`regresiya.py` against 0.56.0 (185 public repositories, labels by an independent model) exited 1:
three new places where the scanner reports and the model does not, all in the `obuchenie` split
(ECDSA 158 -> 160, RSA 31 -> 32), none in `merene`, and no new place where the model sees an
algorithm and the scanner is silent. All three were read by hand: an EC private key, a P-384
certificate and an RSA private key written as C string literals in l8w8jwt's
`tests/testkeys.h` -- the keys row 717 now reads. They are disagreement with the model, not
false findings; no detection figure is claimed for this release.

### Not in this release

- Rows that need a decision on the schema or the scope: 704 (a CA-key marker), 719 (reading
  OpenVPN/nginx logs), 722 (how a hybrid-only vault is described), 728 (FHE has no family yet).
- Remainders: 721 -- a `classical_status` for BN254 (about 100-bit security per
  draft-irtf-cfrg-pairing-friendly-curves-11) needs a new status value; 711 -- a name that looks
  like a group and is not in the registry is not reported as `unknown`; 712 -- a hybrid assembled
  in the protocol (ECDH + ML-KEM in one file); 715 -- Spring `@Value("${...}")` is not joined to
  `application.properties`; 726 -- a separate `source` value for scripts; 735 -- an import of
  `@noble/secp256k1` beside ethers calls of the same family is still folded into those calls;
  708 -- Traefik's RSA4096 default, cert-manager, and Traefik as an ecosystem of its own;
  723 -- GeMSS and other broken multivariate schemes (their sources were not read).
- Names taken from documentation not re-read for this release: the ACME clients' settings, the
  DNSSEC servers' settings and DKIM settings outside OpenDKIM (`sign_algorithm`,
  `*dkim*algorithm`); k256's `random`, `sign_prehash`, `verify_prehash`, `sign_recoverable` and
  `recover_from_prehash`; noble's `randomPrivateKey`. They are marked as such in the code.

## 0.56.0 (2026-12-06)

The rows are from the fix list (ZA-OPRAVYANE 660-707), triaged against 0.55.0 on 06.12.2026; each
has a test named `test_row_NNN_*` that fails on 0.55.0.

### Security: a scanned repository could make git run a program it names (row 697)

**Fixed.** The scan pins the scanned commit (`coverage.corpus.pinned_at`) by running `git` on the
scanned tree, and that tree's own configuration was partly trusted. The `git log -1
--format=%cI` call that reached `gpg.program` has been there, without an override of
`log.showSignature`, since before 0.7.0; the trap was reproduced on 0.55.0 only, through `qrp-mcp scan`, `qrp-mcp cbom` and the MCP tools `scan_repo`, `export_cbom` and
`run_self_seeded_control`: a repository whose HEAD carries a signature and whose `.git/config`
sets `log.showSignature = true` and `gpg.program = <any program>` had that program started by
`git log` during the scan, with the user's rights. The same held for `gpg.ssh.program` and
`gpg.x509.program`; for a clean filter named in `.git/config.worktree` (the old guard read only
`config --local`); for a clean filter in a submodule's configuration (status recursed into it);
for a partial clone whose missing objects made git fetch them, running the repository's
`core.sshCommand` or `remote.*.uploadpack`; for a directory laid out as a bare repository (its
`config` an ordinary file of the tree) and for a `.git` file pointing inside the tree.

Now every git call over a scanned tree runs with `--no-pager` and command-line settings a
repository's configuration cannot outrank: `core.fsmonitor=false`, `core.hooksPath` to the null
device, `log.showSignature=false` (and `log --no-show-signature`), `protocol.allow=never` with
`GIT_ALLOW_PROTOCOL` empty and `GIT_NO_LAZY_FETCH=1`, and `safe.bareRepository=explicit`. The
check that keeps `git status` from running reads every scope the repository writes itself
(`.git/config`, `config.worktree` and what they include) and counts a git error as "names a
program"; status no longer looks inside submodules (`--ignore-submodules=dirty`), so `dirty` now
says nothing about uncommitted changes *inside* a submodule (a submodule moved to another commit
is still dirty). A directory laid out as a bare repository is no longer pinned
(`not_a_repository`). `build-gap` runs `go` with `GOTOOLCHAIN=local` and `GOWORK=off`: a `go.mod`
in the working directory naming a newer `toolchain` made go download that toolchain and run it.

One test per vector (`tests/test_row_697_repository_programs.py`), each trap first shown to fire
under plain git: 16 fail on 0.55.0. The pager, `diff.external`, textconv, hooks, `core.sshCommand`
without a fetch, and filters in `.git/config` or its includes were not reached by 0.55.0's calls;
they are kept as guards. Not claimed: Windows was not tested (there a bare `git` may be looked up
in the current directory first). qrp-dora runs its own git calls (`git blame`, `git log`) on the
scanned tree and is not changed by this release.

### Detection

- **A certificate signed on the openssl command line is a signing step** (row 661a):
  `openssl x509` with `-key`/`-signkey`/`-CA`/`-CAkey`, `openssl ca` (key from `-keyfile`; its
  `-key` is a password), `openssl req -x509` or `-CA`, as `command_type: openssl_cert_sign`, with
  the key it names; `openssl req -newkey rsa:N -keyout F` is a key generator for that binding.
  Like every `ci_pipeline` step, under `--mandate cnsa-2.0` it is in the software-and-firmware
  signing class (2030), a self-signed TLS certificate included.
- **keytool and cosign key generation are rows** (row 675): `keytool -genkeypair`/`-genkey
  -keyalg` (sizes and curves, with keytool's defaults when none is given) and `cosign
  generate-key-pair` (ECDSA P-256). A jarsigner step finds the key generated for its keystore and
  alias, `cosign sign --key` the file generate-key-pair wrote, a gpg `-u`/`--local-user` or
  `-r`/`--recipient` step the key `--quick-generate-key` made for that user id (row 677). A gpg
  step naming no user id signs with the keyring's default key and is not joined.
- **A gpg key generated for `encr` is key establishment** (row 677).
- **A strongSwan proposal's EC row is key establishment** (rows 692, 676), the EC half of
  `ecp521-ke1_mlkem768` gets the composite clause the hybrid's other halves get, and
  `esp_proposals` written after `net {` on one line is read as a proposal.
- **Go crypto/ecdh used only to validate a public key** (row 703) -- `ecdh.P256().NewPublicKey`
  in a file that generates no key and calls no ECDH -- is an EC row with no key-establishment
  role, and `ecdh.P256()` is no TLS group. The rule is per file: a file that only parses a peer's
  key while the exchange is in another file loses its ECDH rows. Boulder's key establishment: `classical_only` ->
  `none_found`.
- **Python imports and type annotations are not readiness** (row 690): a post-quantum family
  whose every row is a Python import none of whose names is called, or a type annotation, is set
  aside from `pqc_readiness` and `readiness_by_role` and says so in `named_without_a_call`. certbot
  @56ee049: `hybrid_partial` -> `classical_only` for both roles.
- **OpenVPN is an ecosystem** (row 680): a `.conf` with OpenVPN directives; `tls-groups` and
  `ecdh-curve` are group settings, so the X25519 fallback in `tls-groups X25519MLKEM768:X25519` is a
  `tls_groups` row; tlsgroups/OpenVPN is in the closure catalogue (54 pairs, 2,029 spellings). An
  `.ovpn` is still read only for its PEM blocks.
- **Descriptions name the library** (rows 706, 694, 661b, 681b): pyca `padding.OAEP/PSS/PKCS1v15`,
  `ec.EllipticCurve*`, `rsa.RSA*`, `dsa.DSA*`, `dh.DH*` and node-forge's functions were described
  as Java/JCA names; `dh.DHPrivateKey` as a C type. Families and roles are unchanged.
- **The provider of `ec.ECDSA(...)`** is the `ec` module the file imports (row 678b): providers are
  pooled per family group (EC/ECDSA/ECDH, Ed25519/EdDSA).
- **A finding carries the `parameter_sets` its rows read** (row 670), as it carries `providers`:
  `["512"]` for `OQS_KEM_alg_ml_kem_512`, absent where no row read one. New field.
- **`named_without_a_call`** (row 690) is a new field on a finding (a sentence) and a CBOM property
  (`qrp:named_without_a_call: true`); the classification stays `pqc_ready`.

### Mandates

- **Below 112 bits is disallowed under `nist-ir-8547`** (row 696), by SP 800-131A Rev. 2 (March
  2019), the status document IR 8547 section 4.1 names: Tables 2, 4 and 5. RSA-1024 was "due" by
  2035; it is `disallowed`. The document gives a month, not a day: the clause's dates hold
  2019-03-01 for the gate's arithmetic and say `date_precision: month` and `date_as_written: "March
  2019"`. **The gate can now fail on such keys at any lead.** Measured with `--lead-months 0` on
  certbot @56ee049: `not_established` -> `fail`, 31 rows disallowed, all 31 in test code; on OpenSSH:
  `not_established` -> `fail`, 46 rows, 38 in test code (the others include kex.h's
  `diffie-hellman-group1-sha1` and 1024-bit keys under `regress/`, which the test-code rule does
  not mark). Baseline the rows you accept (`--baseline`) to keep a gate passing. A verify-only
  line stays legacy use (Table 2) with IR 8547's dates. A DSA key's
  size and a curve under 224 bits (P-192) are read for strength. DSA at 112 bits or more is still
  not dated (IR 8547 does not list DSA).
- **`uk-ncsc`: the highest-priority milestone is 1 January 2031** (row 688), as NCSC's statement
  of 2 December 2026 dates it, not 31 December 2031. 2028 and 2035 are unchanged.
- **`cnsa-2.0`: a signature in a firmware or boot path is firmware signing** (row 705), 2030, not
  "custom applications" 2033: the CNSA 2.0 FAQ makes the verifier the point of that class.

### Reasons

- **Structured lattices** (rows 671, 672): ML-KEM and ML-DSA read "quantum-resistant at its
  standardised parameters" and carry an informative sentence quoted from CIRG's statement and
  Anthropic's post of 30.11.2026 -- not a downgrade; the classification is unchanged. Falcon does
  not carry it (the paper: "The keys of Falcon are not treated").

## 0.55.0 (2026-12-01)

Detection changes: findings and their fingerprint move where these constructs are present. The rows
are from the fix list (ZA-OPRAVYANE), triaged against 0.54.0 on 30.11.2026; each has a test named
`test_row_NNN_*` that fails on 0.54.0.

### Promised in 0.54.0

- **Solidity, Vyper, circom and Swift have an ecosystem** (row 596). They were read and stood in
  `ecosystems.not_attributed`. Rows 564-567's Solidity and Vyper spellings and circomlib's verifiers
  are now in the closure catalogue (`sign_contracts.toml`, `apiname_contracts.toml`): 53 pairs and
  2,010 sourced spellings. Swift has no catalogue entry and reads `not_closed`. Vyper and circom
  read `closed` against the spellings their entries list (`closed_scope`). Solidity reads
  `partially_closed`: a post-quantum verifier called through an interface (row 617) and an optional
  PQ signature (row 630) still give no row, so `pqc` is a known operation of Solidity with no
  catalogue entry, and its `may_miss` names it.
- **`.circom` is read** (row 590). circomlib's EdDSA verifiers (EdDSA over Baby Jubjub, role
  signature) and its Baby Jubjub arithmetic (EC) count where a template is instantiated, not on an
  `include` line or in a `template` definition. Pedersen and Poseidon are not read.
- **The word `kzg` in names is one finding per file** (row 597), with `same_name_lines` and
  `same_name_count`. On lighthouse: 1,887 such rows in 137 files on 0.54.0, 198 now, in the same
  137 files; the 63 rows on c-kzg-4844 and rust_eth_kzg calls are unchanged.

### Limits said

- **An unchanged hash is not "in force"** (row 529). The mandate block and `mandate-check` say that
  an unchanged hash, like `stale: false`, does not show the document is still in force; a later
  document that supersedes it is not seen.
- **Constant time, zeroization, side channels and generated code are not checked** (row 512), said
  in `coverage.claims.out_of_scope_by_design` and README. The build profile is not reported.

### Infrastructure, keys and TLS

- **A certificate named by reference in IaC is a place** (row 443): Terraform `certificate_arn`,
  `regional_certificate_arn`, `ssl_certificate_id`, `acm_certificate_arn`, `iam_certificate_id` from
  `var.`/`data.`/`module.`/`local.` or an ARN; CloudFormation `CertificateArn`, `SSLCertificateId`,
  `AcmCertificateArn`, `IamCertificateId`, `RegionalCertificateArn` from Ref, ImportValue, Sub or an
  ARN; CDK `ListenerCertificate.fromArn`, `Certificate.fromCertificateArn`. `kind:
  certificate_reference`, with `key_location`; no family is claimed.
- **A private key in base64 under a private-key name in JSON or YAML is an embedded key** (row 550).
  Base64 or hex. Its family is read from DER or from a field beside it; otherwise, where the bytes
  are a raw key's length (32, 48, 56, 57, 64 or 66), `key_unread: family_not_named` with
  `key_bytes`. A path or an identifier under the name is not a key. The value is never quoted,
  and the field's name (`name`) is masked below `full`. On bitcoin this adds 133 keys, all in
  test vectors: 14 under `src/test/` and 119 in secp256k1's `bip352_send_and_receive_test_vectors.json`.
- **A file named as test vectors is test code** (row 657): `*_test_vectors`, `*-test-vectors`,
  `*testvectors`, `*TestVectors`, so the rows of that file's 119 keys in `evidence.embedded_keys`
  carry `in_test_code: true`. They stay
  findings, named, not excluded, as every finding in test code.
- **Every strongSwan initial key exchange with `keN_mlkem*` is a hybrid** (rows 637, 608): modp*,
  ecp*, ecp*bp, curve25519/x25519, curve448/x448, with ke1-ke7 and mlkem512/768/1024, in any order
  within a proposal. Before, one spelling was (`ecp256-ke1_mlkem768`), and `x25519-ke1_mlkem768`
  counted X25519 as exposed under `--mandate`. The count still includes a line once per view; that
  is row 609, left for decision.
- **swanctl `certs`, `cacerts`, `cacert` and `pubkeys` are leads** (row 638), each list entry
  followed into swanctl/x509, x509ca or pubkey, also inside a section closed on the same line.
- **OpenSSL's security level has a row** (row 633): `@SECLEVEL=N` in any cipher string and
  `SSL_CTX_set_security_level` / `SSL_set_security_level`, with what the level prohibits.
- **The crypto-policies files are read** (row 634): `config`, `*.pol`, `*.pmod`,
  `back-ends/*.config` and `local.d/*.config` under a `crypto-policies` directory. `config` gives the
  policy and subpolicies as written (masked below `full`); a policy name is not expanded into
  algorithms.
- **`-Djava.security.properties=<file>` is a lead** (row 635), with `overrides_master` for `==`. A
  custom `*.security` file other than `java.security` is said `in_the_tree_not_read`: that type is
  not read.
- **Cipher suites say `aead` and `bulk_mode`** (row 647), read from the IANA name. OpenSSL's alias
  `RSA` (RSA key exchange and RSA authentication) is a static RSA key exchange, as `kRSA` was;
  joined by `+` to another key exchange (`ECDHE+RSA`) it selects nothing and is no row.
- **The client side's groups are listed beside the listeners** (row 530), as `tls_client_groups`
  (scan JSON and CBOM): HAProxy server curves, nginx `proxy_ssl_conf_command Groups`, curl
  `--curves`, and Python `set_ecdh_curve` / Go `CurvePreferences` in a file that connects as a
  client and serves nothing. Whether they meet a listener's groups is not established; no pair is
  drawn.
- **TLS settings of the onward hop say so** (row 159): nginx `proxy_ssl_*` and its grpc/uwsgi twins,
  Apache `SSLProxy*` (`SSLProxyProtocol` is now read), HAProxy server options and
  `ssl-default-server-*` carry `hop: to_proxied_server`; an nginx `server {` block or a variable
  named `server` does not. The readiness is still one label for the
  tree; a label per hop waits on a decision.

### Signing in CI

- **Fields cut from the line are masked below `full`** (row 513): `signing_key.path`,
  `recipient_key.path` of a key outside the files read, and a place's `read_from` and `setting`, on
  scan --out, the scan_repo tool and the CBOM. A URI keeps its scheme, a whole variable stays, a key
  read in the tree keeps its path. The written key is at `--level full`, as before. **A change at
  the default level:** in 0.54.0 these paths were visible at `masked`; a reader that took them from
  a default scan now gets the masked form and reads them at `full`.
- **jarsigner on a PKCS #11 keystore gives `key_location: pkcs11_token`** (row 604 a):
  `-storetype PKCS11`, a SunPKCS11 provider by `-providerName`, `-addprovider` or `-providerClass`.
  Who triggers the signature (604 b) waits on a decision.
- **A key generated in a file read gives the algorithm of a signing step on its path** (row 605):
  imgtool keygen, openssl genpkey/genrsa/ecparam -genkey and ssh-keygen -t, with
  `key_algorithm_basis: generated_in`. `ssh-keygen -Y sign -f` names its key now. A gpg key, named by
  user id, is not joined.

### Not done here

- Row 595 (bitcoinjs Psbt signing for a Taproot input is still ECDSA): waiting on a decision, fix or
  stated limit.

## 0.54.0 (2026-11-25)

Detection changes: findings and their fingerprint move.

### Crypto-asset libraries (rows 561-599)

A new family and role, the calls of crypto-asset libraries, Vyper, and two false signals removed.

- **How it was found.** A probe of the crypto-asset world on 25.11.2026: the documentation of each
  wallet, BLS, SNARK, KZG and chain library was saved, one call per line was written from it, and
  0.53.0 was run over the lines (qrp-kachestvo/roy-2026-11-25-kripto). Most calls were read and gave
  nothing, or a row only on the import line; pairing-based cryptography gave nothing anywhere. A
  positive control on OpenZeppelin, lighthouse, bitcoinjs-lib and go-ethereum quoted the same
  gaps in real code. Rows 561-593 of the fix list.
- **`Pairing`, a family with its own role `proof`** (rows 562, 563). zk-SNARKs (Groth16, PLONK
  through snarkjs or gnark), KZG commitments (c-kzg-4844) and the EVM's curve and pairing
  precompiles over BN254 and BLS12-381. A pairing rests on discrete logarithms Shor's algorithm
  computes. `summary.by_role.proof` and `readiness_by_role.proof` appear only where one is found;
  no replacement is named, because a signature scheme does not replace a proof system; CBOM
  primitive `other`. Poseidon, keccak, STARK/FRI and PLONK as a bare word are not read.
- **Calls of a library read in a file that imports it** (`libcalls.py`; rows 561, 568-575, 578,
  579, 581-588, 591-593). go-ethereum `crypto` (row 561: `crypto.GenerateKey()`, `crypto.Sign`),
  ethers v5/v6, viem, web3.js, eth_account, eth_keys, alloy, ethers-rs, tiny-secp256k1, bip32,
  ecpair, bitcoinjs Psbt, rust-secp256k1, python-bitcoinlib, the Solana SDKs, CometBFT, cosmjs,
  tss-lib, blst, herumi, py_ecc, noble bls12-381, FROST, Algorand Falcon, RustCrypto slh-dsa. A call
  counts only under the name the import binds, and a method only on a value the file got from the
  library; the library's curve is given where it has only one.
- **Solidity and Vyper** (rows 564-567). OpenZeppelin's P256/WebAuthn (ECDSA P-256), RSA,
  ECDSA/SignatureChecker (secp256k1) and the using-for `h.recover(sig)` are read. So is the address
  of a precompile `staticcall`, including RIP-7212 P256VERIFY at 0x100. `.sol` comments were read
  as code until now. `.vy` is read, with `ecrecover`, `ecadd` and `ecmul`.
- **Wrong family or status.**
  - libsecp256k1's schnorrsig, extrakeys and musig functions, and FROST over secp256k1, are now
    Schnorr instead of ECDSA (rows 573, 588).
  - `@solana/web3.js` no longer adds ECDSA (row 584).
  - leanSig/hash-sig's generalized XMSS is its own research family, never `pqc_ready`. It was XMSS,
    `standardised` (row 576). This is from its README only, not from a comparison with the XMSS
    specification.
  - pyspx is round-3 SPHINCS+ by its README's words, in both spellings (row 577).
- **A contract function's name is not algorithm evidence** (row 580; an exception to rule 132
  approved by the owner). A 4-byte selector's signature (`"4fb7db3f": "KYBER_PROXY()"`, Kyber
  Network's contracts in go-ethereum's `4byte.json`), an ABI entry's `name` and a Kyber name in
  Solidity are now identifiers. They made go-ethereum's key establishment `hybrid_pre_standard`.
- **Closure catalogue**: 48 pairs and 1,985 sourced spellings in 0.54.0; without the parts of rows
  554-560 and 594 (below), 39 pairs and 1,930. New pairs: apiname in Go, JS, Python, Rust and
  CI; pqc in Go, Python and Rust; sign in Go. Each quote is cut from the saved page and checked
  verbatim, 82 of 82. `KNOWN_OPERATIONS` gains Go's apiname, pqc and sign and Rust's pqc.
  Go stays `closed`. JS and Rust move to `partially_closed`.
- **`web3` and `ethers` as bare words** (row 598). These are no longer ECDSA; only an import plus
  a key or signing call is, read in `libcalls.py`, including a dynamic `await import('ethers')`.
  web3.py's `w3.eth.account` calls are read too. Measured on OWASP Juice Shop c9f9922 against
  5316656: ECDSA rows went from 349 to 8. All 317 rows that hand-reading marked as no cryptography
  are gone: routes, component names, test titles, i18n strings, `formatEther`. The one real key
  derivation, `HDNodeWallet.fromPhrase`, is still read, now on the line of the call.
- **Node's crypto in Juice Shop's tests** (row 599).
  - `crypto.sign(..., { dsaEncoding })` over an EC key is ECDSA. It was DSA, read from the
    option's name; Node: "For DSA and ECDSA, this option specifies the format".
  - A `createECDH` object whose private key is set or read, in a file with no `computeSecret`, is an
    EC key pair. A `createECDH` alone stays ECDH (row 413).
- **`ecosystems.present[].closed_scope`.** Each closed operation now carries the `scope` of its
  catalogue entry. `ecosystems.meaning` says an operation is closed against the libraries its
  catalogue lists, not every library of the ecosystem. Go reads `closed` on that bounded list; JS,
  Python and Rust read `partially_closed`. Findings and the fingerprint do not change.
- **Corpus regression** against 0.53.0, on the merged release (b92490e: these rows, rows 554-560
  and 594, and the Action). This is disagreement with a model, not recall or precision.
  - A' is unchanged in both splits. B' falls, all of it ECDSA: `obuchenie` 264 to 257, `merene` 42
    to 34. The gate passes (exit 0). The same figures as at 8268433, before the merge.
  - An earlier commit of this release made the gate exit 1: ECDSA B' rose by 10 chunks, all in
    bitcoinjs-lib's tests (`psbt.signInput`, `bip32.fromSeed`, `keyPair.sign`). The owner decided to
    ship 0.54.0 even so. Those ten rows are still there.
  - The cached scans of both versions were also compared repository by repository, because the new
    families are outside the labeller's set. 175 of 185 are unchanged.
  - Two repositories move from `classical_only` to `unknown`: a hardhat template whose only ECDSA
    was the word `ethers` (hardhat helpers, `parseEther`), and a package.json naming "web3". Row 598
    asked for that change.
  - The comparison also found `Kzg` inside base64 in three repositories that are not chain
    projects; that was fixed.
- **Not claimed / not done.**
  - Solidity, Vyper and circom have no ecosystem in the catalogue; their spellings are tested
    apart.
  - Not read:
    - `.circom` (row 590);
    - generic Rust calls through a type parameter (`S::key_gen` in leanSig);
    - the GG20 command-line binaries;
    - `tss.NewParameters(tss.S256(), ...)`;
    - the parameter set from slh-dsa's type.
  - Known limit (row 595): bitcoinjs' Psbt signing calls are ECDSA even for a Taproot input,
    which is Schnorr (BIP-340).
  - Next release: an ecosystem for Solidity, Vyper and circom (row 596); one finding per file for
    `kzg` field names (row 597).
  - On the probe's 237 lines, 164 had no row on 0.53.0 and 13 still have none. Examples: btcec's
    signature `.Verify`, Solana's `tx.sign`, `contract X is EIP712`, leanSig's generic calls,
    the GG20 binaries and circom.
  - Error-message words such as "Not Taproot." are still read as Schnorr (row 589). It is the class
    row 113 left for the owner's decision.
  - A spelling is closed only as far as the saved pages name it. viem's generatePrivateKey,
    c-kzg's Python functions and FROST's `generate_with_dealer` are read by the rules but not
    catalogued.

### Rows 554-560 and 594

Findings and their fingerprint move where these constructs are present.

- **nginx statements on one line (row 558).** `server { listen 443 ssl; ... ssl_certificate ...; }`
  written on one line gave no `tls_listeners` and no `tls_termination.authentication_not_read`;
  over lines it gave both. nginx ends a directive at `;` and a block at its braces, so the
  listeners, the unread certificates, the trust stores, the `*_ssl_verify` switches, TLS upstreams
  and `ssl_verify_client` are now read statement by statement. A row keeps its physical line.
- **A placeholder's default is an overridable place (row 560).** `${SIGNING_ALG:ECDSA-P256}` was a
  finding and no place in `chosen_outside_files`. Spring's `${name:default}` (YAML, .properties,
  `@Value`), the shell's `${p:-w}`, `${p-w}`, `${p:=w}`, `${p=w}` and Compose's `${VAR:-d}`,
  `${VAR-d}` now carry `default`, `default_family` and `overridable: true`, as
  `os.environ.get(NAME, default)` does. `:?`, `?`, `:+`, `+` are no default.
- **gpg key generation (row 557).** `gpg --quick-gen-key ... rsa3072` gave nothing. The algo
  strings of `--quick-generate-key`, `--quick-gen-key` and `--quick-add-key`,
  `--default-new-key-algo`, and the `--generate-key --batch` parameter file (`Key-Type`,
  `Key-Length`, `Key-Curve`) are read, with size and curve. `default`, `future-default`, `-` and
  `pqc` name no family.
- **Android network security configuration (row 556).** An `.xml` whose root is
  `<network-security-config>` is read (any name). A `<pin-set>` is a protocols row
  (`basis: configured_pin`, `pins`, `pin_digest`, `pin_expiration`) that names no family, since a
  pin is a hash of a key that is not in the file. A `<certificates src>` is a `trust_stores` place.
  Every other `.xml` stays unclaimed.
- **ML-KEM with no classical half (row 555).** A pure ML-KEM group (MLKEM512/768/1024) in a TLS
  group setting, and Go's `crypto/mlkem` constructors and `tls.MLKEM1024`, mark the ML-KEM row
  `standalone_pqc: true` with `standalone_basis`. The finding and
  `summary.by_role.key_establishment` list the places, and so does the CBOM
  (`qrp:standalone_pqc`). Said of the line: a hybrid built by hand elsewhere is not read.
- **Where a Python module's cryptography is reached from (row 554).** An occurrence inside a
  module of the tree carries `reached_from`: up to ten places in other files read that import its
  top-level function or class and call it, or the import line where no call is seen. It also
  carries `reached_from_count`, and `reached`, which says the list is static and can be short, and
  that a place can be wrong: an import is matched by name, so `import jwt` meant for an installed
  module, beside a local `jwt.py`, links the local file.
  The CBOM carries it as `qrp:reached_from`. It stays outside closure and baseline identity.
- **A JOSE token with no verified signature (row 594).** These ways of accepting or making an
  Unsecured JWS (`alg: none`), or of reading a token without verifying it, are now a finding of
  the family `JWT-unverified`:
  - PyJWT and python-jose: `verify_signature: False`, `none` in `algorithms`;
  - jsonwebtoken: `none` in `algorithms`, `sign` with `algorithm: 'none'`, `decode`;
  - jose (panva): `UnsecuredJWT`, `decodeJwt`;
  - Nimbus: `Algorithm.NONE`, `PlainJWT`;
  - jjwt: `unsecured()`, `parseUnsecured*`, `Jwts.SIG.NONE`;
  - golang-jwt: `SigningMethodNone`, `UnsafeAllowNoneSignatureType`, `ParseUnverified`;
  - a JWT algorithm setting set to `none`.

  It is classified `deprecated_weak` with severity high, and is not quantum vulnerable: there is
  no signature to break. `none` counts only inside an algorithm setting or argument.

  Two gaps were found by a positive control on OWASP Juice Shop and are now closed:
  - jsonwebtoken and `jws` are read through whatever name the file binds them to: a default,
    namespace or named import, or a require, destructured or not. So are Python's and Go's import
    aliases. This covers `import { decode } from 'jsonwebtoken'`, `jws.decode`, and
    `jws.sign({ header: { alg: 'none' } })`.

  The rule for a decode that a verification follows in the same block (Juice Shop
  `routes/verify.ts:119`, verified six lines below): it is still a row, because the line does read
  the token unverified. The row now carries `verified_after` and says only that. It does not say
  the token is accepted unverified, and the finding's reason says so too. Where every
  `JWT-unverified` row of the tree carries `verified_after` (the owner's decision), the finding is
  `low` with `verified_after_only: true` and is not counted: `weak_count`, `highest_severity` and
  `total_findings` do not move for it, as for a family named only in identifiers. One row without
  `verified_after` keeps the finding high and counted. The CBOM component carries
  `qrp:verified_after_only`, and in SARIF a row with `verified_after` is a `note`, not a `warning`.

  `none` lists and `verify_signature` are read only in a file that imports a JOSE library.
  jose's `decodeJwt` and `UnsecuredJWT` are read only in a JS/TS file that imports `jose`, because
  auth0's java-jwt has its own `decodeJwt`. A decode at the top of a file, or in a block that closes
  on its own line, has no verification "after" it.

  Not covered: a library version that accepts `none` by itself, such as jsonwebtoken 0.4.0 or
  express-jwt 0.1.3. That is a dependency, not a line. Also not covered: the browser library
  jwt-decode.
- **Catalogue.** The one-line nginx spelling is added to tlsend/nginx. The three pure ML-KEM groups
  in tlsgroups/nginx now expect the mark. Five new catalogue files hold one part of an operation
  each: `keysize_gpg`, `external_placeholder`, `tlsend_android`, `pqc_standalone` and
  `sign_unverified`. Like `rng_source`, they are kept out of an ecosystem's closed/open status. The
  quotations were checked against saved copies of the pages (51 found, 0 missing, 2 without a page).
- **Not done.** Row 559 (the OIDC `issuer-uri`) is marked for decision and was left.

### GitHub Action and the README "Measured" section

No detection change: findings and their fingerprint do not move.

- **A GitHub Action** (`action.yml` at the root, composite). It installs uv, runs
  `uvx --from qrp-mcp==X.Y.Z qrp-mcp scan PATH --format sarif --out FILE --level LEVEL`, and gives
  the file as the output `sarif` for `github/codeql-action/upload-sarif` (example in the README).
  Inputs `path`, `output` and `level` only, because those are what `scan` has; there is no
  "fail on" input and the step exits 0 on findings. Inputs reach the command through `env`, not
  through `${{ }}` in the script. `tests/test_github_action.py` holds the command to the real CLI:
  each flag must be in `qrp-mcp scan --help`, the default level one of its choices, the same
  arguments must write SARIF 2.1.0, and the pin and the README's `uses:` must be this release
  (one more place to bump). Not claimed: it has not been run on GitHub yet. SARIF locations are
  relative to `path`, so a `path` other than `.` misplaces them in code scanning; the README
  says so.
- **README "Measured"** replaces "Coverage on three public repositories". It covers OWASP Juice Shop
  and DVWA (shallow clones, commits named) besides OpenSSH, certbot and Vault, with occurrences and
  how many were read by hand. Juice Shop and DVWA were read in full; for the other three, 30 each
  were taken by a fixed rule. What was read is stated plainly, false positives included. Measured
  first on 5316656: Juice Shop gave 393 rows, 317 of them ECDSA for the word `web3` or an ethers
  unit helper (240 at medium or high confidence). Measured again on the merged release (06ed7e3),
  after row 598: Juice Shop gives 53 rows, all read, none of the 317 among them, and 10 new rows
  (4 `JWT-unverified`, 6 EC/ECDSA) read one by one; Vault gives 3,811 (5 `web3` rows gone, the 30
  read still reported). Counts of lines read, not detection figures: no recall or precision.

## 0.53.0 (2026-11-24)

Detection changes: findings and their fingerprint move. Ten more (operation, ecosystem) pairs are
closed, two closed pairs now vary their free parts, and a file read in no ecosystem is said so.

- **What was wrong.** Almost every outside test after 0.50.0 found a scanner gap. Sorting those
  rows against the closure catalogue showed two kinds. Most were outside every closed pair: the
  space of pairs is large and 19 were closed. Two were inside closed pairs: ECVRF in Go (row 540)
  and an environment read in Python (row 546). There the catalogue held each spelling with one
  variable name, setting name or receiver, so a different name was never tested. Separately, a
  file read in no ecosystem (an ECH key in JSON, an HTTPS record in a zone file, from Dong's ECH
  bench) got no "here we may miss" at all, and any `.zone` file was counted as DNSSEC.
- **Variants.** A catalogue spelling may now carry `variants`: the same documented spelling with
  its free parts changed. Each variant is its own test. external/Py and vrf/Go were rewritten
  with them; before the fix 13 variants failed, after it none.
- **`ecosystems.not_attributed`.** Files read that no rule puts in an ecosystem are counted and
  listed with "here we may miss", and `where_to_look` gets one `files_not_attributed` row. It
  reaches the scan JSON, `scan_repo`, `scan --out` and the CBOM (`qrp:ecosystems:not_attributed:*`).
  A zone file is DNSSEC only when it holds a DNSSEC record (DNSKEY, RRSIG, DS, NSEC/NSEC3, CDS,
  CDNSKEY).
- **Ten pairs closed, chosen before the work** (ZATVARYANE.md, stage 4): keysize in Java, C and
  Python; apiname in Java and .NET; sign in .NET and CI; symhash in .NET; pqc in PKI; external in
  Go. All ten closed; none had to ship open. The catalogue now holds 29 pairs and 1,848 sourced
  spellings; the quotations of the spellings added for these ten were checked against saved
  copies of their pages. Under the strict
  rule two ecosystems are now `closed`: PKI and Go.
- **Also fixed:** row 548, hybrid KEM names from a Go registry string (`mlkem768-x25519`) now give
  both halves, and the CBOM shows the hybrid depending on each.
- **New output.** `kind: go_setting` places (crypto GODEBUG settings, `//go:debug`, `GOFIPS140`);
  `replaced_by` on a go.mod dependency; `go.work` is read; ci_pipeline types `notation_sign`,
  `minisign_sign`, `ssh_keygen_sign`, `sigstore_action`; signing steps `set_authenticodesignature`,
  `mage_sign`, `nuget_sign`, `sn_sign`, `strong_name_sign` with `strong_name_mode`; `.vbproj` read
  for signing steps.
- **How it is pinned.** Not every new case was a gap: many already passed on 0.52.2. Those that
  failed before the fixes pass here, and each fix was reverted alone and its cases turned red. Positive control on pinned public repositories
  (santuario, jjwt, wolfssl-examples, Mbed TLS, OpenSSL demos, hpqc, smallstep, paramiko, cosign,
  certbot, cfssl, nuclei, sigstore-python, Vault and others): every new or changed row was read
  against its source line. On the 185-repository corpus, as disagreement with a model and not
  as recall or precision: A' (the labeller names an algorithm, the scanner is silent) is unchanged
  in both splits; B' (the scanner reports, the labeller does not) rises by 2 ECDSA chunks in the
  training split and is unchanged in the held-out one. Each was read: a Java `Signature.getInstance`
  of a same-file constant `"SHA256WithECDSA"` (GrapheneOS Auditor) and .NET `VerifyData` on an
  `ECDsa` key (fido2-net-lib). Both are ECDSA; the name is outside the labelled chunk.
- **What is not claimed.** That a closed pair cannot miss: a spelling the cited documentation
  does not list is not tested. Not covered, by name: GOEXPERIMENT and build tags; composite
  ML-KEM (draft OIDs); a receiver typed two ways in one file; Kotlin `const val` sizes. certreq
  `.inf`, mage, nuget, `sn -R` and `CALG_*` pass their catalogue cases but fired in no control
  repository.

## 0.52.2 (2026-11-23)

Findability only. No detection, coverage or output change.

- **What was wrong.** Agents and directories that search for "find quantum-vulnerable
  cryptography" did not reach qrp-mcp: the server set no `instructions`, so a model had no
  sentence saying when to use its tools; the PyPI summary and the registry description did not
  contain the words people search with; the plugin's `homepage` pointed at the site root, a page
  about the Q-Day forecast, not the scanner. Found by blind probes of AI search on 19–20.11, in
  which an agent with no knowledge of the project searched 24 such queries.
- **The fix.** The server now sends `instructions` in its initialize result. The PyPI summary and
  `server.json` description now lead with "Find quantum-vulnerable cryptography (RSA, ECDSA, DH) in
  code" (100 characters, the registry schema's limit). Keywords `dora` and
  `cryptographic-inventory` were added. The plugin and marketplace `homepage` point to
  https://quantumreadiness.eu/qrp-mcp/.
- **How it is pinned.** `tests/test_server_instructions.py` runs a real initialize handshake and
  checks the instructions; it fails on 0.52.1.
- **What is not claimed.** That this makes any agent recommend the tool. Whether it does is
  measured by the next blind probe, not by this release.

## 0.52.1 (2026-11-21)

Security fix. A scanned repository could run its own code in the processes that read it.
Reported privately on 20.11 by the GitLab Threat Research Group against 0.52.0, reproduced
here before the fix.

- **What was wrong.** From 0.37.0, a tree of 200 files or more is read by a pool of processes.
  Where the pool starts them with `spawn` (macOS, Windows, and Linux whenever the process runs
  more than one thread, which the MCP server always does), each reader starts as `python -c ...`,
  and Python puts the working directory first on `sys.path`. When the server's working directory
  was the scanned repository, a committed `multiprocessing/__init__.py`, or any module of the
  same name as one the reader imports, was imported in its place and ran with the user's rights.
  `scan_repo` is marked read-only, so a host asked for no approval. The scan still returned its
  normal result.
- **The fix.** Readers are started with `PYTHONSAFEPATH=1`, so the working directory is not on
  their `sys.path` (Python 3.11 and later). Python 3.10 has no such switch: there, a tree that
  would need spawned readers is read in one pass. `fork` readers import nothing and are
  unchanged. The variable is set only while the pool starts and is put back afterwards.
- **How it is pinned.** `tests/test_pool_import_path.py` starts the server over stdio the way a
  host does, with a tree of 260 files and a planted `multiprocessing/` as its working directory,
  calls `scan_repo(path=".")`, and fails if the planted code ran. It also fails if no reader
  process started, so it cannot pass by the pool being skipped. It fails on 0.52.0 and passes on
  0.52.1.
- **What is not claimed.** Reproduced on Linux with Python 3.12; macOS and Windows were not
  tested here. The findings do not change: certbot (1,251 files) and OpenSSH (874) read by spawned
  readers give the same result as one pass. Running the server as `python -m qrp_mcp` from inside
  an untrusted tree still puts that tree on the server's own path; start it from its console
  script (`uvx qrp-mcp`, as the plugin does) or from a neutral directory.
- **Affected:** 0.37.0 to 0.52.0. A security policy is now in `SECURITY.md`.

## 0.52.0 (2026-11-19)

Random number generators, asked for on 19.11 ("give the random number generator more attention")
after a LinkedIn post asked who audits the randomness behind PQC keys. The reproduction
(`random.getrandbits` and `random.randint` beside an EC key, `math/rand` with a fixed seed beside
`ecdsa.GenerateKey`, `java.util.Random` and SHA1PRNG) gave 0 rows on 0.51.0.

- **A new operation, `rng_source` (rows 531, 539).** A new section, `randomness`, lists the
  generators the code calls, one row per API on a line, in one of three classes from their own
  documentation: `weak` (a non-cryptographic PRNG),
  `csprng` (a named cryptographic generator) and `check` (a call its documentation does not settle
  by itself, with `why`). It covers Python, Go, Java/Kotlin, JS/TS, C/C++, .NET and PHP: 48
  spellings in `data/operations/rng_source.toml`, each with its page, the words quoted from it and
  a closure test. The reproduction now gives 9 rows.
- **Places to check.** A `weak` or `check` row becomes a place in the same line, function or file as
  a public-key operation the scan reports, or when it is assigned to a name that says key, seed,
  nonce or iv. `link` is always `co-location`: the value is not followed, and a place is not a
  verdict. A `csprng` row is never a place. In the reproduction: `keys.py` lines 3 and 4 (seed,
  nonce) and `gen.go` line 3; `Gen.java` makes no key, so its Random stays a row.
- **FIPS 203/204.** Where an ML-KEM or ML-DSA call draws randomness and has a generator in the
  same function, the section quotes FIPS 203 §3.3 or FIPS 204 §3.6.1 with the page and the minimum
  strength per parameter set: ML-KEM key generation and encapsulation get FIPS 203, ML-DSA key
  generation the seed ξ (shall), ML-DSA signing the hedged `rnd` (should). The operation
  (`operations`) is read from the names called on the row's line or on the name it assigns; verify-
  and decapsulation-only code and tables that only name the algorithm get no entry (no statement
  where the operation is not read). One entry per function, family and parameter set. It says the
  requirement is named, not checked; the meaning travels into the CBOM
  (`qrp:randomness:pqc_requirements_meaning`). OpenSSH: 10 entries (17 before the review);
  smallstep's COSE mapping: none (3 before).
- **The pessimistic side, after the review of 19.11.** `check`, not `csprng`: `new
  SecureRandom(seed)` with the seed in a variable (`seed_supplied`); `getInstance("SHA1PRNG")`, with
  or without a provider, whether or not its file calls setSeed (`sha1prng_seed_not_ruled_out`, or
  `sha1prng_with_setseed`); a name outside the JDK's standard names (`not_a_standard_name`); C
  `getrandom(..., GRND_NONBLOCK)` (`may_return_before_the_pool_is_initialised`), which beside a key
  is now a place. `getrandom` without the flag stays `csprng`. Dense co-location is linear: the
  section takes 1.6 s on 40,000 lines of weak calls beside key rows in one function (155 s before).
- **What is not read** for randomness is listed (entropy at boot, VM and container entropy, an
  HSM's generator, a generator injected at run time, a seed from configuration, statistical
  quality), with the counts of calls seen and calls classified. `out_of_scope_by_design` now says
  where the generators are listed, and that `os.urandom(n)` and the like are read for one thing
  more, the size of a symmetric key an RSA key wraps (row 531 a, b).
- **Context, not findings.** The section is built after the fingerprint, outside `evidence`: the
  findings, their fingerprint, a baseline, `prove_closure`, a gate and the exit code are as before.
  `excerpt` is masked and trimmed like every row; every other field holds a value from a closed
  list.
- **CBOM**: `qrp:randomness:*` properties. A `drbg` component appears where the DRBG family is named
  on the line, and nowhere else (OpenSSL `EVP_RAND_fetch` with `CTR-DRBG`, `HASH-DRBG`, `HMAC-DRBG`). A weak
  generator is never a component.
- **Ecosystem status unchanged**: `rng_source` is in `operation_closure`, but it never counts toward
  an ecosystem's status or `where_to_look`. Almost every tree calls a generator, so counting it could only
  raise a status: in Vault, Go would have read `partially_closed` and fallen from rank 1 to 39 with
  `external` still open and untested.
- **Credited, not copied**: Bandit B311, gosec G404, FindSecBugs, CA5394, Semgrep, CodeQL's
  insecure-randomness queries and Sonar S2245 (its co-location idea is described, nothing is taken
  from it).
- **Not covered**: Rust, Ruby, Swift, methods on a generator variable, entropy estimation and
  statistical tests. Not changed: SHA1PRNG keeps its SHA-1 row in `evidence`.
- **The descriptions.** The PyPI summary, the registry description and the README's first line are
  "Offline post-quantum scanner for code: CycloneDX CBOM, RNG calls next to keys, what it did not read": it names the generator calls and the places to look, not an audit of the
  randomness. Keywords add rng, randomness and csprng.
- **Against us** (said, not left out):
  - A place is co-location, not data flow. The controls hold known false places: certbot's renewal
    jitter (`random.uniform`), Vault's jitter and sink, and a Firebase index in a name that says key.
  - Multi-line strings (a Python docstring, a JS template literal, a Go raw string) are not blanked
    across lines, so a line inside one can give a `weak` row and a place.
  - Some weak generators are neither rows nor counted in `calls_seen_not_classified`: C
    `lrand48`/`drand48`, PHP `uniqid`/`lcg_value`/`str_shuffle`, a .NET alias of `System.Random`
    (`using R = System.Random`), Java's static-import `random()`, `SplittableRandom`,
    `kotlin.random`, and a Go dot-import. The count of calls seen is not complete.
  - The PQC operation is read from names, a heuristic: a seeded call (`_seeded`, `_derand`) is read
    as the operation it names, so OpenSSH's composite ML-DSA-44/Ed25519 signing, which expands its
    key from the stored seed, also gets the seed ξ beside `rnd`.
  - `getRandomValues` is matched on any receiver, so a user-defined one reads `csprng`.

## 0.51.0 (2026-11-19)

Two roles the scan did not name, reported on LinkedIn on 19.11 and reproduced on 0.50.0 from PyPI,
one setup.py case from the fifth review of 0.50.0, and the descriptions.

- **A VRF is its own role, not a signature (row 535).** A Go file electing its leader with
  `vrf.Prove(seed, sk)` over an Ed25519 key and signing blocks with ML-DSA-65 gave rows only for the
  imports and types and summed up as `by_role.signature` = Ed25519 + ML-DSA, `hybrid_partial`; the
  VRF call had no row. Now ECVRF (RFC 9381) is a family of its own, classical and
  quantum-vulnerable, with its own part `summary.by_role.vrf` and `readiness_by_role.vrf`, present
  only where a VRF is found (a scan without one keeps its shape; `roles_differ` compares every part
  present). Read: Go's coname/vrf, go-ecvrf and keytransparency p256 -- the import, the package
  functions only in a file that imports them (`vrf` alone is also virtual routing and forwarding),
  and the methods (`Prove`, `Verify`, `Evaluate`, `ProofToHash`) only on a variable the file declares
  as that library's key, so `cert.Verify(...)`, `policy.Evaluate(...)` and `ed25519.Verify(...)` are
  not the VRF's -- RFC 9381's four suite names, and the Rust `vrf` crate as its README shows it. No
  replacement is named for it: a signature scheme does not replace a VRF. CBOM primitive `other`.
  Not changed: an Ed25519 key beside a VRF call (`ed25519.PrivateKey` handed to `vrf.Prove`) stays
  under `signature` -- the scan does not follow a key into a call, and a key that also signs through
  a method (`sk.Sign(...)`, no Ed25519 call row) cannot be told apart, so the reproduction reads
  signature = Ed25519 + ML-DSA, `hybrid_partial`, beside vrf = ECVRF, `classical_only`: it errs
  toward counting the key, not toward `pqc_ready`. Not covered: C (the libsodium VRF fork), other
  VRF libraries.
- **An RFC 3161 time-stamp request is a place (row 536).** `rfc3161ng.RemoteTimestamper(...)` and
  `openssl ts -query` gave no row and no place. Now a request is a place in `chosen_outside_files`,
  `kind: remote_timestamp`, `key_location: tsa`, as a KMS signature is: the authority signs the
  token with its own key and algorithm, outside the files, and no family is claimed. The place says
  the messageImprint hash the requester chose as `hash_choice` (`-sha256`, `hashname=`, Bouncy
  Castle's `generate(TSPAlgorithms.X, ...)`, .NET `HashAlgorithmName.X`) -- only a digest name from a
  fixed list (MD2/4/5, SHA-1, SHA-2, SHA-3, SHAKE, SM3, RIPEMD, GOST R 34.11, BLAKE2, Whirlpool,
  MDC-2) -- or `default of the OpenSSL
  in use` / `default of the rfc3161ng in use` only where the whole request was read and none is
  written -- openssl-ts(1) gives SHA-256 in 3.0 and SHA-1 in 1.1.1, so no default is assumed. A hash
  written as a variable or as any other name (`-$DIGEST`, `hashname=HASH`, `generate(hashAlg, ...)`)
  is `set in the request, not read as a value`, and a call that goes on past the lines read says so;
  `hash_choice` never carries source text, so the masked levels show nothing of it. A command
  continued with `\` is read on; the .NET hash is read inside the call's own arguments; a generator
  assigned without its type (`var g = new ...`, Kotlin `val g = ...()`) counts; a `)` inside
  a string does not end them. Only the request: `-reply` and Bouncy Castle's TimeStampTokenGenerator
  sign with a local key, `-verify` chooses nothing, and `-query -in req.tsq` prints a request made
  before; Bouncy Castle's `generate(...)` counts on a variable declared as a
  TimeStampRequestGenerator. A weak request hash is said as written, not made a finding.
- **The catalogue** holds 12 (operation, ecosystem) pairs and 1,273 sourced spellings (+ `vrf` for
  Go and Rust, 10; + 2 rfc3161ng spellings in `external`/Py); every quotation found in a saved copy
  of its page. `vrf` is a recorded gap of Go and Rust, and it counts toward their status in
  `ecosystems` -- known, closed or open -- only where the scan found a VRF there, outside test code:
  a Go tree without one still reads `not_closed`.
- **setup.py: a subscript on the next line inside brackets** (row 533, N7). `["requests",
  "paramiko"]` with `[:1]` on the line below, inside `setup(...)`, gave a paramiko row; Python joins
  lines inside brackets, and the lexer now does too. N8 (a subscript past 200 nested brackets) is
  left as it was.
- **The descriptions.** The PyPI summary and the registry description are one plain sentence; the
  README opens with it and a trimmed excerpt of a real scan, and says in one line that the scanner
  has no DORA profile and where the DORA report is. Keywords add cbom, cyclonedx, quantum-safe and
  scanner and drop three web3 words; a "Free DORA report" project link; Homepage and the registry's
  `websiteUrl` point to https://quantumreadiness.eu/qrp-mcp/; the plugin's display name
  is "qrp-mcp post-quantum readiness scanner". The README video is the one re-rendered after 0.50.0.
- `findings_fingerprint` changes only where a VRF is found. The `meaning` of
  `chosen_outside_files` is longer by one sentence on every scan; `operation_closure` lists two more
  pairs; `ecosystems` moves only for a tree with a VRF.

Not claimed: that every VRF or time-stamp client is read -- the libraries above, as their pages
show them; any recall or precision figure.

## 0.50.0 (2026-11-18)

**An adaptive post-quantum readiness scanner.** It closes operations against a catalogue of their
documented spellings, each with a test, says in its output which (operation, ecosystem) pairs are
closed, and carries its coverage and limits inside the CBOM. A maintainer tool in the repository
re-reads the documentation and proposes new spellings, which enter only with a source and a test.
This release changes how gaps are closed: by the operation and its documented spellings, not by the
line a report named. The reasoning is in Tenev (2026), doi:10.5281/zenodo.24336932, now in
`CITATION.cff`. The scan stays deterministic and offline.

- **A catalogue of operations, kept as tests.** `src/qrp_mcp/data/operations/*.toml` holds, for
  10 (operation, ecosystem) pairs, 1,261 documented spellings, each with its source page and the
  words quoted from it (every quotation checked against a saved copy of its page: 1,261 found, 0
  not found): IKE/IPsec; the public-key names of
  OpenSSL, wolfCrypt, libsodium, Mbed TLS/PSA, PKCS#11, GnuTLS and Libgcrypt; key files and key
  sizes in PKI; key sizes in .NET; TLS endpoints and TLS groups in nginx, HAProxy and Caddy; SSH
  algorithms; liboqs, wolfSSL LMS/XMSS and hash-sigs; Python dependencies and environment reads.
  Every spelling is written to a file,
  scanned and expected on its line (`tests/test_operation_closure.py`). What each catalogue leaves
  out is written in its `scope`.
- **Gaps found before anyone reported them.** Run before the fixes, the closure tests failed on 48
  spellings in the five pairs of the first stage and on 64 in the five of the second (47 -> 48 and 65 -> 64 after
  expectations were corrected, each in its own commit). Each fix was then reverted on its own (by
  hand where a later commit touches the same lines) and its cases went red again: the reds add up
  to 48 and to 64. A further 12 came from the first judged round of
  self-tuning (below). Among them: strongSwan and Libreswan group keywords with their IANA sizes and
  curves (brainpool `ecpNNNbp` was reported as P-256/P-384), peer authentication in Libreswan and
  strongSwan, WireGuard peer lists, Libgcrypt S-expressions, libsodium `crypto_sign*`, `.crl`
  files, RFC 4716 SSH2 public keys, private keys in DER, nginx's upstream trust stores and
  verification (`proxy_/grpc_/uwsgi_ssl_*`, the default `off`), HAProxy `ca-file`, Caddy
  `tls_insecure_skip_verify`, setup.cfg/setup.py and hashed requirements, `os.environb`, .NET
  sizes in the constructors, `KeySize` on a later line, CNG and CryptoAPI sizes, Brainpool curves,
  Schannel `ClientMinKeyBitLength`, the size of an `ssh-rsa` line, the P-256 half of
  `mlkem768nistp256-sha256`, liboqs's UOV strings and every hash-sigs entry point.
- **`operation_closure`** in the result: the pairs this version tests, with `spellings_count` and
  `catalogue_version`. A statement about this version's tests, not about the scanned code; not in
  the findings, their fingerprint, a gate or the exit code (pinned by a test that scans one tree
  with the catalogue and with an empty one).
- **Adaptive sections** (`src/qrp_mcp/adaptive.py`), read from the finished result, changing no row
  of it: `ecosystems` (each ecosystem of the files read, by named rules, `closed` /
  `partially_closed` / `not_closed` against the catalogue, with "here we may miss"), `angles`
  ("declared, not seen", "seen, not declared", `not_compared` for Go, Rust, Java, .NET, Ruby, PHP),
  `chosen_outside_files.leads` (include, key file path, key path from the environment, each
  followed to the files read or said to end outside the tree, not found, templated or read at run
  time) and `where_to_look` (the three in one list, production code first). `places` and `count`
  of `chosen_outside_files` are byte for byte what they were. In the scan JSON, `scan_repo` and
  `scan --out`; the CBOM and SARIF do not carry `operation_closure` or these sections.
  **Under the strict rule no ecosystem is `closed` today**: an ecosystem is closed when the
  catalogue holds every operation in which a gap has been recorded for it (the fix list labelled on
  18.11), and PKI, the nearest, lacks `pqc`.
- **Self-tuning, the maintainer's self-audit tool.** `tools/catalogue_refresh.py`, in the repository
  and not in the installed package, run by hand: it fetches each page the catalogue cites (or
  reads saved copies, `--pages`), applies that page's own pattern, and writes the names the
  catalogue lacks to `tests/fixtures/operation_candidates.json`; each is an expected-failure test.
  Each of the 52 source entries carries a positive and a negative control; an entry whose negative
  control is read says `discriminates = false` and its candidates are skipped. A test pins the
  candidates file to the one the catalogue gives. It proposes; a person or an agent confirms with
  a source and a quotation. In the first judged round, of the 119 candidates the scanner was silent
  on, 21 were real spellings and 12 were gaps the scanner missed; the rest were noise (89) or
  unclear (9). That figure is for those 119, not for the other candidates.
- **The 12 gaps of that round, closed.** GnuTLS `GNUTLS_PK_GOST_01/12_256/12_512` and
  `GNUTLS_SIGN_GOST_94/256/512` are GOST R 34.10; `CryptGenKey` with `CALG_DH_EPHEM`/`CALG_DH_SF`
  is DH with its size; nginx `ssl_verify_client` is a `configured_verification` row with its value
  (`on`, `optional`; `optional_no_ca` and `off` read as `off`); PKCS#11 `CKM_XEDDSA`,
  `CKM_X3DH_INITIALIZE`, `CKM_X3DH_RESPOND`.
- **New families XEdDSA and X3DH.** XEdDSA is a signature, X3DH a key agreement; both are
  classical and quantum-vulnerable (Montgomery-curve keys, PKCS#11 3.1 §6.3.15 and §6.5.2; Signal's
  XEdDSA and X3DH specifications). Replacements ML-DSA/SLH-DSA and ML-KEM; CBOM `signature` and
  `key-agree`, nistQuantumSecurityLevel 0. No classical security level is given: the mechanism does
  not say which of the two curves it is.

What changes for an existing user:

- **A stage-3 section cannot fail a scan.** Found by the independent review before the tag: a
  lead whose target had `**` inside a path component (`exclude: "**.pem"` in a YAML file,
  `Include a/**b/c`, `include sites/**.conf;` with nothing under `sites/`) made pathlib raise on
  Python 3.10-3.12, and the whole scan ended with exit 2 (`scan_repo` raised) where 0.49.0 exited
  0. Such a lead now says `pattern_not_followed`, and no pattern from the scanned text reaches a
  glob that can raise. If building `ecosystems`, `angles`, `leads` or `where_to_look` fails for
  any other reason, none of the four is set and `adaptive_not_built` names the exception class;
  the findings and the exit code are what they would be without them
  (`tests/test_stage3_never_fails_a_scan.py`, also run on Python 3.10).
- **The new sections quote at the level the rest of the result does.** Found before the tag:
  at `masked` (the default) and `trimmed`, `where_to_look` wrote out a trust-store path that
  `trust_stores` masks, and `chosen_outside_files.leads` the target of an include, a key file
  named by path and the name of an environment variable. Below `full` such a target, a path
  in `angles` and the certificate path of `tls_termination.authentication_not_read` (in the
  clear since 0.41.0) are masked as a line is; a lead followed to the files read keeps its
  target, and `where_to_look` is built again from the masked sections. The independent review
  then found one more: the key a key file is named under in YAML, INI or HCL
  (`zzhost.corp.example: certs/c.pem`) was in the clear in `leads.items[].setting` and in
  `where_to_look`, for followed leads too. Below `full` such a key is masked, whatever the
  lead's status; the module's own words (`include`, `HostKey`, `cert`, `ssl_dhparam`, a call's
  name, `environment variable`) stay, and of the `load_pem_` calls only cryptography's own names
  (a key such as `load_pem_zzcodehost:` is masked, found by the second review). `full` is unchanged
  (`tests/test_masking_stage3_sections.py`). Not changed, and older than 0.50.0:
  `chosen_outside_files.places` keeps the name of a setting read from the environment at
  every level.
- **A credential in a dependency URL is masked below `full`.** Found by the independent
  review: `evidence.dependencies[].requested` keeps a PEP 508 request as written, and its URL's
  userinfo (`paramiko @ git+https://tok:secret@host/p.git`) was in the clear at `masked` and
  `trimmed`. From `pyproject.toml` (and Pipfile) this is older than 0.50.0; 0.50.0 added
  `setup.py` and `setup.cfg` as sources and with them two more ways in. The second review found
  more of the URL in the clear: a query token, the host, a home directory in a `file:` URL, and
  `user:p@ss@host` past its first `@`. Below `full` everything after a URL's scheme -- userinfo,
  host, path, query, fragment -- is now masked as a line is, at `masked` and `trimmed` alike (as a
  listener's server names are), on every dependency row; the scheme stays (`git+https://`,
  `file:`). `full` is unchanged, and the fingerprint does not read `requested`
  (`tests/test_masking_dependency_url.py`).
- **"proxy_ssl_verify not set" is not claimed across an include.** Found by the independent
  review: with `http { proxy_ssl_verify on; include sites/*.conf; }` in `nginx.conf`, the
  `proxy_pass https://` of `sites/a.conf` was reported as verification `off`, "not set", while
  `leads` showed the include followed. nginx inherits the directive from around the include. A
  "not set" row is now dropped when a file read that includes its file (directly or through
  another include, resolved as `leads` resolves them, every file a glob matches, not only the 20
  a lead lists) sets that module's `*_ssl_verify`; `off` there is its own row on its own line.
  Not resolved: whether the directive and the include are in the same block (any setting above
  suppresses the claim, so this errs toward silence, never toward "off"); a file included from
  outside the tree, which keeps the single-file rule; a directive set in a file the claim's own
  file includes below it (`include snippets/proxy.conf;` holding `proxy_ssl_verify on`), which
  still gives "not set"; and a relative include resolved from the root of the tree when the
  including file's own directory does not have it, as `leads` resolves it: `a/nginx.conf`
  with `include sites/*.conf;` is linked to a root-level `sites/x.conf`, which nginx run from
  `a/` would not read, and the claim there is dropped -- toward silence again
  (`tests/test_upstream_verify_across_include.py`). The third review found the walk quadratic:
  3000 files that each `include *.conf;` did not finish in 600 s. Each (target, directory) is
  now resolved once and the files below a setting file are found by one walk, linear in the
  include links (`tests/test_include_walk_linear.py`).
- **setup.py is read token by token.** Found by the independent review:
  `setup(install_requires=["requests"], description="cryptography")` gave a dependency row
  `cryptography`, because every string after `install_requires=[` on that line was read. The
  first fix ended the list at its bracket, and the second review found what that broke:
  `["paramiko"] + ["ecdsa"]` gave paramiko alone, and a `#` inside a string
  (`"foo @ git+https://h/x.git#egg=foo"`) was taken for a comment, so `description="paramiko"`
  on the next line became a row. The second fix parsed setup.py with Python's `ast`, and the
  third review found that `ast.parse` segfaults CPython 3.10 on a deeply nested expression
  (`x = a+a+...`, 150 000 terms: exit 139, the whole scan gone) and that a file Python cannot
  parse (Python 2) silently gave no row. setup.py is now read by one pass of a lexer with an
  explicit, bounded stack: nothing recurses, each character is matched once, and a Python 2 or
  broken file is read like any other. What is read: the value of `install_requires` or
  `extras_require` (a keyword or an assignment) -- literal lists, `+` of them, parentheses
  around them, both branches of `A if C else B` (not the condition), the values of a dict,
  adjacent strings joined, a string read a line at a time as setuptools reads it (blank and `#`
  lines dropped, a ` #` comment cut), an f-string with no placeholder, the leading literal name
  of one with (`f"acme>={version}"`). A variable, a call, a subscript (also of a literal:
  `["requests", "paramiko"][:1]`), a parenthesised tuple, a set, a lambda, and an element with
  any other operator or keyword (`%`, `.format`, `and`, a comprehension) is
  skipped, not guessed; so is an annotated or augmented assignment (`install_requires +=`).
  All 33 setup.py in the corpus and the control give the rows they gave before, on 3.10 and
  3.12. `setup_requires` and `tests_require` are not read (`tests/test_setup_py_arguments_only.py`,
  `tests/test_setup_py_never_crashes.py`, `tests/test_setup_py_subscript_lambda.py`). A bare
  tuple (`install_requires = "a", "b"`) gives its first element only. With
  every row of such a file now read, a setup.py with 200 000 requirements on one line made
  `qrp-mcp cbom` run past 15 minutes: the CBOM's confidence properties were quadratic in the
  rows that share a line (older code, reached now). Each file:line is graded once
  (`tests/test_cbom_many_rows_one_line.py`).
- **Two pinned expectations changed.** PKCS#11 `CKK_EC_EDWARDS` and
  `CKM_EC_EDWARDS_KEY_PAIR_GEN` are EdDSA, not EC (PKCS#11 3.1 §6.3; `tests/test_pkcs11_names.py`).
  A file whose `ssl_ecdh_curve` lists no group but X25519, X448 or curveSM2 no longer gives ECDH from the
  directive's name alone (`tests/test_row_491_algorithm_named_in_a_path.py`; what row 491 pins,
  ML-DSA-65 and ECDSA-P-256 from the path, is unchanged).
- **`findings_fingerprint` moves** where the new and changed rows appear. On the positive control
  (OpenSSH 7fe3b24, certbot 56ee049, Vault 41e571b, 0.49.0 against this release): OpenSSH 71 -> 72
  findings (+1 XEdDSA, `pkcs11.h:817`), four `CKK/CKM_EC_EDWARDS` rows EC -> EdDSA, sizes on 13
  `.pub` files (10 x RSA-1024, 2 x 2048, 1 x 3072) and P-256 on three EC/ECDH rows of
  `mlkem768nistp256-sha256` (`kex-names.c:70`, `kex.h:61`); certbot 41 -> 41 findings, two dependency
  rows from `setup.py` and `requested` (the pinned version) on four `tools/requirements.txt` rows;
  Vault 74 -> 74 findings, 5,435 -> 5,437 files read (two `.crl`). Every
  change is traced to its fix in the stage logs.
- The `tls_groups` rows of `proxy_/grpc_/uwsgi_ssl_conf_command Groups` carry a different
  `setting`: in a baseline they close and reopen. The CBOM label of a TLS verification row names
  its value (`ssl_verify_client on`); rows from before are all `off`, and their label is the same.
- Corpus regression against 0.49.0 (185 repositories, labels by an independent model): A' and B'
  unchanged in both splits. This is disagreement with a model, not recall or precision; it says
  nothing got worse, not that anything was gained.

Not claimed: that a closed pair catches every spelling (the catalogue is what the cited pages
document); that a catalogue of 10 pairs closes an ecosystem; any recall or precision figure. Left
out on purpose, and written in the catalogues' `scope`: the rest of the C APIs, Envoy and Traefik,
legacy `ipsec.conf`, JKS, Pipfile and Poetry, the `bign-*` groups, the parameter sets of HQC, BIKE,
FrodoKEM, Classic McEliece, Falcon, MAYO and the other schemes the scanner has no field for.

## 0.49.0 (2026-11-17)

Eight rows of the fix list, from five probes of LinkedIn rooms and one thread (17.11). Each was
reproduced on 0.48.0 (dab656c) with its probe before the fix, pinned by a test that fails on
0.48.0, and each fix was reverted once to see its tests fail.

- **A chain's root read as its leaf** (row 517, Georgi Ivanov). In a PEM bundle every
  certificate was `index: 1` (counted inside its block, which holds one), and `tls_listeners`
  takes index 1 as the leaf: in a `fullchain.pem` the root's RSA-2048 entered the listener's
  certificate as a second "signature on the certificate". The index is now the certificate's
  place in the file. Not in `findings_fingerprint`, which does not hold the index.
- **Who trusts the roots was not said** (row 517). The roots were read and `self_signed`, and
  `load_verify_locations(cafile=...)`, Go's `AppendCertsFromPEM` of a file read from /etc and
  nginx's `ssl_client_certificate` gave no output. `trust_stores` lists each such place: the
  path it names, the files read that it is, their anchors with families, whether the path is
  outside the tree, and `in_test_code`; scan JSON, MCP tools and CBOM (`qrp:trust_stores`). A
  path that is not a file read is source text and is masked below `--level full`.
  Bounded to those three forms (and `ssl_trusted_certificate`, `create_default_context(cafile=)`,
  `capath`); not Java trust managers or a system store used by default. On Vault 41e571b: 31
  places, all Go `AppendCertsFromPEM`, most of a PEM held in memory (`file: null`).
- **An algorithm chosen in the environment through a JCA factory was invisible** (row 518).
  `Signature.getInstance(System.getenv("SIG_ALG"))` beside a PKCS#11 KeyStore gave no row and
  `chosen_outside_files` 0. A `getInstance` of Signature, KeyPairGenerator, KeyAgreement or
  KeyGenerator whose argument is read from the environment is now a place there, with no family
  claimed (`Cipher.getInstance(...)` already was). python-pkcs11's
  `generate_keypair(KeyType.RSA, 3072)` now gives `key_size: 3072`. Left as they are: the
  identifier rows for function names such as `new_rsa_key`, which are notes by design.
- **Azure Key Vault's algorithm names, and where a KMS key lives** (row 519, Iakovos Ellinas).
  `client.sign(SignatureAlgorithm.rs256, digest)` gave no row: the Python SDK's members are
  lower-case (`rs256`, `ps256`, `es256`, `es256_k`), and are now read by the enum's name, never as
  a bare word. A row on a boto3 KMS call (`SigningAlgorithm=`, `EncryptionAlgorithm=`,
  `KeyAgreementAlgorithm=`, `KeySpec=` in a file with a boto3 `kms` client) or on an Azure Key
  Vault algorithm enum (in a file importing its cryptography client) carries `key_location:
  "kms"`, as a signing step has since 0.47.0; the CBOM tags the occurrence `[key: kms]`. It is not
  identity for baselines or `closure`. Not read for this: Google Cloud KMS, HashiCorp Vault.
- **ssh.com's SSH2 private key was not opened** (row 520, Bryant Nielson). OpenSSH's
  `regress/rsa_ssh2.prv` (`---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`, four dashes) was
  `type_not_claimed`; the peek for key material knew the five-dash PEM header only. It is read:
  the family from the key type (`if-modn` RSA, `dl-modp` DSA), and an unencrypted RSA key's size.
  On OpenSSH 7fe3b24: 741 -> 742 of 873 files read (84.88% -> 84.99%), the key RSA-1024, and one
  more `private_key` finding; nothing else moved.
- **Certificate, configuration and key rows did not say they were test code** (row 521, Abid
  Hussain Mohammed). `in_test_code` was set on rows found in source text only, and
  `test_code.findings_in_other_code` counted a missing flag as other code. Every evidence row with
  a path now carries it, by the same rule. On certbot 56ee049: 252 in test code / 365 other ->
  340 / 277 (the 88 rows under tests/testdata the row named); the CBOM marks 29 more components
  `scope: excluded`. Findings and `findings_fingerprint` are unchanged. Whether a family is
  test-only is now decided over all its names: with the flag on fixture files, OpenSSH's
  composite ML-DSA-44-Ed25519 test keys would otherwise have marked the whole ML-DSA family
  test-only and set aside the ML-DSA outside tests (caught on the positive control before
  release).
- **The classical fallback in an IKE proposal was invisible** (row 522, Gowthami Pagilla).
  strongSwan `proposals = ...-ecp256-ke1_mlkem768, ...-ecp256` and the hybrid proposal alone
  gave the same `findings_fingerprint` and `key_establishment: pqc_ready`. A proposal that can be
  negotiated with a classical key exchange alone (no `keN_`, or every `keN_` with `none` or a
  classical alternative) is a row in `evidence.ike_proposals` (`offered: alone`), as `tls_groups`
  (0.28.0) and `ssh_kex` are: the fingerprint moves, `closure` closes `ecp256 offered alone`, the
  summary lists it in `fallback_beside_hybrid` and its key-establishment part reads
  `hybrid_partial` instead of `pqc_ready` (with `because`), `--mandate` dates it as key
  establishment, and the CBOM has a component. Without the fallback the part is `pqc_ready`, as
  before. Not read for this: Libreswan's `ike=` syntax, FortiOS, Cisco, Junos.
- **A sector's duty with no date for code** (row 523, Meir Goldman). `--mandate il-boi |
  ch-finma | hk-hkma | sg-mas`: Bank of Israel letter 202501, FINMA Guidance 05/2026, HKMA circular
  B1/15C, MAS consultation paper P019-2026, each quoted as the register of 17.11 quotes it, with
  `read_on`. A new kind, `sector_duty`: the sector and the duty, `in_scope: 0`, `gate:
  "not_applicable"`; no occurrence gets a clause and the exit code never moves. MAS is
  `in_force: false` (a consultation). A span ("within a year", "mid-2027") is said as written;
  no day is inferred. HKMA's `url` is null: the circular's address was not recorded.
- **`stale` measured our reading, not the document** (row 524). A mandate now keeps the sha256 of
  each document as downloaded when read (`documents`), where the address and the hash were both
  recorded: nine of the sixteen. A scan says `document_changed: "not_fetched"`. `qrp-mcp
  mandate-check NAME --document FILE ...` compares copies you downloaded, matched by hash in any
  order (without `--document`, a `curl` for each): `document_changed` true, false or not_fetched,
  exit 1 when one changed.
  **Limit:** qrp-mcp still makes no network call, so the fetch is yours; a changed hash says the
  bytes changed, not that a deadline moved; only PDFs are recorded, since an HTML page changes its
  bytes with no change to its text; uk-ncsc, au-ism, sg-csa-cii, cnsa-2.0, nist-ir-8547, ch-finma
  and hk-hkma have no recorded hash and stay not_fetched.

Second batch, the same day, before release: rows 516 and 525–528. Each was reproduced on the
first batch's tree (e897092) and pinned by a test that fails there; each fix was reverted once to
see its tests fail.

- **`--as-of` stopped the scan on certbot** (row 516). certbot's acme tests hold the ARI draft's
  example certificate, valid from and to the year 1 (GeneralizedTime `00010101000000Z`). The
  certificate rows wrote the year as `%Y` does on glibc, unpadded (`1-01-01T00:00:00Z`), and
  `--as-of` could not parse it back: a ValueError, with no output. Dates are now written with a
  four-digit year (`0001-01-01T00:00:00Z`), which `--as-of` and the CBOM's `notValidAfter` read;
  `expired` is true, as it was without `--as-of`. The date is the certificate's own, so it is kept,
  not set aside as unread. `findings_fingerprint` does not hold dates and is unchanged.
- **`--mandate cnsa-2.0` passed AES-128 and SHA-256 code in silence** (row 527). CNSA 2.0 requires
  AES-256 and SHA-384/512 (already under CNSA 1.0), and the gate counted only the public-key
  occurrences: `in_scope: 0`, `pass`. The scan does not read symmetric ciphers or hashes, so it
  cannot count their sizes; four documents date them, and their blocks now carry `symmetric`
  (`status: not_established`, what the document dates, its words with the section): `cnsa-2.0`,
  `au-ism` (AES-128/192, SHA-224/256 and HMAC-SHA256 not approved beyond 2030 -- "for
  interoperability and maintainability reasons", not quantum), `ca-cccs` (SHA-224, SHA3-224, HMAC
  keys under 128 bits by the end of 2030) and `nist-ir-8547` (the 112-bit standards in 2030). A
  gate that would pass reads `not_established` with the reason, as for unread files (row 204); a
  fail stays a fail; the exit code does not change. The ten other documents date public-key
  cryptography only and still pass. Not done: reading AES key sizes or hash output sizes.
- **Randomness and key derivation were out of scope only in docs/measurement.md** (row 525, Tooba
  Qasim). SecureRandom, DRBG, `os.urandom`, `secrets`, `random` for a token and a remote entropy
  service gave no output, and README's "What it is not" did not say why. Decided: they stay out of
  scope. README now says so, with symmetric ciphers, hashes, MACs and KDFs, and the output carries
  it in `coverage.claims.out_of_scope_by_design` -- scan JSON, the MCP tools and the CBOM's coverage
  properties. Nothing is detected that was not before.
- **A PPK written in swanctl.conf was not committed key material** (row 526, Daniel Grazioli).
  `secrets { ppk-qkd { secret = 0x...(256 bits) } }` gave `embedded_keys: []`, and the PPK finding
  did not say where its secret came from. The secret is now a row in `evidence.embedded_keys`
  (`strongSwan PPK secret`, `key_material: shared secret`, `key_size`), a `private_key` finding
  with its own reason (rotate it), and a CycloneDX `secret-key`; its value is never quoted. A
  classical IKE PSK (`ike<suffix>`) is not read for this. The PPK finding gains `ppk_source`: the
  place, or "not in the files read". Out of scope, and said in README: a client of a QKD key
  management entity, and where a PPK comes from beyond the files read.
- **The defects of the blind-spot audit of 0.48.0** (row 528; 50 probes, read-only, 17.11). Each
  is the audit's probe line, now a test:
  - `gpg --batch --detach-sign`, `gpg -b`, `gpg --clearsign` gave no signing step, while README
    names `gpg --sign` (#18). The gpg rule now reads `-s`/`--sign`, `-b`/`--detach-sign`,
    `--clearsign` after other options and in a short-option cluster; not `--verify` or `-c`.
  - Signing through a KMS, Vault or an agent left the file "read" with nothing said (#17). Decided:
    such a call is a place in `chosen_outside_files`, `kind: remote_signing`, with `key_location`
    (`kms`, `vault`, `ssh_agent`): boto3 KMS `sign(KeyId=...)` with no algorithm on the line,
    Google Cloud KMS `asymmetric_sign`, Vault `transit/sign/` by an HTTP or client write and hvac
    `transit.sign_data`, paramiko ssh-agent `sign_ssh_data`. No family is claimed. A boto3 call wrapped
    over lines is read with the four lines after it, so an algorithm written there is a row.
  - AWS KMS `RSASSA_PSS_SHA_*` and `RSASSA_PKCS1_V1_5_SHA_*` gave no row (#9): RSA now, with
    `key_location: kms` in a boto3 KMS file.
  - `ECC_SECG_P256K1` was reported as P-256 (#10): it is secp256k1.
  - Google Cloud KMS's `CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256` (#11) and Swift's
    `kSecAttrKeyTypeRSA` (#39) read as "named but not used": now uses; the Swift line's
    `kSecAttrKeySizeInBits: 1024` is the size.
  - An environment read was a place only by the variable on the left, and Go's `os.Getenv` never
    (#6): the environment variable's own name now decides too (`ALG2 = os.environ["JWT_ALG"]`,
    `curve := os.Getenv("TLS_CURVES")`); a secret or a location (`*_KEY`, `*_FILE`, `*_URL`), a
    debugging switch, or a value written into the environment (`process.env.X = '...'`, found on
    the corpus) is not a place.
  - A JOSE default beside an environment read (`os.environ.get('JWT_ALG', 'ES256')`,
    `process.env.JWT_ALG || 'RS256'`) was not a place (#7, row 511): it is, with `default` and
    `overridable: true`, as docs/what-it-reads.md already promised.
  - RSA-1024 made on one line by `RSA_generate_key(1024, ...)`, paramiko `RSAKey.generate(1024)` or
    cfssl's one-line `{"algo": "rsa", "size": 1024}` had `key_size: undetermined`, so it never
    reached `weak_count` or `algorithm_key_sizes` (#38). The size is read.
  - A private key written as a C byte array in a `.h` gave nothing, not even
    `claimed_but_not_decoded` (#31, row 459): one whose DER parses is in `embedded_keys`, its bytes
    not quoted.
  - The one new file type (decided): `.env`, `.env.production` and the like, read as
    configuration for the private key they can hold.
  - The OpenSSL a base image carries (`FROM alpine:3.12`) is not read, and README now says so in
    "What it is not" (decided: a limit, no code).
  Not done from the audit, and not in this row: HD wallets (BIP32/BIP39), Azure `RSA-HSM`,
  minisign/signify/`ssh-keygen -Y sign`/`git tag -s`, libsodium `crypto_sign_keypair` alone,
  smallstep, a key as a hex string, `SHA1PRNG`, and the other file types it listed.

**What changes for an existing user.** A strongSwan configuration with a proposal that can be
negotiated classical now has `ike_proposals` rows -- beside a hybrid or not -- so its
`findings_fingerprint` moves; a baseline written by 0.48.0 does not hold them (they read as new),
and under `--mandate` they are dated key-establishment rows that can fail a gate that passed on
0.48.0. An IKE hybrid with such a fallback reads `hybrid_partial` in its key-establishment part.
Rows on boto3 KMS and Azure Key Vault calls gain `key_location`, which is not identity, and the
CBOM's `additionalContext` of their occurrences gains `[key: kms]`; certificate, key and
configuration rows gain `in_test_code`, and the CBOM marks the test-only ones `scope: excluded`.
`trust_stores` and the sector duties never move a gate. Under `--mandate cnsa-2.0`, `au-ism`,
`ca-cccs` or `nist-ir-8547` a gate that passed on 0.48.0 now reads `not_established` (row 527),
with the same exit code 0; a check on the word `pass` needs to read `not_established` too.
From the second batch (row 528) a tree with `gpg --detach-sign`/`-b`/`--clearsign`, AWS KMS
`RSASSA_*` names, a C-array private key, a `.env` file or an RSA size now read on one line gets
rows it did not have, so its `findings_fingerprint` moves and a 0.48.0 baseline reads them as new;
`chosen_outside_files` gains places (environment reads by the variable's name, Go `os.Getenv`,
JOSE defaults, `remote_signing`), which are not identity; a `.env` file counts as read, not as
`type_not_claimed`.

Positive controls against 0.48.0 (OpenSSH 7fe3b24, certbot 56ee049, Vault 41e571b): files read
742 (+1), 850, 5,434; findings 71 (+1, the SSH2 key), 40, 74; the same detected families and
`chosen_outside_files` counts. certbot's and Vault's `findings_fingerprint` are the same; OpenSSH's
moves by the SSH2 key. After the second batch, on the installed wheel: OpenSSH 742 of 873, 71
findings, the same fingerprint and 17 `chosen_outside_files` places (the environment-name rule
first added OpenSSH's fuzz-harness `getenv("KEX_FUZZ_DEBUG")`; a debugging switch is now not a
place); certbot 850, 41 findings (+1: `tools/_release.sh:169` signs with `gpg -u ... --detach-sign`,
which was silent), so its fingerprint moves; Vault 5,435 (+1: `ui/.env`, now a read file type), 74
findings, the same fingerprint. `--mandate` does not move `findings_fingerprint` (certbot with six
mandates, checked). The corpus regression against 0.48.0 (185 pinned public repositories, one
labeller's labels) is unchanged in both splits: disagreement with the model, A' 395 and 71, B'
262 and 42 -- disagreement with a model, not recall or precision; after the second batch
(143fb0c -> 69727a9) the same: A' 395 and 71, B' 262 and 42. Not claimed: any change to how
much of a tree's own cryptography is found beyond the rows above.

## 0.48.0 (2026-11-17)

- **`--mandate` knew only the United States** (17.11, after a public deadline tracker: a list
  of dates, with no link to the code they catch). `cnsa-2.0` and
  `nist-ir-8547` were the only names. Ten more, each read from the authority's own document
  (on 2026-11-17; the ISM's sentences from the September 2026 PDF fetched on 2026-09-27, the
  `read_on` its block carries) and quoted in `profiles.DATED_MANDATES`: `eu-pqc-roadmap` (NIS Cooperation Group
  roadmap v1.1), `uk-ncsc` (NCSC timelines v1.0), `ca-cccs` (ITSP.40.111 v5 and ITSM.40.001),
  `au-ism` (ISM September 2026), `nl-rqs` (Rijksbrede Quantumstrategie, 5 oktober 2026),
  `se-ncsc` (NCSC Sweden, 27 maj 2026), `jp-gov` (Cabinet Secretariat interim report, November
  2025), `sg-csa-cii` (CSA Quantum-Safe Handbook V1, CII owners), `in-dst` (DST / National
  Quantum Mission Task Force report, May 2026) and `de-bsi` (BSI TR-02102-1 2026-01 and the
  Leitlinie zur Umstellung auf PQC, 11 September 2026). Each clause gives the rules that name the
  occurrence's family and role and the earliest of their dates as `deadline`, which the gate
  counts; where a document dates algorithms (Canada, Australia, Germany), the date is the
  algorithm's -- DSA, P-224 and RSA below 3072 bits by the end of 2030 in Canada, ML-KEM-768 and
  ML-DSA-65 not approved beyond 2030 in Australia. A family a document does not list (EdDSA and
  DSA in the ISM, X25519 in ITSP.40.111, whose curves are P-224 to P-521) is `not_in_document`,
  with no date. A signing step whose key's family is not read gets no clause from these
  documents (CNSA 2.0 still dates signing as a class). Scan JSON and SARIF, and `.qrp.toml`.
  **Not claimed / not done:** a date for a class of system the scan cannot see (EU and German
  high-risk use cases by 2030, UK highest-priority migrations by 2031, India's CII by 2029) is
  said in `earlier_if` and `conditional` and never counted (`counted_by_gate: false`): the gate
  counts only a date that applies to the occurrence by itself; nothing here is a legal finding, and several are recommendations (`addresses`
  says whose and what kind). Left out: South Korea (the 2031
  date for important national systems is in a press release; the per-algorithm table is in
  drafts that were not downloaded), France (the State's roadmap dates systems handling
  Diffusion Restreinte information and products bought from 2030 -- nothing a line of code
  carries), Singapore's MAS (a consultation, not in force), Hong Kong (sector readiness by 2030,
  not migration), Israel's Bank of Israel letter (a plan within a year), Switzerland's FINMA (a
  roadmap by mid-2027), the Czech NÚKIB estimate and the G7 Cyber Expert Group statement
  ("non-authoritative"). No detection changed: without `--mandate` a scan of OpenSSH and certbot
  gives the same evidence, findings and summary as 0.47.0.
- **The table of deadlines could go stale without a word.** A mandate is a reading of a document
  on a date; a newer edition moves the dates and nothing said so. Every mandate block now has
  `read_on_age_days` (to `as_of`), `stale_after_days` (180) and `stale`; past 180 days,
  `stale_because` with the document's URL, and a line on stderr. It does not change the gate or
  the exit code, and it is counted to `--as-of`, not the clock, so a rerun with the same `--as-of`
  is the same bytes. **Not claimed:** that a reading younger than 180 days is current: a document
  can change the day after it was read.

## 0.47.0 (2026-11-16)

- **Where the signing key lives was not said** (row 482, Richard Blech; probe `hw-sign-proba`,
  0.45.0). `tpm2_sign -c ...ctx` and `pkcs11-tool --sign --mechanism ECDSA-SHA256` gave only
  `source_code` ECDSA rows, not signing steps; a key URI was cut or rewritten -- cosign `--key
  "pkcs11:token=a;object=b"` became `pkcs11:token=a` (the value stopped at `;`) and `--key
  awskms:///alias/x` became `awskms:/alias/x` (a path normalisation). `tpm2_sign`, `pkcs11-tool
  --sign`/`-s` and `openssl pkeyutl -sign` are now signing steps, and every step carries
  `key_location`: `file`, `tpm`, `pkcs11_token`, `kms` or "not determined from the line"; a
  quoted key value is read whole, a key URI is kept as written without its query and without
  any `pin-value`/`pin-source` attribute (RFC 7512; not copied into `signing_key`; at `--level full` the excerpt still holds
  the line as written); tpm2_sign's `-s` and pkcs11-tool's `-m`
  give `key_algorithm`; an OpenSSL `-engine`/`-provider` `pkcs11` or `tpm2` (tpm2-openssl
  docs/keys.md `-provider tpm2`, tpm2-tss-engine README `-engine tpm2tss`) gives the location
  where the key is not a URI of its own. Sources: tpm2-tools man/tpm2_sign.1.md and
  man/common/alg.md, OpenSC pkcs11-tool(1), cosign doc/cosign_sign.md (at 6181e75). Scan JSON, MCP tools, CBOM
  (`qrp:evidence:signing_commands`). **Not claimed / not done:** a key in a Kubernetes secret
  (`k8s://`), `env://`, a gpg keyring or a Java keystore is "not determined"; Android StrongBox
  and Apple Secure Enclave keys in code (rows 484, 483) are still not given a location; cosign's
  `openbao://` and `ovhcloud://` are not in the KMS list; whether the token or TPM is the one the
  line implies is not visible from the file.
- **Swift was not read** (row 483, Fatima Khan; probe `mobile-proba`, 0.45.0).
  `ios/DeviceBinding.swift` (`kSecAttrKeyTypeECSECPrimeRandom`, 256 bits, Secure Enclave) was
  `type_not_claimed`: 1 of 2 files read. `.swift` is now a source type, and Apple's names are
  rules: the Security framework's EC key type (`kSecAttrKeyTypeECSECPrimeRandom`,
  `kSecAttrKeyTypeEC`) and CryptoKit's `P256/P384/P521.Signing` (ECDSA, curve from the name),
  `.KeyAgreement` (ECDH) and `Curve25519.Signing` (Ed25519 -- the X25519 rule took it before).
  CryptoKit's `MLKEM768` / `MLDSA65` and the Security framework's `.rsa*` / `.ecdh*` algorithm
  names were already read by the existing rules once the file is opened. Scan JSON, MCP tools,
  CBOM. Found by re-running the probe. **Not claimed / not done:** the probe's key size (256, on
  the `kSecAttrKeySizeInBits` line) is not read, so the EC row has no curve; where the key lives
  (Secure Enclave; with row 482, which does not cover it either); `Insecure.MD5` and the
  `kSecKeyAlgorithmRSASignature...` C constants give no row; Objective-C (`.m`) is not read.
- **An SLH-DSA name in liboqs's spelling gave no parameter set** (row 486, probe `hbs-proba`,
  0.45.0). `oqs.Signature("SLH_DSA_PURE_SHA2_128S")` read SLH-DSA with `parameter_set: None`:
  liboqs puts `PURE_` or `<hash>_PREHASH_` between `SLH_DSA_` and the FIPS 205 set (src/sig/sig.h,
  e.g. `SLH_DSA_SHA2_512_224_PREHASH_SHAKE_128F`), and the set was read only from
  `SLH-DSA-SHA2-128s` with nothing in between. It now reads `SHA2-128s` from both. Scan JSON, MCP
  tools, CBOM (`parameterSetIdentifier`). Found by re-running the probe. **Not done:** pure vs
  pre-hash is not recorded; pyspx (`import pyspx.shake_128f`) is round-3 SPHINCS+, not FIPS 205,
  and its set is on the import line, not the call; the names leanSPHINCS and leanSig wait for a
  primary source, as the row says. Seen and not fixed: in the probe the pyspx call rows carry
  `provider: liboqs` (the same file also calls `oqs.Signature`).
- **A docstring word made a nested helper's key generation a ban** (row 505, D11 of
  `boot-proba/REZULTAT.md` §8). U-Boot `test/py/tests/test_vboot.py`: `test_vboot_ext_data_bounds`
  ("Test that malformed external-data properties are rejected.") is a rejection test by its
  docstring (rel3-rules), so every line in it was a ban -- including `openssl genpkey -algorithm
  RSA` (:792-793) inside the nested `create_rsa_pair` that makes the key the test signs with.
  A function defined inside a rejection test now runs what it calls, as a library function
  already did: its body is outside the rejection. U-Boot `test_vboot.py`: :792 and :793 `ban` ->
  `registry_name`, nothing else moved. Repro `boot-proba/repro/ban-docstring/a` now gives what
  `b` gives. Scan JSON, MCP tools, CBOM. **Not changed:** the test's own lines stay in the
  rejection (`def create_rsa_pair` at :785 and the call `create_rsa_pair('dev')` at :834 are
  still `ban`); the rule still reads only the docstring's first line, and cannot tell what the
  test rejects (here malformed data, not RSA) from what it does.
- **A negative test set MCUboot's headline to "RSA-1024 critical"** (row 497, D1 of
  `boot-proba/REZULTAT.md` §8). `scripts/tests/keys/test_rsa.py:39` `RSA.generate(key_size=1024)`
  sits in `with self.assertRaises(RSAUsageError):` -- a test that 1024 is refused -- and was a
  `call`: `algorithm_key_sizes.RSA` 1024, a finding `RSA-1024`, `weak_key`, severity `critical`.
  A `with pytest.raises(...)` / `self.assertRaises(...)` block was a rejection test (row 91) only
  when its line also held a denial word; now the block is one when a line in it names a key size
  (RSA, DSA, DH), calls included, to the end of its indentation. A block without a size is read
  as before: `with pytest.raises(InvalidSignature):` over an ECDSA `verify` expects a working
  algorithm to refuse bad data, a use (a first version of this fix made it a ban and lost the
  finding `ECDSA-256`; caught in review). MCUboot: lines 38-39 `call` -> `ban`, RSA headline
  1024 -> 2048, finding `RSA-2048` severity high; no other row moved. Scan JSON, MCP tools, CBOM.
  **Not claimed:** a block that expects a curve refused (`ec.SECP192R1()`), with no size, is still
  read as a use. The size decides for the whole block, not what it expects: `with
  pytest.raises(InvalidSignature):` over `rsa.generate_private_key(65537, key_size=2048)...verify(...)`
  is still a ban (0.46.0: a call, finding `RSA-2048`), and so is an ECDSA line in a block where
  another line names an RSA size.
  **Not reproduced:** the other half of D1, the comments in Mbed TLS `rsa.h` ("128 Bytes if
  RSA-1024 is used"), were already `comment` rows and never reached the headline size; pinned
  by a test, no code changed for it. Test code stays counted, not excluded: only the block
  changed.
- **A CMake variable was read as the environment** (row 505, D10 of `boot-proba/REZULTAT.md`
  §8). MCUboot's `boot/zephyr/CMakeLists.txt:748` `set(key_size "${boot_enc_key_size}")` and
  `:752` `math(EXPR key_size "${key_size} * 2")` -- the byte length of the encrypted-key TLV,
  computed in the build -- were the 2 places of `chosen_outside_files`. In CMake `${name}` is a
  CMake variable and the environment is `$ENV{name}` (cmake-language(7)); in a `CMakeLists.txt`
  or `*.cmake` the `${name}` form is no longer read as a run-time reference, `$ENV{name}` still
  is. MCUboot: 2 places -> 0. Scan JSON, MCP tools, CBOM (`qrp:chosen_outside_files:*`). **Not
  claimed:** a CMake cache variable can be set with `-D` on the command line; that is not read
  as a place, before or now. MCUboot's real key-file path (`CONFIG_BOOT_SIGNATURE_KEY_FILE`) is
  row 500's signing-step record, not this.
- **Three names read as a family they are not** (row 506, D12 of `boot-proba/REZULTAT.md` §8).
  U-Boot's SH7722 register `#define MLDSA1R 0xFE940430` (`arch/sh/include/asm/cpu_sh7722.h:693`)
  was ML-DSA; a digit right after `mldsa` now has to start a FIPS 204 parameter set (44, 65,
  87). tinycrypt's ECDSA file `ecc_dsa` (`#include <tinycrypt/ecc_dsa.h>`, `ecc_dsa.c` in CMake
  and in MCUboot's `sim/mcuboot-sys/build.rs`) was DSA with severity high -- 5 rows, MCUboot's
  whole DSA finding; ECC + DSA (and tinycrypt's ECC + DH) is now joined as EC + DSA was, and the
  Rust DSA word skips `ecc_dsa`. The EC identifier rows on the same `ecc_dsa`/`ecc_dh` lines
  (8 on MCUboot, never counted as uses) go with them. `#define MBEDTLS_REMOVE_3DES_CIPHERSUITES`
  and `MBEDTLS_REMOVE_ARC4_CIPHERSUITES` were a declaration, a use; a `#define` whose name has a
  `REMOVE_` word is now a not-a-use, rule `removal list` (`keys.remove(rsa_key)` is still a use).
  Scan JSON, MCP tools, CBOM. **Not claimed:** `ecc_dsa` does not become an ECDSA row of its own
  -- it now reads as `ec_dsa` always did, one family word the identifier rule does not read
  alone; MCUboot's ECDSA rows come from elsewhere in the same files. Found on MCUboot f30be48
  and U-Boot 6487c50 with 0.46.0; not re-measured on the corpus. **Seen in review, not changed:**
  the join reads every `ECC_DH` that way, and Mbed TLS spells "EC and FFDH" so
  (`tests/scripts/all.sh`: `"ECC" or "ECC_DH"`, `accel_ecc_ffdh`); in U-Boot's copy 6 such lines
  lost their EC and DH rows (5 declarations or references, 1 comment), with no row in their
  place. DH stays found in U-Boot from other lines.
- **Key material in three formats was not read** (row 507, D13 of `boot-proba/REZULTAT.md` §8).
  MCUboot's `sim/src/*_pub_key-rs.txt` (public keys as a Rust byte array, `&[0x30, 0x59, ...]`)
  and U-Boot's `doc/chromium/files/devkeys/kernel_data_key.vbprivk` and `kernel.keyblock` were
  `type_not_claimed`. A `*-rs.txt` is now read as one DER public key after another (MCUboot's
  `ecdsa_pub_key-rs.txt` holds a P-256 and a P-384 key), each a row at its line with family, size,
  curve and `key_material: "public key"`; a `.vbprivk` is read from the DER after its 8-byte
  algorithm word (the size is the key's, not the header's), as a row and an embedded private key;
  `.vbpubk` and `.keyblock` (vboot's own packed-key layout) are claimed and named
  `claimed_but_not_decoded`. In the scan JSON, the MCP tools and the CBOM (one key component
  each, row 502). MCUboot: 7 keys in 6 files, `coverage_pct` 84.9% -> 85.6%; U-Boot: RSA-2048 in
  the `.vbprivk`. **Not done:** MCUboot's `enc-aes128kw.b64` / `enc-aes256kw.b64` stay
  `type_not_claimed` -- 16 or 32 bytes of base64 with nothing to read an algorithm from but the
  file name, and symmetric keys are out of scope (docs/measurement.md); a C array of a key
  (`cypress-test-ec-p256.pub`) is still `claimed_but_not_decoded`; the `.keyblock`'s key is not
  decoded.
- **Every directory named `vendor` was excluded, wherever it was** (row 507, D14). On U-Boot that
  removed `tools/binman/test/vendor/`, 35 test device trees for vendor image formats, before
  counting. `vendor/` is now excluded only at the root of the tree or beside a package manifest
  (`go.mod`, `composer.json`, `Gemfile`, `Cargo.toml`, `package.json`, ...); any other is read, and
  `instrument.excluded_dirs` names the rule (`vendor (at the root, or beside a package
  manifest)`), so a closure against an older result says the filter differs, as it does. Go's
  `vendor/modules.txt` is read as before. U-Boot: the 35 files read, none gives a row. **Not
  changed:** `build/` and the other names still exclude anywhere (U-Boot's `doc/build/`, 10 files).
- **Firmware signing steps were not read, and a step never said its key was out of reach**
  (row 500, D4 of `boot-proba/REZULTAT.md` §8). `SIGNING_COMMAND_PATTERNS` had nothing for
  `mkimage -k/-G/-K`, `binman sign` or `imgtool sign`: both scans had
  `qrp:evidence:ci_signing_commands: 0`. They are now signing steps (`mkimage_sign`, `binman_sign`,
  `imgtool_sign`) in scripts and pipelines, with the key they name (`-k`, `-G`, `--key`); a key
  written as a whole variable (`-k $1`, `${KEY}`, `%KEY%`) is named as written, where before it
  was dropped; a piece of an expression (`--key ${{ secrets.K }}`, `"$(dirname "$0")/k.pem"`) is
  not named. Every
  signing step whose key is not a file the scan read now carries `key_algorithm`: the algorithm
  its line names (`binman sign -a sha256,rsa4096`: "RSA-4096, named on the line") or "not
  determined: key not in the files read". In the scan JSON, the MCP tools (the finding's reason
  says the named algorithm) and the CBOM (`qrp:evidence:signing_commands`, each step with its key
  and `key_algorithm`, beside the count). On U-Boot: tools/iot2050-sign-fw.sh:49,50, RSA-4096,
  key `$1`; on MCUboot none -- its tree holds no `imgtool sign` line in a script, and the CMake
  site D4 names (boot/zephyr/CMakeLists.txt:386-401) is `imgtool getpub`, which is not signing.
  **Not done:** a step written as a Python argument list (`[mkimage, '-F', '-k', tmpdir, ...]`,
  U-Boot test/py/tests/test_vboot.py:256) or a CMake `COMMAND` split over lines is not read as a
  step.
- **MCUboot's EC256 naming was not read** (row 501, D5 of `boot-proba/REZULTAT.md` §8; MCUboot
  f30be48). `MCUBOOT_SIGN_EC256`, `BOOTUTIL_SIGN_EC256: 1`, `CONFIG_ESP_SIGN_EC256=1` and the
  signing key `CONFIG_ESP_SIGN_KEY_FILE=root-ec-p256.pem` gave no row, while the RSA and Ed25519
  lines beside them did. MCUboot's `SIGN_EC256` / `SIGNATURE_TYPE_EC256` is ECDSA P-256 and
  `SIGN_EC384` P-384 (image_validate.c expects IMAGE_TLV_ECDSA_SIG for them); `ENC_EC256`,
  `ENCRYPT_EC256` and the TLV `ENCEC256` are its ECIES-P256 (docs/encrypted_images.md), read as
  ECDH P-256; each row carries the curve and size. `ec-p256` is read as the value of a
  `SIGN_KEY_FILE` / `SIGNATURE_KEY_FILE` setting, as `root-rsa-2048.pem` already was. On MCUboot:
  lines naming EC256 or ec-p256 without any row 161 -> 24 of 198, source rows 4547 -> 4736,
  findings 37 -> 37. **Not claimed:** `ec-p256` in any other file name (a script's
  `../../root-ec-p256.pem`), `EC256` without SIGN or ENC before it (`EC256_PUBK_LEN`, a make
  variable `BOOT_EC256`) stay unread.
- **U-Boot's FIT image sources, device trees and defconfigs were not read** (row 498, D2 of
  `boot-proba/REZULTAT.md` §8; U-Boot 6487c50). `.its` (32), `.dts` (5053), `.dtsi` (4437), `.dtso`
  (379) and `configs/*_defconfig` (1599) were all `type_not_claimed`, so the files that say how
  the firmware is signed -- `algo = "sha256,rsa3072"`, `CONFIG_RSA=y` -- were the ones not read.
  They are now claimed as configuration and read by the algorithm rules (not by the TLS, IKE and
  IaC readers, which found nothing in them and cost U-Boot about 16 s more in one run). `CONFIG_RSA=y` /
  `CONFIG_SPL_RSA=y` is an RSA row (none of the 20 U-Boot defconfigs with it gave one: the
  identifier alone was not read), and Kconfig's `# CONFIG_X is not set` is a switch off, in an
  `sdkconfig` too. On U-Boot: `coverage_pct` 60.28% -> 89.50%, 236 rows in these files (RSA 111,
  SHA-1 79 of which 10 switched off, ECDSA 29, MD5 15, 3DES 2 -- OMAP's DES accelerator clock),
  findings 188 -> 188. Scan time on U-Boot, rows 498-507 together, two back-to-back runs each on
  this machine: 40.8 / 41.1 s before, 48.1 / 48.5 s after. Two false positives the new files
  showed are closed: an EC or DSA carried by a defconfig identifier is not read (all 25 were `CONFIG_DDR_ECC`, `CONFIG_SPL_NAND_ECC` or
  `CONFIG_DM_DSA`), and a hex word `0x25519f22` is no longer X25519. **Not claimed:**
  `key-name-hint`, `required` and `keyfile` name a key, not an algorithm, and give no row;
  `CONFIG_FIT_SIGNATURE=y` names no family and gives none; a plain `defconfig` (no board name) is
  not claimed.
- **U-Boot's FIT algorithm names and RSA header gave no row** (row 499, D3 of
  `boot-proba/REZULTAT.md` §8). `"sha1,rsa2048"` (tools/fdt_add_pubkey.c:7), `-a sha256,rsa4096`
  (tools/iot2050-sign-fw.sh:49), `#include <u-boot/rsa.h>` and, in a file with nothing else,
  `RSA_DEFAULT_PUBEXP` and `struct rsa_public_key` (lib/rsa/rsa-mod-exp.c) were read and silent,
  while `"rsa2048"` and `<openssl/rsa.h>` were rows. `<hash>,rsa<1024|2048|3072|4096>` is now an
  RSA row with its size, and `<u-boot/rsa.h>` is RSA as `<openssl/rsa.h>` is (so the file's RSA
  identifiers are read). Reproduced from the probe's files, one per case. On U-Boot: 84 more RSA
  rows in `.c`, 25 in `.py` and `.sh`. **Not claimed:** the SHA-1 half of `sha1,rsa2048` is not made a row; the ECDSA names
  (`sha256,ecdsa384`) were already read with their size (row 503).
- **An RSA key that wraps a symmetric key did not say so** (row 495, Abhishek J., "AES-256 data
  is largely safe"; probe `aes-proba`). `kek.public_key().encrypt(archive_key, padding.OAEP(...))`
  with `archive_key = AESGCM.generate_key(bit_length=256)` read RSA-4096 at lines 7 and 8 and
  nothing tied the RSA key to the AES key it protects. The RSA row of an OAEP `.encrypt(<name>,
  ...)` (on one line, or split over up to four as a formatter writes it) now carries `wraps`: the name (masked below `--level full`, like a line), and where the
  file assigns that name exactly once with `generate_key(bit_length=N)`, `os.urandom(n)`,
  `secrets.token_bytes(n)` or `get_random_bytes(n)`, `what: "symmetric key"`, `key_size` and
  `assigned_at`; otherwise `what: "not read"` with the reason in `basis`. In the scan JSON, the
  MCP tools and the CBOM (`qrp:wraps`). Found by re-running the probe. **By design, unchanged:**
  AES gives no row of its own -- symmetric cryptography is out of scope (docs/measurement.md),
  now pinned by a test. **Not done:** ECIES, and AES key wrap under a DH-derived key (they need
  the data flow across lines); PKCS#1 v1.5 encryption of a key; a size from any other
  generator; SARIF does not carry `wraps`. The field is named `wraps`, not `protects`, which
  already means what a PPK makes safe.
- **The CBOM put every private key into one component** (row 502, D6 of `boot-proba/REZULTAT.md`
  §8). Both CBOMs had a single `crypto:embedded-private-key-material`, "Embedded private key
  material", whose occurrences said only "private key material in a ... block", though the scan
  JSON had each key's algorithm, size and curve. Each key is now its own `related-crypto-material`
  component (`type: private-key`, or `public-key` for a public-key PEM that parsed, row 503) with
  `size`, `algorithmRef` (the algorithm component at the key's own file and line, of its family,
  where there is exactly one) and `qrp:curve`; a key that did not parse keeps the generic name and
  `qrp:key_unread`. On MCUboot: 21 private-key and 4 public-key components, every `algorithmRef`
  resolving. Validated against the vendored CycloneDX 1.6 schema. **Changed for readers:** the
  bom-ref `crypto:embedded-private-key-material` is gone; a reader that looked it up now finds
  `private-key:<path>-<line>-<hash>` refs. **Not done:** `qrp:classification` on the key components
  (D6's last sentence); the embedded-key finding in the scan JSON is unchanged
  (`algorithm_family: private_key`, `classification: unknown`).
- **A public-key PEM was not read as a key, and key sizes were uneven** (row 503, D7 and D8 of
  `boot-proba/REZULTAT.md` §8; MCUboot f30be48, U-Boot 6487c50). `enc-x25519-pub.pem` and
  `root-ed25519-2-pub.pem` gave "object identifier observed in the file; the file was not decoded
  as a certificate" with no size, while their private keys read 256; a PKCS#1 `RSA PRIVATE KEY`
  file's row read `key_size: undetermined` while its embedded-key row read 2048; U-Boot's FIT names
  `"ecdsa256"`/`"ecdsa384"`/`"ecdsa521"` read `undetermined` where `"rsa2048"` read 2048. A
  `PUBLIC KEY` or `RSA PUBLIC KEY` block that `cryptography` parses now says "in a public key block
  that parsed as a key", carries the size (and curve) it parsed to and `key_material: "public
  key"`; the PKCS#1 private key's row takes its parsed size; `ecdsa256|384|521` as a whole token
  gives the size. In the scan JSON, the MCP tools and the CBOM (through the size). Found by
  re-running the probe; on the MCUboot tree no row was added or lost, 50 rows gained a size (6 key
  files, 2 public keys, 42 imgtool `ECDSA256P1`/`ECDSA384P1` lines, which are P-256 and P-384
  keys), and the findings list (family, raw value, classification, severity) and
  `algorithm_key_sizes` are the same, on MCUboot (37) and U-Boot (188); U-Boot's
  `lib/ecdsa/ecdsa-verify.c:178,184,190` now read 256/384/521. `findings_fingerprint` moves, since
  occurrence key sizes are part of it. **Changes a finding:** a committed PKCS#1 `RSA PRIVATE KEY`
  of 1024 bits, which read `RSA` (high, size undetermined), now reads `RSA-1024`, critical and
  weak, as the same key in PKCS#8 already did. **Not claimed:** a curve from
  `ecdsaNNN` (the size only); `ecdsa-with-SHA256`, `SHA256withECDSA` and `ecdsa512` give no size.
  A public key is not an embedded (committed secret) key and is not counted as one. MCUboot's
  Kconfig `range 2048 3072` is not read.
- **The CBOM carried the absolute path of the scanned folder** (row 487; own probe while
  regenerating `docs/examples/h5bp-server-configs-nginx.cbom.json`). `qrp:coverage:corpus:target`
  was the path on the machine that ran the scan, so two CBOMs of one commit from two places were
  never the same bytes though `qrp:findings_fingerprint:sha256` was, and the 0.46.0 sample held a
  local path. It is now the folder's own name, as `metadata.component` already was (row 430), with
  `qrp:coverage:corpus:target_basis` saying so. Tested: the same tree under two parent folders
  gives byte-identical CBOMs, and the parent path appears nowhere in the document. **Not
  changed:** the scan JSON and the MCP `scan_repo` result keep the absolute path
  (`coverage.corpus.target`; SARIF's SRCROOT and `compare_coverage` read it). The published
  sample is still the 0.46.0 file and is not regenerated here.
- **An Android Keystore key read with no curve, size or role** (row 484; probe `mobile-proba`).
  `KeyPairGenerator.getInstance(KEY_ALGORITHM_EC, "AndroidKeyStore")` initialised with
  `KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN)` read EC, `key_size: undetermined`,
  `role: undetermined`. Where the file holds one builder (read up to its `build()`, within 20
  lines; the `getInstance` call may be split over lines, as in the developer documentation's
  examples), its `PURPOSE_*` now set the role, and an EC key's curve comes from
  `ECGenParameterSpec(...)` or `setKeySize(...)` in it; where the builder sets neither, P-256 with `curve_basis` saying it is the Keystore's default -- verified in AOSP
  (AndroidKeyStoreKeyPairGeneratorSpi.java, `EC_DEFAULT_KEY_SIZE = 256`), since the developer
  documentation gives no number. In the scan JSON, the MCP tools and the CBOM (`qrp:role`,
  the curve, and `qrp:curve_basis`). Found by re-running the probe. **Not claimed / not done:**
  where the key lives (StrongBox, TEE; with row 482); a file with two builders is not paired;
  a curve or size set from a variable, or a non-NIST curve, gives no curve and no default; an
  RSA key's size from its builder is not read.
- **The implementation and the parameter set were not always recorded** (row 488, Adam
  Firestone; probe `impl-proba`). Rust `use ml_kem::{MlKem768, ...}` read ML-KEM 768 with no
  `provider`; Go `mlkem.GenerateKey768()` read ML-KEM with no `parameter_set`. RustCrypto's
  `ml_kem::`, `ml_dsa::`, `slh_dsa::` paths now name `RustCrypto`, libcrux's `libcrux_ml_kem` and
  `libcrux_ml_dsa` (Rust paths and their C names) `libcrux`, and Go's crypto/mlkem names
  (GenerateKey, NewEncapsulationKey, NewDecapsulationKey, EncapsulationKey, DecapsulationKey with
  768 or 1024, read from the Go 1.26 source) give the parameter set -- which now also reaches the
  CBOM component and the CNSA 2.0 parameter-set clause. Found by re-running the probe. On
  openssh-portable 1,516 rows of the vendored libcrux code gained `provider: libcrux`, and on
  liboqs and OpenSSH no row lost a provider (before/after against 0.46.0 + earlier 0.47.0 rows). **Not claimed:** any validation; the
  crate path names the API, and a fork that keeps it reads the same. The Rust `pqcrypto::kem::`
  umbrella path is not read (the `pqcrypto_mlkem`-style crate names already were).
- **Where a KEM key is generated was not said** (row 494, Paarrthhh Birla, after Keyber, IACR
  ePrint 2026/2766; probe `keyber-proba`). A pqm4-style `provision.c` generating the device's
  ML-KEM-512 key once with `crypto_kem_keypair` (line 6) and decapsulating with `crypto_kem_dec`
  (line 9) read ML-KEM-512 `pqc_ready` from the comment and the Makefile, and gave neither call a
  row. A call into the NIST KEM and signature API (pqm4, PQClean, SUPERCOP: `crypto_kem_*`,
  `crypto_sign_*`, `crypto_sign`), liboqs (`OQS_KEM_*`, `OQS_SIG_*`, per-scheme forms) or
  mlkem-native's namespaced functions is now a row with `operation` (`keygen`, `encapsulate`,
  `decapsulate`, `sign`, `verify`), in the scan JSON, the MCP tools, SARIF and the CBOM
  (`qrp:operation`). Where the call does not name the scheme, the family is the only KEM (or
  signature) family the same file names, said in `family_named_at`, and the row is as strong as
  that line: a family the file names only in a comment stays not used (in the probe the keygen
  row is `evidence_kind: comment`; ML-KEM is a finding from the Makefile, as before). Found by
  re-running the probe; on liboqs `src/kem/ml_kem` 75 calls read, none of them a declaration;
  on the whole liboqs tree and openssh-portable the findings and verdict are the same as before. **Not claimed:** that the step survives a
  fault -- only a fault test shows that; a call in a file naming no scheme (the scheme only in the
  Makefile or directory) or two gets no row; generic test code calling `OQS_SIG_STFL_verify` is
  given the one family its file names. BoringSSL, Go, Python and Rust KEM calls are not read
  for an operation.
- **Verifying a signature read the same as signing one** (row 480, Paul Snow; probe
  `verify-proba`). `public_key.verify(...PSS...)` in `archive_verify.py` and `key.sign(...)` in
  `issue_record.py` gave the same row: RSA, signature, deprecated after 2030, "due". An RSA, EC,
  ECDSA, EdDSA or DSA line that calls exactly one of `.sign(`, `.verify(`, `.encrypt(`, `.decrypt(` on a key (also Go
  `rsa.VerifyPSS(` and Java `initVerify(` forms) now carries `operation`, in the scan JSON, the
  MCP tools, SARIF and the CBOM (`qrp:operation`). Under `--mandate nist-ir-8547` a verify-only or
  decrypt-only line gets `legacy_use` and is counted in `verify_or_decrypt_only`. Found by
  re-running the probe. **Not claimed / not changed:** that the signature or ciphertext is old --
  a line shows the call, not the age of what it processes; the row asked for "legacy use
  permitted" outside the gate, but IR 8547 final only defines legacy use (section 4.1, and the
  glossary) and Tables 2 and 4 give these schemes no such status, so the dates and the gate stand
  and a verify-only line still trips it; a decrypt-only line stays `hndl_exposed`. Arguments and
  settings (`verify=False`, `ssl_verify_client`) are not calls and give no operation; a call on a
  key whose family is not on the same line is not read.
- **The federal dates by role under `--mandate nist-ir-8547`** (row 493, Tuta; probe
  `ir8547-proba`). An RSA-3072 signature and a P-256 ECDH exchange read "deprecated after
  2030-12-31", which the final text says, but the dates section 4 of the same text restates from
  EO 14412 and OMB M-26-15 were missing: federal high value assets and high impact systems "must
  adopt post-quantum cryptography for key establishment by December 31, 2030, and for digital
  signatures by December 31, 2031". Each NIST IR 8547 clause now carries
  `federal_high_value_assets` (`pqc_by` by role, both dates in `pqc_by_role` where the role was
  not read; a composite clause none) and the block the two dates with `counted_by_gate: false`.
  Found by re-running the probe against the final text. **Not claimed / not changed:** the
  general deprecated-after-2030 / disallowed-after-2035 dates and the gate are unchanged; whether
  a scanned system is a federal high value asset is not known to the scan; OMB M-26-15 itself
  was not read, the dates are as IR 8547 states them; mandates are in the scan JSON (and SARIF),
  not in the MCP tools or the CBOM, as before.
- **Checked, not changed: the ECDH row beside X25519 on `ssl_ecdh_curve X25519MLKEM768`** (row 492;
  probe `dos-proba`). The line gives X25519, ML-KEM-768 and an ECDH row that comes from the
  directive's name. That is the rule as row 172a set it and the README states it: on a group
  setting, ECDH is dropped only when the values name no classical elliptic-curve group, and
  X25519 counts as one ("`secp384r1` and `X25519MLKEM768` keep it"). It is the same in
  `ssl_ecdh_curve X25519;`. Whether X25519 alone should still yield ECDH is left for a decision;
  narrowing it would remove ECDH from every X25519-only or X448-only group line and needs the
  corpus regression.
- **Per TLS listener, for nginx: which server block pays for what** (row 490, Bogomil Atanasov;
  probe `dos-proba`). Two `server` blocks -- 443 with `X25519MLKEM768` and an `mldsa65_srv.crt`,
  8443 with `X25519` and an `ecdsa_p256.crt` -- gave their algorithms for the whole tree, so the
  result could not say which port pays an ML-KEM encapsulation and an ML-DSA signature per
  handshake. `tls_listeners` now lists each nginx `server` block that listens with `ssl` or `quic`:
  ports, server names (masked below `--level full`), the groups set (each with its families and
  `post_quantum`) and the certificates (families from the line, or from the parsed leaf
  certificate -- public key and the signature on it -- when the written path, relative to the root
  or to the config's directory, is a file read; a file read with the same name only is listed as
  "same file name, not established"; ML-DSA with its parameter set). A port is given only where
  written. In the scan JSON, the MCP tools and the
  CBOM (`qrp:tls_listeners`). Found by re-running the probe. **Not claimed / not changed:** what a
  connection negotiates; `include` is not followed; a setting outside the block is reported as set
  outside it, not resolved through nginx inheritance; Apache, HAProxy and other terminators are not
  listed; findings and components are unchanged.
- **An algorithm read only from a certificate's file name is marked so, one confidence level
  lower** (row 491; probe `dos-proba`). `ssl_certificate /etc/nginx/certs/mldsa65_srv.crt;` gave
  ML-DSA at `medium`, the level of a directive that names the algorithm, although only the file's
  name says ML-DSA and the certificate is not in the tree. A row whose rule matches inside the path
  of a certificate or key file a TLS setting loads (nginx `ssl_certificate[_key]`, Apache
  `SSLCertificate[Key]File`, HAProxy `crt`), and nowhere else on the line, now carries
  `named_in_a_path: true` and is one step lower, with "family read from the name of a file the line
  loads, not from the file" in `confidence_basis`; the CBOM's `qrp:confidence` follows. Found by
  re-running the probe. The row's other half holds only as written: `key_size` and
  `algorithm_key_sizes` are empty for ML-DSA, but the parameter set was already taken from the
  name, in `parameter_set: "65"` and the CBOM component `ML-DSA-65`; no change there. **Not claimed / not changed:** the findings, families and components are the same;
  a parsed certificate is still `high`; a row another reader made on the same line (a cipher suite
  on a HAProxy `bind`) keeps its level.
- **A composite declared beside two KMS aliases is tied to the Terraform keys, where the files
  link them** (row 489, Peter Davis, ZeroVaultID; probe `kms-oid-proba`). A signer configuration
  with `algorithm_oid: 1.3.6.1.5.5.7.6.49` beside `alias/...` key names was found as a composite,
  but nothing said which keys it signs with. A composite `hybrid_names` entry in a file that writes
  KMS aliases now carries `kms_keys`: each alias resolved through a Terraform `aws_kms_alias`
  (`name`, `target_key_id`) to an `aws_kms_key` whose `customer_master_key_spec` is that half
  (`ML_DSA_87` for ML-DSA-87, `ECC_NIST_P384` for ECDSA P-384), declared in the alias's own
  directory (a Terraform module), with the places; an alias that does
  not resolve, or resolves to a key of another spec, is under `not_linked` with the reason. The CBOM
  combiner carries the same as `qrp:kms_keys`. Places only, never the alias text, so the field is
  the same at every `--level`. Found by re-running the probe: as written there the yaml names
  `alias/zv-*`, the code `alias/pq-*` and `alias/trad-*`, and the Terraform declares no alias, so
  0.47.0 says "not linked" for both aliases there. **Not claimed / not changed:** an alias name that
  contains "mldsa87" links nothing; aliases in another file than the composite, key IDs and key ARNs, `data`
  sources and other clouds are not read; two environments that declare the same alias name read
  "more than one aws_kms_alias with this name", not linked; the findings stay as they were (ECDSA is still counted as
  quantum-vulnerable), and `readiness_by_role.signature` still reads `hybrid_partial` for a linked
  composite, as a TLS hybrid group does. What a linked composite should read is left open: the
  label has no value for a complete hybrid, and changing it would change the TLS hybrids too.

Left open in this release: row 504 (U-Boot reads `hybrid_partial` for signatures with
`hybrid_names: []`, carried by ML-DSA in libavb and HSS/LMS in vendored Mbed TLS; whether code in
the tree that the build does not configure should count, or the label should say where the
post-quantum rows are, is a decision on what the label means, and the label is unchanged); row
492 (above, checked, not changed); rows 459 and 462 with the reasons given under 0.46.0; the ideas
485 (a weak random source feeding key material) and 496 (the limits in fields a narrow CBOM reader
does not skip).

## 0.46.0

**A TLS protocol component now says what it is linked to, in CycloneDX's own fields** (rows 475
and 465, first in this release because a CBOM consumer depends on it). A reader of the standard
fields saw `TLS 1.3` with nothing under it: the groups the same file configures
(`X25519MLKEM768`, `X25519`) were algorithm components of their own, linked to no protocol, and a
CBOM consumer that reads only the standard fields classed the key exchange as "unknown". The suites of an
`ssl_ciphers` line were split into RSA, ECDH and 3DES on the right line, but the suite itself never
reached `protocolProperties.cipherSuites` (found by running qrp-mcp over QCI's CBOM-Benchmark
2.6.6). Now a TLS version pin carries `protocolProperties.cryptoRefArray` (the bom-refs of the
groups its file sets) and `protocolProperties.cipherSuites` (each suite by its IANA name from
OpenSSL 3.6.5's openssl-ciphers table, with `algorithms` pointing at the families it names). The
suite name is carried from the detector, so it is the same at the default `masked` level. Every
output is validated against the CycloneDX 1.6 schema in the tests, and every ref is checked to
resolve. **Not claimed:** the link is by file, not by `server` block, and says what the file
configures, not what a connection negotiates. A protocol component with links has a new bom-ref
(a suffix from its links); one with nothing to link keeps the one it had. A version Apache enables
by `SSLProtocol all` is linked as a plain pin; Go's `tls.TLS_*` and Envoy's `[A|B]` are read as
the suites they name; OpenSSL selectors (`EECDH+AES`) are not expanded.

Each row below was reproduced as a failing test before the fix, tested through `scan --out`, the
MCP tools and the CBOM export where the row reaches them, and each fix was reverted once to see its
test fail.

- **Composite ML-DSA (RFC 10073) is read, and is one hybrid** (rows 477, 478):
  `{"1.3.6.1.5.5.7.6.45", "1.3.6.1.5.5.7.6.37"}` gave 0 findings while the verdict said every file
  was read, and `COMPSIG-MLDSA65-ECDSA-P256-SHA512` split into ML-DSA and ECDSA with
  `hybrid_names: []`. The 18 OIDs .37-.54, their names and labels are one table, taken from the RFC
  text and shared with the certificate parser; a composite by OID, name or label is one
  `hybrid_names` entry with both halves and their parameters, and in the CBOM one `combiner`
  component that signs and verifies, with its OID and `dependencies` to both halves. Readiness
  reads it as the TLS hybrids read (`hybrid_partial`). The NIST CSOR post-quantum OIDs (ML-DSA,
  SLH-DSA, ML-KEM; HashML-DSA .32-.34 and HashSLH-DSA .35-.46 included) written as numbers are read
  too, and a name such as `ML_DSA_65` beside such an OID no longer settles the line as an
  identifier. So are the classical OIDs of the same NIST arc, `2.16.840.1.101.3.4.3.3`-`.16` (DSA,
  ECDSA and RSA PKCS #1 v1.5 with SHA-2/SHA-3): on the corpus they add DSA and RSA rows to
  asn1crypto's OID table, which the first form reported as not known. Every OID added was checked
  against OpenSSL 3.6.5's `objects.txt`. An OID one component under
  `1.3.6.1.5.5.7.6` or `2.16.840.1.101.3.4.3` that this version does not know is listed in
  `oids_not_known` ("an OID this version does not know") and in the CBOM, not passed over.
  **Changed for `--mandate nist-ir-8547`:** the classical half of a composite on its line (the
  ECDSA of `id-MLDSA65-ECDSA-P256-SHA512`) now reads `composite_allowed`, as a TLS hybrid's
  classical half already did; in 0.45.0 it read `due`, as a classical signature alone.
- **de-bsi no longer recommends Classic McEliece** (row 481, wrong advice). BSI's "Notes on recent
  developments concerning Classic McEliece" (29 September 2026) says it "should currently no
  longer be used in new developments"; the profile offered it as a replacement for RSA and called a
  McEliece finding "recommended". The replacement now names ML-KEM and FrodoKEM in hybrid, and HQC
  once its standard is published; a McEliece finding says it is under review, hybrid in existing
  use only, until the next TR-02102-1; the note is cited beside TR-02102-1 2026-01. No other
  profile named Classic McEliece. Two expectations in `tests/test_de_bsi_2026.py` moved with the
  source: the key-establishment option no longer names McEliece, and the standing test checks the
  section it cites rather than the word "recommended".
- **Public-key encryption in a script is a row** (row 479): `gpg --encrypt --recipient`,
  `openssl smime -encrypt ... vault-rsa4096.crt`, `openssl pkeyutl -encrypt` and `age -r` gave 0
  findings, while `openssl dgst -sign` gave a pipeline row. Each is now a `ci_pipeline` row with
  `operation: public_key_encryption`, role `key_establishment` and `hndl_exposed: true`, "public-key
  encryption to a key not in these files" unless the recipient key or certificate is a file the
  scan read, whose families it then names. `openssl enc` with a passphrase stays silent. The CBOM
  counts these apart from signing commands, and a `--mandate` does not date them as signatures
  (nor counts them in its `hndl_exposed` total, which counts dated occurrences). **Not claimed:**
  `summary.pqc_readiness` and `readiness_by_role` are over algorithm families and do not read
  these rows, so a tree whose only cryptography is `gpg --encrypt` still reads `unknown` /
  `none_found` beside the row; and `gpg -r X` without `-e` is not read.
- **Two TLS layers that disagree are one open finding** (row 472): an nginx group setting with a
  post-quantum hybrid and an AWS load-balancer policy without one were two findings in two
  sections. `layer_disagreements` names both lines, says the weaker value applies until measured on
  the wire, and carries the load balancer's CODEOWNERS owner. No link is claimed: a shared port 443
  is not a basis, so the finding is made at repository level with "link not established". A layer
  in test code is not compared.
- **A line closed as not a use keeps its basis** (row 473): `named_but_not_used_lines` (and
  `qrp:named_but_not_used:lines`) gives file, line and the rule -- removal list, ban list, switch
  off, comment, identifier -- for every line of a family the inventory does not count.
  `named_but_not_used` is unchanged.
- **The self-seeded control names what it does not cover** (row 474): `not_covered_by_control`
  lists the file types that carry the tree's own findings and had no planted style, and the
  sentence says the figure does not cover them.
- **`compositions[].aggregate` is `incomplete` where a file was left out by its directory's name**
  (row 476). Checked first: a file the scan does not claim already gave `incomplete`, but the same
  file under `vendor/` gave `unknown`. This changes the word for most real repositories that hold
  a `vendor/`, `node_modules/` or `dist/` directory; `.git` does not count. No field was added, and
  the file list stays in `properties`.

Left open, with the reason unchanged from 0.45.0: row 462 (a QKD key source over ETSI GS QKD
014/004 needs a new evidence category with no family, a design decision) and row 459 (a DER key
written as a C byte array needs a multi-line assembler and a DER parse per array, whose cost on
C test-vector headers was not measured).

The findings fingerprint changes on a tree where these rows add a finding (an OID, a composite, an
encryption command); it does not change for the protocol links, which are CBOM structure.

## 0.45.0

**A post-quantum name is no longer read as post-quantum code** (row 463, the most important of
this release). QCI's CBOM-Benchmark 2.6.6 carries PQC-washing decoys: `class MlkemSession`,
`self.mlkem_key = ec.generate_private_key(ec.SECP256R1())`, `def kyber_exchange(...)` over
`exchange(ec.ECDH(), ...)`, a Java `KeyPair mlKemKeyPair` field. 0.44.0 reported ML-KEM and Kyber
there as calls at high, and the file alone read `pqc_readiness: hybrid_partial` with ML-KEM
`pqc_ready`, for code that does ECDH on P-256. Found by running qrp-mcp over that outside
benchmark (15.11.2026). Now, for the post-quantum families only, a match that is a piece of a
name the file itself defines (def, class, function, method, field, `let`/`const`/`var`, a
`self.`/`this.` assignment, a `NAME =` at the start of a line), outside any string literal, is
an `identifier` row where the family has no other use in that file. Such a family is
`identifier_only`: still listed, not counted in `pqc_readiness`, `by_role` or the mandates. A
post-quantum family read from names alone no longer carries `pqc_ready` or `pqc_pre_standard`:
its `classification` is `identifier_only` in the scan result, the MCP tools and the CBOM
(`qrp:classification`), with what it would be if used in `classification_if_used`, and its CBOM
component says `qrp:identifier_only: true`. A classical family read from names alone keeps its
class: a name may over-report a risk, never readiness. Where the file also uses the family for real
(a library call, a string naming the algorithm, a configuration value), every row keeps its kind:
on OpenSSH no post-quantum row changed kind. **Not claimed:** a washing name defined in one file
and only used in another still reads as a use there; and in a file that also names the family in
a string or an import, the washing names keep their kind (`call` at high), since the rule is
settled per family and file. The ML-KEM component itself stays in the CBOM, so a consumer that
counts components by name alone, without reading `qrp:classification`, still sees it.

Each row below was reproduced as a failing test before the fix, tested through `scan --out`, the
MCP tools and the CBOM export, and each fix was reverted once to see its test fail.

- **pyca `ec.SECP256K1()` carries its curve** (row 458): it gave EC with no curve and size
  undetermined, and no secp256k1 in the CBOM. A line naming two curves now names none (it had
  picked the NIST one).
- **ethers and eth_keys are secp256k1** (rows 460, 461): `Wallet.createRandom()` gave ECDSA with no
  curve; `eth_keys` gave nothing. `web3` alone is not given the curve (@solana/web3.js is Ed25519).
- **openssl.cnf `default_bits`, `default_md`, `MinProtocol`/`MaxProtocol`** (row 464): read and
  silent before; now RSA with its size ([req] only), the digest where it is one reported elsewhere,
  and the TLS bound as a configured protocol.
- **MD5 quoted alone** (row 466): `digest("MD5", ...)`, `AUDIT_DIGEST = "md5"` gave nothing while
  `TOKEN_DIGEST = "sha1"` gave SHA-1. The two agree now. Cost: a test-vector tuple
  `("MD5", "", ...)` and a dict key `"md5"` now read MD5 too, and on the corpus an icon theme's `name = "md5"` and test enums
  (`MD5 = "MD5"`) now read MD5, beside HTTP Digest authentication (guzzle, requests, httprb), which
  is MD5 in use.
- **A base64 certificate in a Kubernetes TLS Secret is decoded** (row 467), and so is any base64
  run of a PEM certificate in a text file.
- **`sshd_config` / `ssh_config` variants are claimed** (row 468): `sshd_config_pq` was
  `type_not_claimed`; OpenSSH's manual pages (`sshd_config.5`) still are.
- **An OpenSSH private key names its family** (row 469) from the openssh-key-v1 header, which a
  passphrase does not hide.
- **A default beside an environment read is a place** (row 440):
  `os.environ.get("HSM_SIGN_MECH", "RSA-PSS")` keeps the RSA finding and is now also in
  `chosen_outside_files` with `default`, `default_family`, `overridable: true`; the CBOM lists it in
  `qrp:chosen_outside_files:overridable_defaults`.
- **An identifier occurrence is tagged in the CBOM** (row 470): `[identifier]` in
  `additionalContext`, as `[comment]` already was.
- **Directories excluded before counting are named** (row 471):
  `files_excluded_before_counting.directories` lists each excluding directory from the root, its
  file count and its paths (up to 50, then `paths_not_listed`). The counts are unchanged.
- **CBOM: a named curve gives the key size its classical status is read from** (1c9b88a,
  unreleased since 0.44.0).
- **A post-quantum key file and an ML-DSA certificate carry their parameter set** (PR #15,
  df4eb1f, contributed by John B Joseph; thank you). An ML-KEM or ML-DSA key written by stock
  OpenSSL, and an ML-DSA-65 certificate, gave the family with no `parameter_set`, although the
  identifier names one set (2.16.840.1.101.3.4.4.2 is ML-KEM-768, 2.16.840.1.101.3.4.3.18 is
  ML-DSA-65). The set is now read from the identifier, reaches `--profile` and `--mandate`, and
  the CBOM carries it with the identifier and the NIST security level. Composite certificates are
  not covered: their identifier names a pair. *This entry was missing from the 0.45.0 notes and
  was added on 9 December 2026.*

**What this changes for an existing pipeline.** Rows 458, 460, 461, 464 and 466-469 add rows or
families, so a tree with such lines gets a new `findings_fingerprint`, new entries against an
existing baseline (marked `new`), and can newly fail a `--mandate` gate (an RSA-1024 from
`default_bits`, an OpenSSH test key). Row 463 changes the washing family's classification to
`identifier_only`, which is part of `findings_fingerprint`, so a washing tree's fingerprint
changes too.

Also checked, no change needed: `--mandate nist-ir-8547` already follows the final text
(October 2026): RSA-3072 and P-384 get `deprecated_after: 2030-12-31` (row 168, since 0.39.0),
and `--lead-months 50` from 15.11.2026 fails on them.

Positive controls against 0.44.0:
OpenSSH 7fe3b24 coverage 84.88% and certbot 68.00%, the same files read (741, 850) and the same
findings (70, 39; 39 is also what the v0.44.0 tag gives on this checkout today, against the 40
in the 0.44.0 entry); OpenSSH gains 26 family rows from its OpenSSH-format test keys (row 469) and one
MD5 table entry; certbot is identical.

Corpus regression against 0.44.0 (185 repositories, labels of an independent model): the same in
every family of both splits except RSA in `obuchenie`, 30 -> 31 rows where the scanner reports and
the labeller does not, so the script exits 1. That one row is a correct finding the labeller
cannot see, and it is accepted as such: `WithTestData.groovy` in NCANode holds a real RSA-2048
certificate as base64, which row 467 now decodes and which a reader of the text does not see. It counts the classical families only, so rows 463 and 466 do not show in it.
It is disagreement with a model, never recall or precision.

Left open: rows 459 (a DER key as a C byte array), 462 (a QKD key source) and 465
(`cipherSuites` on TLS protocol components); see the release notes.

## 0.44.0

**`qrp-mcp build-gap SCAN.json BUILD_DIR`: a source scan against the build.** Of K
public-key-bearing packages (NuGet, from `*.deps.json`) or modules (Go, from `go version -m`) in a
build output, the source scan named J; the K - J list by name and version; the families in the
build and not in the source scan, and the reverse; and each Go binary's `DefaultGODEBUG` line,
with its cryptographic settings, as the toolchain recorded it. It reads only tables the
toolchain wrote: `*.deps.json`, the .NET metadata tables AssemblyRef, TypeRef and TypeDef
(names, by a reader of ECMA-335 Partition II in the package, no new dependency), `go version -m`
and `go tool nm`. It never reads method bodies, IL or machine code, builds no call graph, and
reads no key size, mode or curve from the build: a parameter appears only where the source scan
had it. A test fails if the module imports a disassembler or an IL reader. The figure is
**robustness on known patterns**, by the fixed name lists in the report, not recall and not
coverage of the build. [docs/build-gap.md](docs/build-gap.md).

Tested on: a real Go binary built at test time (Go 1.22, two local modules, `crypto/tls`); by
hand, a Go 1.26.9 binary with `golang.org/x/crypto` v0.56.0, where the build-only families came
out as the six of the measurement of 04.11.2026 (ML-KEM, X25519, SHA-1, MD5, DES, RC4). The
.NET metadata reader on real compiler output (one net8.0 assembly in the test where the file
exists, and two COM interop assemblies by hand) and on minimal assemblies written by the test; no crypto-bearing .NET publish was
built for this release (no .NET SDK on the build machine), so the .NET K and J are tested on
written fixtures only.

Each row below was reproduced as a failing test before the fix, and each fix was reverted once
to see its test fail.

- **A SHA-2 digest length in a signature's name is not an RSA key size** (row 434, Daniel
  Stokes). paramiko's `SIGNED_RSA_512` (the fixture of an `rsa-sha2-512` signature) gave
  `key_size: 512` on `tests/test_pkey.py:65` and `:202`, so the scan reported RSA-512, weak and
  broken in public, and the CBOM carried `parameterSetIdentifier: "512"`. In a name, a 256, 384
  or 512 after RSA is no longer read as a size when the name runs on before RSA
  (`SIGNED_RSA_512`) or the line names a SHA. Not changed: `bits=512`, `key_size=512`,
  `openssl ... rsa:512` and `genrsa ... 512` still give 512, and the name form still gives
  sizes that are not a digest length (`KEY_RSA_4096`). On paramiko 0e9ccb9 the only change is
  RSA-512 -> RSA; every other finding is the same.
- **A curve on the row is its size** (row 435). `ec.generate_private_key(ec.SECP256R1())` put
  `curve: P-256` on the row, and the finding still said "key size not read", with no EC in
  `algorithm_key_sizes`. A NIST P-256, P-384 or P-521 on the row now gives `key_size` to the
  row, the finding (`EC-256`, `weak_key: false`), the summary and the CBOM
  (`parameterSetIdentifier: "256"` beside `curve: "P-256"`). A tree with such rows gets a new
  `findings_fingerprint`; baseline entries are keyed on the line text and still match.
- **A signing mechanism read from the environment is chosen outside the files** (row 436).
  `hsm.sign(batch, mechanism=os.environ["HSM_SIGN_MECH"])` gave no row and the scan read as 0
  findings. A sign, verify, encrypt, decrypt, derive, wrap or key-generation call whose
  `mechanism`, `algorithm` or `cipher` argument is read from the environment is now a place in
  `chosen_outside_files`, with no family claimed. `mechanism=` outside such a call (a SASL or
  login mechanism) is not.

Positive controls, against 0.43.0 (OpenSSH 7fe3b24, certbot 56ee049, Vault 41e571b): the same
files read (741, 850, 5,434), the same findings (70, 40, 74), the same families and the same
`chosen_outside_files` counts. The only rows that moved are EC, ECDSA and ECDH rows that named a
curve and now carry its size (199, 22, 487); no RSA row's size changed in the three.
Not claimed: any change to how much of a tree's own cryptography is found.

Corpus regression against 0.43.0 (185 repositories, labels of an independent model): the same
disagreement in both splits and every family (395/261 and 71/42), exit 0. It counts families,
so the key-size and curve changes above do not show in it. It is disagreement with a model,
never recall or precision.

## 0.43.0

**`qrp-mcp control PATH --seed N`: a control planted into your own tree.** The tree is copied
to a temporary directory; 9 styles of cryptographic use (direct calls, aliased names, names
built from pieces, calls split over lines, shell commands in strings, cert-manager, Terraform,
Java properties, UTF-16 without a BOM) and 7 kinds of line that name an algorithm without using
it (switched-off flags, deny lists, log strings, variable names, comments, a JWKS key label, an
sshd_config removal list) are planted for RSA, ECDSA and Ed25519 in each language present; the
copy is scanned with the same instrument and every planted line is scored. The same seed on the
same tree plants the same lines (`plan_sha256`). The MCP tool is `run_self_seeded_control`, and
`scan --control-seed N` (and `cbom`) carries the block as `coverage.claims.self_seeded_control`;
every other scan carries `ran: false`. The figure is **robustness on known patterns** for this
version: the denominator is what was planted, and it says nothing about what the tree contains.
So `claims.control.held` stays `false` and nothing in the block feeds the CBOM's
`compositions[].aggregate`, both pinned by a test. The block's shape is published in
[docs/control.md](docs/control.md). The harness is the one written for the measurement of
04.11.2026, moved into the package; on its seven trees it reproduces that round's 0.42.0
results item for item.

On those seven trees at seed 1: planted uses not found 28 of 189 (0.42.0) -> 26 of 189;
decoys reported as a use 50 of 126 -> 23 of 126; rows at `high` on planted lines 100 on uses
and 3 on decoys -> 103 and 0. The rows below were corrected against five of the decoy classes,
so those classes no longer measure the rules independently ([measurement](docs/measurement.md)).

Each row below was reproduced as a failing test before the fix, and each fix was reverted once
to see its test fail.

- **An OpenSSH list that begins with `-` removes every name on it** (row 420).
  `HostKeyAlgorithms -ssh-rsa,ssh-dss` gave a ban for `ssh-rsa` and a DSA reference for
  `ssh-dss`; `KexAlgorithms -diffie-hellman-group14-sha1,...` a DH reference with size 2048.
  sshd_config(5) and kex_assemble_names: the prefix governs the list. `+` and `^` still offer.
  A test that said the opposite (`-ssh-dss,rsa-sha2-512` keeps RSA live) is corrected.
- **A family named only in an assigned variable's name is an identifier** (row 421), for ECDSA
  and Ed25519 as it was for RSA: `ecdsa_fallback_count = 0` was a declaration at medium. Code
  only: a Terraform or config key (`ecdsa_curve = "P256"`) is the setting, and a switch name
  (`CONFIG_ECDSA=y`) stays a declaration of the use. Still counted as named, at low.
- **A switch set off is a ban in Rust, TypeScript, PHP, Java and Go** (row 422):
  `const ECDSA_ENABLED: bool = false;`, `static final boolean ... = false;`,
  `$ecdsaEnabled = false;`, `const ecdsaEnabled = false`, and `= 0`.
- **A string handed to a log or print call is text** (row 423): Rust `log::info!("Ed25519 ...")`
  and TypeScript ``console.info(`ECDSA ...`)`` were calls at high. A call nested inside the log
  call is still a call.
- **A bare name on its own line in a split call** (row 424): `generateKeyPairSync(\n 'rsa',` and
  `getInstance(\n "RSA");` were silent; read as the joined call, at the string's line.
- **.NET and Go lockfiles** (rows 425-428): `*.deps.json` (`libraries` of type `package`),
  `packages.lock.json` and `packages.<project>.lock.json`, `go.sum` (module lines; a
  `/go.mod`-only line hashes a go.mod consulted while resolving, and is not a dependency) and
  `vendor/modules.txt`, the one file under `vendor/` that is read. Formats from their owners'
  documentation, quoted in the test. Vault: 13 more files read (its `go.sum` files), 21 more
  dependency rows.
- **A file hash that survives a line-ending change** (row 429): one commit checked out with CRLF
  and with LF gave different `evidence_file_sha256` for every file. The result now carries
  `evidence_file_sha256_crlf_as_lf` beside it, and each CBOM evidence file
  `qrp:sha256_crlf_as_lf`. The raw digest is unchanged.
- **The CBOM's identity does not depend on the path** (row 430): `serialNumber` is a UUIDv5 over
  the commit pin, the instrument and the findings, not the target path; `metadata.component` is
  named by the directory's own name, with the commit as its `version`. Two byte-identical trees
  at two paths now share it. Not changed: `qrp:coverage:corpus:target` still carries the path as
  given.
- **`expired` is relative to `--as-of`** (row 431), which no longer needs `--mandate`. Without it,
  SOURCE_DATE_EPOCH, else the scan's date at 00:00 UTC (`expired_basis: "scan date"`, was the
  clock, `"scan time"`), so two scans of one tree on one day carry the same certificate rows.
- **A git link checked out as a text file is counted as the link is** (row 432). With
  `core.symlinks=false` (Windows' default) git writes a link as a file holding its target; certbot's
  12 `cert.pem` links were PEM files that did not decode, and its coverage read 68.0 % on Linux
  and 71.2 % on Windows. An index entry of mode 120000 is now listed in `symlinks_not_followed`
  with `checked_out_as_text` and its target, whatever the checkout wrote.

Positive controls, against 0.42.0: OpenSSH and certbot read the same files and give the same
findings; Vault reads 13 more (5,434 of 9,281, its `go.sum` files) with the same findings.
Families are the same in all three. 41 OpenSSH rows (`sshkey_ecdsa_funcs = {`, `SSHFP_KEY_ECDSA
= 3`) moved from declaration to identifier, and one certbot and two Vault log lines to comment.
Not claimed: any change to how much of a tree's own cryptography is found.

## 0.42.0

**From 0.42.0** (core rows of the fix list; the file formats follow below). Each was
reproduced as a failing test before the fix, and each fix was reverted once to see its test fail.

- **A file read only in part is not called read.** The verdict said "This scan read every one of
  the N files" beside a certificate block that did not parse or a device configuration read by
  its words. It now says "This scan opened every one of the N files it was given; K of them were
  read only in part or gave nothing it could decode, each named with a reason" (and "; of those
  read, K ..." after "read X of Y"). A FortiOS backup (`#config-version=`), a Cisco IOS
  configuration (`crypto ikev2|isakmp|ipsec|map`) and a Junos configuration (`[edit security
  ike|ipsec]`) are named in `examined_partly` with the reason `grammar_not_parsed`.
  `coverage_pct` is not changed: it is a reading claim, and the file was read.
  Decision (Stanimir, 04.11.2026): partly read is counted separately. `coverage.scope` carries
  `read_in_part` and `read_in_full_pct` beside `coverage_pct`, the verdict names both, and the
  CBOM and SARIF carry them; `--min-coverage` still measures files opened.
- **PEM inside any text file.** A certificate in a FortiOS `set certificate "..."`, a C# raw or
  verbatim string, a Go raw string, or source concatenated with `+` is parsed, as JSON and YAML
  already were; a block that does not parse is named in `examined_partly`. A private-key block
  whose body is not a key says `key_unread` (medium), never "key material parsed".
- **`weak_key` is `null` when no size was read** for a family with a size table (RSA, DSA, DH,
  the EC families), with "not established" in the reason. It was `false`: "not weak" about a key
  whose size the scan never saw. `weak_count` and severity are unchanged.
- **Sizes read from the key-generation argument**: Node and WebCrypto `modulusLength`, PHP
  `private_key_bits`, Ruby `PKey::RSA|DSA|DH.new|generate(N)`, pycryptodome `generate(N)`,
  OpenSSL 3 `EVP_RSA_gen`, `EVP_PKEY_Q_keygen`, `set_rsa_keygen_bits`, Java
  `RSAKeyGenParameterSpec`, Rust `Rsa::generate` and `RsaPrivateKey::new`, wolfSSL
  `wc_MakeRsaKey`, IKE `modpN` (the smallest group offered on the line), and an RSA JWK's `n`
  (a `kid` label names nothing), .NET `RSA.Create(N)`, `RSACryptoServiceProvider(N)`,
  `RSACng(N)`, `DSA.Create(N)`, and PowerShell `New-SelfSignedCertificate -KeyLength N`. Not
  yet: a size on another line than the family.
- **Windows names that gave nothing**: a CNG identifier string as `BCryptOpenAlgorithmProvider`'s
  algorithm (`L"MD5"`, `TEXT("RSA")`); the digest of `New-SelfSignedCertificate -HashAlgorithm`,
  `signtool sign /fd|/td`, `certutil -hashfile FILE ALG` and `makecert -a` (SHA-1, MD5);
  `new Rfc2898DeriveBytes(...)` without a `HashAlgorithmName`, which defaults to SHA-1;
  `CipherMode.ECB` and `EncryptEcb`/`DecryptEcb` on an object named for AES. A SignTool step's
  `/fd` is its `digest_algorithm`, and a `.ps1`/`.psm1` script's signing steps are listed as a
  `.sh` script's were.
- **Static RSA key exchange in cipher lists set from code**: `SSL_CTX_set_cipher_list`,
  `SSL_CTX_set_strict_cipher_list`, `wolfSSL_CTX_set_cipher_list`, Java
  `SSLParameters.setCipherSuites`, Node's `ciphers:` option and Ruby's `ctx.ciphers =` are cipher
  settings, as Python's `set_ciphers` already was; `AES128-SHA` there is `static_rsa_kex`.
- **A TLS method function pins its version**: OpenSSL `TLSv1_method()` / `TLSv1_1_client_method()`
  / `SSLv3_method()`, Node `secureProtocol: 'TLSv1_method'`, wolfSSL `wolfTLSv1_client_method()`
  are `protocols` rows, deprecated where the version is. `TLS_method` and `SSLv23_method` pin
  nothing. Also: PyNaCl `nacl.bindings.crypto_sign_keypair()` is Ed25519, and Ruby
  `OpenSSL::PKey::DH.new|generate(N)` is DH with its size.
- **A linked directory that points into the scanned tree** no longer stops the verdict from
  accounting for every file: the walk entered its target under its own name, and the verdict
  says so ("alias/ points into the scanned tree (real/), which was walked"). A link outside the
  root still does.
- **Misread names**: `signtool sign /f codesign.pfx` is one SignTool step, not also Apple's
  `codesign` (the command is now the word followed by an option); a variable named
  `implicitSha1 = ...` is an `identifier`, not a SHA-1 call.
- **Switched off is not a use**: `echo "USE_ML_KEM_768=false" >> ...`, a SCHANNEL key with
  `"Enabled"=dword:00000000`, `Disable-TlsCipherSuite`, `Disable-TlsEccCurve` are bans, and no
  longer raise readiness.
- **Round-3 schemes by their libraries' names** are their own families, `superseded`: Bouncy
  Castle's `crystals.dilithium` classes ("Dilithium round 3") and liboqs's `OQS_SIG_alg_sphincs_*`
  ("SPHINCS+ round 3"). They were ML-DSA and SLH-DSA, `pqc_ready`.
- **A suppression can expire.** `qrp:ignore-next-line RSA until=2027-06-30 owner=j.doe <reason>`:
  `until=` and `owner=` may stand anywhere after the family. Through that day the marker
  suppresses and the suppression carries both; after it the occurrence is back in `evidence` and
  the marker is in `markers_not_applied` with "expired on <date>" (a SARIF notification on its
  line). A `until=` that is not a date does not apply. A reason that calls itself temporary
  ("temporary", "for now", "interim") with no date still applies and is listed in
  `markers_flagged`: it cannot expire. The date is compared with the day the scan runs.
- **Closure: a family that stays in the file is changed, not closed.** A verifier that keeps an
  Ed25519 branch beside the new ML-DSA one was "2 closed" with Ed25519 [2, 2] per family. An
  occurrence that left a file in which the second run finds its family again is now paired with
  that occurrence under `changed`, and the statement ends with the families not down to 0.
- **Crypto libraries a Dockerfile installs** with `apt-get|apt install`, `apk add` or
  `dnf|yum|microdnf install` (OpenSSL/libssl, GnuTLS, NSS, libsodium) are `dependencies` with
  `basis: os_package`, and the version apt or apk pins with `=`. Declared, not observed. They
  were read and gave nothing.
- **Misreads**: `createECDH('secp256k1')` is ECDH, not ECDSA; camelCase `RsaSha256` is not a
  DNSSEC algorithm; UTF-16 is read with or without a byte-order mark (Cyrillic comments, a PEM
  saved by PowerShell `Out-File`).

**From 0.42.0 (file types and grammars)**, rows 225–228, 303–306, 308, 309, 311, 313, 332, 334–337,
340, 342, 346–349, 352 and 386–388 of the fix list. Each format's settings and values are quoted
from its vendor's documentation in the test that pins it, and each fix was reverted once to see
that test fail.

- **Types that were "type not claimed" and are now read.** `.bash`/`.zsh`/`.ksh`, `.bat`/`.cmd`,
  `.mk`, Visual Basic `.vb` and F# `.fs`/`.fsx`, PowerShell data `.psd1`; `.reg` exports (UTF-16
  with a BOM included); certreq `.inf`, MSBuild `.vcxproj`/`.props`/`.targets`, WiX `.wxs`;
  `web.config`, `app.config`, `machine.config`, `applicationHost.config` and their transforms (by
  name: not every `.config`); Postfix `main.cf`/`master.cf`; ESP-IDF `sdkconfig*`; Helm `.tpl`
  and `.gotmpl`; `openid-configuration`; Gradle scripts of any name, `.gemspec`, `.podspec` and
  SwiftPM `Package.resolved` as manifests. Scripts and MSBuild files are read for signing
  commands as `.sh` was. Limits: VB's `'` and batch `::` comments are not told from code.
- **Formats read from their bytes or structure.** `.snk` strong-name keys (CryptoAPI RSA1/RSA2
  BLOB: RSA and its size); OpenPGP keys in `.asc`/`.gpg`/`.pgp`/`KEYS` (RFC 9580 key packets:
  family, size from the first MPI, curve from its OID, secret keys as key material); Apple
  `.plist`, XML or binary (ATS `NSAllowsArbitraryLoads`, `*MinimumTLSVersion`, DER keys and
  certificates in values); WireGuard (each section is X25519, fixed by the protocol; whether a
  peer sets a PresharedKey is said; the PrivateKey is key material); BIND `K*.key`/`K*.private`,
  `dsset-*`, `db.*` and a `.db` that starts like a zone file (an RSA DNSKEY's size from its RFC
  3110 key field). A file in one of these formats that does not parse is listed as not decoded.
- **TLS versions in more spellings**: Ingress-NGINX `ssl-protocols`, Istio `TLSV1_0`, Traefik
  `VersionTLS10`, Dovecot `ssl_min_protocol`, OpenVPN `tls-version-min 1.0`, Kafka and ZooKeeper
  `ssl.enabled(.)protocols`/`ssl.protocol`, MySQL `tls_version`, Postfix `smtpd_tls_protocols`
  (with `!` and `>=`), FortiOS `tlsv1-1`/`tls1-1`/`TLSv1-1`, Vault `"tls10"`.
- **IKE key exchange groups by number** (IANA IKEv2 Transform Type 4): FortiOS `set dhgrp`, Cisco
  IOS XE `group` in a `crypto ikev2 proposal`, Junos `dh-group groupN` and PFS `keys groupN` —
  each group a row with its family and size. IKE authentication by signature: Cisco `rsa-sig`,
  Junos `authentication-method rsa-/dsa-/ecdsa-signatures-NNN`.
- **Settings that switch protection off**, each a TLS place and its own CBOM component, never an
  algorithm use: Vault `tls_disable` and Helm `global.tlsDisable`, .NET
  `DontEnableSchUseStrongCrypto=true`, FortiOS `strong-crypto disable` and
  `ssl-static-key-ciphers enable` (static RSA key exchange), Kafka's empty
  `ssl.endpoint.identification.algorithm` and ZooKeeper `ssl.hostnameVerification=false`.
- **FortiOS firmware defaults.** A backup omits settings at their default. Where a section it
  carries omits `ssl-static-key-ciphers`, the SSL VPN `ssl-min/max-proto-ver`, or a phase1 entry
  omits `dhgrp`, the FortiOS 7.6.4 CLI reference's default is applied (`basis: firmware_default`,
  with the URL and the quoted row, beside the backup's own firmware version). Defaults the
  reference says "may differ between models" (`strong-crypto`, `ssl-min-proto-version`,
  `admin-https-ssl-versions`) and every other omitted setting are listed as not evaluated.
- **Names that were not in the vocabulary**: phpseclib's `RSA::createKey(N)` (with its size) and
  its `\phpseclib3\Crypt\RSA|DSA|DH|EC` classes; EC J-PAKE (RFC 8236; Mbed TLS `ecjpake`,
  `CONFIG_MBEDTLS_ECJPAKE_C`); Caddy `key_type`; PostgreSQL `password_encryption = md5` and a
  `pg_hba.conf` `md5` method; OpenVPN `auth SHA1` and `dh <file>`.

**After the merge** (rows that touched the TLS rules of both parts). Each was reproduced as a
failing test, each fix reverted once to see its test fail, and each meaning is quoted from the
vendor's documentation in the test.

- **TLS versions set from code**: .NET `SecurityProtocolType.Ssl3|Tls|Tls11` (C# and PowerShell
  `[Net.SecurityProtocolType]::Tls`), Java `setEnabledProtocols`, `SSLParameters.setProtocols` and
  the `jdk.tls.client|server.protocols` properties, Ruby `ssl_version = :TLSv1`, the Rust openssl
  crate's `SslVersion::TLS1_x`/`SSL3`, rustls `version::TLS12|TLS13` and mbedTLS
  `MBEDTLS_SSL_VERSION_TLS1_x` are `protocols` rows, deprecated where the version is (rows 378,
  406, 409, 411).
- **Static RSA key exchange and classical groups in more configurations** (rows 339, 343): a YAML
  list under Envoy's `cipher_suites`/`ecdh_curves`, Istio's and Traefik's `cipherSuites` and
  Traefik's `curvePreferences` is read item by item with its key; Ingress-NGINX `ssl-ciphers` and
  `ssl-ecdh-curve`, Dovecot `ssl_cipher_list` and `ssl_curve_list`, MySQL `ssl_cipher` and Kafka
  `ssl.cipher.suites` are cipher or group settings. `AES128-SHA` there is `static_rsa_kex`, and
  `P-256`, `CurveP256` or `X25519` is a classical group offered on its own. Limit: in a YAML list
  the hybrid and the classical group sit on different lines, so `fallback_beside_hybrid` does not
  pair them. F5 BIG-IP's `P256` is not read (its syntax was not checked against F5's documents).
- **`java.security` disabled-algorithm lists are bans on every line** (row 222).
  `jdk.tls.disabledAlgorithms` and `jdk.certpath.disabledAlgorithms` continue over lines ending
  in `\`, as the JDK's own file writes them; only the first line holds the word "disabled", so
  `MD5withRSA`, `3DES_EDE_CBC` and `ECDH` on the lines after it were read as uses. Every line of
  the two properties is now a ban, the TLS versions the TLS list names are banned `protocols` rows,
  and `java.security.<anything>` (an alternate file applied with `-Djava.security.properties`) is
  read by name. Not done: `-D...=${VAR}` as a choice made outside the files.
- **TLS group constants** (row 419): mbedTLS `MBEDTLS_SSL_IANA_TLS_GROUP_*`, wolfSSL
  `WOLFSSL_ECC_*`, BoringSSL `SSL_GROUP_*` and rustls `kx_group::*` name TLS groups; a classical
  one is a `tls_groups` row, and beside a hybrid on its line it is the hybrid's fallback. A
  `#define` or enum line defines the name and is not read. `wolfSSL_CTX_set_groups_list`'s string
  is not read.
- **strongSwan's `ecp256-ke1_mlkem768` is one hybrid** with both halves (P-256 and ML-KEM-768), an
  RFC 9370 additional key exchange (row 345). In the CBOM the hybrid depends on its ML-KEM-768 half only:
  the IKE row for `ecp256` is family EC, not ECDH, so the classical half is not linked to it. `ssh-mldsa44-ed25519` (row 353) is not added: the
  SSH ML-DSA draft names only `ssh-mldsa-44`, `-65` and `-87`.
- **A device configuration read in part says what was read and what was not** (rows 229, 333,
  re-checked after the formats rows). FortiOS `set dhgrp` and three firmware defaults, Cisco IOS XE
  `group` in a `crypto ikev2 proposal` and Junos `dh-group` are read now, so "group numbers ... are
  not parsed" was no longer true. The files stay `grammar_not_parsed` (which proposal a tunnel
  uses is still not parsed), and each `examined_partly` entry carries `read` and `not_read`.

On the corpus of 185 public repositories (disagreement with a model, never recall or precision),
against 0.41.0: on the 140 training repositories the scanner is silent on 395 chunks where the
labeller sees a named algorithm (404 before) and reports on 261 where the labeller does not (244
before); on the 45 held out, silent on 71 (71 before) and reporting on 42 (40 before). All 19 more of the second kind are
certificates in source strings, now decoded (row 301): the labeller reads the text, and the RSA
or ECDSA key inside a base64 block is not named in it. The regression script exits 1 on that
rise; each of the 19 was checked to be a line of a certificate block before release.

## 0.41.0

**From 0.41.0**, a batch of the fix list (rows 160, 196, 200–206, 208–211, and six rows from a
comparison with another scanner on Hyperledger Fabric). Most were places where the output said more
than the scan had seen. Each was reproduced as a failing test before the fix, and each fix was
reverted once to see its test fail.

- **An unread certificate is not an absent one** (row 200). nginx naming its certificate and key
  at paths outside the tree (`ssl_certificate /etc/...`) left `by_role.signature` at `none_found`.
  The places are now in `tls_termination.authentication_not_read` (nginx `ssl_certificate[_key]`,
  Apache `SSLCertificate[Key]File`, HAProxy `crt`), and the signature part reads
  `not_established` with the reason. A named file whose name is among the files read counts as read.
- **The headline shows the split** (row 200). Beside `pqc_readiness`, `summary.readiness_by_role`
  gives the key-establishment and signature values and `roles_differ`. The headline word itself is
  unchanged.
- **The `--mandate nist-ir-8547` gate counts 2030** (row 160). It counted the disallowance
  (2035-12-31) while `next_deadline` said 2030-12-31; it now counts the deprecation
  (`gate_counts: deprecated_after`). ⚠️ This changes exit codes: from November 2026, with
  `--lead-months 50` or more, a run that passed now exits 1.
- **A gate over files not read is not a pass** (row 204). Where it would pass while files went
  unread (a `.jar`, a `.so`), `gate` reads `not_established` and `gate_not_established_because`
  gives the count. The exit code of that case stays 0, as for a pass; a fail is still a fail.
  **`--min-coverage PERCENT`** (with `--mandate`) makes it a failure: when fewer than PERCENT of the
  files present were read (`coverage.scope.coverage_pct`), the gate is `fail`, exit 1, and
  `gate_failed_because` says how many files were not read. Without the flag nothing changes. It is
  a command-line option only (not in `.qrp.toml`, and the MCP tools have no gate).
- **A switch set off is not a use** (rows 203, 196). `USE_RSA = False` and Kconfig
  `CONFIG_ECDSA=n` are bans now, as `!MD5` is; switched on they are uses as before. A list named
  LEGACY (`LEGACY_ALGS = ["RSA-PSS", "DSA"]`) is an identifier row: low, not counted in the
  headline or `by_role`.
- **AWS KMS `RSAES_OAEP_SHA_1|256` is a key spec** (row 208), as `KeySpec.RSA_2048` was: RSA key
  transport beside an ML-KEM key no longer leaves key establishment reading `pqc_ready`.
- **The parameter set against the profile** (row 210). Under `--profile au-ism` (and `us-cnsa2`),
  an ML-KEM or ML-DSA finding whose parameter set the document limits carries
  `profile_parameter_sets` with the document's words (ML-KEM-768: "will not be approved beyond
  2030"), on the finding and on its part in `by_role`. Under `--mandate cnsa-2.0` such an
  occurrence gets the status `parameter_set_not_in_mandate`, with no deadline; the gate is not
  moved by it. The classification stays `pqc_ready`.
- **The size and use beside the algorithm** (rows 201, 205, 209, 211, 196). In a Terraform or
  configuration block: Vault `key_bits`, Azure Key Vault `key_size` and `key_opts`, AWS KMS
  `customer_master_key_spec = "RSA_3072"` and `key_usage`, a Vault root or intermediate CA (whose
  key signs); on the line: `CONFIG_..._RSA_LEN=2048`, `"rsa2048"`. Fabric CA's
  `keyrequest: algo/size` and cfssl's `"key": {"algo", "size"}` give the family and the size (ECDSA
  256/384/521 as P-256/P-384/P-521). An INI section header now ends a block.
- **Hyperledger Fabric's BCCSP** gives ECDSA and its curve: `Default: SW` with `Security: 256|384`
  is P-256 or P-384 (Fabric `bccsp/sw`, v2.5.9); `Default: PKCS11` the same with `key_held: hsm`.
- **PEM inside JSON and YAML is parsed**: a certificate in a JSON string (`\n` escapes, as in a
  Fabric connection profile) or an indented YAML block scalar is a row at its BEGIN line, a key's
  family joins its embedded-key row, and a block that does not parse is listed with its reason.
- **The CBOM primitive of RSA and EC follows the role**: all signature → `signature`; all key
  establishment → `key-agree` for EC, `pke` for RSA; undetermined or mixed, EC is `unknown`
  (it was `pke`) and RSA stays `pke`.
- **IBM MQ `.mqsc` is read** (row 202): a channel's `SSLCIPH(TLS_RSA_WITH_...)` gives RSA key
  establishment. An empty `SSLCIPH` (a channel without TLS) is not detected.
- **`bind ssl ...` is not an HAProxy listener** (row 206): NetScaler-style `bind ssl profile` lines
  read as "TLS is terminated here (HAProxy ...)". The algorithms on them are found as before;
  `ns.conf` itself (front end and back end, its curve names) is not read.

⚠️ What is not claimed: no detection figure in this README was re-measured.

## 0.40.1

**From 0.40.1**, on Windows a file reached through a link swapped in after the walk is refused
when it lies outside the scanned tree (row 150, the last three tests). Windows has no `dir_fd` and
no `O_NOFOLLOW`, so the open still follows the link; the opened handle is then asked where it ended
up (`GetFinalPathNameByHandleW`) and the file is named in `unreadable_files` instead of read. A link
that stays inside the tree is read as before. Run on Windows (Python 3.12): the whole suite passes,
and with the check removed exactly these tests fail. Nothing changes on Linux or macOS, and no
detection figure moves.

## 0.40.0

**From 0.40.0**, a batch of the fix list (rows 99, 107, 109–112, 115, 117, 129, 150, 152, 154). Each
was reproduced as a failing test before the fix, and each fix was reverted once to see its test fail.

- **`scan` masks quoted lines by default** (row 152), on stdout, in `--out` and in `--format sarif`,
  as `cbom` has since 0.16.0. The file a client sends for a report is exactly `scan --out`, and it
  carried whole lines unless the command said otherwise. `--level full` (or a level in `.qrp.toml`)
  still gives the whole line. What is found does not change, only how a line is quoted.
- **A classical fallback beside a hybrid is marked** (row 99). `X25519MLKEM768:X25519` and
  `X25519MLKEM768` read the same; now the finding carries `fallback_beside_hybrid`, the summary
  `by_role.key_establishment.fallback_beside_hybrid`, and the CBOM `qrp:fallback_beside_hybrid`.
  X25519 counts as classical in both cases, as before.
- **A pinned image whose support is not established does not headline a hybrid** (row 117), when
  every use of the post-quantum family is such a place; a Dockerfile `FROM` is now a pin too
  (row 110), named beside the groups and joined to nothing, since it mounts nothing.
- **Commented settings are not settings** (row 107): `# ssl_protocols TLSv1` no longer makes a
  protocol asset. On OpenSSH and certbot the findings, the families and the verdict are the same
  as in 0.39.0.
- **Libreswan `ppk=` other than `insist` is optional** (row 109), checked against ipsec.conf(5)
  of v3.32, v4.0 and v4.12; Caddyfile `curves` / `protocols` are a TLS place (row 111); TPM 2.0
  names (`TPM2_ALG_RSA`, `tpm2_createek -G rsa`) are found (row 115); an EC family whose every line
  names a curve is a component such as `EC-P-256` in the CBOM (row 129).
- **The weak-key bound is said where the check ran** (row 154): `weak_key_check` gives the bound
  (256), how many keys were checked and "checked up to 256"; `null` when no EC key was read.
- **CODEOWNERS handles are masked** at `masked` and `trimmed` (row 112).
- **Windows** (row 150): a key file without an extension and with CRLF endings was never opened,
  and `files_left_out` used the OS separator; both fixed. Three tests still could not pass there:
  Windows has no `dir_fd` and no `O_NOFOLLOW`, so a link swapped in after the walk was followed
  (closed in 0.40.1, above).

On the corpus of 185 public repositories the disagreement with the labelling model is unchanged in
both splits (A' 404 / 71, B' 244 / 40); that is disagreement with a model, not recall or precision.

## 0.39.0

**From 0.39.0**, rows 179–185 of the fix list: what a reader of the CBOM alone could not get.
Every field below is in the scan JSON and in the CBOM, through `qrp-mcp cbom` and `export_cbom`.

- **DH, DSA and EC below their minimum are weak keys** (row 179, found in our own probe of
  31 Oct 2026). `dh.generate_parameters(key_size=512)` was read as DH-512 and reported
  `weak_key: false`, severity high, beside a critical RSA-1024: the check covered RSA only, and no
  other family's size was parsed. Each family is now held to its own minimum — RSA, DSA and
  finite-field DH 2048 bits, the EC families 224 — and the reason names the table.
- **A JCA size on the `getInstance` line** (row 180). `getInstance("DH"); g.initialize(512);` gave
  DH with no size; that branch now reads `.initialize(N)` for RSA, DSA and DH, as the other rules
  did. A size set on another line is still not read.
- **`undetermined`, said** (row 181). An RSA, DSA, DH or EC occurrence whose line gives no size
  has `key_size: "undetermined"` in the evidence instead of no field; a curve or a parameter set
  already names the size. In the CBOM every RSA, DSA, DH and EC component has `qrp:key_size`:
  the size, `undetermined`, `set by the curve …`, or `several: see qrp:observedKeySizes`.
- **The classical status, with its source** (row 182). `classical_status` on the finding (for its
  smallest size) and `qrp:classical_status` / `qrp:classical_status_source` on each CBOM component
  (for that component's own size): `broken_in_public` at or below 795 bits for RSA, DSA and DH — a
  795-bit RSA modulus was factored and a 795-bit prime-field discrete logarithm computed in public
  (ePrint 2020/697); that key itself was not — `disallowed` below the minimum of NIST SP 800-131A
  Rev. 2 (March 2019), Tables 2, 4 and 5, `acceptable` for RSA at 2048 or more, and
  `meets_minimum_length` for DSA, DH and EC at the minimum, because the scan reads one number:
  len(q), the (L, N) pair, SP 800-56A conformance and whether a curve is a listed one are not
  read. `undetermined` where no size was read. Not on a post-quantum or fixed-size component
  (X25519, Ed25519): SP 800-131A Rev. 2 sets no size for them. Every one of these is still
  quantum-vulnerable; the status is the classical question only.
- **Present, not enabled** (row 183). OpenSSH compiles XMSS only when `WITH_XMSS` is defined, and
  its build files never define it (checked at V_9_9_P1: every XMSS file and the XMSS entries of
  `keyimpls[]` sit under `#ifdef WITH_XMSS`; configure.ac and Makefile.in do not name it). Where a
  tree has preprocessor conditions on `WITH_XMSS` and no other line in any file names the macro,
  the XMSS finding carries `not_enabled` (CBOM: `qrp:not_enabled`), keeps `pqc_ready` — that is
  about the algorithm — and is no longer counted in `pqc_readiness` or `by_role`. On OpenSSH 9.9
  the signature part goes from `hybrid_partial` to `classical_only`. One switch, verified at the
  source; other build switches are not judged.
- **The role reaches the CBOM** (row 184). Until now `role` stopped at the scan JSON, and RSA
  arrived in the CBOM as `primitive: pke` only. `qrp:role` is one value per occurrence, in the
  order of `evidence.occurrences` — `signature`, `key_establishment`, `undetermined`, or `not
  read` — on RSA and EC components; read from one line, with the limits measured under *The role
  of an RSA or EC line*.
- **ML-KEM offered or preferred** (row 185). Where ML-KEM sits in an SSH `KexAlgorithms` list or a
  TLS group setting, the occurrence carries `order` (setting, position, `of`, `first`,
  `preferred`, whose list it is; only the setting's value is read, not the rest of the line) and the finding `negotiation`; in the CBOM, `qrp:negotiation`
  per occurrence. For SSH, RFC 4253 §7.1: the first algorithm on the client's list that the
  server also supports is chosen, so the head of an `sshd_config` list is the server's preference
  and not what a connection uses. `+` (appended to defaults) gives no position. For TLS only the
  position is stated: who decides is the library's setting, not read. Without such a list:
  `seen in code only`. No connection is made.

## 0.38.0

**From 0.38.0**, the fixes promised in public comments and the rows of the fix list since 0.37.0:
- **`--mandate nist-ir-8547` follows the final NIST IR 8547 (October 2026).** Every
  quantum-vulnerable signature and key establishment is deprecated after 2030 and disallowed
  after 2035, whatever its strength; the November 2024 draft spared RSA-3072, P-256 and Ed25519
  the 2030 date. X25519 and X448 get their strength from their names. The classical half of a
  hybrid group on the line that names it (`X25519MLKEM768`) is `composite_allowed` (section
  3.2.1) and not HNDL-exposed; a classical group offered on its own in the same list
  (`X25519MLKEM768:X25519`) keeps its dates. The block names the date the gate counts
  (`gate_counts`, `next_gate_deadline`) beside `next_deadline`, the earliest date of any clause.
  The gate itself still counted the disallowance, as before (until 0.41.0, which counts 2030).
- **A fingerprint of the findings beside the file's digest** (row 178, from Mark McGovern's
  reply): see *Without an agent*. Two scans of one commit now print the same `findings sha256`
  and, as before, different file digests.
- **The pinned version travels** (row 165). A dependency row has `version` where
  the manifest pins one (`cryptography==45.0.4` in requirements.txt or go.mod, a single `==` in
  pyproject.toml or a Pipfile); a range is not a version and gives none. The CBOM `library`
  component carries it as `version`, or `qrp:versions_pinned` with every pin where manifests
  disagree. Which default key exchange a library version brings is not resolved.
- **Python's `ssl.TLSVersion`** (row 166): `ctx.minimum_version = ssl.TLSVersion.TLSv1_3` is a
  protocol row and a TLS place, as pyOpenSSL's `set_min_proto_version` already was.
- **A TLS default is said, not left blank** (rows 164, 167). Where the tree
  configures TLS and no file sets a group or curve, `tls_termination.key_exchange` says the
  library's default applies and is not resolved, with the library versions the manifests pin;
  each TLS protocol asset says `key_exchange: "library default, not resolved"` (in the CBOM,
  `qrp:key_exchange`). Where no key-establishment family was found either, the headline is
  `not_established` with that reason instead of `unknown`, which now means only that nothing was
  found; `by_role.key_establishment` says `not_established` too. The default is not computed from
  the version: OpenSSL 3.5 offers a hybrid first, earlier versions a classical group, and what a
  deployed build does is not in the files.
- **An occurrence nobody owns is said** (row 174, Michael Wegger). With a CODEOWNERS file, each
  occurrence in a path no line covers carries `unowned_by: <that file>`, `codeowners.unowned`
  counts and lists them, and the CBOM occurrence reads `[owners: none per <file>]`. Owners are
  still the file's assumption, not a fact.
- **An AWS TLS policy the table does not hold is named** (row 175, Tokunbo Taiwo). An
  `ELBSecurityPolicy-*` name set as `ssl_policy`/`SslPolicy` that is not in the table is a TLS
  protocol asset with `policy_known: false` and "not determined" versions and groups; the
  listener is a TLS place, and the headline is `not_established` naming the policy. It claims
  no algorithm. Before, the listener dropped out: 0 findings, "read every one of the 1 files".
- **A declaration says where it is imported** (row 157, Caleb Montour, Magpie Projects). A PyPI
  or npm dependency row gets `imported_in` (the first ten `path:line`), `imported_count` and
  `imported`, a sentence the CBOM occurrence carries too; it stays `declared_dependency`, because
  an import does not say which algorithm a call uses. These are read from other files, so they are
  not part of the row's identity in `closure` or a baseline. `dependencies_not_in_table` lists the packages requirements.txt, pyproject.toml, Pipfile
  or package.json declare that the library table does not hold: whether they carry cryptography
  (a provider's SDK doing TLS inside) is not determined. Lockfiles are not listed there.
- **The size beside the algorithm, and a choice made outside the files** (rows 156, 176, Peter
  van Walsem). `algorithm: RSA` with `key_size: 2048` in the same YAML block, or Terraform's
  `algorithm = "RSA"` with `rsa_bits = 4096`, now gives the size. A cryptographic setting whose
  value is read at run time -- `set_ciphers(os.environ[...])`, `JWT_ALGORITHM: ${{ vars.X }}`,
  `$VAR` or `${VAR}` in a file -- is listed in `chosen_outside_files` with the setting and where
  the value comes from (counted in the CBOM as `qrp:chosen_outside_files:count`); no family is
  claimed for it, and what the environment holds is not read. Its quoted line follows `--level`.
- **RSA-OAEP encryption is key establishment** (row 161, Joeri Barbier). pyca's
  `pub.encrypt(k, padding.OAEP(...))` was `role: undetermined`, because the rule's description
  ("signature or padding name") was read as a signature signal beside the line's OAEP; it no
  longer is, so the line is key transport and, under `--mandate`, HNDL-exposed. On the four
  control trees one line moved the other way: paramiko's `padding=padding.PKCS1v15(),` is now
  `undetermined` (PKCS#1 v1.5 pads both encryption and signatures; it was `signature` only by
  that description).
- **A group setting's family comes from its values** (row 172a). `ssl_ecdh_curve MLKEM768;`, a
  post-quantum group alone, reported ECDH because the directive is called `ecdh_curve`, and read
  `hybrid_partial`. On a group setting whose values name no classical elliptic-curve group, ECDH
  is not reported; `secp384r1` and `X25519MLKEM768` keep it.
- **A recoverable key flags its own signature** (row 155). A self-signed certificate whose key is
  `4*G` gave `EC-384` critical and `ECDSA-384` not weak, one key in two rows. Where the
  certificate's self-signature verifies, the signature's family is flagged too, saying it is the
  same key; a certificate signed by another key leaves the issuer's signature as it was.
- **How each occurrence was found reaches the CBOM** (row 149). `qrp:evidence_kind` on a
  component lists, per occurrence and in order, `call`, `declaration`, `import`, `reference`,
  `default` or an asset's basis, as `qrp:confidence` lists the levels; a CycloneDX 1.6 occurrence
  takes no properties of its own.

## 0.37.0

**From 0.37.0**, the work of releases A to E and of round 3 (the commits after `v0.36.0`):

- **For CI.** `qrp-mcp scan PATH --format sarif` writes SARIF 2.1.0; every file not read is a
  notification with its reason. `qrp:ignore <family> <reason>` and
  `qrp:ignore-next-line <family> <reason>` suppress a row, which is listed and counted, never
  dropped; a marker without a family and a reason does not apply and is listed. `--write-baseline`
  / `--baseline` mark rows new or baselined, and the counts are in `coverage.baseline`. A
  `.qrp.toml` (profile, level, exclude, baseline, mandate, lead_months) is read unless
  `--no-config`; the command line wins. `--mandate cnsa-2.0|nist-ir-8547` gives each
  quantum-vulnerable occurrence its dated clause and `hndl_exposed`, and with `--lead-months`
  the run exits 1 when a deadline falls inside the lead time. On Python 3.10 `tomli` is a
  dependency, so `.qrp.toml` is read there too.
- **The document names the code that ran.** `version` is the running code's, and a disagreeing
  installed distribution is said beside it; `instrument.revision` gives the commit or the absence
  of one in words; `dirty` looks at the package directory only. The CBOM is byte-identical across
  two runs over one tree: its timestamp is `SOURCE_DATE_EPOCH`, else the commit time of a clean
  checkout, else absent. Every file the evidence cites carries its SHA-256. An installed wheel
  built from a git checkout names the commit it was built from (`source_commit.basis:
  built_from`, `revision: "<commit> (built from)"`); one built without git still says
  `no_checkout`. Two runs of wheels built from one commit can be compared by `prove_closure`.
- **Reports in the tree are not cryptography.** A CycloneDX document, a qrp-mcp result, a SARIF
  log, a baseline and a `.qrp.toml` are named as report documents and not matched; a CycloneDX
  document another tool wrote is listed as a supplier's declaration, for `--ingest`.
- **The CBOM carries more.** OID, NIST and classical security levels, `cryptoFunctions` and the
  curve on algorithm assets; one component per key size or parameter set, with the key length
  wherever the files give one; a hybrid as a component that depends on its two halves; one
  library component per bom-ref however the manifests spell it; certificates, parsed with
  `cryptography`, as certificate assets with their subject key nested; `non_security_use` on the
  occurrence. From 0.40.0 (row 129) the curve also comes from code: an EC, ECDSA or ECDH row whose
  line names exactly one NIST prime curve (`ec.SECP256R1()`, `prime256v1`, `elliptic.P384()`,
  `secp521r1`) carries `curve`, and its component the field; two curves on one line name none.
- **Every occurrence carries a confidence** (high, medium, low) and its basis, in the scan
  JSON, SARIF (`rank`) and the CBOM; see *How sure the scan is of each occurrence*.
- **Detection.** Algorithm names from the IANA SSH, TLS, JOSE and COSE registries, OpenSSH's
  and OpenSSL's own name lists and PEM labels; a family as a component of an identifier, in a
  file with other cryptography, at low confidence; XML-DSig URIs, pyOpenSSL types, DH-parameter
  calls, key specs, COSE constants and SSH key-exchange messages; Jinja templates, SSH key file
  names, key types in tasks, DH parameters and sshd RSA options in configuration; Rust types and
  variants; cipher strings split at `+`, GnuTLS priorities and C suite tables; curl's crypto API
  by its prefix; OpenSSL's curves API as EC key agreement and `ffdhe*` as DH; dependencies in
  `pyproject.toml` and `Pipfile`, as requested; `crypto-js`; algorithm settings in `.properties`
  joined to `getProperty` (a fallback default is low); key-type values in a key-type context;
  `usedforsecurity=False` as the role `non_security_use`; sops, age and OpenPGP secrets at rest,
  with HNDL; uses reached through an alias, folded literals or another file's constant.
- **Read as what they are.** A Go `func` signature is a type reference; a suite part or key-type
  value in a comment is a comment; libcrux's `DsaXof` and an ML-DSA component are not DSA, a
  KEM's DH is not DH; the JDK's `EdECKey` is EdDSA; a Python test whose docstring says an option
  is removed or disabled is a rejection test, and an expected error message is text; an OpenSSH
  `.cert` and a DER request are not unparsed certificates. ECDSA and EdDSA names are not DSA:
  .NET's `eCDsa`, `testEcDsa256`, `EdDSA25519`; nor is the signature encoding DSA and ECDSA
  share, pyca's `encode_dss_signature`, `DssRawSignatureVerifier`, .NET's `DSASignatureFormat`.
- **Identifier rows never move the headline.** A family whose every use is an identifier row
  stays a finding, marked `identifier_only`, and is not counted in `pqc_readiness` or `by_role`;
  identifier rows set no RSA or EC role. In SARIF an identifier row is a `note`, as a comment
  is, and `--mandate` gives it no clause, so it counts in no block and trips no gate.
- **Speed.** One search per file finds the lines a rule could match; files are read in parallel
  (`QRP_MCP_JOBS`); a compiled line gate, `qrp-mcp-core`, is used when installed
  (`QRP_MCP_CORE=0` turns it off; the answers are the same); the rules' compiled form is cached on
  disk (`QRP_MCP_CACHE=0` turns it off); the MCP SDK and pydantic are no longer imported on the
  scan path. `qrp-mcp-core` installs with qrp-mcp, as a wheel, on CPython for Linux x86_64 and
  aarch64, macOS x86_64 and arm64, and Windows AMD64 and ARM64; elsewhere qrp-mcp is pure Python.
  On an Intel i5-3340M (warm median): with the core, curl takes 1.35 s and OpenSSH 2.20 s, faster
  than qScan 0.12.0 (4.16 s, 2.32 s) and slower than cipherscope 0.3.0, which is compiled (0.94 s,
  1.10 s). Without it, curl takes 3.48 s and OpenSSH 4.02 s: still faster than qScan on curl, and
  slower than qScan on OpenSSH. How it was timed is in *How it is measured*.

⚠️ What is not claimed here: a detection figure. The rules of round 3 were written against corpora
read for that purpose; what they do on code nobody has read is what the final judgement of 0.37.0
measured, and its results are in *How it is measured*.

## 0.36.0

**From 0.36.0**, after a measurement of 23 Oct 2026 that took the names each crypto library
publishes in its own public headers (OpenSSL, BoringSSL, Mbed TLS, wolfSSL, libsodium, liboqs,
NSS, GnuTLS, libgcrypt, libssh2) and from registries and language APIs (JCA/Bouncy Castle, Go,
.NET, Rust, Python, IANA TLS/SSH/DNSSEC/JOSE/COSE), and ran every name through the scanner. Rules
written from examples found the examples; the names below were missed:

- **An algorithm as a whole part of a library identifier.** A name that starts with a prefix the
  library owns is split at `_` and case changes, and each part that names an algorithm reports
  its family: `GNUTLS_SIGN_DSA_SHA256`, `GCRY_MD_SHA1`, `LIBSSH2_HOSTKEY_HASH_MD5`,
  `PSA_WANT_ALG_*`, `OPENSSL_NO_DSA`, `RSA_R_*` error codes, `d2i_DSAPublicKey`,
  `PEM_write_bio_RSAPrivateKey`, `gnutls_pubkey_export_rsa_raw`. Without a prefix only OpenSSL's
  module API counts, and only where it is called or declared (`DSA_free(`, `SHA224_Init(`):
  `DH_STATUS_OK`, `DESCRIPTION` and `rsa_logo_draw` stay silent, and `ML_DSA` is not DSA.
- **OIDs, by name and by number.** `NID_`/`SN_`/`LN_`/`OBJ_`/`SEC_OID_` names, X.509 object names
  as strings (`sha1WithRSAEncryption`, `id-ecPublicKey`), and the well-known dotted OIDs from their
  RFCs (`"1.2.840.113549.1.1.5"` is RSA with SHA-1), also as Go `asn1.ObjectIdentifier{…}`.
- **PKCS#11:** `CKK_*`, `CKM_*` and `CKA_*` name the algorithm (`CKK_RSA`, `CKM_ECMQV_DERIVE`).
- **Cipher suites name what they imply:** OpenSSL's `TLS1_CK_*`/`SSL3_CK_*`, JSSE `SSL_*`, and
  OpenSSL strings such as `DES-CBC-SHA` and `EXP-RC4-MD5` now report the RSA or DH they leave
  unspoken, and the SHA-1 of the record MAC.
- **Headers, C types and classes:** `<openssl/ec.h>`, `<mbedtls/dhm.h>`, `EC_GROUP`, `MD5_CTX`,
  `RC4_KEY`, Bouncy Castle and JCA classes such as `DSASigner`, `ECDHBasicAgreement`,
  `RSAKeyGenParameterSpec`.
- **JCA and Bouncy Castle spellings:** `SHA256WithRSAEncryption`, `SHA256/RSA`,
  `…inP1363Format`, PSS/OAEP/`PKCS1v15()`, ECIES/ECMQV/det-ECDSA, PBE names with their digest
  and cipher, ElGamal.
- **Families that were not in the vocabulary:** GOST R 34.10, SM2 (reported as EC before),
  ElGamal — all quantum-vulnerable; MD2, MD4 and RC2 as weak; HAETAE, SMAUG-T and AIMer as
  candidates, never `pqc_ready`; BIKE, NTRU LPRime, XMSS^MT and LMS/HSS class names.
- **Language qualifiers:** Go `dsa.`, `elliptic.`, `crypto.SHA1`, `x509.DSA`, `ssh.KeyAlgoRSA`;
  Rust `k256::`, rustls and ring constants; .NET Cng types, padding modes and CryptoConfig
  names; pycryptodome `RSA.generate`, python-rsa.
- **Protocol settings:** TLS SignatureScheme `rsa_pss_*`/`rsa_pkcs1_*`; sshd `des-cbc`,
  `hmac-md5`, `curve448`; strongSwan proposals; rare `Groups =` curves; DNSSEC `dsa`, GOST and
  SM2; JOSE/COSE `RS1`, `HPKE-*` and numbers; JWK `"kty":"EC"`.
- **Both halves of a hybrid:** `MLDsa65WithECDsaP256`, `ssh-mldsa87-p384`,
  `KeyExchangeMLKEM768X25519`, `SHA512WITHMLDSA65`.
- **SHA-1 joined to something** (`HmacSHA1`, `SHA1_`, `-SHA1`), never `sha1sum` or a sentence;
  X448 in camelCase, all `efrodokem_*`, the LMS constants of wolfSSL, liboqs and Mbed TLS.

Two policies decided with it. **MD5, SHA-1 or DES used as a MAC, PRF or KDF is reported**, under
the hash or cipher, and its description says the use and that a quantum computer does not break
it: an inventory that drops a use silently is the defect we would name in another tool. **An
algorithm named in prose is not a finding** — in a comment, as before, and now in a sentence
inside a string (`"supports Ed25519 and ML-KEM"`: three or more words, one of them a word
only prose uses); it goes to `named_but_not_used`. A name as
a whole part of an identifier is a finding.

On OpenSSH the files read (740 of 873, 84.77%), the readiness by role and the verdict are the same
as in 0.35.0; the findings grow from 65 to 70 (DES, GOST R 34.10 from the bundled `pkcs11.h`,
RC4, SHA-224, SHA3-224 are new families) and the evidence from 8,016 to 8,659 lines; no family
loses a line. On certbot the files read (832 of 1,250), the findings and the readiness are the
same; the evidence grows from 628 to 656 lines (TSIG `HMAC-SHA1`, `-SHA` suites in server
configs, pyca `ec.EllipticCurve*`). No family loses an evidence line in either. A scan of OpenSSH
took 28 s against 26 s for 0.35.0 on the same machine (one run each).

⚠️ What is not claimed: recall on real code. The rules were written against the measured names;
how much of a real codebase's cryptography is named this way was not measured. Still not seen:
the inside of a certificate (a PEM file is reported, not what signed it) and TPM 2.0 names.

## 0.35.0

**From 0.35.0**, after three probes of 22 and 23 Oct 2026 — a swarm that wrote each library's
own spellings as tests, a corpus probe with the expected inventory written before the scan,
and points raised on LinkedIn — what is read and named grows, and the summary says more:

- **Library spellings, each checked against the library's source.** OpenSSL's `DSA_sign`,
  `DH_compute_key`, `NID_ffdhe*`, `EVP_PKEY_CTX_set_rsa_*`, `RSA_size`, `MD5()`/`SHA1()`,
  `DES_ecb3_encrypt` and the `rsa.h`/`dsa.h`/`dh.h`/`md5.h` headers; Ed25519 glued into an
  identifier (`ED25519_sign`, `EVP_PKEY_ED25519`, `Ed25519PrivateKey`, `ed25519_dalek`,
  `x509.PureEd25519`); libsodium and PyNaCl (`crypto_sign_detached` is Ed25519, `crypto_box_*`,
  `crypto_kx_*`, `crypto_scalarmult*` and `nacl.public` are X25519 — not the
  `crypto_sign_keypair`/`crypto_sign_open` every post-quantum reference implementation also
  exports); JCA names by a table (`KeyFactory`/`KeyAgreement`, `DH`, `XDH` — X25519 unless
  initialised otherwise — `DES`, `DESede`, `ARCFOUR`, `SHA`, BCPQC `Falcon`) and the JCA EC types
  (`ECGenParameterSpec`, `ECPublicKey` …); Node's `'rsa-pss'`/`'dsa'`/`'dh'` key types,
  `crypto.publicEncrypt` and friends, `'des-cbc'`, node-forge `pki.rsa`; .NET `DSA.Create`,
  `DES.Create`, `SHA1/MD5.HashData`, `HashAlgorithmName.SHA1`, `CngAlgorithm.Rsa`;
  pycryptodome (`ECC`, `pkcs1_15`, `pss`, `PKCS1_OAEP`, `DES`, `DES3`, `Hash.MD5/SHA1`), python-rsa
  `newkeys`, paramiko `DSSKey`; wolfCrypt's whole classical API (`wc_*Rsa*`, `wc_ecc_*`,
  `wc_Dh*`, `wc_Md5*`, `wc_Sha*`, `wc_Des3_*`, `wc_falcon_*`) and headers; Mbed TLS `dhm`, `ecp`,
  `md5`, `sha1`, `des`, `des3` and the PSA RSA/DH/ECC key types; Bouncy Castle's `RSAEngine`,
  `DESEngine`, `RC4Engine`, `MD5Digest`, `SHA1Digest`, `FalconSigner`; ring/aws-lc-rs
  `RsaKeyPair` and `RSA_PKCS1_*`, rustls `SignatureScheme::RSA_PSS_*`, RustCrypto `Md5`/`Sha1`,
  `p256::`, `@noble/curves`; strongSwan's `KEY_RSA`, `SIGN_RSA_*`, `ENCRYPT_RSA_*` and `MODP_*`
  (OpenSSH's `KEY_RSA` too); liboqs's HQC by level (`hqc_1`) and UOV as `uov_ov_*`/`OV_*`;
  Falcon's padded variant; X-Wing (ML-KEM-768 + X25519, both halves) and CIRCL's
  `eddilithium2/3` (with their Ed25519/Ed448 halves); the classical half of oqs-provider's
  hybrids (`p384_mlkem768` is ECDH + ML-KEM, `p256_mldsa44` ECDSA + ML-DSA, `rsa3072_*` RSA).
  Three deliberate differences from the probe's expectation: pycryptodome's
  `Crypto.Protocol.DH` takes only ECC keys and is ECDH, not DH; `Crypto.Signature.DSS` signs
  with a DSA or an ECC key, so its import names neither; Go's `tls.CurveP256` is ECDH, as the
  TLS group table already files it.
- **Four lookalikes are not the algorithm.** `LMS_SHARED_SECRET` (not HSS/LMS),
  `personal_signature` (not the `personal_sign` call), Node's `createSign('SHA256')` (the key
  decides; `createSign('RSA-SHA256')` is still RSA) and `ml_dsa.sign` (not DSA).
- **Files that were "no extension" or "type not claimed".** `Dockerfile`, `Dockerfile-*`,
  `*.Dockerfile`, `Containerfile`, `Kconfig*`, a `Caddyfile`, extensionless files under
  `mods-available`/`mods-enabled`/`sites-available`/`sites-enabled` (FreeRADIUS's EAP-TLS module,
  Debian's nginx sites), `.jsx`/`.tsx`, and the Java keystores `.jks`/`.keystore`, whose
  certificates are clear DER. A lockfile is still read for its packages and no longer matched as
  source: `ecdsa-sig-formatter` in a `package-lock.json` was "ECDSA usage".
- **A TLS group offered alone is a finding of its family.** `Groups = x448:mlkem768` put X448 in
  `evidence.tls_groups` and nowhere else, and the summary said `pqc_ready`; `ffdhe2048` likewise
  gives DH.
- **What a PKCS#12 file says in clear.** Its bag encryption (`pbeWithSHAAnd40BitRC2-CBC` → RC2,
  `…3-KeyTripleDES-CBC` → 3DES, the RC4 forms) and its SHA-1 MAC are named from the unencrypted
  wrapper; the file is still `claimed_but_not_decoded`, because the bags were not read. RC2 is a
  new weak family.
- **COSE algorithm identifiers** on a WebAuthn or COSE line (`{"type": "public-key", "alg": -7}`
  is ES256), from IANA's registry. A bare `"alg": -7` stays a number.
- **RFC 8784, two narrowings.** strongSwan's `ppk_required` defaults to `no` (its swanctl.opt),
  so a `ppk_id` without `ppk_required = yes` is an optional PPK and protects nothing; and a family
  is protected only when every use of it sits under a required PPK — EC in a second tunnel
  without one was counted protected by the first. From 0.40.0 the same for Libreswan: only
  `ppk=insist` requires the PPK (ipsec.conf(5): `propose` or `yes`, the default, proposes it),
  so any other value protects nothing.
- **Two shapes of the denial block.** A block a condition opens (`} catch
  (UnsupportedAlgorithmError) {`) is the code that runs then, not a list of banned names, so a
  declaration inside it is a use; a `pytest.raises`/`assertRaises` block whose line says
  "unsupported" is a test that the call inside is rejected, so the call is a ban.
- **Who owns a place.** `.github/CODEOWNERS`, `CODEOWNERS` or `docs/CODEOWNERS` (GitHub's order;
  then `.gitlab/CODEOWNERS`) is read, never matched for algorithms, and every evidence item gets
  `owners` and `owners_source` (`.github/CODEOWNERS:3`) from the last matching line — per place,
  not per component, because one algorithm sits in many teams' code. In the CBOM it is an
  `[owners: … per FILE:N]` tag on the occurrence: the schema has no field for it. It is the
  file's assumption, not a fact about who runs the code; `codeowners` says which file was used.
  From 0.40.0 the handles are masked like a quoted line (`@****/******-****`) at every level
  but `full` (row 112); the file and line they come from stay.
- **Key establishment and signatures apart.** `summary.by_role` gives each its families and its
  own readiness: nginx offering X25519MLKEM768 with an ECDSA certificate is `hybrid_partial` for
  key establishment and `classical_only` for signatures, where the whole read only
  `hybrid_partial`. RSA and EC go where their lines' roles put them and are listed under
  `role_not_determined` where a line's role could not be read; a reassuring part is withheld
  with the whole.
- **de-bsi follows the 2026 documents.** TR-02102-1 2026-01 recommends FrodoKEM-976/1344 and
  Classic McEliece beside ML-KEM, each in hybrid; the BMDS/BMI/BSI Leitlinie of 11 Sep 2026 asks
  for the initial cryptographic inventory by the end of 2026 (§4.3) and high-risk use cases by
  2030. A McEliece or FrodoKEM finding under `de-bsi` keeps NIST's `candidate` and says, in
  `profile_standing`, that the BSI recommends it.
- **A DNSSEC algorithm number with no family is named.** A `DNSKEY 257 3 253` record
  (PRIVATEDNS) was dropped without a word; it is now a protocol asset with `dnssec_algorithm` and
  IANA's mnemonic, no family is invented, and it withholds `pqc_ready` like an unread file.
- **FreeRADIUS's `tls_min_version = "1.0"`** is TLS 1.0, deprecated.
- **SHA-224, SHA3-224 and AES-ECB are seen**, with what NIST SP 800-131A Rev. 3 proposes —
  quoted from its initial public draft of October 2024 and said as a draft (no final revision
  on CSRC on 23 Oct 2026). Their classification is unchanged (hash, symmetric).

On OpenSSH the files read, the coverage (84.77%), the findings, the readiness and the verdict are
the same as in 0.34.0; the evidence gains 865 lines (761 Ed25519 identifiers such as `KEY_ED25519`
and `ed25519_pk`, 85 `KEY_RSA`, 11 DH headers and `DH_compute_key`, 8 more RSA) and loses none.
On certbot 9 more files are read (four Dockerfiles, four nginx `sites-*` files, `CODEOWNERS`):
coverage 65.84% → 66.56%; the findings, the readiness and the 42 TLS places are the same; one
evidence line moves from a call to a ban (`make_key(… key_type='ecdsa')` under
`pytest.raises(… 'Unsupported elliptic curve …')`).

## 0.34.0

**From 0.34.0**, after a systematic probe of 22 Oct 2026 that set the summary beside what the scan
had actually read, and four points raised in public the same day, the output stops being confident
where the evidence beside it was not:

- **`pqc_ready` is withheld past what was not read.** A value that says nothing classical is
  present — `pqc_ready`, `pqc_pre_standard`, `mechanism_protected`,
  `no_quantum_vulnerable_detected` — becomes `not_established` when files in the tree were not
  read (or a directory not entered, a linked directory not followed), or when a private key's
  algorithm was not determined (PKCS#8 embedded in source, an encrypted key file).
  `summary.readiness_not_established` says what it would have read and why not, e.g.
  `"1 of 2 files were not read (50.0% read); see coverage.not_examined"`. A value that warns is
  never withheld. In practice nearly every real repository has a file the scanner does not
  read (a `README.md`, a `LICENSE`), so on a real tree these four values give way to
  `not_established`, with the would-be value beside it. The case: ML-KEM in a module and a `Caddyfile` with `curves x25519`, which was not
  read (it is from 0.35.0, and the same tree now reads `hybrid_partial`); the summary said `pqc_ready` about the one file it had not opened (raised by Chandra
  Devadass). Files removed by the directory exclusions do not withhold it; they are named in the
  verdict instead (below).
- **The verdict names what the directory exclusions removed.** The directories left out before
  anything is counted are `.git`, `node_modules`, `venv`, `.venv`, `__pycache__`, `vendor`, `dist`,
  `build`, `.tox`, `target`, `.pytest_cache`, `.mypy_cache` and `.ruff_cache`
  (`coverage.instrument.excluded_dirs`). A file under `vendor/` said "read every one of the 3
  files" of a 4-file tree; now the sentence ends "Left out before counting, by directory name: 1
  file in vendor/." `.git` is not named there (raised by Muhammad Atif).
- **A post-quantum family is not counted as ready where the evidence says it does not hold.**
  Where every use is a TLS place that a pinned image cannot negotiate (`evidence.library_support`,
  `not_negotiable`), the finding names the image in `not_negotiable_by` (also
  `qrp:not_negotiable_by` on the CBOM component) and the summary leaves it out of
  `pqc_ready_count` and the readiness. Where every use is test code, the finding carries
  `in_test_code: true` and the same applies; the CBOM already marked it `scope: excluded`. The
  classification is unchanged — ML-KEM is standardised — and test-only classical code still counts
  as vulnerable: the summary does not reassure from what it set aside, and never warns less.
- **What an RFC 8784 PPK protects.** One PPK line made a whole tree `mechanism_protected` with RSA
  signing in another file. The PPK finding now lists `protects`: the families used in the files
  that configure it. `mechanism_protected` needs every quantum-vulnerable family among them;
  otherwise the readiness is what it would be without the mechanism. Per family, not per
  occurrence: EC in the IKE file and EC elsewhere are one family. A PPK whose file says
  `ppk_required = no` (or switches it off) protects nothing and its reason says it is optional.
  ⚠️ strongSwan's default for `ppk_required` is also `no`; a `ppk_id` with no `ppk_required`
  line is not yet read as optional.
- **A recoverable private key raises its finding.** Where `evidence.weak_keys` finds k·G, the
  finding of that family is `weak_key: true`, severity `critical`, with the place in its reason,
  so `weak_count` and `highest_severity` say it too (raised by Sagar A.).
- **A denial block governs names, not calls.** `if (err.code === 'ERR_UNSUPPORTED') {` or
  `except UnsupportedAlgorithm:` opened a "denial block", and the classical fallback generated
  inside it read as a ban. A call is now a use wherever it sits; names listed under
  `forbiddenAlgorithms:` stay bans. A *declaration* in such a block (`curve = 'P-256'`) is still
  read as a ban.
- **A group removed with OpenSSL's `-` is a ban on the algorithm path too.** `Groups =
  DEFAULT:-X25519MLKEM768` switches the hybrid off; ML-KEM was detected from it. The algorithm
  rule now asks the same group-setting test as the TLS group rule.
- **LMS through its API.** wolfSSL `wc_LmsKey_*` (its `lms.h`), hash-sigs'
  `hss_validate_signature` and the other `hss_*` entry points for generating, loading and
  signing, and Bouncy Castle's `LMSSigner`/`HSSSigner` are HSS/LMS (raised by Dhiraj S.). XMSS through
  `wc_XmssKey_*`, `xmss_sign_open` and `XMSSSigner` was already matched and is now pinned.
- **`prove_closure` does not call a skipped file removed.** A key file the second run skipped by
  type was "removed — the file is not in the second tree" while it was there; every path in
  `coverage.not_examined` is now unread, so such an occurrence is `unverifiable`.

- **UTF-16 without a byte-order mark is read as UTF-16.** A `.ps1` saved by a Windows tool as
  UTF-16-LE with no BOM was decoded as UTF-8, gave nothing, and counted as read. One NUL in every
  byte pair, on the same side, over the first 4 KiB now selects UTF-16; text with more than about
  a tenth non-ASCII characters is not recognised this way.
- **Deprecated TLS versions reach the summary.** `summary.deprecated_protocols` lists the
  deprecated versions enabled in the tree (`TLSv1.0`, `TLSv1.1`, `SSLv3` …); a version struck out
  is not listed. `weak_count` still counts keys and algorithms only.
- **The coverage identity has four terms.** A linked file is in `files_present` and in
  `symlinks_not_followed`, not in the other three (below).

Not changed by any of this: what is detected, apart from the LMS names, the two ban rules and
UTF-16 above, and the coverage figures. On OpenSSH the files read, the evidence, the findings, the
summary's readiness and the verdict are the same as in 0.33.0. On certbot the same, but for one
evidence line: `make_key(elliptic_curve="nothere", key_type='ecdsa')` under `with
pytest.raises(…, match='Unsupported elliptic curve…'):` in a test is now a call, not a ban (ECDSA
was found elsewhere anyway); its summary gains `deprecated_protocols`. No file in OpenSSH,
certbot or wolfSSL is UTF-16 without a BOM.

## 0.33.0

**From 0.33.0**, after a local probe of 22 Oct 2026 that put a network scan of three TLS
endpoints beside a scan of the repository that configures them, five things that probe showed
the code scan missing:

- **An HAProxy listener that terminates TLS is a place.** `bind :8443 ssl crt edge.pem` is a
  protocol asset with `basis: configured_listener` and is in `configured_in`, and it names what
  neither its line nor the file's `ssl-default-bind-*` sets — `library_defaults: ["protocol
  versions", "TLS 1.2 cipher list", "TLS 1.3 cipher suites", "groups"]`, as many of them as are
  absent. There HAProxy's and the TLS library's defaults apply, and which they are depends on the
  versions that run, which the file does not say; the one default stated is HAProxy 3.2's own
  manual's (`ssl-min-ver`: "The default value is TLSv1.2"), named as that. The probe's edge
  listener said nothing in 0.32.0 and took TLS 1.2 with 13 suites on the wire.
- **RSA key exchange is named.** OpenSSL calls TLS_RSA_WITH_AES_256_CBC_SHA `AES256-SHA`: no
  word in the name says RSA, so `SSLCipherSuite HIGH:!aNULL:AES256-SHA:DES-CBC3-SHA` gave 3DES and
  nothing else. On a cipher-suite setting the 30 `TLS_RSA_WITH_*` names of `openssl-ciphers(1)`
  (OpenSSL 3.5), the `kRSA` keyword and the IANA spelling are now `evidence.static_rsa_kex` —
  RSA key exchange: no forward secrecy, and a recorded session opens to whoever later recovers
  the server's RSA key — with RSA on the line and a CBOM component `RSA key exchange (static RSA
  cipher suites)`. `ECDHE-RSA-…` stays RSA by authentication only; a suite struck out with `!` or
  `-`, a comment, a C constant and a lower-case strongSwan proposal are not counted. On certbot: 2
  lines (an Apache options file in the integration-test assets and a test vhost).
- **`SSLProtocol all` enables what it does not strike out.** mod_ssl's manual (2.4): `all` is
  `+SSLv3 +TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3` with OpenSSL 1.0.1 and later (TLSv1.3 with 1.1.1,
  SSLv3 not where OpenSSL was built with `no-ssl3`). So `SSLProtocol all -SSLv3`, which 0.32.0
  reported only as "SSLv3 is forbidden here", now also gives TLSv1.0 to TLSv1.3, each with
  `included_by: "all"`, the two old ones `deprecated`. Whether the TLS library still allows them
  at run time is not in the line. On certbot: 60 protocol assets more (TLS places 39 → 42).
- **A backend whose certificate is not verified.** HAProxy `verify none` on a `server` or
  `default-server` line, its global `ssl-server-verify none`, and nginx `proxy_ssl_verify off`
  are protocol assets with `peer_verification: "off"` (`basis: configured_verification`): the hop
  is encrypted and not authenticated, and it is the one thing a scan from outside cannot see.
  They are not termination places. `verify` on a `bind` line is the client-certificate check and
  is left alone. ⚠️ nginx's default is also off (ngx_http_proxy_module: "Default:
  proxy_ssl_verify off"); a file without the line is not reported, and that is a boundary.
- **A hybrid group beside the image that has to negotiate it.** `evidence.library_support`: for
  each `image:` line (compose, Kubernetes) naming a TLS server image — nginx, haproxy, httpd,
  traefik, caddy, envoy, openresty — in a tree that configures a hybrid group (the IANA TLS
  Supported Groups names: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, the ML-KEM-512
  drafts, X25519Kyber768Draft00 …), whether that image can negotiate it. `support:
  "not_supported"` only where every step was read at a source: OpenSSL added the three RFC 10024
  hybrids in 3.5.0 (`CHANGES.md`), and `nginx:1.24.0` is docker-nginx's Debian image, `FROM
  debian:bullseye-slim`, whose openssl is 1.1.1w. That is the one image in the table; every other
  one, an `-alpine` tag included, is `"not_established"`, and says so. A compose service is joined
  to the configuration it mounts from the tree (`serves`, `serves_group_places`); without a mount
  the pin and the groups are named side by side, not joined. In the probe the repository set
  X25519MLKEM768 for a service that ops ran on nginx:1.24.0 with a classical hotfix mounted
  instead; nginx refused the repository's configuration. A `Dockerfile` is read from 0.35.0 for
  the algorithms it names; from 0.40.0 its `FROM nginx:1.24.0` is a pin too (named beside the
  groups, joined to nothing: a `FROM` line mounts nothing), and a package pin is not read for this. The
  places and the mounts are not part of the finding's identity in `closure`; in the CBOM it is a
  `container` component. On OpenSSH and certbot: none. From 0.40.0 (row 117), where every use of
  the post-quantum family is a place such a `not_established` image serves, the finding names it
  (`negotiation_not_established_by`) and the headline is `not_established`, with the would-be
  value (`hybrid_partial`) and the image in `readiness_not_established`; ML-KEM used by code
  beside it still counts.

The same probe said that two comments were counted as uses — `# … classical X25519 as fallback.`
above HAProxy's curves line, and `# … hybrid ML-KEM group preferred.` in an nginx file whose
server did not offer ML-KEM on the wire. Reproduced against 0.32.0, that is not so here: both are
`evidence_kind: comment`, outside `detected_algorithms` and the TLS places, and `[comment]` in the
CBOM (a test now pins it).

The statement says the same of authentication: a Merkle Tree Certificate is issued by the CA,
verified by the browser and often served from an edge, so an origin whose files name an ECDSA key
can be served with one — and its own key is still ECDSA, and reported as such. An AWS listener
policy is a TLS terminator in the tree, and counts as a place here.

## Sentences moved here from the README (0.46.0 to 0.62.0)

The README said what each version brought, between the sentences that say what the program does. From
0.63.0 it says only the second. These are the first, as they stood in 0.62.0's README; where a later
version changed the behaviour, its own entry above is the one that holds.

### Commands and defaults

- 0.16.0: `cbom` masks the quoted line by default; 0.40.0: `scan` does too.
- 0.27.3: files of a type the tool does not claim are named one by one (`not_examined` -> `paths`).
- 0.34.0: the README names links not followed as the fourth way a file is accounted for.
- 0.43.0: `control`. 0.44.0: `build-gap`. 0.54.0: the GitHub Action.
- 0.52.0: the generators the code calls are listed in `randomness` as context.
- 0.52.1: fixes a scanned tree running its own code in the readers (0.37.0 to 0.52.0).
- 0.55.0: `coverage.claims.out_of_scope_by_design` names properties of the implementation (row 512).
- 0.62.0: the CBOM states its stage (`pre-build`); `--subject-type` and `--subject-identifier`.

### Named is not used

**Named is not used.** From 0.62.0 a post-quantum name that is only declared, listed or displayed does not raise
readiness, and a word in a stop-word list, a description or a configuration template is in no finding; the row
stays, with the reason (`offered`, `not_a_use_rule`, `templates`).

From 0.56.0 a post-quantum family named in Python only by imports that are never called and by
type annotations (`def verify(key: Union[RSAPublicKey, MLDSA44PublicKey])`) does not count towards
`pqc_readiness`; its finding says so in `named_without_a_call`, and its CBOM component in
`qrp:named_without_a_call` (row 690). A finding also lists the `parameter_sets` its rows read
(`["768"]` for ML-KEM-768), as it lists `providers` (row 670).

A name is not a use. A post-quantum name that only names something the file defines
(`self.mlkem_key = ec.generate_private_key(...)`, `def kyber_exchange`) is an identifier row and
does not make a file post-quantum ready; a file that also calls the library keeps every row as it
was ([details][docs-what-it-reads]).
A name that only spells like a family is not one: `MLDSA1R` (an SH7722 register) is not ML-DSA,
tinycrypt's `ecc_dsa` is ECDSA, not DSA, and `#define MBEDTLS_REMOVE_3DES_CIPHERSUITES` is a
removal, not a use, and so (from 0.58.0) is an algorithm left out of a build: OpenSSL's
`./Configure no-ml-kem`, `-DOPENSSL_NO_RC4`, `#define OPENSSL_NO_…` and `--disable-<feature>`. From 0.59.0 a
switch turned off is a ban too (`#undef X`, `#define X 0`, CMake `-DX=OFF`/`set(X OFF)`/`option(X … OFF)`,
`#define X_NO_Y 1`, `!X` in a cipher string, `SSL_OP_NO_SSLv2`), every C line carries its preprocessor
`build_state` (`active`, `conditional`, `off`, also for Kconfig and CMake `if()`), and a post-quantum
family that is not built by default, or only offered (a constant, a prototype, a PKCS#11 `CKM_*`
define), stays a finding but does not make a tree post-quantum ready (`not_built_by_default`,
`available_not_ready`). From 0.59.1 a `#if MACRO` is decided by the value the same file `#define`s,
a PKCS#11 `CK?_` constant's definition is `offered: constant` whatever the family, every `!X`/`-X`
entry of a cipher string is a ban of its family, and a negative word in a log or error message
(`wpa_printf(…, "Unsupported ML-KEM variant")`) bans nothing: the message is text. From 0.59.2 the value of a `#define` or a literal in `#if` is read as C reads it (octal `0644`, hex, binary,
u/l suffixes); anything else is "not determined" and never stops the scan, and a default under its own `#ifndef` decides only
where the tree sets the name nowhere else (0.59.1 stopped the whole scan on an octal number in a `#define`).
From 0.60.0 a name that is not a use is no longer an occurrence in the CBOM: a comment, a sentence or
log message in a string, a key file's name in a string (`"certs/ca_ecdsa.pem"`), another scanner's
detection rules (Semgrep, gitleaks, a `match:` list of `call:` entries), prose in a YAML value, a
package's own name in its own package.json -- each is named in the component's `qrp:named_not_used`
instead; and the CBOM's metadata carries the scan's `pqc_readiness` and `by_role`. Post-quantum
reference code reads as what it is: PQClean's SPHINCS+ `crypto_sign_seed_keypair` is not libsodium's
Ed25519, `KYBER_*` names in ML-KEM code are ML-KEM, SQIsign's `ec_point_t` is not classical EC, and
`CryptAcquireContext(…, PROV_RSA_FULL, …)` for random bytes only is not RSA. A call inside `with pytest.raises(...)` or `with self.assertRaises(...)` whose
block names a key size (`key_size=1024`) is attempted in order to fail, and is not a use either; a
block without one (`pytest.raises(InvalidSignature)` over a `verify`) is a use; a function defined inside a test whose
docstring makes it a rejection test ("... is rejected.") still runs what it calls.

### The catalogue, version by version

In
  0.53.0 the catalogue holds 29 pairs and 1,848 sourced spellings: IKE/IPsec; public-key names in
  C, Java and .NET; key sizes in PKI, .NET, Java, C and Python; key files and post-quantum keys and
  certificates in PKI; signing in .NET and in CI; symmetric and hash choices in .NET; TLS endpoints
  and TLS groups in nginx-style configuration; SSH algorithms; liboqs and hash-based signatures
  in C; Python dependencies and environment reads, and environment and GODEBUG settings in Go;
  ECVRF (RFC 9381) in Go and Rust; and `rng_source` in seven ecosystems (48 spellings), the random
  number generators the code calls, below. From 0.53.0 a spelling can carry `variants`, the same
  spelling with its free parts (a variable, setting or receiver name) changed, each its own test:
  two gaps inside closed pairs (rows 540, 546) came from a catalogue that held those parts fixed.
  0.54.0: 48 pairs and 1,985 sourced spellings, adding the calls of crypto-asset
  libraries -- wallets, BLS, pairing-based proofs and commitments in Go, JS, Python, Rust and on
  snarkjs's command line, and the post-quantum signature libraries of the chains
  (`apiname_chains.toml`, `pqc_chains.toml`, `sign_chains.toml`) -- and nine pairs of five parts
  named apart (`keysize_gpg`, `external_placeholder`, `tlsend_android`, `pqc_standalone`,
  `sign_unverified`), which, like `rng_source`, never count toward an ecosystem's status.
  0.55.0: 53 pairs and 2,010 sourced spellings, adding `sign` in Solidity, Vyper and
  circom and `apiname` in Vyper and circom (`sign_contracts.toml`, `apiname_contracts.toml`, row
  596). Solidity, Vyper, circom and Swift are ecosystems of their own by suffix; Swift has no
  catalogue entry and reads `not_closed`; Solidity reads `partially_closed`, its `pqc` open (rows
  617, 630).
  0.56.0: 54 pairs and 2,029 sourced spellings, adding `tlsgroups` in OpenVPN (`tls-groups`,
  `ecdh-curve`; row 680). OpenVPN is an ecosystem by its directives in a `.conf`; its `tls-cipher`
  is not catalogued, so it reads `partially_closed`.

In the first judged round, of
the 119 candidates the scanner was silent on, 21 were real spellings of their operation and 12 of
those were gaps the scanner missed (they are closed in 0.50.0); the other candidates were noise or
unclear. That figure is for those 119, not for all the candidates. Under the strict rule an
ecosystem is closed when the catalogue holds every operation in which a gap has been recorded
for it; in 0.53.0 two are, PKI and Go, and the others are `partially_closed` or `not_closed`.

### Git

It is built never to run anything from the tree it reads (tested on Linux; Windows is not
tested). From 0.56.0 that includes the tree's git
configuration: the git calls that pin the scanned commit run with settings the repository
cannot override (no pager, hooks, fsmonitor, signature verification, fetch or bare-repository
discovery), and `git status` is not run at all where the repository names a filter or diff
program. Before 0.56.0 a repository that set `gpg.program` and `log.showSignature` in its own
`.git/config` had that program started by the scan (row 697, CHANGELOG).

### Fields and readings

From 0.46.0 a TLS version a file pins is linked, in CycloneDX's own fields, to what the same file
configures, in `protocolProperties.cipherSuites`: the cipher suites by their IANA names, each pointing
at the algorithms it names, and (from 0.63.0; before that in `cryptoRefArray`) one entry under the
version's name that points at the TLS groups. A
reader that skips `qrp:` properties can resolve the key exchange of `TLS 1.3`
([details][docs-cbom]).

From 0.47.0 an algorithm read only from the name of a certificate or key file a TLS setting loads
(`ssl_certificate /etc/nginx/certs/mldsa65_srv.crt;`) is marked `named_in_a_path: true` and is one
confidence level lower: the file's name is a label, not the certificate.

From 0.47.0 `tls_listeners` lists each nginx `server` block that listens with `ssl` or `quic`: its
ports, server names (masked below `--level full`), the groups and the certificates set for it, with
each one's family, so two servers in one file no longer read as one inventory. The CBOM carries it
as `qrp:tls_listeners` ([details][docs-tls]).

From 0.48.0 `--mandate` also takes the deadlines of the EU (`eu-pqc-roadmap`), the UK (`uk-ncsc`),
Canada (`ca-cccs`), Australia (`au-ism`), the Netherlands (`nl-rqs`), Sweden (`se-ncsc`), Japan
(`jp-gov`), Singapore's CII owners (`sg-csa-cii`), India (`in-dst`) and Germany (`de-bsi`), each
quoted from the authority's own document, so a finding says which deadline catches it in each.
A date for a class of system the scan cannot see -- high-risk, highest priority -- is said beside
the clause and not counted by the gate. Every mandate block says how old its reading of the
document is, and past 180 days (`stale`) the command line says so
([details][docs-gate-and-suppression]).

From 0.49.0 `--mandate` also takes four financial regulators whose duty dates no line of code --
Bank of Israel (`il-boi`), FINMA (`ch-finma`), HKMA (`hk-hkma`) and MAS (`sg-mas`, a
consultation): the sector and the duty, quoted, with no clause on any occurrence and a gate that
never counts them. A mandate block also carries the sha256 of each document as it was read, and
`qrp-mcp mandate-check NAME --document FILE` says whether a copy you downloaded is still the same
document (the tool itself still fetches nothing). The same hash says the copy is the one read,
not that it is still in force: a later document that supersedes it is not seen (row 529)
([details][docs-gate-and-suppression]).

Four of the mandates also date symmetric or hash algorithms, which the mandate gate does not judge:
`cnsa-2.0` (AES-256 and SHA-384/512, already required), `au-ism` (AES-128/192, SHA-224/256 and
HMAC-SHA256 "will not be approved beyond 2030", for interoperability and maintainability reasons),
`ca-cccs` and `nist-ir-8547` (the 112-bit tail by 2030). From 0.49.0 their blocks say
`symmetric: not_established`, quoting the document, and a gate that would pass reads
`not_established` instead -- the exit code stays that of a pass. Before, AES-128 and SHA-256 code
passed `--mandate cnsa-2.0` in silence.

From 0.49.0 `trust_stores` lists each place that loads a trust store (Python `cafile`, Go
`AppendCertsFromPEM`, nginx `ssl_client_certificate`), the anchors read in it, and whether its
path is outside the tree; a strongSwan proposal that can be negotiated with a classical key
exchange alone is a row of its own (`evidence.ike_proposals`), so removing the fallback is
closed; a KMS SDK call (boto3 KMS, Azure Key Vault) says `key_location: kms`; and every evidence
row with a path says `in_test_code`
([details][docs-tls]).

From 0.56.0 a key below 112 bits of security strength (RSA or DSA under 2048, DH under 2048, a
curve under 224) is `disallowed` under `--mandate nist-ir-8547`, sourced to SP 800-131A Rev. 2,
the status document IR 8547 names (dated at month precision, `date_precision: month`, as the
document is), and **the gate now fails on such a key at any lead** -- certbot and OpenSSH did, mostly
on test fixtures, which `--baseline` can accept (a verify-only line stays legacy use); `uk-ncsc` dates its
highest-priority milestone 1 January 2031, as NCSC's statement of 2 December 2026 does; and under
`cnsa-2.0` a signature in a firmware or boot path is in the firmware-signing class (2030).

From 0.47.0 `--mandate nist-ir-8547` also gives each clause `federal_high_value_assets`: the date
by role that NIST IR 8547 (section 4) restates from EO 14412 and OMB M-26-15 -- post-quantum key
establishment by 2030-12-31, signatures by 2031-12-31 -- for federal high value assets and high
impact systems only. The scan cannot tell which systems those are, so the gate does not count it
([details][docs-gate-and-suppression]).

From 0.47.0 an RSA, EC, ECDSA, EdDSA or DSA line that calls `.sign(`, `.verify(`, `.encrypt(` or
`.decrypt(` on a key carries `operation`, so verifying an old signature no longer reads the same
as signing a new one; in the CBOM as `qrp:operation`. Under `--mandate nist-ir-8547` a verify-only or decrypt-only line
says what IR 8547 calls legacy use, with no exemption: the dates and the gate are unchanged
([details][docs-closure-and-profiles]).

From 0.47.0 a call into a post-quantum KEM or signature API is a row with `operation` --
`keygen` apart from `encapsulate`, `decapsulate`, `sign` and `verify` -- so where a device
generates its own key is said with file and line: the NIST API of pqm4, PQClean and SUPERCOP
(`crypto_kem_keypair/enc/dec`, `crypto_sign_keypair`, `crypto_sign_signature`/`crypto_sign`,
`crypto_sign_verify`/`crypto_sign_open`), liboqs (`OQS_KEM_keypair/encaps/decaps`,
`OQS_SIG_keypair/sign/verify` and the per-scheme forms) and mlkem-native's namespaced
functions. Where the call does not name the scheme, the family is the one the same file names
(`family_named_at`), and a family named there only in a comment stays not used; a file naming
none or two gives no row. Declarations are not calls. Code
shows where a key is generated, not whether that step survives a fault.

From 0.47.0 RustCrypto's `ml_kem`, `ml_dsa` and `slh_dsa` crates and libcrux are named as the
`provider`, and Go's `mlkem.GenerateKey768()` and its siblings give the parameter set
([details][docs-what-it-reads]); so do
liboqs's SLH-DSA names (`SLH_DSA_PURE_SHA2_128S`, `SLH_DSA_SHA2_224_PREHASH_SHAKE_128F`).

From 0.47.0 an Android Keystore key (`KeyPairGenerator.getInstance(..., "AndroidKeyStore")`) takes
its role from the `PURPOSE_*` of the file's one `KeyGenParameterSpec.Builder`, and an EC key its
curve from `ECGenParameterSpec(...)` or `setKeySize(...)` there; where it sets neither, P-256 as the
Keystore's default, marked as such in `curve_basis` (CBOM `qrp:curve_basis`). Where the key lives
(StrongBox or TEE) is not read.

From 0.47.0 the CBOM names the scanned folder in `qrp:coverage:corpus:target` by its own name, not
its absolute path, so it no longer carries a path from your machine and one commit scanned in two
places gives the same bytes; the scan result (`scan --out`, `scan_repo`) still has the absolute path.

From 0.47.0 a public-key PEM (`PUBLIC KEY`, `RSA PUBLIC KEY`) that parses is read as a key, with
its size and curve, and marked `key_material: "public key"`; it is not counted as a committed
private key. U-Boot's FIT names `ecdsa256`/`ecdsa384`/`ecdsa521` give the key size, as `rsa2048`
already did.

From 0.47.0 the CBOM has one `related-crypto-material` component per key -- `type` `private-key` or
`public-key`, its `size`, `algorithmRef` and `qrp:curve` -- instead of one "Embedded private key
material" component for all the keys in the tree
([details][docs-cbom]).

From 0.47.0 an RSA line that encrypts a named value with OAEP (`pub.encrypt(archive_key,
padding.OAEP(...))`, on one line or split over up to four) carries `wraps`: the value's name (masked below `--level full`), and, where the
file assigns it once with `generate_key(bit_length=N)`, `os.urandom(n)`, `secrets.token_bytes(n)` or
`get_random_bytes(n)`, `what: "symmetric key"` and its size -- a symmetric key is as safe as the key
that wraps it. In the CBOM as `qrp:wraps`. From 0.63.0 the calls to AES itself are
in the `symmetric` section ([measurement][docs-measurement]).
ECIES and AES key wrap under a DH-derived key are not read.

0.55.0, fields that are new in the output ([changelog](CHANGELOG.md)):
`tls_client_groups` -- the groups the client side of a TLS connection asks for (HAProxy server
curves, nginx `proxy_ssl_conf_command Groups`, curl `--curves`, Python and Go in a file that
connects as a client and serves nothing), listed beside `tls_listeners`; whether they meet a listener is not established. `hop:
to_proxied_server` on a TLS setting of the onward connection (nginx `proxy_ssl_*`, Apache
`SSLProxy*`, HAProxy server options). A `chosen_outside_files` place of `kind:
certificate_reference` for a certificate an IaC file names by ARN, variable or parameter. A
protocols row with `basis: security_level` for OpenSSL's `@SECLEVEL=N`, and `basis:
system_crypto_policy` for `/etc/crypto-policies/config`. `aead` and `bulk_mode` on each cipher suite.
`key_algorithm_basis: generated_in` on a signing step whose key a file read generates. Leads of rule
`strongswan_credential` and `java_security_properties`. Below `--level full`, `signing_key.path`,
`recipient_key.path`, and a place's `read_from` and `setting` are masked as a line is.

[docs-cbom]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/cbom.md
[docs-closure-and-profiles]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/closure-and-profiles.md
[docs-gate-and-suppression]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/gate-and-suppression.md
[docs-measurement]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/measurement.md
[docs-tls]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/tls.md
[docs-what-it-reads]: https://github.com/StanimirTenev/qrp-mcp/blob/main/docs/what-it-reads.md
