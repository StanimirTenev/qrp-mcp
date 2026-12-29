# Sample CBOM from qrp-mcp

`h5bp-server-configs-nginx.cbom.json` is a CycloneDX 1.6 CBOM that qrp-mcp wrote for a small public
repository. It is meant as an import test for a CBOM reader.

- **Repository:** https://github.com/h5bp/server-configs-nginx (H5BP's nginx configuration)
- **Commit:** `d2f2c3e2fac76f429adb738894499b8fb756d2f3` (20 June 2026)
- **Licence of the repository:** MIT (`LICENSE.txt`, "Copyright (c) H5BP")
- **Command** (the code of 0.63.0 before its version number was set: the file says `0.62.0` and names
  the commit in `qrp:revision`):

  ```
  qrp-mcp cbom server-configs-nginx --out h5bp-server-configs-nginx.cbom.json
  ```

  This uses the default `--level masked`: the quoted lines are starred except for the algorithm
  names. Files and line numbers are kept.
- **sha256 of the file:** `afec01ff73ae6255f56530a72539ca4224e06022013fd8992f7037af7353f27d`
- **Validated** against the CycloneDX 1.6 JSON schema with zero errors (`bom-1.6.schema.json`, the
  copy the qrp-mcp tests vendor). Every `bom-ref` that the document points to resolves
  to a component in it.

## What the TLS component carries now

The repository pins TLS versions in `h5bp/tls/policy_balanced.conf` and
`h5bp/tls/policy_strict.conf` and sets groups with `ssl_ecdh_curve`. Each pinned version is a
`protocol` component. Its key exchange can be read from the standard fields alone, with no
`qrp:` properties:

| component | file | the entry of `protocolProperties.cipherSuites` under the version's name |
|---|---|---|
| TLSv1.2 | policy_balanced.conf | X25519, prime256v1, secp521r1, secp384r1 (each a `key-agree` algorithm component) |
| TLSv1.2 | policy_strict.conf | X25519 |
| TLSv1.3 | policy_strict.conf | X25519 |

The link is by file. It records what the file configures, not what a connection negotiates;
`qrp:linked_by` says this.

The same groups stand by their IANA names in `pkic:profile:keyExchangeSupported` (`prime256v1` is
`secp256r1`). Until 0.62.0 the groups stood in `cryptoRefArray`, which says what is in use; a setting
says what is offered.

No cipher suite is named in this sample. The repository's `ssl_ciphers`
lines are `EECDH+CHACHA20:EECDH+AES`, which are OpenSSL selectors and name no single suite. qrp-mcp
does not expand selectors into suites. Where a file names suites (for example
`ECDHE-RSA-AES128-GCM-SHA256` or `TLS_AES_256_GCM_SHA384`), each one is written by its IANA name,
and its `algorithms` field points at the components for the families it names.

A post-quantum hybrid group such as `X25519MLKEM768` is written the same way. It appears in that
entry as `hybrid:x25519mlkem768`, and that component's `dependencies` point at its
ML-KEM and X25519 halves. This repository does not configure one.

The EC and ECDH components carry `qrp:named_not_used` with 7 places in all: comments of the two files
that name a curve and set nothing.

`compositions[0].aggregate` is `incomplete` because some files present were not read. The list of
those files is in the `qrp:coverage:*` properties.

## Rerunning it yourself

Check out the repository at the commit above in a folder named `server-configs-nginx` and run the
command. This file was made from a checkout of that one commit without its history, so
`qrp:coverage:corpus:pinned_at:shallow` is `true` and the count of files under `.git` is its own; a full
clone differs in these two and in the sha256. The findings can be compared through
`qrp:findings_fingerprint:sha256`, which is
`12f60036eb6b6125c8f30b27a63b2accbc30c513ff36b416bc883f7fc29713bb` for this commit.
