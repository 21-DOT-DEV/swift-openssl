# Algorithm selection

How an OpenSSL algorithm gets enabled or disabled in swift-openssl, and why
the procedure has three steps instead of one. The decision itself is recorded
in [ADR 0003](../ADRs/0003-algorithm-selection-triple-encoded.md); the
constitutional policy (which families are disabled) is in
[the constitution](../constitution.md) under OpenSSL Vendoring.

## The procedure

1. Edit `Configure.flags` in
   [`Sources/VendirSyncLib/Configure.swift`](../../Sources/VendirSyncLib/Configure.swift)
   to add or remove the `no-<alg>` entry.
2. Update the corresponding `excludePaths` in
   [`vendir.yml`](../../vendir.yml) so vendor sources for the algorithm are
   included or excluded.
3. Run `swift run VendirSync --regenerate` to produce updated artifacts.
4. Run `swift build && swift test`.
5. Commit all three changes (`Configure.swift` + `vendir.yml` + the
   regenerated `Sources/libcrypto/include/openssl/configuration.h`) together.

## Why three places

The Configure flag list, `vendir.yml` `excludePaths`, and the `OPENSSL_NO_*`
defines in `configuration.h` are triple-encoded and must stay synchronized.
OpenSSL's build offers no single lever: flags control what generated headers
declare, but vendored sources that remain in the tree still compile; excludes
control what is present, but say nothing to the headers. Any one mechanism
alone leaves residual surface. Selection changes are rare,
constitution-reviewed events, so the triple step is a checklist rather than a
hazard.

## Reference

The current authoritative file selection lives in [`vendir.yml`](../../vendir.yml).
For the original OpenSSL 3.x extraction analysis that shaped these rules, see
[libcrypto-build-mapping.md](libcrypto-build-mapping.md) — a historical
reference, not a current OpenSSL 4.x inventory.
