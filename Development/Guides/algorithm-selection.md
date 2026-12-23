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
2. Update the corresponding copying filters in
   [`vendir.yml`](../../vendir.yml) so vendor sources for the algorithm are
   included or excluded — usually `excludePaths`; engine-disable flags are
   the exception documented below.
3. Run `swift run VendirSync --regenerate` to produce updated artifacts.
4. Run `swift build && swift test`.
5. Commit the changed synchronization surfaces together (`Configure.swift`,
   `vendir.yml` when its filters move, and the regenerated
   `Sources/libcrypto/include/openssl/configuration.h` when generation
   output moves).

## Why three places

The Configure flag list, `vendir.yml` copying filters, and the `OPENSSL_NO_*`
defines in `configuration.h` are triple-encoded and must stay synchronized.
OpenSSL's build offers no single lever: flags control what generated headers
declare, but vendored sources that remain in the tree still compile; the
copying filters control what is present, but say nothing to the headers. Any
one mechanism alone leaves residual surface. Selection changes are rare,
constitution-reviewed events, so the triple step is a checklist rather than a
hazard.

## Engine-disable flags

Upstream's replaceable engine implementations live in the top-level
`engines/` tree. Engine-disable flags are not constitutionally selected
algorithm families, but they occupy the same synchronization surfaces. The
committed selection never includes that tree, so `no-padlockeng` and
`no-afalgeng` have no per-path `excludePaths` counterpart. Their
copying-filter leg is the committed selection's omission of that tree; in
current `vendir.yml`, no `includePaths` entry names `engines/`. A mechanical
flag-to-filter check must evaluate that omission rather than requiring
patterns named after the engines. The core engine loader under
`crypto/engine/` is a different, still-included subsystem; do not use its
presence as evidence that a replaceable engine implementation is shipped.

## Reference

Which upstream files map to which build inputs — the machinery this procedure
operates on — is documented in
[libcrypto-build-mapping.md](libcrypto-build-mapping.md).
