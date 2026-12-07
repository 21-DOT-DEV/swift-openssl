---
adr: 3
title: Algorithm selection triple-encoded across Configure flags, vendir excludes, and configuration defines
status: Accepted
date: 2026-05-02
---

## Context

The constitution disables algorithm families (legacy ciphers, legacy hashes,
regional standards, post-quantum until standardized). OpenSSL's build offers
no single lever for this: the Configure flags control what the generated
headers declare, but the vendored source tree still contains the files, and a
file that is present but undeclared still compiles into the library. A
single-point mechanism was considered and rejected as impossible against
upstream's actual build system.

## Decision

Encode the selection in three places that must move in lockstep:
`Configure.flags` in `Sources/VendirSyncLib/Configure.swift` (drives the
generated headers), `excludePaths` in `vendir.yml` (keeps the sources out of
the tree), and the `OPENSSL_NO_*` defines in
`Sources/libcrypto/include/openssl/configuration.h` (the compiled-in truth).
Disabling a new algorithm means updating all three; the procedure lives in
`Sources/VendirSync/README.md`.

## Alternatives considered and rejected

Encoding the selection at any single point — Configure flags alone, vendir
excludes alone, or configuration defines alone — was rejected as impossible
against upstream's actual build system: each mechanism alone leaves residual
surface, because a file present but undeclared still compiles into the
library, and a declared but present header still advertises what the defines
exclude. Shipping upstream's full algorithm surface uncurated was rejected at
the constitutional level: the disabled families (legacy ciphers, regional
standards, pre-standardization post-quantum) are attack surface and audit
noise the project deliberately does not carry.

## Consequences

Redundancy is the price of correctness here: any one mechanism alone leaves
residual surface (compiled but undeclared code, or declared but absent
headers). The cost is a three-step manual procedure — mitigated by documenting
it as one checklist and by the fact that selection changes are rare,
constitution-reviewed events. Recorded 2026-12-05, dated to the vendir
migration (`7fbb4643b6`, #16, 2026-05-02) where the triple encoding took its
current shape; the configuration defines themselves predate it in the initial
package.
