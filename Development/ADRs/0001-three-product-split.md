---
adr: 1
title: Three-product split — raw C bindings consumable separately from the idiomatic Swift API
status: Accepted
date: 2026-01-18
---

## Context

A Swift wrapper around OpenSSL can be shaped several ways: one monolithic
module mixing C bindings and Swift API; a single Swift-only module hiding the
C layer entirely; or separate products for the raw bindings and the idiomatic
layer. Consumers range from applications wanting swift-crypto-style ergonomics
to systems code needing direct control of the OpenSSL API surface.

## Decision

Ship three products: `libcrypto` and `libssl` as raw C bindings consumable
standalone, and `OpenSSL` as the idiomatic Swift API layered on top, with
top-level types (`SHA256`, `RSA`, `SSL`, `Base64URL`) and no namespace enum,
matching swift-crypto. Raw C types (`OpaquePointer`, `EVP_PKEY*`) never appear
in `OpenSSL`'s public API.

## Alternatives considered and rejected

One monolithic module mixing C bindings and Swift API was rejected: consumers
needing raw control could not avoid buying the opinionated layer, and safety
invariants cannot be enforced on a surface where raw pointers are everywhere.
A single Swift-only module hiding the C layer entirely was rejected: systems
code needing direct control of the OpenSSL API surface would have no
recourse, and the wrapper's coverage would cap what consumers can do — the
raw bindings must ship as products in their own right.

## Consequences

Advanced users can depend on the bindings alone without buying the opinionated
layer; the idiomatic layer is free to enforce safety invariants (no leaked
pointers, `Sendable` throughout) because it owns the whole public surface.
The cost is two APIs to keep coherent — mitigated by the constitution's
Principle IV making the split a reviewed invariant. Recorded 2026-12-05,
dated to the initial package commit (`1d1f3ff4ce`, #1) where the structure
first appears.
