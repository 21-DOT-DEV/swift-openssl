---
feature: 002
title: Migration to OpenSSL 4.1.1 with reproducible VendirSync
phase: null
status: In Progress
updated: 2026-12-28
adrs: [0002, 0003]
---

# Migration to OpenSSL 4.1.1 with reproducible VendirSync

A vendored-backend migration plus focused vendoring hardening. The package
moves its embedded cryptographic backend from OpenSSL 3.6.5 — whose series is
out of upstream support — to the signed, verified 4.1.1 release while keeping
`VendirSync` as the documented vendoring procedure. Requirements and
user-facing behavior: [spec.md](./spec.md). Ordered work:
[tasks.md](./tasks.md). Evidence and rejected alternatives:
[research.md](./research.md). Those sibling files still contain the broader
runbook-and-retirement design enumerated below; this plan is the corrected
description of what ships in this branch.

## Technical Context

**Language/Version**: Swift 6.1+, C, OpenSSL 4.1.1 · **Upstream input**: git
tag `openssl-4.1.1` at commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`,
with release-archive SHA-256 and OpenPGP verification recorded in
`Development/Vendoring/openssl-upstream.json` · **Pipeline**: the existing
`swift run VendirSync --regenerate` flow — vendir 0.47.0, OpenSSL Configure,
manifest-driven generated-file rebuilds, exact rollback snapshots, and the
4.1-generated-file manifest · **Reproducibility**: `SOURCE_DATE_EPOCH` from
the pinned commit, `OSSL_COPYRIGHT_YEAR` from its UTC year, and a generated
file copyright clamp so regeneration stays clean across calendar-year
boundaries · **Platforms**: macOS 13+, iOS 16+, tvOS 16+, watchOS 9+,
visionOS 1+, Linux · **Constraints**: no manual edits inside
`Sources/libcrypto/**` or `Sources/libssl/**`; no new runtime dependencies;
no new third-party GitHub Actions; no Configure flag changes.

## Constitution Check

- **Principle I** (backend governance): satisfied by the accompanying 2.0.0
  constitutional amendment moving the sole-backend requirement to OpenSSL 4.x.
- **Principle II** (cryptographic correctness): satisfied — the migration
  substitutes upstream's tested implementation and changes neither the Swift
  cryptographic implementation nor the algorithm-disable policy.
- **Principle III** (key and secret handling): satisfied — verification uses
  only OpenSSL's public release-signing key; no secret material enters the
  repository or review artifacts.
- **Principle IV** (API design and safety): satisfied — the three-product
  structure and idiomatic Swift API are unchanged.
- **Principle V** (spec-first, TDD): satisfied — the regeneration hardening
  carries focused `VendirSyncLib` tests, and version/runtime expectations are
  executable tests.
- **Principle VI** (cross-platform CI and quality gates): satisfied — the
  existing macOS, Linux, and Apple-platform gates are retained, with a Linux
  clean-tree regeneration gate added.
- **Principle VII** (open source excellence): satisfied — security-impact
  disclosure, the `security-reviewed` label, and the 48–72 hour review window
  are part of the migration pull request.

## Design

**Keep the working pipeline, harden its trust boundary.** `VendirSync`
continues to own the clone-cache, vendir invocation, generated-file rebuild,
restore, and rollback ordering. PreSync no longer rewrites
`scripts/vendir-upstream.json` after fetching: a fetched sha or commit
timestamp that differs from the reviewed pin fails closed and prints both
sides. A successful regeneration still updates only `lastRegenSha`.

**Move the pin and the generated-file set together.**
`scripts/vendir-upstream.json` pins `openssl-4.1.1`; `vendir.yml` carries the
accompanying file-selection changes. The sync filters add the 4.x ECH sources,
textual `.inc` files, and relocated architecture headers with their textual
definition files;
scope the LMS exclusions by extension; and exclude platform-only sources
unused by this package, including the explicitly reviewed
`sha3_x4_avx512vl.c` accelerator source. The preserve manifest grows to 245
entries — 241 generated artifacts plus the four project-owned placeholder
stubs — because OpenSSL 4.1 no longer commits the error tables and related
generated headers upstream.

**Keep compilation and API extraction separate.** OpenSSL's private headers
are not independently includable in arbitrary order. `Package.swift` excludes
`internal_include/` and three order-sensitive private headers from `libcrypto`'s
target source membership so SwiftPM's clang API extraction does not concatenate
them into one impossible translation unit; compilation still resolves them
through the target's header search paths.

**Make regeneration calendar-stable.** Generated artifacts build with
`SOURCE_DATE_EPOCH=1796134114`. Make also receives `OSSL_COPYRIGHT_YEAR`
derived with an explicitly UTC calendar from the pinned commit timestamp,
and installation copies each generated artifact through `CopyrightClamp`.
The clamp affects only copyright-bearing lines, lowers years or range endings
that are later than the pin year, never raises older years, preserves CRLF
bytes, and leaves non-UTF-8 data unchanged.

**Verify provenance as migration evidence.** The `openssl-4.1.1.tar.gz`
release archive and detached signature were downloaded from upstream's
release page. The archive's SHA-256 matched
`cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`, and the
committed validation helper accepted the signature transcript in candidate
mode against pinned primary
`B146647E45A7B33947AB226B2A2C87D161692D40`. That evidence is recorded in
`Development/Vendoring/openssl-upstream.json`; it does not retroactively turn
the git-tag-based `VendirSync` pipeline into the deferred plain-command
runbook.

**Gate reproduction in continuous integration.** A new Linux workflow installs
the pinned vendir binary by URL and SHA-256, runs
`swift run VendirSync --regenerate`, and fails unless `git status
--porcelain=v1 --untracked-files=all` both succeeds and is empty. Git errors —
including container ownership errors — are failures, never a false clean
result. The workflow keeps the repository's workflow-level empty permissions
baseline and job-level `contents: read`.

## Verification

- [x] `swift test` passes on macOS and in `docker build .`, with compile-and-link
  coverage for the device-family Apple platforms at the migration head
  (SC-002).
- [x] In a throwaway clone with the migration committed, `swift run VendirSync
  --regenerate` leaves `git status` empty normally and with Perl's clock
  faked to 2027.
- [x] The clean-tree CI check's commands fail in a clone with one vendored
  file edited, and PreSync refuses a wrong pinned sha.
- [x] A scratch copy of `swift-tor` builds against this branch — partial
  evidence toward SC-004, whose full downstream CI-and-test design is not
  part of this branch.

## Risks

- OpenSSL 4.x removes engines, SSLv3, SSLv2 ClientHello compatibility, and
  fixed protocol-version methods. Raw-C consumers that still compile against
  those symbols must migrate upstream-style; `swift-tor` is the canary.
- `OPENSSL_NO_SSL3` is no longer defined because SSLv3 itself is gone, so
  downstream `#ifndef OPENSSL_NO_SSL3` feature checks change meaning.
- The migration preserves the existing one-configuration generation model.
  It does not claim to correct the OS-identity or bignum-width questions the
  broader design investigated.
- Generated-file or filter assumptions can still drift on future upstream
  updates; the clean-tree CI gate detects reproduction failure, not whether a
  newly added upstream file should have been included.

## Deferred work

- The plain-command vendoring runbook and retirement of `VendirSync` remain
  the deferred future vendoring-procedure migration.
- Update automation, scheduled signing-key monitoring, upstream-test validation
  trees, preprocessor ABI probes, a downstream `swift-tor` CI job, divergence
  audits, and consumer-facing feature governance are separate future work.
- Binary-size optimization beyond the existing selection policy remains in
  roadmap phase 5.

## Division of labor

The assistant ports the migration, hardening, validation workflow, and
documentation; executes the local validation battery; and proposes
review-mapped commit messages. The maintainer reviews the unstaged changes,
creates the commits, controls the security-review process and merge timing,
and decides any downstream coordination.

## Sibling-file contradictions

The sibling files were not rewritten. They still describe the broader,
superseded design in these specific ways:

- `spec.md` requires a plain-command runbook and removal of `VendirSync`
  artifacts (FR-006, FR-009, SC-001, SC-006); this branch keeps and hardens
  `VendirSync` instead.
- `spec.md` requires runbook-integrated signature enforcement, archive-entry
  inspection, divergence audits, and a scheduled key monitor (FR-007, FR-008,
  FR-013, FR-014, FR-015). This branch verifies the 4.1.1 archive as adoption
  evidence but ships none of that ongoing enforcement machinery.
- `spec.md` requires host-native upstream test validation (FR-010, SC-003),
  OS-identity and bignum-width correction with preprocessor probes (FR-003,
  FR-004, SC-005), and a downstream `swift-tor` continuous-integration job
  with tests (FR-011, SC-004). Those are deferred.
- `tasks.md` orders the machinery for that broader design — including
  `VerifiedCheckout`, `GitIsolation`, `PinMatch`, `ClosureScan`, the runbook,
  probe targets, upstream validation, downstream CI, the feature matrix, key
  monitoring, and the deletion of `VendirSync` — so its ordering does not
  describe this branch.
- `research.md` remains useful evidence, but its conclusions for the custom
  Configure target, width normalization, feature matrix, runbook architecture,
  update automation, and retirement migration are not decisions implemented
  here.
