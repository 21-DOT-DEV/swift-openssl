---
feature: 002
title: Provenance-verified migration to OpenSSL 4.1.1 with plain-command vendoring
phase: null
status: In Progress
updated: 2026-12-18
adrs: [0002, 0003]
---

# Provenance-verified migration to OpenSSL 4.1.1 with plain-command vendoring

A vendored-backend migration plus vendoring-infrastructure replacement. The
package moves its embedded cryptographic backend from OpenSSL 3.6.2 — whose
series is out of upstream support — to the signed, verified 4.1.1 release,
corrects cross-platform generated-configuration defects discovered during
analysis, and retires the `VendirSync` tool in favor of a documented
plain-command runbook. Backend and tooling work, no roadmap
phase. Requirements and user-facing behavior: [spec.md](./spec.md). Ordered
work: [tasks.md](./tasks.md). Evidence and rejected alternatives:
[research.md](./research.md). This is a fresh specification for the same
feature the `OPENSSL-4` branch planned; that branch is reference material and
never merges.

## Technical Context

**Language/Version**: Swift 6.1+, C, OpenSSL 4.1.1 · **Upstream input**:
signed release archive `openssl-4.1.1.tar.gz`, SHA-256 pinned in reviewable
metadata, OpenPGP-verified against the pinned OpenSSL primary-key fingerprint
before use · **Pipeline**: plain commands — `curl`/`gh`, `gpg`, `tar`, OpenSSL
`Configure` + `make build_all_generated`, vendir 0.47.0 for copying —
documented in a `Development/Guides/` runbook, no project-specific executable
orchestrating the pipeline, machine-format verification carried by the
committed validation helper compiled from reviewed source · **Generation
model**: one small project-owned Configure target — committed in
`Development/Vendoring/`, inheriting upstream's `linux-x86_64` and overriding
nothing but the width selection — injected into the extraction before
generation, plus per-platform compile definitions and documented
generation-time normalizations, the exact mechanism per macro decided with
evidence ·
**Platforms**: macOS 13+, iOS 16+, tvOS 16+, watchOS 9+ (including `arm64_32`),
visionOS 1+, Linux · **Constraints**: no manual edits inside
`Sources/libcrypto/**` or `Sources/libssl/**`; no new runtime dependencies; no
new third-party GitHub Actions without approval; pre-existing maintainer-owned
uncommitted files are never folded into migration work.

## Constitution Check

- **Principle I** (swift-crypto-aligned API, backend governance): the
  constitution names OpenSSL 3.x as the sole backend while this feature's
  target is 4.1.1 — the amendment is an explicit migration deliverable, and
  the interim deviation is justified in Complexity Tracking. The amendment
  also rewrites the vendoring-procedure requirements the runbook replaces.
- **Principle II** (cryptographic correctness): satisfied — the migration
  adopts upstream's tested default feature surface, adds upstream's own test
  suite and published-vector coverage where exercised surface changed, and
  changes no algorithm-selection policy beyond case-by-case documented
  exceptions.
- **Principle III** (key and secret handling): satisfied — verification keys
  are public; no secret material enters the repository, evidence, or pull
  request bodies; the jury-review secret scan discipline applies to every
  task.
- **Principle IV** (API design and safety): satisfied — the three-product
  structure is unchanged and no raw C types are newly exposed through the
  idiomatic product; compile-breakage repair keeps existing public Swift API
  stable.
- **Principle V** (spec-first, TDD): satisfied — this spec precedes
  implementation; where the migration adds testable behavior (platform probes,
  verification negative paths), tests are written red-first per the task
  ordering.
- **Principle VI** (cross-platform CI and quality gates): satisfied — the
  migration is gated on the full existing matrix plus two new layers (upstream
  reference validation, downstream `swift-tor` validation), and watchOS device
  correctness is covered by probe tests for the ABI split continuous
  integration cannot execute.
- **Principle VII** (open source excellence): satisfied — the vendoring
  process becomes documentation anyone can audit, plain commands replace
  bespoke orchestration tooling, and security-relevant decisions are
  recorded in the feature matrix and the constitutional amendment.

## Design

**Target series and the long-term-support bridge.** The migration targets
the 4.1 series — non-LTS, upstream-supported until 2027-11-23 — rather than
waiting for the 4.2 LTS series due April 2027 and supported into 2032. The
deciding facts: the vendored 3.6 series is already out of support today, so
waiting means shipping an unsupported cryptographic backend for months; and
the expensive transition is the 3.x→4.x major jump itself, because within
the 4.x line upstream's versioning policy keeps minor releases
API/ABI-compatible — the move from 4.1 to 4.2 is exactly the kind of minor
update the runbook (and any future automation) performs routinely. Routine
never means unexamined: API/ABI compatibility says nothing about what a
release adds, so every update's acceptance includes the divergence audits —
the committed keyring compared against upstream's published key
distribution, what upstream newly publishes classified against the
committed selection, the configurable algorithm surface diffed between pin
and candidate — and a compatible minor release cannot smuggle surface past
review. Because update-time comparison alone would bound detection of
signing-key compromise to the months between updates, the feature also
ships a small read-only scheduled monitor that executes the key comparison
daily and fails loudly on divergence — an alarm inside this feature,
explicitly not the deferred update automation, which would act on what it
detects. Evidence
and lifecycle dates: [research.md](./research.md) §1. The package therefore
arrives on the long-supported line by riding one cheap minor update when
4.2 ships, instead of sitting on a dead series to avoid it.

**Pipeline shape.** OpenSSL's generated files are produced *inside* the
verified upstream checkout (`Configure` + `make build_all_generated`, the
latter completing in seconds) so the copying layer absorbs them through the
existing include/exclude filters, and vendir — used here in its
`directory:` local-copy mode, which performs no verification at all, and
whose copying step can never observe a pre-generation transformation no
matter the source type — is reduced to a local-directory copy tool, its
indifference to provenance now irrelevant rather than a gap. Verification
happens before
extraction: the pinned-hash release archive, OpenPGP-verified in an isolated
keyring against the pinned primary-key fingerprint, with reproducibility
inputs (`SOURCE_DATE_EPOCH`, ambient compiler variables) controlled.
Machine-format verification — strict status-stream parsing, archive-entry
inspection, pin-metadata validation, the key-distribution comparison, and
the divergence audits — is carried by a small committed validation helper
compiled from reviewed source rather than by shell string manipulation:
the pipeline steps remain plain documented commands, the helper's
invocations themselves documented commands in the same extractable blocks,
and no project-specific executable orchestrates the pipeline.
Provenance metadata is a small reviewed pin file plus a committed,
fingerprint-checked public key — not an evidence bundle.

**Validation in three complementary layers.** Upstream's own test suite runs
for migration-class updates — in a *separate, host-native, test-enabled*
validation tree, because the production generation configuration builds no
tests at all, and its deliberately non-native generation target is nobody's
host — a test-enabled variant of it would certify the width-normalized
generation rather than the host-native execution validation exists to
measure. The
isolation is asymmetric by design: production generation stays in-source in
the extracted copy so generated files land inside the single tree the
committed vendir mapping consumes, while the validation generation isolates
in an out-of-tree build directory or a second copy — a second Configure in
one location would overwrite the first's generated files — and the runbook
requires evidence that tests actually ran. The package's own matrix
validates the vendored build. The `swift-tor` downstream job validates the
raw linkage surface in its consumer shape — the removed-API and
integration-class breakage that in-repository coverage, which exercises
only the thinnest slice of the raw surface, cannot catch. Platform facts
that continuous integration cannot execute — the watchOS device/simulator
ABI split — are covered by compile-time probe tests in a target mirroring
the vendored targets' exact conditional defines, with the mirroring itself
asserted so it cannot desync.

**Continuous-merge slicing.** Preparatory pull requests are small and
independently reviewable: the pin metadata, the documented runbook, diff
ergonomics, the constitutional amendment, the platform defines, the feature
matrix, and the validation infrastructure all land on `main` proven against
the known-good 3.6.2 backend. The pipeline first regenerates 3.6.2 — a small,
inspectable vendored diff confined to generated configuration — proving the
new machinery before it is trusted with a major version. Only then does the
atomic 4.1.1 replacement arrive, structured as review-mapped commits:
mechanical input-verifiable churn apart from handwritten repair, with
`.gitattributes` collapsing vendored noise. The backend replacement is also
subject to the constitution's security-review process — documented security
implications, the review window, and the `security-reviewed` label.

**Feature governance.** One feature-matrix document decides each 4.x surface
change once: adopted at upstream default, or disabled as a documented
constitution-gated exception. Consumer-facing subtraction through Swift
package traits was investigated and rejected — SwiftPM traits must be
strictly additive and union graph-wide, while OpenSSL feature macros are
negative, so no valid trait can subtract surface and none can enlarge the
generation-time ceiling; the evidence and the deferred packaging question
live in [research.md](./research.md) §6.

## Verification

- [ ] Clean-slate runbook execution in a scratch directory reproduces the
  committed vendored trees with zero content diff, on macOS and on Linux
  (SC-001)
- [ ] `swift test` passes on macOS and in the Linux Docker build, and the
  compile-and-link builds pass for the device-family Apple platforms, at the
  migration head (SC-002)
- [ ] Upstream's test suite executes — with recorded evidence that tests
  actually ran — and passes in the host-native validation tree for 4.1.1
  (SC-003)
- [ ] `swift-tor` builds and passes its tests against the migration head
  commit (SC-004)
- [ ] Preprocessor probe tests pass for every supported platform-plus-ABI
  combination, including the watchOS width split (SC-005)
- [ ] The `VendirSync`/`VendirSyncLib` targets, `scripts/vendir-preserve.txt`,
  `scripts/vendir-upstream.json`, and the regeneration-drift machinery are
  gone from live targets, build configuration, and operational documentation
  — verified by search and by the root package's target list (SC-006)

## Risks

- OpenSSL 4.0 removals (engines, SSLv3, deprecated APIs) may break the Swift
  overlay or `swift-tor` in ways requiring consumer coordination; the
  downstream job exists precisely to surface this early.
- The `BN_ULONG` type-identity change and the corrected OS-identity macros
  are consumer-visible breaks inside the "known-good" regeneration slice —
  the sibling `RC4_KEY` struct-layout hazard is avoided by construction, the
  project-owned generation target chosen exactly so `RC4_INT` keeps its
  current type — and the inventory may surface usage requiring consumer
  coordination before the migration proper.
- Generated-file set differences between 3.6.2 and 4.1.1 may expose filtering
  assumptions in `vendir.yml` that the 3.6.2 regeneration proof cannot
  reveal — nor can the proof reveal 4.1.1-only generation behaviors, since
  the measured configuration delta was taken on the target version.
- Upstream's suite is slow; tiering decisions may need adjustment after the
  first real timing measurements.

## Deferred work

- Update automation — Dependabot-like proposals of verified upstream
  releases as reviewable pull requests. Investigated in depth and
  deliberately cut to keep this feature a single migration: nothing in the
  migration depends on it, and its core credential mechanism was never
  validated. It is its own future feature with its own spec, designed there
  with spike evidence in hand; the investigation and the GitHub constraint
  analysis are preserved in [research.md](./research.md) §7–§8 because that
  future spec will build on them, including the now-documented
  approval-required behavior that promises a substantially simpler design
  than the one first investigated. The documented runbook is the update
  mechanism in the meantime — upstream's published patch cadence is one
  scheduled release every two months, so manual updates are a tolerable
  bridge rather than a hardship.
- Consumer-facing feature subtraction: SwiftPM traits are architecturally
  incapable of it ([research.md](./research.md) §6); a different packaging
  mechanism would be its own feature with its own spec.
- Binary-size optimization beyond what feature policy requires (roadmap
  phase 5 owns it).
- Published-vector coverage expansion beyond what the migration surface
  exercises (the `Tests` backlog owns it).
- Re-enabling post-quantum algorithms as standardization matures (a future
  constitutional decision).
- Treating GitHub release-attestation verification as anything beyond optional
  defense in depth.

## Division of labor

The assistant authors the specification, runbook, matrix, and
probe tests; executes pipeline runs; and prepares review-mapped commits. The
maintainer reviews and merges each pull request, approves the constitutional
amendment and feature-matrix decisions, controls the security-review process
on the migration merge, and decides any unexpected consumer-coordination
question. AI-jury review runs per the repository's process on each task.

## Complexity Tracking

- **Principle I deviation (interim)**: the constitution names OpenSSL 3.x as
  the sole backend while this feature's approved target is 4.1.1. The
  deviation is warranted because 3.6 is out of upstream support and 4.1 is
  the supported feature line; it is controlled by splitting the amendment:
  the vendoring-procedure rewrite lands early with explicit transitional
  language, and the backend-version wording changes only with the migration
  itself, so `main` never carries a charter contradicting its own vendored
  content. The amendment weakens no algorithm, secret-handling, review, or
  platform requirement.
