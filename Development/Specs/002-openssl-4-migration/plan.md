---
feature: 002
title: Provenance-verified migration to OpenSSL 4.1.1
phase: null
status: In Progress
updated: 2026-12-23
adrs: [0002, 0003, 0005]
---

# Provenance-verified migration to OpenSSL 4.1.1

A vendored-backend migration traveling on the existing vendoring pipeline.
The package moves its embedded cryptographic backend from OpenSSL 3.6.2 —
whose series is out of upstream support — to the signed, verified 4.1.1
release, corrects cross-platform generated-configuration defects discovered
during analysis, and verifies with the compressed architecture
[ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md) records:
three machine checks and documented human review, not bespoke infrastructure.
Backend work, no roadmap phase. Requirements and user-facing behavior:
[spec.md](./spec.md). Ordered work: [tasks.md](./tasks.md). Evidence and
rejected alternatives: [research.md](./research.md). The migration was
executed experimentally end-to-end before this sequencing was adopted — the
spike evidence in research.md §2 is the design's foundation.

## Technical Context

**Language/Version**: Swift 6.1+, C, OpenSSL 4.1.1 · **Upstream input**:
OpenPGP-signed release tag `openssl-4.1.1`, pinned by tag-object and commit
SHA in reviewable metadata, signature-verified against the pinned OpenSSL
primary-key fingerprint before use, cross-checked at adoption against the
direct-signed release archive · **Pipeline**: the existing `VendirSync` tool —
prefetch into `.vendir-cache/openssl/`, `vendir sync` through the committed
filters, regeneration inside the cache checkout — with the sync-pattern
changes the spike validated, plus the committed validation helper
(`Development/Vendoring/Verifier`) carrying strict signature-transcript
evaluation, narrow archive inspection, and canonical key-distribution
evidence · **Generation model** for the defect correction: one small
project-owned Configure target inheriting upstream's `linux-x86_64` and
overriding nothing but the width selection, plus per-platform compile
definitions and documented generation-time normalizations, the exact
mechanism per macro decided with evidence ·
**Platforms**: macOS 13+, iOS 16+, tvOS 16+, watchOS 9+ (including
`arm64_32`), visionOS 1+, Linux · **Constraints**: no manual edits inside
`Sources/libcrypto/**` or `Sources/libssl/**`; no new runtime dependencies;
no new third-party GitHub Actions without approval; pre-existing
maintainer-owned uncommitted files are never folded into migration work.

## Constitution Check

- **Principle I** (swift-crypto-aligned API, backend governance): the
  constitution names OpenSSL 3.x as the sole backend while this feature's
  target is 4.1.1 — the amendment is an explicit migration deliverable, and
  the interim deviation is justified in Complexity Tracking. The amendment
  is two acts, split where the vendored content forces the split. Part
  two-A lands with the gate pull request — the act that cannot lag
  behind it, because the pull request retires the drift check the
  charter's transition notice relies on and the charter never describes
  a process that does not exist: the dormant first three Update
  Procedures — written for archive-only
  provenance and production through the plain-command runbook — are
  rewritten to the architecture [ADR
  0005](../../ADRs/0005-vendoring-verification-architecture.md) records,
  because the charter cannot keep describing an end-state the project no
  longer intends; the transition notice is reworded — its
  tool-retirement half no longer naming this migration as its vehicle,
  and its procedure half's regeneration obligation resting on the
  reproduction gate rather than the retired drift check — and Principle
  VI's drift-verification mention corrected alike. Part two-B is the
  backend-version wording alone moving to 4.x with the swap, the piece
  that describes the vendored content and therefore cannot land before
  the content does.
- **Principle II** (cryptographic correctness): satisfied — the migration
  adopts upstream's tested default feature surface per the decision table in
  [spec.md](./spec.md), runs upstream's own test suite at adoption, and
  changes no algorithm-selection policy beyond case-by-case documented
  exceptions.
- **Principle III** (key and secret handling): satisfied — verification keys
  are public; no secret material enters the repository, evidence, or pull
  request bodies; the jury-review secret scan discipline applies to every
  task.
- **Principle IV** (API design and safety): satisfied — the three-product
  structure is unchanged and no raw C types are newly exposed through the
  idiomatic product; the spike measured zero Swift-overlay changes required.
- **Principle V** (spec-first, TDD): satisfied — this spec precedes
  implementation; where the migration adds testable behavior (platform
  probes), tests are written red-first per the task ordering.
- **Principle VI** (cross-platform CI and quality gates): satisfied — the
  migration is gated on the full existing matrix plus the vendoring gate
  (reproduction, pin match, signature evaluation) and the downstream
  `swift-tor` job, and watchOS device correctness is covered by probe tests
  for the ABI split continuous integration cannot execute.
- **Principle VII** (open source excellence): satisfied — security-relevant
  decisions are recorded in the feature-surface decision table, the
  constitutional amendment, and [ADR
  0005](../../ADRs/0005-vendoring-verification-architecture.md); vendoring
  operations remain documented in the repository's operational guidance.

## Design

**Target series and the long-term-support bridge.** The migration targets
the 4.1 series — non-LTS, upstream-supported until 2027-11-23 — rather than
waiting for the 4.2 LTS series due April 2027 and supported into 2032. The
deciding facts: the vendored 3.6 series is already out of support today, so
waiting means shipping an unsupported cryptographic backend for months; and
the expensive transition is the 3.x→4.x major jump itself, because within
the 4.x line upstream's versioning policy keeps minor releases
API/ABI-compatible — the move from 4.1 to 4.2 is the kind of minor update
the vendoring procedure performs routinely. Evidence and lifecycle dates:
[research.md](./research.md) §1.

**Sequencing: bump-first — no infrastructure queue ahead of the swap.** The migration travels in three pull
requests — the vendoring gate, the atomic swap, and the platform-defect
correction — rather than behind a verification-infrastructure queue. The
evidence is direct: the spike executed the migration on the existing tool
with zero Swift-overlay changes and byte-identical reproduction, so nothing
in the original preparatory queue was a technical gate ([research.md](./research.md)
§2, §9); and every month of sequencing was a month shipping a backend
upstream stopped supporting on 2026-11-01. The verification architecture
that does apply — signed-tag trust anchor with adoption-time cross-check,
three machine checks, per-bump human keyring comparison — is recorded in
[ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md) and not
restated here.

**The vendoring gate.** Continuous integration on macOS and Linux first
authenticates the pinned inputs — strict signature evaluation of the
release tag through the committed helper, pin mode ordinarily and
candidate mode when the diff moves what the pin authorizes or the key
material — never on a pin-file edit that moves no authorization, or
the gate would refuse its own first run — then the pin match:
the fetched tag object and the commit it peels to equal the recorded SHAs,
and the pipeline's operational inputs agree with the pin metadata — the
legacy sidecar's ref names the pinned tag, its recorded commit SHA equals
the pin's, and the tool's Configure flag
set equals the pin's machine-readable flag set. Names do not bind objects,
and neither do commit identities alone — the pipeline consumes the
checkout's working tree, whose tracked edits change neither commit nor
timestamp — so the pipeline carries no persistent cache for unexplained
state to accumulate in: every run deletes the upstream cache path
unconditionally before fetching, residue never inspected and harmless
by construction, and clones the pinned tag shallow and fresh with user
and system git configuration disabled and no template directory, the
clone's home redirected at a private empty directory and the system
attributes file disabled — attributes are not configuration, git
reading per-user attribute files outside every configuration knob —
because a maintainer's own git settings measured altering thousands of
checkout bytes while every identity check still passed, a per-user
attributes rule reproducing the rewrite even with configuration
already isolated. On that fresh clone the
prefetch refuses to
sync or generate unless the checkout resolves to the sidecar's
recorded commit and unless that commit's own timestamp equals the
sidecar's
recorded epoch, the working tree exact by construction rather than
inspection — no host transformation reaching it, configuration and
attribute files both neutralized, upstream carrying no content
filters of its own, and its eleven gitlinks staying unpopulated —
with inspection retained only as secondary tripwires honest about
their blind spots (porcelain status empty including ignored entries,
every index entry unflagged; blind to the host conversion by
construction, and unable ever to inspect a hand-crafted cache in a
flow that always clones fresh — what they convict is tampering
between clone and inspection, and clone-time state git never
produces), and the freshness
bound into the API itself, verification and minting running in the
same public entry as the deletion and the clone — completing the chain from
the evaluated signature to the
object reproduction consumes. A failed run leaves the clone in place
for inspection, the next run's unconditional deletion making that
safe. The sidecar is inputs, never outputs —
written complete by hand at adoption, the pipeline's rewrite machinery
removed, the wall-clock and bookkeeping fields it wrote abolished, and
the local drift check they supported retired in favor of this gate, the
strictly stronger control. Only then does the
gate execute `swift run VendirSync --regenerate`, failing unless the
working tree is clean
afterward — the control a tamper experiment measured as the one that
catches modified content. Generation's environment is scrubbed inside the
tool itself — an explicit allowlist, one line printed per variable
dropped — and the gate proves the scrub
rather than duplicating it, executing the pipeline with a
generation-affecting variable deliberately set and requiring the clean
tree regardless. Authentication precedes regeneration because
regeneration executes upstream's build machinery: unverified input never
reaches it. vendir itself is installed in continuous
integration pinned by the SHA-256 already
recorded in the pin metadata. The gate is green from its first run against the
3.6.2 pin — the expectation the measured components support, the gate
itself never yet run: the reproduction, the helper's
pin-mode acceptance of the real 3.6.2 signature, and its candidate-mode
refusal of the same evidence all passed end-to-end against current `main`
on 2026-12-20, with the measurement envelope — arm64 Docker rather than
GitHub-hosted runners, the pin match not yet exercisable — recorded in
[research.md](./research.md) §4–§5. The tag is signed by the now-expired
predecessor primary, and pin-mode re-verification does not fail on signer
expiry — the strict candidate semantics apply only to new authorizations.

**The adoption evidence machinery.** The human-supervised update procedure
carries a small amount of first-party machinery beyond the continuous gate,
divided deliberately between supervised refusal gates and evidence
normalization. The validation helper's archive inspector is a refusal gate:
it strictly inspects the uncompressed release archive before extraction and
emits the member allow-list; extraction is contingent on its acceptance of
that narrow shape. `VendirSync`'s adoption-test mode is likewise a refusal
gate, performing the tag-only deletion differential in a disposable copy of
the verified cache, never by mutating or exempting that cache. The
key-material canonicalizer and the Configure extractor are evidence
normalization only: they print clock-stable key records, upstream's
evaluated compiled-source list, and the disabled-feature evidence, exiting
zero without comparing or deciding. None of this is a fourth continuous
machine verdict; acceptance remains the documented human review required by
[ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md).

**The swap in three commits.** The atomic replacement is structured for
review: one commit for the trust-anchor switch and pin bump (the committed
key file moves to the current primary — authorized by the predecessor
primary's certification of its successor plus the website-published
fingerprint cross-check — and the pin metadata records the 4.1.1 tag object,
commit, and archive anchor); one commit for the handwritten inputs —
the `vendir.yml` sync-pattern changes, the regeneration-aware restore fix,
the generated-file mapping additions, the derived preserve manifest, the
search-path addition, test-expectation updates, documentation, and amendment
part two-B; one commit for the mechanical regeneration output, reproducible
from the inputs exactly as FR-006 requires. The spike's nine-file handwritten
diff is the review map for the second commit — with two adjustments the
commit slicing dictates: the sidecar bump inside it moves wholly into the
first commit — handwritten inputs the pipeline never writes, so the
mechanical commit shrinks to exactly the vendored trees — and the second
commit adds the documentation,
snippet, and amendment files the spike never touched — plus two additions
outside the spike's shape entirely: T039's license file, project-owned
content landing inside the vendored trees themselves, and T038's
compile-and-link fixture ([research.md](./research.md)
§3). The backend replacement is subject to the constitution's security-review
process — documented security implications, the review window, and the
`security-reviewed` label.

**Feature governance.** New default-on 4.x surface ships at upstream
defaults, decided item-by-item in the decision table inside
[spec.md](./spec.md) — the surface is small, already enumerated by the spike,
and almost entirely inert unless a consumer deliberately invokes it; the
negotiation-behavior surface — DTLS 1.3 for every datagram consumer with a
capable peer, finite-field key exchange for legacy TLS 1.2 connections by
peer preference — is documented as exactly that. The
constitution's algorithm-selection disabling is unaffected: the spike
verified all required `OPENSSL_NO_*` macros present in the 4.1.1 generation.

**Validation in complementary layers.** Upstream's own test suite runs at
adoption in a host-native, test-enabled build — measured cheap (under two
minutes for build and suite on the spike host) — with the test count
recorded as evidence, because the production generation configuration builds
no tests at all and certifies nothing by itself. The package's own matrix
validates the vendored build, joined in the swap pull request by a
loopback runtime fixture: handshakes completed against the vendored
`libssl` on macOS and Linux asserting DTLS 1.3 negotiation and the
TLS 1.2 finite-field key exchange — the negotiation behavior this
migration makes consumer-visible exercised rather than assumed. The `swift-tor` downstream job validates the
raw linkage surface in its consumer shape. Platform facts continuous
integration cannot execute — the watchOS device/simulator ABI split — are
covered by compile-time probe tests in a target mirroring the vendored
targets' exact conditional defines, with the mirroring itself asserted so it
cannot desync.

**The platform-defect correction lands after the swap.** The wrong-OS-macro
and bignum-width defects (FR-003, FR-004) are byte-identical in today's
3.6.2 tree and in 4.1.1 — they are pre-existing, not migration-introduced,
so they neither gate the swap nor are gated by it. Correcting them changes
the generation configuration — an ask-first change under the repository's
`AGENTS.md` boundaries — and carries
consumer-visible type-identity consequences that deserve their own review,
so the correction is the third pull request with its probes and its
inventory, sequenced after the swap rather than entangled with it.

## Verification

- [ ] Pipeline execution in a clean checkout reproduces the committed
  vendored trees with zero content diff, on macOS and on Linux (SC-001)
- [ ] `swift test` passes on macOS and in the Linux Docker build, and the
  compile-and-link builds pass for the device-family Apple platforms, at the
  migration head (SC-002)
- [ ] Upstream's test suite executes — with recorded evidence that tests
  actually ran — and passes in the host-native validation build for 4.1.1
  (SC-003)
- [ ] `swift-tor` builds and passes its tests against the migration head
  commit (SC-004)
- [ ] Preprocessor probe tests pass for every supported platform-plus-ABI
  combination, including the watchOS width split (SC-005)

## Risks

- OpenSSL 4.0 removals (engines, SSLv3, deprecated APIs) may break consumers
  in ways the spike could not measure; the spike measured the Swift overlay
  compiling untouched and `swift-tor` building green on macOS, but the
  downstream job exists precisely because consumer shape has axes a single
  host cannot see.
- The `BN_ULONG` type-identity change and the corrected OS-identity macros
  are consumer-visible corrections inside the post-swap defect-fix pull
  request — the inventory may surface usage requiring consumer coordination.
- The swap ships before the deeper vendoring tooling exists, so the vendored
  pipeline still carries the preserve manifest's known fragility at bump
  time; the spike-derived manifest is itself part of the migration inputs,
  and the fragility is documented rather than eliminated.
- The tag trust anchor rests on git's SHA-1 object chain between adoptions;
  the adoption-time cross-check bounds the exposure to a window the review
  of each adoption closes, and the residual is recorded in
  [ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md).
- Scheduled continuous integration can silently disable. The vendoring gate
  does not depend on it: reproduction runs on every selected pull request
  and every push to main. The weekly run adds only early notice of drift in
  upstream's build machinery, the runner image, or vendir, and exercises
  the self-test's signature refusal cases. If it stops, that notice is
  lost until the next adoption, where the update procedure dispatches the
  self-test by hand before the bump is reviewed. A quiet week is never
  read as evidence.

## Deferred work

- **Vendoring-tool retirement and the plain-command runbook** — the original
  specification's second goal, decoupled because the migration measurably
  does not need it. Trigger: when a bump needs more than trivial tool
  changes, or a second maintainer must vendor without the Swift toolchain.
  The design analysis is preserved in [research.md](./research.md) §9 for
  the future specification that will own it.
- **General-purpose archive tooling beyond the narrow inspector** — the
  adoption procedure now carries a deliberately narrow first-party tar
  inspector because extraction-time safety cannot be expressed honestly in
  shell and OpenSSL's measured publication shape is small (FR-012; mechanism
  measured in [research.md](./research.md) §4). What remains deferred is a
  general tar reader or unattended extraction pipeline: support for arbitrary
  pax keys, links, sparse entries, non-ASCII names, implementation-specific
  numeric encodings, or unattended automation. Trigger: when tarball
  extraction enters an unattended pipeline, at which point this narrow
  inspector's fixture evidence and the abandoned deep-parser cost analysis
  are both inputs to that future design.
- **Update automation** — Dependabot-like proposals of verified upstream
  releases as reviewable pull requests. Its own future feature with its own
  spec; the investigation is preserved in [research.md](./research.md) §10.
  The documented update procedure is the update mechanism in the meantime —
  upstream's published patch cadence is one scheduled release every two
  months.
- **A standalone feature-matrix document** — superseded in shape: the
  decision table inside [spec.md](./spec.md) carries the decisions for the
  migration surface. Trigger: when the first Swift API over new 4.x surface
  is planned and the decisions outgrow a table.
- **Consumer-facing feature subtraction** — architecturally impossible
  through SwiftPM traits ([research.md](./research.md) §6); any alternative
  packaging mechanism is its own future feature.
- **Binary-size analysis** of the 4.x feature surface — roadmap phase 5 owns
  it.
- **Vector coverage** — whole, not partial: the constitution's Exception E3
  already registers smoke-only vector coverage as a tolerated deviation
  whose remediation anchors are roadmap phases 2 and 3, and the migration
  neither worsens nor owns that obligation. The migration-scoped
  prioritization question — which exercised primitives changed most under
  the backend swap — rides with that backlog rather than a migration task;
  the migration's own correctness evidence is upstream's test suite at
  adoption and the downstream consumer validation.
- **Post-quantum re-enablement** — a future constitutional decision.
- **GitHub release-attestation verification** — optional defense in depth,
  addable later without redesign.

## Division of labor

The assistant authors the specification, the vendoring gate, the migration
pull requests, and probe tests; executes pipeline runs; and prepares
review-mapped commits. The maintainer reviews and merges each pull request,
approves the constitutional amendment, controls the
security-review process on the migration merge, and decides any unexpected
consumer-coordination question. The ask-first items divide by how decided
each actually is. Two are pre-approved by the approval of this
specification, each bound to the exact scope its task records: the
`vendir.yml` sync-pattern changes — the eleven verbatim pattern lines
written into T033, with any pattern beyond them a fresh ask — and vendir's
installation in continuous integration, scoped to downloading the release
binary and verifying it against the recorded hash, with any other
mechanism (a third-party action, a package repository) a fresh ask. The
flag reconciliation T030 left open is decided: `no-afalgeng` joined the
tool's operational Configure flag set, the pin's machine-readable list
and the tool's agreeing exactly. One
more is deliberately undecided: the Configure-target change, whose own shape
is among the things T036's consumer-impact inventory decides with
evidence, so it requires maintainer decision at the pull request, when
that inventory is in hand. AI-jury review runs per the repository's
process on each task.

## Complexity Tracking

- **Principle I deviation (interim)**: the constitution names OpenSSL 3.x as
  the sole backend while this feature's approved target is 4.1.1. The
  deviation is warranted because 3.6 is out of upstream support and 4.1 is
  the supported feature line; it is controlled by the amendment's
  ordering: the backend-version wording — the half whose premature change
  would contradict the vendored content — moves only with the migration
  itself, while the vendoring-procedure half corrects course one pull
  request earlier, with the gate whose enforcement it ratifies. The
  amendment weakens no algorithm, secret-handling, review, or
  platform requirement.
