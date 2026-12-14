# Spec — 002 · Provenance-verified migration to OpenSSL 4.1.1 with plain-command vendoring

Feature 002 · Status lives in [plan.md](./plan.md) · Design rationale and
evidence in [research.md](./research.md) · Ordered work in
[tasks.md](./tasks.md)

## Summary

The package's embedded cryptographic backend moves from OpenSSL 3.6.2 — whose
series left upstream support — to the signed, verified OpenSSL 4.1.1 release,
and the way that source enters the repository stops depending on a bespoke
Swift tool: a documented runbook of plain commands produces the vendored trees
reproducibly, and automation proposes future upstream releases as verified
pull requests. Consumers gain a supported backend with correct per-platform
behavior and 4.x TLS capabilities; the maintainer gains a vendoring process
that any reviewer can audit line by line.

## User journey

A maintainer performing an upstream update opens the vendoring guide, copies
the documented commands verbatim — download the pinned release archive, verify
its OpenPGP signature and SHA-256, extract, configure, build the generated
files, run upstream's tests in the validation tree, `vendir sync`, build,
test — and arrives at a vendored tree that exactly matches what review will
see, with every input pinned and every verification step visible in the
transcript. A reviewer of an automated update pull request reads the pin
change and the verification evidence in the body, confirms the checks ran,
and reviews the migration-class decisions the evidence surfaces — the
pipeline makes input attributable and reviewable; it does not make a
malicious upstream impossible, and the human review is the control for
that residual risk. A consumer upgrading the
package finds the same three products, a runtime version string reporting the
4.1 series, correct behavior on every platform including Apple Watch
hardware, and — for the first time — 4.x TLS surface such as Encrypted
ClientHello in the raw bindings.

**Independent test:** the 3.6.2 regeneration slice is the end-to-end proof —
the new pipeline reproduces a known-good backend on `main` before the 4.1.1
migration ever runs, and the divergence from the committed tree is confined
to the deliberately corrected generated configuration.

### Acceptance scenarios

1. **Given** the committed repository, **when** a maintainer runs the
   documented runbook against the pinned release in a clean scratch
   directory, **then** the produced vendored trees are byte-for-byte
   identical to the committed `Sources/libcrypto/**` and `Sources/libssl/**`
   — covers FR-006.
2. **Given** a release archive whose signature does not verify against the
   pinned OpenSSL primary-key fingerprint, **when** the runbook or automation
   processes it, **then** processing stops before any byte enters the
   vendoring pipeline — covers FR-007.
3. **Given** a Linux build of the package, **when** any vendored compile
   unit's preprocessor view is inspected, **then** `OPENSSL_SYS_MACOSX` is
   not defined — covers FR-003.
4. **Given** a watchOS device build (`arm64_32`), **when** the bignum
   configuration is inspected at compile time, **then** the word type is a
   64-bit type with matching size constants — covers FR-004.
5. **Given** a consumer of the raw `libssl` bindings, **when** they compile
   code against Encrypted ClientHello or DTLS 1.3 entry points, **then** the
   symbols and headers are present — covers FR-005.
6. **Given** a candidate release automation has never seen, **when** it is
   processed, **then** the signature verification must pass while the
   computed archive hash is proposed in the pull request for human adoption
   — never treated as pre-verified — covers FR-008.
7. **Given** a newly published stable upstream release including a major
   one, **when** the update automation next runs, **then** a pull request
   exists proposing the new pin, its body carries the archive hash and
   signature-verification evidence, and validation checks are running or
   have run on it — or, when generation itself cannot complete, the
   tracking issue carrying the verified hash, failing stage, and log
   exists instead of a silently absent proposal — covers FR-012, FR-013.
8. **Given** a pull request that alters the vendored backend, **when** its
   checks run, **then** one of them builds and tests `swift-tor` against the
   candidate commit — covers FR-011.
9. **Given** the atomic 4.1.1 replacement pull request, **when** a reviewer
   re-executes the documented inputs, **then** the mechanical commits
   reproduce exactly, leaving only the small handwritten commits for line
   review — covers FR-014.
10. **Given** the completed migration, **when** the live targets, build
    configuration, and operational documentation are searched for
    `VendirSync`, the preserve manifest, or regeneration-drift machinery,
    **then** none of it exists there — historical specifications excepted —
    covers FR-009.
11. **Given** the migration head commit, **when** continuous integration
    runs, **then** tests pass on macOS and Linux and the compile-and-link
    builds pass for iOS, tvOS, watchOS, and visionOS — covers FR-001.
12. **Given** a minor or major upstream update performed by the runbook,
    **when** generation finishes, **then** upstream's own test suite has
    executed in the separate validation tree — with evidence that tests
    actually ran — and its failure stops the vendored output from being
    accepted — covers FR-010.
13. **Given** a consumer calling the library's runtime version information,
    **when** they read it, **then** it reports the vendored 4.1.x version —
    covers FR-002.

## Functional requirements

- **FR-001** The package builds for every advertised platform and its test
  suites pass where tests execute — macOS and Linux — with vendored OpenSSL
  4.1.1; the device-family platforms (iOS, tvOS, watchOS, visionOS) verify by
  compile-and-link in continuous integration.
- **FR-002** The runtime version information the library exposes reports the
  vendored 4.1.x version accurately.
- **FR-003** No compile unit is compiled with an OS-identity macro that does
  not match its target platform.
- **FR-004** The bignum word type is 64-bit, with size constants that match the
  type, on every supported platform ABI including watchOS `arm64_32`.
- **FR-005** Feature surface OpenSSL 4.1.1 enables by default is compiled in,
  except where a documented constitution-gated exception disables it.
- **FR-006** The documented vendoring runbook reproduces the committed
  vendored trees byte-for-byte using only plain shell commands and standard
  tools — no project-specific vendoring executable.
- **FR-007** Vendoring and update automation refuse input whose OpenPGP
  signature does not verify in an isolated keyring containing only the pinned
  OpenSSL key, with strict status parsing requiring the valid-signature
  report to match the pinned primary-key fingerprint. The acceptance
  criterion is the verifier's own good-signature verdict plus that
  fingerprint match, not the absence of expiry or revocation status
  reports: the verifier emits those reports even when it judges the
  signature good, because it evaluates the signature's creation against
  the key's validity and revocation windows itself — a signature made
  before the key's expiry or revocation still verifies good afterward.
  What those states mean divides by what is being verified. When
  re-verifying an already-adopted pin, the pinned hash binds the bytes
  and adoption-time verification is the control, so expiry and revocation
  states do not fail re-verification at all; rotation and revocation are
  surfaced instead by the write job's per-run freshness comparison of the
  committed key against upstream's published key, whose divergence
  hard-stops the pipeline for human adjudication — a reviewed key refresh
  cures rotation and expiry-advance outright, while a revocation travels
  inside the key material, so the refresh imports rather than cures it,
  and the response divides by what upstream published: genuinely new
  valid material makes the refresh the remedy as with rotation, and
  otherwise the human re-pins to releases signed by valid material or
  records a documented exception — never a relaxed check, a different
  keyring, or a bypass flag. For a candidate automation has never seen, the signature
  is the sole authorization and its creation timestamp is signer-asserted,
  so no temporal leniency can be trusted: the signer must be unexpired
  and unrevoked at verification time — with the human-reviewed key refresh
  as the remedy when upstream has rotated — and a candidate first seen
  only after its signer's expiry or retirement has no automated remedy:
  the superseding release signed by current material carries the stream
  forward, or a human authors that pin by hand. Revocation state is
  evaluated relative to the committed key material — OpenPGP revocation
  travels inside the key itself — and unknown revocation state means the
  committed material cannot answer for the signer. Verifiers that do not
  inspect expiration and revocation at all (such as `gpgv`, which assumes
  every keyring key is trustworthy) are not accepted, because they cannot
  implement this requirement.
- **FR-008** The vendored release's archive SHA-256 is pinned in reviewable
  metadata, an already-adopted pin is matched before reuse, and a new
  candidate's computed hash is treated as a proposal for human adoption.
- **FR-009** The `VendirSync`/`VendirSyncLib` targets, the preserve manifest
  (`scripts/vendir-preserve.txt`), the legacy upstream sidecar
  (`scripts/vendir-upstream.json`), and the regeneration-drift machinery are
  absent from live targets, build configuration, and operational
  documentation — and the vendir lock file (`vendir.lock.yml`), tracked
  today despite being gitignored, leaves the git index while remaining
  ignored locally, its provenance role superseded by the pin.
- **FR-010** Minor and major updates validate upstream in a separate
  host-native, test-enabled build tree — distinct from the production
  generation configuration — before the vendored output is accepted.
- **FR-011** A continuous-integration job builds and tests `swift-tor` against
  pull requests that alter the vendored backend.
- **FR-012** Automation opens a pull request carrying the verified pin and
  the regenerated vendored trees for every newly published stable upstream
  release strictly newer than the current pin, including major versions —
  a patch published for an older series never produces a downgrade
  proposal, and the archive's own version metadata must match the
  candidate it was fetched as. The artifacts crossing into the pull
  request are allowlisted to exactly the vendored trees and the pin file —
  regular files only, no `.git*` control files at any depth (a nested
  `.gitattributes` is a regular file inside an allowlisted path yet
  rewrites how the churn renders for reviewers), and no `..` path
  components — so no upstream-influenced bytes can reach workflow
  files or executable and build configuration — a dispatched
  `workflow_dispatch` run executes the workflow files of its target ref.
  Entry types are validated *before* any extraction, which happens in a
  scratch location outside the checkout: only regular-file and directory
  entries pass, because a hardlink or symlink entry is not the regular
  file it would materialize as; and wherever the automation needs only
  member contents of an archive it has verified — the option-surface
  comparison among them — it reads them non-extractingly, streaming the
  member rather than writing the tree.
  The pin itself is rebuilt by automation solely from the human-reviewed
  base pin and self-verified fields: the Configure flag set, signing
  fingerprint, and copier pin are never automation-writable, because they
  are the inputs the reproduction backstop regenerates from. A release
  whose newly published files the committed selection cannot classify —
  copied or intentionally excluded — produces no proposal at all but loud
  evidence for the human filter decision, because both sides of the
  byte-for-byte reproduction share the same filters and a silently dropped
  file reproduces green.
- **FR-013** Pull requests opened by automation receive validation checks
  without a standing long-lived credential, unless an empirical spike proves
  the mechanism impossible and the escalation is a recorded decision.
- **FR-014** The mechanical commits of the atomic backend replacement are
  independently reproducible from the documented inputs, so review covers
  inputs, commands, and handwritten changes rather than vendored churn.

## Measurable outcomes

- **SC-001** A clean-slate runbook execution produces a zero file-content
  diff against the committed vendored trees, on both macOS and Linux.
- **SC-002** `swift test` passes on macOS and in the Linux Docker build, and
  the compile-and-link builds pass for the device-family Apple platforms, at
  the migration head.
- **SC-003** Upstream's test suite executes — with a recorded test count or
  log artifact proving tests ran — and passes in the host-native validation
  tree for 4.1.1.
- **SC-004** `swift-tor` builds and passes its tests against the migration
  head commit.
- **SC-005** Preprocessor probe tests pass for every distinct macro
  configuration the supported platforms imply, including both halves of
  the watchOS width split — the `arm64_32` device build and the LP64
  simulator build.
- **SC-006** The artifacts named in FR-009 are absent from live targets,
  build configuration, and operational documentation, and `vendir.lock.yml`
  no longer appears in the git index.
- **SC-007** Every automated update pull request carries version, archive
  SHA-256, signing-key fingerprint, and verification results in its body,
  with the tag and commit recorded as informational references — the
  archive signature does not cover git refs.

## Edge cases

- **Upstream signing-key rotation** — release-automation subkeys rotate
  roughly yearly under the stable primary key, and a committed public key
  file cannot magically track that: when upstream certifies a new subkey,
  the committed key material is refreshed as part of a human-reviewed update
  — always verified against the pinned primary-key fingerprint — while
  rotation of the primary itself is a deliberate pin change, never an
  automated one.
- **Vendored-defect proof-of-concept tests flip** — upstream may have fixed
  the tracked defects in 4.1.1; expectations are reviewed against upstream
  changelogs rather than automatically treating either outcome as a
  regression.
- **`swift-tor` fails for reasons unrelated to the migration** — the failure
  is classified as theirs or ours in the pull request; neither silent waiver
  nor automatic blame is acceptable.
- **Public type and layout identities shift with the corrected generation** —
  the ILP32-correct width makes `BN_ULONG` `unsigned long long` even on LP64
  platforms where it was `unsigned long`, and the neutral target's `RC4_CHAR`
  would make `RC4_INT` — a field type of the public `RC4_KEY` struct —
  `unsigned char` where it was `unsigned int`. Width and range of the bignum
  type are unchanged, but Swift and strict C consumers see different types,
  and the RC4 layout change is a silent ABI break with no justification. The
  regeneration inventories every such public type and layout consequence —
  `RC4_INT` is normalized or avoided by target choice, never silently
  adopted, and the width itself is a documented decision between one uniform
  type everywhere and a compiler-conditional block preserving `unsigned
  long` where it was already correct — and documents the outcome rather
  than letting consumers discover it.
- **Raw-C consumers lose platform identity unless it is restored honestly** —
  `Package.swift` compile settings do not propagate to dependents, and
  upstream's auto-detection header recognizes Linux but no Apple platform, so
  removing the baked `OPENSSL_SYS_MACOSX` without replacement leaves
  downstream C consumers with no identity macro at all. The regeneration
  restores correct identity either by a compiler-conditional block in the
  generated header or by a documented consumer requirement — decided with
  the `swift-tor` inventory, never by accident.
- **Correcting OS identity changes real preprocessor selection on the iOS
  family** — the current tree compiles every platform with
  `OPENSSL_SYS_MACOSX` baked in; the fix means iOS-family compiles no longer
  take macOS-first branches (for example in time and networking code). The
  change is the correction working as intended, is covered by the package
  matrix and the downstream job, and is documented in release notes.
- **Dispatch re-triggering cannot satisfy required checks** — GitHub
  documents that `workflow_dispatch` runs do not count toward required status
  checks; the design response is the completion binding — conclusions posted
  back as commit statuses on the head SHA — and the spike determines what
  this repository's protection settings
  make of that, and the escalation path to a personal access token is a
  recorded decision if the mechanism cannot gate merges.
- **The upstream validation tree is a proxy** — it certifies the upstream
  release's self-consistency on the host, not the vendored configuration or
  any platform behavior; treating its green result as broader evidence than
  that is a category error the runbook warns against explicitly.
- **The write job trusts the read job's output only through verification** —
  automation carries vendored trees produced where untrusted upstream code
  ran into the job that commits them; the hand-off is integrity-checked
  against a manifest and allowlisted to exactly the vendored trees and the
  pin file — nothing else may reach the branch — while the write job
  independently re-verifies what it can (the archive's signature and hash)
  and the reproduction gate regenerating from the pinned inputs is the
  backstop for what it cannot. Pull-request bodies are templated from
  verified metadata rather than upstream-controlled strings, so a
  compromised build cannot inject content into the trusted half of the
  pipeline.
- **`buildinf.h` describes the fixed generation configuration, not any real
  compile** — with inputs controlled it is byte-stable across hosts, but its
  platform and compiler strings are the Configure target's template values,
  informational-only upstream metadata that truthfully describes neither the
  generation host nor the consumer's SwiftPM compile. Consumers auditing
  versions use the runtime version API (FR-002); the migration documents
  this rather than rewriting upstream's facts.

## Assumptions and dependencies

- The target is exactly `openssl-4.1.1`: tag object
  `084cfcafe95b030d95397788996ddcd5a2130e80`, commit
  `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, archive SHA-256
  `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`.
- Automation opens pull requests for human review; it never auto-merges
  cryptographic backend updates.
- Update cadence is weekly plus manual dispatch.
- No new runtime dependency is acceptable; new third-party GitHub Actions
  require explicit approval.
- The existing disabled-algorithm policy is unchanged; only newly appearing
  or reorganized surface receives fresh decisions.
- The runbook works on macOS and Linux with plain `git`, `curl`, `gpg`,
  `tar`, Perl, `make`, `vendir`, and shell tools — `gpg` is not stock on
  macOS, so the runbook documents obtaining it from a standard distribution
  (Homebrew `gnupg`) as a one-time prerequisite. The automation layer
  additionally uses `gh` or the GitHub API directly for pull-request,
  dispatch, commit-status, and issue operations.
- The repository or organization setting permitting `GITHUB_TOKEN` to create
  pull requests can be enabled, with the justification the Actions policy
  requires.
- The constitution's security-review process applies to the migration merge;
  the constitution itself is amended for the 4.x backend as a migration
  deliverable.
- Pre-existing maintainer-owned uncommitted files are never folded into
  migration work.
