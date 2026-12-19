# Spec — 002 · Provenance-verified migration to OpenSSL 4.1.1 with plain-command vendoring

Feature 002 · Status lives in [plan.md](./plan.md) · Design rationale and
evidence in [research.md](./research.md) · Ordered work in
[tasks.md](./tasks.md)

## Summary

The package's embedded cryptographic backend moves from OpenSSL 3.6.2 — whose
series left upstream support — to the signed, verified OpenSSL 4.1.1 release,
and the way that source enters the repository stops depending on a bespoke
Swift tool orchestrating it: a documented runbook of plain commands produces
the vendored trees reproducibly, the machine-format verification those
commands cannot safely express in shell carried by one small committed
validation helper. Consumers gain a supported backend with correct per-platform
behavior and 4.x TLS capabilities; the maintainer gains a vendoring process
that any reviewer can audit line by line.

## User journey

A maintainer performing an upstream update opens the vendoring guide, copies
the documented commands verbatim — download the pinned release archive, verify
its OpenPGP signature and SHA-256, extract, configure, build the generated
files, run upstream's tests in the validation tree, `vendir sync`, build,
test — and arrives at a vendored tree that exactly matches what review will
see, with every input pinned and every verification step visible in the
transcript. A reviewer of a vendoring-update pull request reads the pin
change and the verification evidence, confirms the checks ran,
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
   pinned OpenSSL primary-key fingerprint, **when** the runbook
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
6. **Given** a candidate release nobody has pinned yet, **when** the
   runbook's update flow processes it, **then** the signature verification
   must pass while the computed archive hash is proposed for human adoption
   — never treated as pre-verified — covers FR-008.
7. **Given** a pull request that alters the vendored backend, **when** its
   checks run, **then** one of them builds and tests `swift-tor` against the
   candidate commit — covers FR-011.
8. **Given** the atomic 4.1.1 replacement pull request, **when** a reviewer
   re-executes the documented inputs, **then** the mechanical commits
   reproduce exactly, leaving only the small handwritten commits for line
   review — covers FR-012.
9. **Given** the completed migration, **when** the live targets, build
    configuration, and operational documentation are searched for
    `VendirSync`, the preserve manifest, or regeneration-drift machinery,
    **then** none of it exists there — historical specifications excepted —
    covers FR-009.
10. **Given** the migration head commit, **when** continuous integration
    runs, **then** tests pass on macOS and Linux and the compile-and-link
    builds pass for iOS, tvOS, watchOS, and visionOS — covers FR-001.
11. **Given** a minor or major upstream update performed by the runbook,
    **when** generation finishes, **then** upstream's own test suite has
    executed in the separate validation tree — with evidence that tests
    actually ran — and its failure stops the vendored output from being
    accepted — covers FR-010.
12. **Given** a consumer calling the library's runtime version information,
    **when** they read it, **then** it reports the vendored 4.1.x version —
    covers FR-002.
13. **Given** an upstream release publishing new in-scope source files the
    committed selection does not copy, **when** the update flow processes
    it, **then** acceptance stops until each new file is classified as
    copied or intentionally excluded — covers FR-013.
14. **Given** upstream has rotated or revoked signing material since the
    committed keyring was last refreshed, **when** the update flow runs,
    **then** the comparison against upstream's published key distribution
    surfaces the divergence and acceptance stops pending the human review
    whose remedies FR-007 divides — covers FR-007.
15. **Given** a candidate whose configurable algorithm surface differs from
    the pin it succeeds — a new disablable-option declaration, a flipped
    default, a moved cascade edge, or generated feature-macro drift —
    **when** the update flow processes it, **then** acceptance stops
    pending a documented human decision — covers FR-013.
16. **Given** upstream publishes a rotation or revocation of signing
    material between two human-performed updates, **when** the scheduled
    comparison next runs, **then** it fails loudly — surfacing without
    waiting for the next human-initiated update — covers FR-014.
17. **Given** upstream's published distribution gains or loses a primary
    certificate relative to the recorded reference — a rotation upstream
    publishes ahead of its use, or a retired certificate dropped from the
    distribution — **when** the update flow runs, **then** acceptance
    stops exactly as for a divergence in the pinned key's own material,
    and when the scheduled comparison runs instead, its run fails loudly
    — the monitor accepts nothing, so failure is its only shape of stop —
    covers FR-007.
18. **Given** a release archive carrying an absolute-path entry, a `..`
    path component, or a link entry — whether in an entry's own name
    field or hidden in the extended-header indirection that overrides it
    — **when** the runbook processes it, **then** the archive is refused
    before extraction begins, and an archive of well-formed entries
    carrying the format's global metadata header is accepted — covers
    FR-015.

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
  vendored trees byte-for-byte using only plain shell commands, standard
  tools, and the committed validation helper — no project-specific
  executable orchestrating the pipeline: download, extraction, generation,
  copying, build, and test are documented commands a reviewer reads line
  by line, and the helper performs none of them. What the helper carries
  is the machine-format verification shell cannot express safely — strict
  status-stream parsing, archive-entry inspection, pin-metadata
  validation, the key-distribution comparison, and the divergence audits
  — its invocations themselves documented commands inside the runbook's
  extractable blocks, its provenance the reviewed source it is compiled
  from rather than a downloaded blob, and evaluation its only output: it
  writes neither the pin file, nor the vendored trees, nor the
  verification keyring.
- **FR-007** The vendoring procedure refuses input whose OpenPGP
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
  states do not fail re-verification at all; rotation surfaces when the
  release stream moves to new signing material and candidates begin
  failing closed against the committed key — loud rather than silent —
  and the remedy is a human-reviewed refresh of the committed key
  material, always verified against the pinned primary-key fingerprint,
  the refresh also being the only path by which upstream-published
  revocation state enters the keyring: a reviewed key refresh
  cures rotation and expiry-advance outright, while a revocation travels
  inside the key material, so the refresh imports rather than cures it,
  and the response divides by what upstream published: genuinely new
  valid material makes the refresh the remedy as with rotation, and
  otherwise the human re-pins to releases signed by valid material or
  records a documented exception — never a relaxed check, a different
  keyring, or a bypass flag. Failure surfacing alone cannot carry this:
  a compromise revocation that leaves the release stream signing with the
  same material produces no candidate failure anywhere, so every execution
  of the update flow first compares the committed key material against
  upstream's published key distribution — and because routine updates are
  months apart while a compromise will not wait for one, a scheduled
  read-only monitor executes the same comparison between them (FR-014),
  shrinking expected detection latency from months toward days — never
  the worst case, which stays bounded only by the next update-flow
  execution. The monitor is best-effort surveillance, not the floor:
  scheduled continuous integration is documented to delay or drop runs
  and can be silently disabled, so the mandatory comparison in every
  update-flow execution remains the only guaranteed detection point. The comparison
  is exact, and its reference is recorded rather than inferred: upstream's
  published distribution permanently carries predecessor and retired
  primaries alongside the current one, so the pin metadata records the
  small list of those other known primary fingerprints — never repeating
  the pinned one, each fact living in exactly one place — and the
  published set of primary certificates must equal the pinned primary
  plus that list, as a set. An unknown primary's appearance stops
  acceptance, because primary rotation is the deliberate pin change the
  maintainer decides, never a routine refresh; a known primary's
  disappearance stops it just the same — one rule failing closed in both
  directions, which keeps the recorded set a live mirror rather than a
  rotting archive. Within the pinned primary's own certificate the
  comparison is structural — its and its subkeys' fingerprints, validity
  windows, and revocation state against what upstream publishes about
  that key — because expiry advances and revocations travel inside the
  key material itself. Acknowledging a newly published primary is a
  one-line metadata review that grants no trust: only the pinned primary
  ever enters the committed key file and the isolated verification
  keyring, so recording upstream's next primary ahead of its use is cheap
  exactly when trusting it would not be. It fails closed on absence as
  on divergence: a published distribution
  that cannot be fetched or parsed stops acceptance in the same way,
  since a detector that passes when it cannot look is no detector at all.
  And it never mutates what it protects: the published material is
  inspected read-only — importing it into the keyring that verifies
  candidates would let unreviewed keys authorize releases, bypassing the
  reviewed-refresh discipline the comparison exists to trigger. Any
  divergence stops acceptance until human review brings the committed
  reference current — refreshed key material for the pinned key's own
  evolution, an updated known-primaries list for upstream's primary-set
  changes, the deliberate pin change for rotation itself; the comparison
  catches rotation ahead of the
  first failed candidate and is the only mechanism that catches compromise
  revocations at all. For a candidate nobody has pinned yet, the signature
  is the sole authorization and its creation timestamp is signer-asserted,
  so no temporal leniency can be trusted: the signer must be unexpired
  and unrevoked at verification time — with the human-reviewed key refresh
  as the remedy when upstream has rotated — and a candidate first seen
  only after its signer's expiry or retirement admits no procedural remedy:
  the superseding release signed by current material carries the stream
  forward, or — where exactly that release is required — its pin is
  hand-authored under the constitution's documented-exception discipline —
  which means exactly this, here and wherever this specification invokes
  it: the exception is named, evidenced, and anchored to remediation in
  the commit message and the pull request that perform it — the commit
  message because the repository's own record cannot rest on a pull
  request that lives outside it — and an entry in the constitution's
  Exception Register is required only when the act violates a binding
  constitutional rule — recording why no procedurally acceptable release
  serves, never by relaxing any check. Revocation state is
  evaluated relative to the committed key material — OpenPGP revocation
  travels inside the key itself — and unknown revocation state means the
  committed material cannot answer for the signer. Verifiers that do not
  inspect expiration and revocation at all (such as `gpgv`, which assumes
  every keyring key is trustworthy) are not accepted, because they cannot
  implement this requirement.
- **FR-008** The vendored release's archive SHA-256 is pinned in reviewable
  metadata, an already-adopted pin is matched before reuse, and a new
  candidate's computed hash is treated as a proposal for human adoption.
  The archive's own version metadata must match the release it was fetched
  as — a replayed or mislabeled archive fails closed instead of being
  pinned under the wrong version — and the candidate's version must be
  strictly newer than the pin it succeeds: a validly signed, correctly
  labeled older release is still a rollback, reintroducing every defect
  the intervening releases fixed, so it is refused like any other
  rejection — unless the human deliberately documents a downgrade as the
  exception it is, under the constitution's documented-exception
  discipline, never as a routine candidate.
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
- **FR-012** The mechanical commits of the atomic backend replacement are
  independently reproducible from the documented inputs, so review covers
  inputs, commands, and handwritten changes rather than vendored churn.
- **FR-013** Accepting a candidate release includes the divergence audits
  against the pin it succeeds. Every file upstream newly publishes within
  the vendored selection's scope is classified — copied into the vendored
  trees, or intentionally excluded with the exclusion recorded — and an
  unclassified file stops acceptance: both sides of the byte-for-byte
  reproduction share the committed filters, so a silently dropped file
  reproduces green on an incomplete tree and only the classification can
  catch it. Upstream's configurable algorithm surface is diffed between
  pin and candidate with the same force — a minor release can add
  default-on disablable algorithms, and any divergence between pin and
  candidate in the textual surface or the effective macro set — option
  declarations, the defaults and cascade tables, the deprecated-option
  registry, or the generated feature macros — receives a documented human
  decision before acceptance rather than drifting in silently.
- **FR-014** A scheduled continuous-integration job executes the
  key-distribution comparison of FR-007 on a daily cadence, holding
  read-only permissions, executing no upstream code, and opening no pull
  requests — a best-effort alarm whose failure on divergence, on an
  unavailable published distribution, or on any change to the published
  primary set is the human-attention event that starts the review whose
  remedies FR-007 divides — refreshed key material, an updated
  known-primaries list, or the deliberate pin change — never an actor
  that resolves one, and whose silence is no evidence: a
  schedule that never fires is indistinguishable from a passing monitor,
  so its operation is itself verified when it lands.
- **FR-015** The vendoring procedure inspects every entry of a release
  archive before extraction and refuses the archive before any entry is
  written — on any absolute path, on any `..` path component, and on any
  entry neither a regular file nor a directory, links included. The
  signature establishes authorship of the archive, never the shape of its
  entries, and extraction is the first moment upstream-controlled bytes
  become filesystem operations: the inspection is independent of the
  extractor's own parser and fails closed on anything it does not
  recognize — extended attributes, sparse entries, vendor extensions,
  malformed headers — because a lenient parser is exactly where a
  hostile shape would hide. The inspection models the archive format's
  own indirection rather than scanning entry names, because the format's
  extended-header mechanism can redirect what extraction writes and the
  real upstream archive already carries it: a pax global header is
  archive-level metadata — upstream's carries the release's commit
  reference — and is tolerated as such, but a path or link-path key in
  one refuses the archive, since redirection has no legitimate meaning
  at global scope. A per-file extended header overriding the extraction
  path is validated by the overridden value exactly as the entry's own
  name field would be, because the extractor honors the override and so
  the effective path — never the spelled-out one — is the extraction
  shape; a link-path override refuses outright, links being refused
  already, as does any override key the inspection does not model
  exactly. The measure of the inspection is the effective shape alone:
  an archive of well-formed entries passes with its global header
  carrying whatever archive-level metadata upstream put there, and one
  whose indirection hides an absolute path or a `..` component is
  refused exactly as if the entry names had carried it.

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

## Edge cases

- **Upstream signing-key rotation** — upstream's release-signing subkeys
  rotate roughly yearly under the stable primary key, and a committed public key
  file cannot magically track that: when upstream certifies a new subkey,
  the committed key material is refreshed as part of a human-reviewed update
  — always verified against the pinned primary-key fingerprint — while
  rotation of the primary itself is a deliberate pin change decided by the
  maintainer, never absorbed into a routine update. The pin change is
  never authorized by the distribution channel alone, which is
  cryptographically bound to nothing already trusted: its evidence is
  chain-of-trust certification where upstream provides it — the
  successor primary carrying a certification made by the key the pin
  already trusts, verified in a scratch inspection keyring that the
  certification check alone uses, since the isolated verification
  keyring holds only the pinned key and stays untouched until the
  reviewed key-file replacement — plus the canonical
  website-published fingerprint as the independent cross-check, all
  recorded with the change. Rotation announces
  itself through failing candidates, but a compromise revocation that
  leaves releases signed by the same material announces itself nowhere —
  the update flow's key-distribution comparison (FR-007) is the only
  detector, which is why it is mandatory rather than advisory.
- **The freshness monitor may go red on the key the migration is about
  to drop** — if upstream publishes a retirement revocation of the
  predecessor primary before the migration lands, the comparison fires
  on the pinned key exactly as designed. That red is correct behavior,
  not malfunction: the human review it summons ends in refreshed key
  material — the revocation traveling inside the certificate the review
  imports — or in recognizing the migration's own key switch as the
  remedy already in flight, never a known-primaries list update, because
  a change inside the pinned certificate is the pinned key's own
  evolution rather than a primary-set change — and never in suppressing
  the alarm.
- **Vendored-defect proof-of-concept tests flip** — upstream may have fixed
  the tracked defects in 4.1.1; expectations are reviewed against upstream
  changelogs rather than automatically treating either outcome as a
  regression.
- **`swift-tor` fails for reasons unrelated to the migration** — the failure
  is classified as theirs or ours in the pull request; neither silent waiver
  nor automatic blame is acceptable.
- **Public type and layout identities shift with the corrected generation** —
  the ILP32-correct width makes `BN_ULONG` `unsigned long long` even on LP64
  platforms where it was `unsigned long`. Width and range of the bignum
  type are unchanged, but Swift and strict C consumers see different types —
  and the width is not the only possible consequence of its class: the
  generation's target choice had to be made precisely so that `RC4_INT`, a
  field type of the public `RC4_KEY` struct, keeps the `unsigned int` it was
  rather than silently becoming a stock ILP32 target's `unsigned char`. The
  regeneration inventories every such public type and layout consequence —
  the width itself is a documented decision between one uniform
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
- **The upstream validation tree is a proxy** — it certifies the upstream
  release's self-consistency on the host, not the vendored configuration or
  any platform behavior; treating its green result as broader evidence than
  that is a category error the runbook warns against explicitly.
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
- No new runtime dependency is acceptable; new third-party GitHub Actions
  require explicit approval.
- The existing disabled-algorithm policy is unchanged; only newly appearing
  or reorganized surface receives fresh decisions.
- The runbook works on macOS and Linux with plain `git`, `curl`, `gpg`,
  `tar`, Perl, `make`, `vendir`, shell tools, and the committed validation
  helper — compiled from its reviewed source with the same Swift toolchain
  building the package already requires. `gpg` is not stock on macOS, so
  the runbook documents obtaining it through the platform's verified
  package channel as a one-time prerequisite with a documented minimum
  version, and treats it as platform trust base narrowed to a
  cryptographic oracle: every verification-policy decision is enforced by
  strict machine parsing rather than trusted to the verifier, the
  two-platform reproduction requirement doubling as supply-chain
  diversity, and the residual risk stated openly in the runbook's
  trust-base section rather than engineered away.
- The constitution's security-review process applies to the migration merge;
  the constitution itself is amended for the 4.x backend as a migration
  deliverable.
- Pre-existing maintainer-owned uncommitted files are never folded into
  migration work.
