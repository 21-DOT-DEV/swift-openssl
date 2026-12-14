# Tasks — 002 · Provenance-verified migration to OpenSSL 4.1.1 with plain-command vendoring

Ordered work for [the plan](./plan.md); requirements cited as `FR-NNN` from
[spec.md](./spec.md); rationale in [research.md](./research.md).

Ordered by dependency: governance first, the runbook foundation second, the
pipeline proven against the known-good 3.6.2 backend third — with the
`swift-tor` consumer-validation job opening that wave because the proof's
consumer-visible decisions are validated end-to-end by it — retirement and
feature governance fourth, validation depth fifth, the atomic
migration sixth, automation last and spike-gated. `[P]` marks tasks
independent of their wave-mates. Task numbers are stable identifiers,
not execution order — T012 heads Phase 2 ahead of lower-numbered tasks.

## Phase 0 — Specification and governance

- [ ] T001 Author this specification —
      `Development/Specs/002-openssl-4-migration/{plan,spec,research,tasks}.md` —
      validated with the checker before any implementation. Enabling work.
- [ ] T002 Constitutional amendment, part one: the vendoring-procedure
      requirements are rewritten for the plain-command runbook with explicit
      transitional language covering *both* transitions — the backend-version
      wording continues to describe 3.x for as long as `main` vends it, and
      the procedure wording acknowledges `VendirSync` as still-operational
      until its retirement (T009), so the charter never describes a process
      that does not exist yet either. The constitution's own amendment
      process is part of the deliverable: the semantic-version bump the
      change warrants and the Version History entry recording it.
      `Development/constitution.md`

**Checkpoint:** amendment part one is merged, and the charter never
contradicts the vendored content.

## Phase 1 — Runbook foundation

- [ ] T003 Pin metadata for the current 3.6.2 backend in small reviewable
      files — version, release-archive SHA-256
      (computed locally against the signature-verified archive), the OpenSSL
      primary-key fingerprint, the exact vendir version, how it is
      obtained, and the acquired binary's expected SHA-256 per OS and
      architecture the pipeline runs on (the copier's include/exclude
      semantics are part of the reproduced pipeline), and
      the per-version Configure flag set in
      machine-readable form so the runbook and every workflow read one
      source rather than copying prose — plus the OpenSSL release public key
      committed and fingerprint-checked, imported from upstream's published
      key distribution (`https://openssl-library.org/source/pubkeys.asc`
      — the canonical endpoint, per research §4) so the per-run freshness
      comparison has a stable channel,
      replacing the provenance role of
      `scripts/vendir-upstream.json`. Tag and upstream commit are recorded
      as informational references only, since the archive signature covers
      the tarball, not git refs. The format is non-executable data
      (JSON or TOML, not shell-sourceable env) *and* every value is
      validated against a strict per-field release-shape allowlist before
      use — storage format alone does not protect the shell blocks the
      values are later interpolated into, so consumption passes them as
      separate arguments with no `eval` and no unquoted expansion.
      Automation writes upstream-controlled strings into this file, and it
      must never become a code path. `scripts/openssl-upstream.json` (or
      the format implementation selects), `scripts/openssl-release-key.asc`
      (FR-007, FR-008)
- [ ] T004 Vendoring runbook guide: the complete documented pipeline —
      one-time prerequisites (obtaining `gpg` on macOS; acquiring the pinned
      vendir build and verifying its binary against the pinned per-platform
      SHA-256 *before first use* — a copier whose bytes nobody checked is a
      gap in the input surface); download archive plus `.asc`; verify in an
      isolated `GNUPGHOME` containing only the committed key with strict
      `--status-fd` parsing — `VALIDSIG` must match the pinned primary-key
      fingerprint *in its primary-key field* (the final field), never its
      first: upstream signs releases with a subkey, so the first field
      carries the signing subkey's fingerprint and matching it against the
      pinned primary rejects every legitimate release. The verification
      semantics themselves — the acceptance criterion, the
      pin-versus-candidate split, the expiry and revocation handling, the
      `gpgv` exclusion, and the freshness-comparison remedies — are
      FR-007's, cited here rather than restated; the runbook documents
      them in full, including the four status tokens
      `EXPKEYSIG`/`KEYEXPIRED`/`REVKEYSIG`/`KEYREVOKED`, handled as FR-007
      directs for pin versus candidate;
      match the pinned SHA-256; remove any prior
      `.vendir-cache/openssl` (or assert it absent) before extraction, then
      extract into it — already gitignored, already the exact location the
      committed `vendir.yml` `directory.path` names, so the copying
      configuration needs no path change at all; `Configure` with the
      per-version audited flag set (including `no-afalgeng` for 3.6.2) on
      the neutral target, in-source in that extraction so generated files
      land inside the one tree the copying mapping consumes; `make
      build_all_generated`; the separate host-native test-enabled
      validation tree in an out-of-tree build directory or an independent
      copy — never a second Configure in the production extraction, which
      would overwrite its generated files — with its actual-execution
      evidence requirement; reproducibility inputs (`SOURCE_DATE_EPOCH` derived from
      `VERSION.dat` by an explicitly timezone-independent command — host
      `date` implementations leak time-of-day or local midnight, so the
      derivation uses `timegm` or equivalent — with ambient `CC`/`CFLAGS`
      pinned or cleared); `dso_conf.h` handling; `vendir sync`; recreation
      of the three project-local `Placeholder.{h,c}` stubs under managed
      paths that vendir deletes — the fourth, under the unmanaged
      `Sources/libssl/include`, survives — (or a documented demonstration
      they are no longer needed); build; test — written as copy-pasteable
      commands reading the
      machine-readable flags file, with each step one mechanically
      extractable fenced block so automation executes the same bytes a
      human pastes rather than a re-encoding, the 3.6.2 pin as the worked
      example, including the explicit warning about what the
      validation-tree proxy does not certify, documenting that
      `vendir.yml`'s `excludePaths` must stay aligned with the flag set —
      the third leg of the encoding ADR 0003 names — and documenting the
      new-candidate variant alongside the pinned reproduction flow: when
      the input is a release nobody has pinned yet, the signature is what
      authorizes it as a candidate, the archive hash is computed locally
      and *proposed* for adoption, and the version metadata binding is
      checked, exactly as FR-008 distinguishes the two moments. Because
      the guide carries more command blocks than any one consumer executes
      — prerequisites, the validation tree, the candidate variant — each
      flow lives in its own designated section whose fenced blocks, in
      order, are that flow's extraction contract: the pinned-reproduction
      section is what the reproduction gate (T008) executes, the
      candidate-variant section is what a human performing an update and
      the automation's read job (T020) execute, and narrative blocks are
      documentation, never extracted — the selection
      mechanism is structural rather than a fragile marker convention.
      Prerequisites compose rather than duplicate: one shared prerequisites
      section is part of *every* flow's contract — on an ephemeral runner
      nothing is pre-installed, so the pinned copier acquisition and its
      hash check must execute on every run, and the "one-time" framing is
      only a human-machine convenience — and the blocks of a flow's full
      contract execute in order in a single shell session of one named
      dialect, since `GNUPGHOME`, `SOURCE_DATE_EPOCH`, and the cache path
      are shell state that must survive across block boundaries.
      `Development/Guides/vendoring.md` (FR-006, FR-007, FR-008)
- [ ] T005 [P] `.gitattributes` diff ergonomics: `linguist-generated` for
      vendored trees and configure-generated artifacts so mechanical churn
      collapses in pull-request review. `.gitattributes`

**Checkpoint:** every input needed to reproduce a vendored tree is pinned
and documented; nothing about the pipeline lives only in someone's head.

## Phase 2 — Pipeline proof against the known-good backend

- [ ] T012 `swift-tor` downstream continuous-integration job: clone
      `swift-tor` at a pinned revision — a fixed commit written in the
      workflow itself, bumped only deliberately, never a floating ref —
      with the resolved commit recorded in the
      run output so a failure is attributable to the candidate, not to a
      drifting consumer, override its dependency to the candidate commit,
      build and test — proven green against `main` before the regeneration
      proof and the migration depend on it (the regeneration's consumer-
      visible decisions are validated end-to-end by this job, so it lands
      first); wired to run on pull requests whose diff touches the
      vendored trees or the build manifest, with `contents: read` as its
      only permission since it executes third-party code. The workflow
      declares a `workflow_dispatch` trigger from the start — a run cannot
      be dispatched onto a ref without one, and the update automation's
      dispatch design (T020) depends on it.
      `.github/workflows/downstream-swift-tor.yml` (verifies FR-011)
- [ ] T006 Platform-fact probe tests, written and seen failing first.
      Prerequisite inside this task: the Linux container build currently
      pipes `swift build`/`swift test` through `tail` without status
      preservation, so a failing probe or test would be masked — fix the
      Dockerfile invocation first and demonstrate that an induced failure
      fails `docker build`, or the red paths below certify nothing.
      Compile-time assertions observing the same preprocessor facts the
      vendored compile units see — the mechanism follows however T007
      arranges those facts (normalized compiler-conditional header content
      or mirrored per-platform defines), because a probe whose view can
      diverge from the library's proves nothing, and the vendored trees
      themselves are out of bounds for manual additions. The assertions
      live in a regular target the compile-only device builds actually
      compile — never a test target, which `xcodebuild build` does not
      build — so the red paths exist in continuous integration at all (the
      existing watchOS device job already compiles `arm64_32` — measured
      2026-12-13 on Xcode 27.2, where the job's command compiles both
      `arm64_32` and `arm64` — and the probe
      target must be in its build graph). Each platform's assertion is
      stated explicitly per what truth requires there: presence of
      `OPENSSL_SYS_MACOSX` exactly on macOS, presence or deliberate absence
      per the consumption audit on iOS, absence-only assertions on
      tvOS, watchOS, and visionOS — documented as proving the regression
      boundary rather than a positive identity, since upstream defines no
      macro for those platforms — and absence of `OPENSSL_SYS_LINUX` on
      every Apple platform. The last costs one line and guards a real
      drift hazard: the neutral generation target is a Linux target that
      today carries no `sys_id` (the Linux identity macro reaches Linux
      builds only through compiler predefines, verified against 4.1.1's
      `10-main.conf`), but nothing stops a future upstream release from
      baking one in — which would poison every Apple compile through the
      shared generated configuration. Within the combined pull request the
      probes are written after the mechanism decision and before the
      regeneration that makes them green. Red paths are platform-honest:
      the width probe passes as a control on LP64 and is red only in the
      compile-only watchOS device (`arm64_32`) build, while the OS-identity
      probe is red in the Linux container build. The watchOS width split is
      exercised on both sides: the device build covers `arm64_32`, and a
      watchOS *simulator* compile — adding the destination to continuous
      integration if absent — covers the LP64 half of the same platform,
      which is the discriminating pair SC-005 names; the remaining
      device-family platforms are LP64 arm64 throughout, so their existing
      compile jobs already exercise the only configuration that exists
      there. Probe target plus test wiring (verifies FR-003, FR-004)
- [ ] T007 Execute the runbook against the 3.6.2 pin in a clean checkout.
      Prerequisites inside this task, in order: decide module-loading policy
      with evidence first (`MODULESDIR` is a live define today) and
      normalize or handle `dso_conf.h` accordingly, verified by an Apple
      provider-loading regression test; apply the per-version flag audit
      (`no-afalgeng` for 3.6.2 — without it the link fails on
      `engine_load_afalg_int`); confirm `vendir.yml`'s copying alignment —
      the extraction lands in `.vendir-cache/openssl`, which the committed
      `directory.path` already names, so no copying-path change exists;
      `vendir.yml` itself changes only if the audit changes exclusions;
      record the flag-to-exclusion correspondence the audit applies in
      machine-readable form — the join data the reproduction gate's mapping
      assertion consumes, since without a committed source the assertion
      reimplements the relationship in a fourth encoding, exactly the
      desync shape ADR 0003 exists to prevent; inventory every public type
      and layout consequence — the `BN_ULONG` type-identity change, the
      `RC4_INT`/`RC4_KEY` struct-layout hazard (normalized or avoided by
      target choice, never silently adopted), the `no-asm` multiply path in
      `bn_local.h` — against the raw bindings and `swift-tor`'s usage and
      document the outcome; decide how raw-C consumers recover correct
      platform identity (compiler-conditional header block or documented
      requirement — compile settings do not reach dependents), informed by
      an audit of which public headers branch on the identity macros at all
      and validated end-to-end by the downstream job — the decision covers
      `OPENSSL_NO_ASYNC` too, which has the identical propagation problem
      for any consumer compiling feature-dependent code; add
      per-platform `.define(..., .when(platforms:))` with the exact mapping
      — `OPENSSL_SYS_MACOSX` on macOS only, `OPENSSL_SYS_iOS` on iOS per the
      consumption audit, `OPENSSL_NO_ASYNC` on every non-macOS Apple
      platform; fence the still-live operational guidance that says
      `swift run VendirSync --regenerate` — the root `AGENTS.md` command
      list, the tool's own README, the algorithm-selection guide, and the
      security article in the DocC catalog, all verified carrying the
      instruction today (the constitution's copy is already transitional
      under T002's amendment) — so no one reverts the
      configuration by following it before retirement lands; and guard the
      tool itself, not just its documentation: the regeneration path is
      made to refuse with a pointer to the runbook, because the target and
      flag set embedded in `Configure.swift` are exactly what this pull
      request corrects, the tool outlives its documentation until T009,
      and a single unguarded `--regenerate` in the transition window
      silently reverts the corrected tree; then regenerate
      with the neutral target and commit the artifacts, updating the runbook
      with whatever transformations these decisions produced so the
      documented pipeline remains the whole truth. Probes turn green.
      `Package.swift`, `vendir.yml`,
      `Sources/libcrypto/include/openssl/configuration.h` and siblings
      (FR-003, FR-004)
- [ ] T008 Reproduction continuous-integration job: a workflow that executes
      the documented runbook in a scratch clone on **both macOS and Linux**
      — extracting and running the fenced command blocks of the guide's
      pinned-reproduction contract — the shared prerequisites section plus
      the designated pinned-reproduction section, one shell session in
      order — verbatim and
      nothing outside it,
      never a re-encoded copy that could drift from what a human pastes —
      and fails unless the result matches the committed vendored trees
      byte-for-byte; asserts the committed generated header agrees with the
      machine-readable flags file; asserts the third leg with equal force —
      the flag set maps to `vendir.yml`'s `excludePaths` per the
      machine-readable correspondence T007 records, because
      reproduction reuses the committed `vendir.yml` and a stale exclusion
      would reproduce byte-for-byte while leaving disabled-algorithm
      sources in SwiftPM's compile — and exercises the negative paths: a
      bad-signature or wrong-key input and an adopted-hash mismatch must
      each be refused before any vendored write occurs, an induced
      modification of a committed vendored file must fail the byte-for-byte
      comparison — a comparison never observed red proves nothing — an induced
      exclusion drift must fail the mapping assertion, and a copier binary
      whose hash does not match the pin must be refused before it copies
      anything.
      The workflow declares a `workflow_dispatch` trigger from the start —
      a run cannot be dispatched onto a ref without one, and the update
      automation's mandatory backstop dispatch (T020) depends on it.
      `.github/workflows/vendoring-reproduction.yml`
      (verifies FR-006, FR-007, FR-008)

**Checkpoint:** the new pipeline has reproduced a known-good backend on
`main` — with module loading intact, the public type and layout inventory
documented, and the byte-for-byte reproduction gate running on both host
families — before the machinery is trusted with a major version. Because
the regeneration changes Configure flags and compiled-security-relevant
configuration, its pull request is itself security-relevant under the
constitution: documented implications, the review window, and the
`security-reviewed` label apply here, not only at the 4.1.1 replacement.

## Phase 3 — Retirement of the bespoke tooling

- [ ] T009 Delete `VendirSync` and `VendirSyncLib` with their tests, the
      preserve manifest, the legacy upstream sidecar, and the drift
      machinery; simplify the conditional-target logic in `Package.swift`;
      sweep documentation references (`AGENTS.md`, `README.md`, guides, and
      the DocC catalog — `Sources/OpenSSL/OpenSSL.docc/**` references the
      retired machinery directly) — including the live configuration files
      whose comments embed the retired flow, verified present today:
      `vendir.yml`'s header documents the `swift run VendirSync` two-step
      and names a `scripts/vendir-upstream.lock.json` that never existed,
      the `.gitignore` comment describes the dead lock-provenance
      arrangement, and `.github/AGENTS.md` asserts the retired drift check
      is what future polling should ride — the header rewrite is comment
      maintenance on the surviving copier configuration, not the exclusion
      change T007 fences — and revise or supersede ADR 0002 and ADR
      0003, which name the retired machinery — including retiring the
      constitutional amendment's transitional acknowledgment of `VendirSync`
      as operational, which otherwise outlives the tool it describes —
      and amending Principle VI's own sentence naming `VendirSync` as the
      upstream-sync drift verifier, since the retirement deletes the tool
      the sentence relies on. That
      retirement edits `Development/constitution.md`, so the amendment
      process applies here exactly as in T002: the semantic-version bump
      the change warrants and the Version History entry recording it.
      `vendir.lock.yml` is untracked in the same pull request: it is
      git-tracked today despite being gitignored, vendir rewrites it on
      every sync, and its provenance role existed only for the retired
      drift check — the pin file supersedes it, so it leaves the index
      while vendir keeps writing it locally, ignored.
      `Sources/VendirSync*/`, `Tests/VendirSyncLibTests/`,
      `scripts/vendir-preserve.txt`,
      `scripts/vendir-upstream.json`, `vendir.lock.yml`, `vendir.yml`,
      `.gitignore`, `.github/AGENTS.md`, `Development/ADRs/`,
      `Development/constitution.md` (FR-009)

**Checkpoint:** live targets, build configuration, and operational
documentation carry no vendoring-specific machinery; the runbook is the only
documented path.

## Phase 4 — Feature governance

- [ ] T010 Feature matrix document: every 4.x surface difference — genuinely
      new (ECH, DTLS 1.3, the ECH-grease options, new KDFs — all verified
      absent from 3.6.2), behavior-relevant changes to pre-existing surface
      (TLS 1.3 PSK/0-RTT has existed since long before 3.x and is audited
      for behavior change, not novelty), default-off,
      forced removals, reorganized macros — decided once as adopt-at-default
      or documented constitution-gated exception, each decision carrying its
      consequences for the flag set *and* `vendir.yml`'s selection in one
      place — exclusions for disabled surface, inclusion coverage for adopted
      surface the committed enumeration does not yet select (`ssl/ech/` is
      the measured instance: five implementation files behind default-on
      ECH, outside the per-directory enumeration today); recording also why
      consumer-facing subtractive control is
      not expressed (research §6). `Development/Guides/feature-matrix.md` or
      a spec-adjacent document implementation selects (FR-005)

**Checkpoint:** the feature policy for 4.1.1 is decided on paper before the
migration executes it.

## Phase 5 — Validation depth

- [ ] T011 Execute the validation-tree procedure on 3.6.2: host-native
      test-enabled Configure+build in its isolated build directory or
      source copy — never contaminating the production generation location —
      upstream's suite actually executed with the evidence artifact
      recorded, real timing measured, and the documented tiering finalized
      in the runbook (full suite for minor/major, the measured-cost choice
      for patch automation). `Development/Guides/vendoring.md` (verifies
      FR-010)
- [ ] T013 [P] Vector coverage audit for migration-exercised primitives:
      identify which primitives the package's API exercises that change
      behavior-relevant code paths in 4.x (HPKE's defect family is the
      known case), add published-vector coverage for those.
      `Tests/OpenSSLTests/`

**Checkpoint:** all three validation layers exist and are green against the
current backend; the migration inherits them rather than inventing them
under pressure.

## Phase 6 — The atomic migration

- [ ] T014 Scratch reconnaissance: run the pipeline against 4.1.1 without
      committing; catalog compile breakage in the Swift overlay, vendored-
      defect PoC expectation flips, and generated-file set differences the
      3.6.2 proof could not reveal. Output is the review map for T015–T017.
- [ ] T015 The atomic replacement: pin bump to 4.1.1, verified runbook
      execution, vendored trees replaced in mechanical commits structured
      per the review map — verification inputs, mechanical vendored churn,
      and handwritten repair strictly separated. `vendir.yml`,
      the pin file, `Sources/libcrypto/**`, `Sources/libssl/**`
      (FR-001, FR-005, FR-014)
- [ ] T016 Handwritten compatibility repair: engine/SSLv3/deprecated-API
      fallout in the Swift overlay and build configuration, as cataloged in
      T014 — each fix its own reviewable commit — plus a small compile-and-link
      fixture in the vein of the existing vendored-PoC support target that
      references the promised new raw entry points (the ECH and DTLS 1.3
      declarations of acceptance scenario 5), so a header advertising
      surface the compiled library lacks fails loudly instead of silently.
      `Sources/OpenSSL/`, `Package.swift`, `Tests/` (FR-001, verifies
      FR-005)
- [ ] T017 Vendored-defect PoC expectation review against upstream
      changelogs — fixed defects become regression tests, persisting defects
      keep their reproductions — plus the runtime-version test update for
      the 4.1 series. `Tests/` (verifies FR-002)
- [ ] T018 Documentation sweep: README version references, `AGENTS.md`
      extraction-flow description, the DocC catalog's vendoring references,
      snippets audit, the security implications write-up the constitution's
      review process requires, the upstream-license audit — the vendored
      trees carry no copy of OpenSSL's Apache-2.0 license text today, a
      redistribution-compliance gap the migration must close rather than
      carry forward — and the constitutional amendment part two,
      the backend-version wording moving to 4.x now that `main` vends it,
      with the amendment process's semantic-version bump and Version
      History entry. `Development/constitution.md`,
      `Sources/OpenSSL/OpenSSL.docc/` et al.

**Checkpoint:** ⟶ wait on the full verification battery — SC-001 through
SC-005 all green on the migration head — plus the constitution's
security-review process (documented implications, review window,
`security-reviewed` label) before merge.

## Phase 7 — Update automation

- [ ] T019 Credential-mechanism spike, landing before any workflow design
      hardens: enable and justify the repository setting permitting
      `GITHUB_TOKEN` pull-request creation; empirically observe what runs
      appear on a token-opened pull request, whether dispatched validation
      runs attach and whether they can satisfy this repository's required
      checks — including the completion-binding mechanism head-on: whether
      the write job awaiting dispatched conclusions, or a `workflow_run`
      listener on the default branch, can post them as commit statuses on
      the pull request head SHA so the reproduction gate's verdict is
      visible where the merge decision happens — and whether the exact
      permission enumeration T020 asserts (`contents`, `pull-requests`,
      `actions`, `statuses`, `issues` — each `write` and nothing more) is
      sufficient for every duty it names; record the outcome and
      update `.github/AGENTS.md`'s stale
      `BOT_TOKEN` guidance with the evidence. If the mechanism cannot gate
      merges, the personal-access-token escalation is decided and recorded
      here. (FR-013)
- [ ] T020 Upstream-watch workflow, split for least privilege: a read-only
      job downloads, verifies, and builds the candidate — executing the
      runbook's candidate-variant contract, the shared prerequisites
      section plus the designated candidate-variant section, so automation
      runs the same bytes a human pastes — including the host-native validation tree
      at the documented tiering depth, since executing upstream's tests is
      executing upstream code and belongs on this side of the trust
      boundary (no write token); a separate write job — never executing
      upstream
      code, and holding exactly the permissions its duties enumerate so the
      least-privilege claim is measurable: `contents: write` for the branch
      push, `pull-requests: write` for the proposal, `actions: write` for
      the validation dispatch, `statuses: write` for the completion
      binding, `issues: write` for the generation-failure fallback below —
      updates the pin, commits the regenerated vendored trees the
      pull request carries (a pin-only proposal cannot pass the reproduction
      gate), opens the pull request, and dispatches validation. Candidate
      discipline comes first: only releases strictly newer than the current
      pin are proposed (no downgrade from an older series' patch), the
      archive's `VERSION.dat` version string must match the candidate it
      was fetched as (a replayed older archive fails closed), and the
      pin is not trusted across the boundary at all: the write job rebuilds
      it from the human-reviewed base pin, updating solely the fields it
      verifies with its own hands — version, archive hash, signature
      against the committed key — and refusing to cross any change to the
      Configure flag set, signing fingerprint, or copier pin, since those
      control the inputs the reproduction backstop regenerates from. The
      read job's Configure option-surface diff is advisory evidence only;
      the write job computes the two-layer comparison itself, per research
      §8 — the textual layer diffs the disablable declarations, the
      `%disabled` defaults, the `%disable_cascades` table, and the
      `%deprecated_disablables` registry of the candidate archive it
      verified against the pinned version's (text
      processing, not execution), and the effective layer diffs the
      `OPENSSL_NO_*` macro set of the candidate tree's generated
      `configuration.h` against the committed base's — and forces the
      audit-required label whenever the series
      changes or either layer differs. The trees cross
      between jobs as artifacts integrity-checked against a manifest the
      write job verifies, with the allowlist semantics of FR-012; the write
      job asserts the assembled
      branch carries no changes outside the allowlisted paths *before pushing
      anything* — a `workflow_dispatch` run executes the workflow files of
      its target ref, so a smuggled `.github/workflows/**` change would
      execute with repository permissions. Because `GITHUB_TOKEN`-opened pull
      requests start no `pull_request` runs, the write job dispatches the
      validation set onto the branch explicitly and treats a missing or
      failed dispatch as failure — the integrity backstop is a mandatory
      asserted step. The full dispatch set is enumerated and each start
      asserted: the reproduction gate, the platform-matrix workflows, the
      `swift-tor` downstream job, and the upstream validation-suite
      workflow. The validation suite is the host-native test-enabled tree
      executed as its own read-only workflow against the pin the branch
      carries, because the test outcomes a proposal relies on need the
      same independent provenance as the vendored bytes: the read job's
      own validation-tree run is fail-fast triage whose outcome is
      evidence nobody acts on, while the dispatched execution is the
      control whose conclusion binds to the proposal head, so a read job
      reporting green tests that never ran green cannot launder them into
      the merge decision. The dispatch design means
      the pre-existing matrix
      workflows (`apple-builds.yml`, `docker-builds.yml`) gain the
      `workflow_dispatch` trigger here, a trigger addition that broadens no
      permission; and every workflow dispatched onto proposal branches
      runs with `contents: read` and no secrets, since it executes the
      branch's content. The key-freshness comparison belongs to the write
      job, not the read job: it executes no upstream code, and placing it
      in the job that runs untrusted upstream Configure/make would let a
      compromised build suppress the only rotation signal — so the write
      job compares the committed OpenSSL
      release key against upstream's published key distribution
      (`https://openssl-library.org/source/pubkeys.asc` — the canonical
      endpoint the committed key was imported from, per research §4) on
      each run,
      comparing structure rather than bytes — primary and subkey
      fingerprints with validity windows and revocation state — and fails
      loudly on divergence, the committed key being static by design.
      Dispatching starts the validation, but a started run is not a
      merge-visible result: the conclusions are bound back to the pull
      request as commit statuses on the head SHA — the design hypothesis
      the credential spike (T019) validates first — posted either by the
      write job awaiting completion or by a `workflow_run` listener on the
      default branch — the listener executing default-branch code with a
      write token while triggered by runs that executed proposal-branch
      content, so its input discipline is stated explicitly: it consumes
      only the conclusion and head SHA of the triggering run through the
      API, never its artifacts, outputs, logs, or any bytes the proposal
      branch influenced — so the reproduction gate's verdict is visible where
      the merge decision happens rather than only in the dispatched run's
      own page. One honest limitation: the allowlist means
      automation can never carry a `vendir.yml` change, so a release whose
      file set outgrows the committed filters must fail loudly rather than
      silently drop — and that failure needs a detector, because both sides
      of the byte-for-byte comparison reuse the same committed filters and
      a dropped file reproduces green. The detector is the selection-coverage
      audit: the read job additionally runs the generation stages of the
      pinned base pipeline — the same pinned-reproduction contract, the
      validation tree excluded since the base was validated at adoption —
      and emits both post-build pre-filter file lists as evidence
      (generation costs seconds, measured). The write job fetches the base
      archive as well and verifies it against the committed base pin,
      cross-checks the source-file portion of the lists against its own
      non-extracting listings of the two verified archives, computes the
      delta of files upstream newly publishes, and classifies each as copied
      into the vendored output or covered by a committed exclusion entry.
      The audit's scope is derived from the committed selection rather than
      hand-maintained — a fourth encoding would desync exactly as ADR 0003
      warns: source-extension files under the subtrees the committed
      `includePaths` draw from, where upstream build metadata and
      documentation never match the vendored extensions, so routine
      upstream churn outside the vendored surface cannot produce noise
      failures — plus any top-level entry upstream newly introduces, which
      is flagged for human classification regardless, since a restructure
      like the `providers/` addition is how vendored code could silently
      move out from under the selection. The audit is fail-fast triage,
      not the control: its generated-file evidence is read-job output, so
      the reproduction gate re-evaluates the classification from listings
      nobody hands it — regenerating the base pin's generation stages
      alongside the branch pin's when executing against a proposal branch
      and emitting both pre-filter listings itself — making read-job
      suppression a red gate rather than a silent pass, per research §7.
      An unclassified new file means
      the trees are silently incomplete, so no proposal opens at all — the
      tracking-issue mechanism below carries the file list as evidence, and
      a human lands the filter change first: extending the selection or
      recording the intentional exclusion. Pull-request bodies are templated from verified
      metadata, never upstream-controlled strings — test-outcome claims
      binding to the dispatched validation suite's conclusion, never to
      anything the read job reported, since read-job output is the
      untrusted side of the boundary — and carry the
      constitution's security-review process into the automated flow —
      every upstream version update is security-relevant under the charter,
      so the proposal template includes the documented security
      implications section, and merging any such proposal observes the
      review window and the `security-reviewed` label exactly as a manual
      update would. One chain-break needs its own artifact: when generation
      itself fails — a release whose Configure rejects a carried-over flag
      is the expected instance, and `no-padlockeng` already deprecated
      upstream shows it is not hypothetical — no trees exist and no proposal
      can open, so the maintainer's persistent trigger would degrade into a
      silently failing schedule; the workflow instead opens or updates a
      tracking issue carrying the verified archive hash, the stage reached,
      and the failure log — the log is upstream-influenced content, so it
      crosses as inert evidence never interpolated into any command, the
      same discipline the pin-field metacharacter test proves — which is
      what the write job's `issues: write` permission exists for. Idempotent
      by design:
      deterministic branch names, reuse of open proposals, a supersession
      policy when a newer release appears — with one hard boundary on
      reuse: automation never rewrites a branch that carries commits it
      did not itself create, since a human repairing a proposal in place
      must not have that work force-pushed away nor the automation wedged
      against it — the run skips the rewrite and comments on the open
      proposal instead, leaving the human's branch to the human. Weekly schedule plus manual
      dispatch; majors included. `.github/workflows/upstream-watch.yml`,
      `.github/workflows/upstream-validation.yml`,
      `.github/workflows/apple-builds.yml`, `.github/workflows/docker-builds.yml`
      (FR-012, FR-013)
- [ ] T021 Automation validation: manual-dispatch test runs against
      controlled inputs — the happy path producing a pull request whose body
      carries the complete verification evidence, plus the negative paths
      each asserting no branch, pull request, or vendored write results:
      bad signature, wrong key, and hash mismatch on an adopted pin; a
      candidate signed by a revoked key failing closed — exercised for
      both a compromise revocation and a retirement revocation, since
      upstream's rotation practice demonstrably includes soft revocation
      and the candidate rule is blind to the distinction — noting
      precisely what this covers: revocation is evaluated relative to the
      committed key material, so the case exercises a revocation carried
      within the key itself, and a *future* upstream rotation is instead
      surfaced by the key-divergence comparison; the adopted-pin
      counterpart that keeps routine rotation from bricking the pin —
      re-verifying an adopted pin whose signer has since expired or been
      revoked still passing, because the pinned hash binds the bytes,
      adoption-time verification is the control, and the verifier's
      good-signature verdict legitimately carries `EXPKEYSIG` or
      `REVKEYSIG` context reports in the pass case, so the matrix asserts
      acceptance keyed on the verdict plus the primary-fingerprint match,
      never on token absence; the candidate-side boundary the asymmetry
      exists for — a never-seen candidate signed by a
      verification-time-expired signer failing closed even when its
      asserted creation timestamp falls inside the retired window,
      because signer-controlled timestamps must not authorize new input;
      the key-freshness path — a write job whose committed key diverges
      from upstream's published key failing loudly rather than proceeding;
      a
      replayed older validly-signed archive whose `VERSION.dat` does not
      match the candidate label; a downgrade-shaped candidate older than
      the current pin; upstream-controlled metadata carrying shell
      metacharacters (proving the pin file never becomes a code path); a
      copier binary whose hash does not match the pin; the artifact trust
      boundary itself — a tampered manifest, trees
      tampered after the read job, an out-of-allowlist path such as
      `.github/workflows/**`, a symlink, a hardlink entry, or any other
      non-regular-file entry
      inside an allowlisted path, and a nested `.gitattributes` inside the
      vendored trees — a regular file under an allowlisted prefix, which is
      exactly why the prefix-plus-regular-file check alone is insufficient —
      each refused before push; the end-to-end backstop case those
      refused-before-push cases cannot cover — trees and a manifest tampered
      *coherently* by the read job, so the artifact verification passes by
      construction, with the assertion falling where the design places the
      control: the dispatched reproduction gate rejects the tree and the
      commit status bound to the proposal head shows failure, never a
      merge-visible success; the selection-coverage audit — a candidate
      whose extraction newly contains a file the committed selection
      neither copies nor excludes, producing no pull request but a tracking
      issue with the unclassified file named in the evidence — plus the
      noise-discipline counterpart: a candidate whose only new files are
      upstream build metadata or test-file patterns produces no audit
      failure at all; and the audit's authoritative leg — read-job
      evidence suppressing a generated file the candidate's build genuinely
      produces (a source file cannot be suppressed, since the write job
      cross-checks those against its own archive listings), with the write
      job's triage passing clean by construction, so the
      assertion falls on the reproduction gate's independent classification
      going red and never a merge-visible success; the test-provenance
      counterpart — a read job reporting green validation tests for a
      candidate whose tests actually fail, with the assertion falling on
      the dispatched validation suite's own conclusion going red on the
      proposal head, the read job's report never reaching the merge
      decision at all; the pin-field
      tamper cases — any artifact-borne change to the Configure flags,
      signing fingerprint, or copier pin rejected by the write job rather
      than reproduced; and the option-surface audit matrix — an unchanged
      surface proceeding under carried-forward flags; added and changed
      options each producing the audit-required label; a semantic-layer
      change with unchanged declarations — a flipped `%disabled` default
      or a moved `%disable_cascades` edge — producing the audit-required
      label through the textual comparison alone, and an
      `OPENSSL_NO_*` macro-set drift producing it through the effective
      comparison even when every textual structure matches; a removed
      option splitting by whether the carried flags still name it —
      unused, it produces the audit-required label, but still-named it
      makes generation itself fail, producing no pull request but the
      tracking issue the fallback defines; and the
      generation-failure fallback — a candidate whose Configure rejects a
      carried flag producing no pull request but exactly one tracking issue
      carrying the verified hash, the failing stage, and the log.
      The check-attachment behavior and the idempotency properties are
      documented. (verifies FR-007, FR-012, FR-013)

**Checkpoint:** a synthetic or real update proposal exists with evidence in
its body and checks running; the migration's final state matches every
measurable outcome.

## Pull-request slicing

Merge state is tracked in the pull requests themselves, never here — this
table is ordering and sizing only.

| # | Pull request | Tasks | Changed lines | Depends on |
|---|---|---|---|---|
| 0 | This specification | T001 | ~2,100 | — |
| 1 | Constitutional amendment part one with transitional backend language | T002 | ~60 | 0 |
| 2 | Pin metadata, machine-readable flags, and the committed release public key | T003 | ~60 | 1 |
| 3 | The vendoring runbook guide | T004 | ~300 | 2 |
| 4 | Diff ergonomics for generated and vendored content | T005 | ~15 | — |
| 5 | swift-tor downstream validation job | T012 | ~80 | — |
| 6 | Probe tests plus the 3.6.2 regeneration proof — module decision, afalgeng, public-ABI inventory, platform defines; security-relevant under the constitution | T006, T007 | ~350 plus small vendored diff | 3, 5 |
| 7 | Byte-for-byte reproduction job on macOS and Linux with negative-path gates | T008 | ~90 | 6 |
| 8 | VendirSync retirement including ADR revision and the DocC sweep | T009 | ~−1,300 (nearly all deletion) | 7 |
| 9 | The 4.x feature matrix | T010 | ~300 | 6 |
| 10 | Validation-tree timing, evidence, and documented tiering | T011 | ~60 | 3 |
| 11 | Vector coverage for migration-exercised primitives | T013 | ~200 | — |
| 12 | The atomic OpenSSL 4.1.1 replacement including amendment part two | T014–T018 | vendored churn plus ~250 handwritten | 1, 4, 5, 8, 9, 10, 11 |
| 13 | Credential-mechanism spike with `.github/AGENTS.md` correction | T019 | ~100 | — |
| 14 | Upstream-watch automation with least-privilege split and validation | T020, T021 | ~300 | 3, 5, 7, 12, 13 |

## Deferred

- Consumer-facing feature subtraction — architecturally impossible through
  SwiftPM traits (research §6); any alternative packaging mechanism is its
  own future feature.
- Binary-size analysis of the 4.x feature surface — roadmap phase 5 owns it.
- Vector coverage beyond migration-exercised primitives — the `Tests` backlog.
- Post-quantum re-enablement — a future constitutional decision.
- GitHub release-attestation verification in automation — optional defense in
  depth, addable later without redesign.
