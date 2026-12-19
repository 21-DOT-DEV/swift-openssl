# Tasks — 002 · Provenance-verified migration to OpenSSL 4.1.1 with plain-command vendoring

Ordered work for [the plan](./plan.md); requirements cited as `FR-NNN` from
[spec.md](./spec.md); rationale in [research.md](./research.md).

Ordered by dependency: governance first, the runbook foundation second, the
pipeline proven against the known-good 3.6.2 backend third — with the
`swift-tor` consumer-validation job opening that wave because the proof's
consumer-visible decisions are validated end-to-end by it — retirement and
feature governance fourth, validation depth fifth, and the atomic
migration last. `[P]` marks tasks
independent of their wave-mates. Task numbers are stable identifiers,
not execution order — T012 heads Phase 2 ahead of lower-numbered tasks.

## Phase 0 — Specification and governance

- [x] T001 Author this specification —
      `Development/Specs/002-openssl-4-migration/{plan,spec,research,tasks}.md` —
      validated with the checker before any implementation. Enabling work.
      Result: specification authored and validated with the checker.
- [x] T002 Constitutional amendment, part one: the vendoring-procedure
      requirements are rewritten for the plain-command runbook with explicit
      transitional language covering *both* transitions — the backend-version
      wording continues to describe 3.x for as long as `main` vends it, and
      the procedure wording acknowledges `VendirSync` as still-operational
      until its retirement (T009), so the charter never describes a process
      that does not exist yet either. The constitution's own amendment
      process is part of the deliverable: the semantic-version bump the
      change warrants and the Version History entry recording it.
      `Development/constitution.md`
      Result: vendoring-procedure requirements rewritten for the
      plain-command runbook with the transition notice covering both
      transitions; amended as 1.2.0 — materially expanded guidance, the
      same class of change as 1.1.0 — with the Version History entry.

**Checkpoint:** amendment part one is merged, and the charter never
contradicts the vendored content.

## Phase 1 — Runbook foundation

- [x] T003 Pin metadata for the current 3.6.2 backend in small reviewable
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
      — the canonical endpoint, per research §4) so future reviewed key
      refreshes import from the same stable channel,
      replacing the provenance role of
      `scripts/vendir-upstream.json`. Which primary the pin trusts is a
      measured fact, not a choice: 3.6.2 was signed directly by the
      predecessor primary (`BA5473A2B0587B07FB27CF2D216094DFD0CB81EF`,
      expired 2026-09) — before the current primary existed — so the
      pinned fingerprint is the predecessor's and the committed
      certificate is its, while the current primary enters only the
      known-primaries list, untrusted, exactly the ahead-of-use
      acknowledgment the list exists for. And this first pin is not a
      re-verification: the leniency that passes expired-signer
      re-verification rests on a previously adopted hash binding the
      bytes, no adoption exists yet, and the signer expired before the
      pin is written — the candidate-first-seen-after-expiry case FR-007
      closes procedurally — so the pin is hand-authored under the
      constitution's documented-exception discipline, with the evidence
      recorded in the pin's commit message and the pull request: the
      archive signature verifying good
      against the predecessor (consistency evidence that these bytes are
      what the key signed inside its validity window), and a full-tree
      comparison of the extracted archive against the upstream commit
      `scripts/vendir-upstream.json` already records — a reference the
      repository's own history has carried since the subtree pull of
      2026-04-19, whose commit names that upstream commit and whose
      content is its tree, landed while that key was valid,
      so the repository itself is the adoption-era witness. The
      comparison covers the full extracted tree, never only the vendored
      subset, because the archive's build scripts execute during
      generation without being vendored. The upstream commit reference is
      load-bearing evidence for exactly this bootstrap rather than
      informational color, and it is re-justified or dropped once the
      first signature-verified pin exists. The committed key file carries
      exactly
      that one certificate, so the isolated verification keyring and the
      committed key are the same single-key object; the pin file
      additionally records the other primary fingerprints upstream's
      distribution already publishes — the known-primaries list whose
      comparison semantics are FR-007's — never repeating the pinned
      fingerprint, validated by the same strict per-field release-shape
      allowlist as every other value, and granting no trust by existing:
      its initial entries are acceptable from the same channel as the key
      itself precisely because being listed authorizes nothing. Tag is
      recorded
      as an informational reference only, since the archive signature
      covers
      the tarball, not git refs. The format is non-executable data
      (JSON or TOML, not shell-sourceable env) *and* every value is
      validated against a strict per-field release-shape allowlist before
      use — storage format alone does not protect the shell blocks the
      values are later interpolated into, so consumption passes them as
      separate arguments with no `eval` and no unquoted expansion.
      Upstream-controlled strings pass through this file — version strings
      and hashes copied from release artifacts — and it must never become
      a code path. `Development/Vendoring/openssl-upstream.json` (or
      the format implementation selects), `Development/Vendoring/openssl-release-key.asc`
      (FR-007, FR-008)
- [x] T024 Validation-helper walking skeleton and signature-evidence
      evaluation: the committed validation helper as a nested SwiftPM
      package at `Development/Vendoring/Verifier/` — deliberately outside
      the root package's dependency graph exactly as `Development/Tools`
      is, so neither consumer resolution nor tagged-release trimming ever
      sees it — a testable library target carrying the verification logic
      and a thin executable entry point the runbook's command blocks
      invoke. Zero third-party dependencies, Swift 6 strict concurrency,
      and a build that succeeds identically on macOS and Linux, because
      the reproduction gate compiles the helper from committed source on
      both host families — it is never a downloaded blob, so its
      provenance is the reviewed source itself and there is nothing to
      pin beyond the commit that contains it. The skeleton is proven by
      its first and most security-critical operation rather than reviewed
      in isolation: signature-evidence evaluation — strict `--status-fd`
      parsing with an exhaustive token model in which anything
      unrecognized fails closed, the valid-signature report matched
      against the pinned primary-key fingerprint in its final field, and
      the pin-versus-candidate acceptance semantics of FR-007 — `gpg`
      itself narrowed to a cryptographic oracle producing machine-readable
      evidence while every policy decision lives in the helper. The
      invocation passes the verifier process's own exit status as a
      required argument alongside the captured transcript, because a
      successful verification writes no terminal token: the exit status
      is the only completeness evidence the transcript can have, a
      nonzero exit refuses whatever the transcript says, and the
      evaluation relies on gpg folding the key's expiry and revocation
      into the verdict token itself rather than on the positional noise
      lines — `EXPKEYSIG` and `REVKEYSIG` carrying at verdict level what
      `KEYEXPIRED` and `KEYREVOKED` only echo. Tests are
      written red-first per the constitution: the subkey-signed
      valid-signature report whose first and final fields differ — the
      wrong-field trap that rejects every legitimate current-stream
      release — candidate refusal for expired and revoked signers at
      subkey and primary level alike, re-verification leniency for the
      same states on an adopted pin, malformed status streams failing
      closed, and truncated ones unable to hide failure evidence because
      every session carrying it exits nonzero. The helper never writes —
      not to the pin file, not to the vendored trees, not to the
      verification keyring: evaluation is its only shape of output,
      nonzero exit its only shape of refusal. The constitutional
      amendment admitting the helper into
      the charter — 1.3.0's mechanical boundary in place of the flat
      prohibition on project-specific executables — lands with this task,
      the helper's first operation being the evidence the boundary
      describes. `Development/Vendoring/Verifier/` (FR-007)
- [ ] T025 [P] Archive-entry inspection in the validation helper: the
      pre-extraction archive audit — every entry of the release archive
      enumerated and refused on any absolute path, any `..` component, or
      any entry neither a regular file nor a directory, links included —
      implemented as a strict subset parser of the archive format itself
      rather than of any `tar` listing output, because listing formats
      differ between the BSD and GNU implementations the two host families
      carry while the archive format is stable across both, and because an
      inspector independent of the extractor's own parser is the point of
      the step. The parser models the format's own indirection, because
      the real upstream archive already carries it: pax global headers
      are archive-level metadata — upstream's carries the release's
      commit reference — tolerated unless one carries a path or
      link-path key, where redirection has no legitimate global meaning;
      a per-file extended header's path override is validated by the
      overridden value exactly as the entry's own name field would be,
      because the extractor honors the override and so the effective
      path is the extraction shape, while a link-path override or any
      override key the parser does not model exactly refuses. Anything
      else unrecognized fails closed — extended attributes,
      sparse entries, vendor extensions, malformed headers — since the
      signature establishes authorship of the archive, never the shape of
      its entries, and a lenient parser is exactly where a hostile shape
      would hide. Red-first fixtures: structurally malicious archives in
      each refused shape — including indirection-smuggled paths alongside
      plainly spelled ones — with the positive control of a well-formed
      release-shaped archive carrying a global metadata header passing.
      `Development/Vendoring/Verifier/` (FR-015)
- [ ] T026 [P] Pin-metadata validation and version binding in the
      validation helper: strict decoding of the pin file with unknown
      fields refused, every upstream-controlled value validated against
      the strict per-field release-shape allowlist T003 defined — version
      strings, hashes, fingerprints — before any use, consumption passing
      values as separate arguments with no `eval` and no unquoted
      expansion, the proof that the pin never becomes a code path being a
      fixture whose fields carry shell metacharacters validated or refused
      without any command execution. The archive's own version-metadata
      binding: an archive fetched as a release must carry that release in
      its `VERSION.dat` — a replayed or mislabeled archive failing closed
      — and the candidate's version must order strictly newer than the pin
      it succeeds, the comparison numeric rather than lexicographic so
      `4.1.10` sorts after `4.1.9`. Red-first fixtures across each
      refusal: malformed documents, unknown fields, shape violations,
      version mismatches, rollback ordering.
      `Development/Vendoring/Verifier/` (FR-008)
- [ ] T027 [P] Key-distribution comparison in the validation helper:
      FR-007's comparison implemented against `gpg`'s colon-delimited
      machine-readable output as the parse input — the helper never
      parses raw OpenPGP packets, because oracle narrowing means `gpg`
      produces machine-readable evidence while the helper evaluates
      policy — comparing the pinned primary's certificate and its
      subkeys' fingerprints, validity windows, and revocation state
      against what upstream publishes about that key, and requiring exact
      set equality between the published primary certificates and the
      pinned primary plus the pin file's known-primaries list, appearance
      and disappearance both failing. The comparison fails closed on an
      unavailable or unparsable distribution and stays read-only
      throughout: published material is inspected, never imported, and
      the verification keyring is byte-for-byte unchanged after the
      operation runs. The refresh-support verification shares the home:
      refreshed material mechanically verified to chain to the pinned
      primary-key fingerprint before any import, material under a foreign
      primary refused as the deliberate pin change no routine refresh may
      absorb. Red-first fixtures at every boundary the controlled-input
      matrix names — both directions of set divergence, diverging
      certificate state, unparsable and unavailable distributions, the
      inverted bootstrap shape, chain acceptance and foreign-primary
      refusal. `Development/Vendoring/Verifier/` (FR-007)
- [ ] T028 [P] Divergence audits in the validation helper: FR-013's two
      acceptance audits. The inventory audit — the base-versus-candidate
      pre-filter comparison classifying every file upstream newly
      publishes within the selection's scope as copied or intentionally
      excluded — evaluates what the copying step physically produced
      rather than reimplementing the copier's filter matching, since a
      parallel implementation of vendir's include/exclude semantics
      inside the audit would be a fourth encoding of the selection,
      desyncing exactly as ADR 0003 warns; scope derives structurally
      from the committed selection rather than from a hand-maintained
      list. The algorithm-surface audit diffs the configurable surface
      between pin and candidate at both layers — the textual layer of
      option declarations, defaults, cascade edges, and the
      deprecated-option registry, and the effective layer of generated
      `OPENSSL_NO_*` macro sets — reading only text the pipeline already
      handles and executing nothing upstream. Red-first fixtures across
      the matrix's cases: the new in-scope file stopping acceptance
      unclassified, the intentionally excluded file passing, the new
      default-on disablable caught by the textual layer, macro-only drift
      caught by the effective layer. `Development/Vendoring/Verifier/`
      (FR-013)
- [ ] T004 Vendoring runbook guide: the complete documented pipeline —
      one-time prerequisites (obtaining `gpg` on macOS through the
      platform's verified package channel with a documented minimum
      version; acquiring the pinned vendir build and verifying its binary
      against the pinned per-platform SHA-256 *before first use* — a
      copier whose bytes nobody checked is a gap in the input surface;
      building the validation helper T024–T028 implement from its
      committed source with the host Swift toolchain — compiled, never
      downloaded, its provenance the reviewed source itself) — preceded by
      a documented trust-base section stating what the pipeline trusts
      and what verifies each piece: the operating system and toolchain as
      platform trust base, the pinned copier verified by hash, the helper
      verified by review of its committed source, `gpg` narrowed to a
      cryptographic oracle whose machine-readable output the helper
      evaluates — every policy decision enforced by strict parsing rather
      than trusted to the verifier — with the residual risk of a
      compromised verifier binary documented as accepted trust-base risk
      in the same class as the compiler itself, and the two-platform
      reproduction requirement doubling as supply-chain diversity against
      it; download archive plus `.asc`; verify in an
      isolated `GNUPGHOME` containing only the committed key, `gpg`
      producing its machine-readable status stream and the validation
      helper evaluating it with strict
      `--status-fd` parsing — `VALIDSIG` must match the pinned primary-key
      fingerprint *in its primary-key field* (the final field), never its
      first: upstream's current release stream signs with a subkey, so
      the first field carries the signing subkey's fingerprint and
      matching it against the pinned primary rejects every legitimate
      current-stream candidate — the pinned 3.6.2 is the primary-signed
      exception whose two fields coincide, which is exactly why the
      final-field match, correct for both shapes, is the rule. The verification
      semantics themselves — the acceptance criterion, the
      pin-versus-candidate split, the expiry and revocation handling, the
      `gpgv` exclusion, and the key-distribution comparison with its
      rotation and revocation-refresh remedies — are
      FR-007's, cited here rather than restated; the runbook documents
      them in full, including the division of gpg's status output the
      evaluation implements: the key-level temporal states arrive on the
      verdict tokens `EXPKEYSIG`/`REVKEYSIG`, which divide pin from
      candidate as FR-007 directs, while `KEYEXPIRED`/`KEYREVOKED` are
      informational lines the evaluation never reads — gpg emits them
      even for keys uninvolved in the signature, and the validation
      helper owns the exact token vocabulary;
      match the pinned SHA-256; the validation helper inspects the
      archive's entries before extraction and refuses on any absolute
      path, any `..` component, or any entry neither a regular file nor a
      directory — links included — because the signature establishes
      authorship of the archive, never the shape of its entries; remove
      any prior
      `.vendir-cache/openssl` (or assert it absent) before extraction, then
      extract into it — already gitignored, already the exact location the
      committed `vendir.yml` `directory.path` names, so the copying
      configuration needs no path change at all; the committed
      project-owned Configure target — a small file in
      `Development/Vendoring/` this pull request also lands, inheriting
      upstream's `linux-x86_64` and overriding nothing but the width
      selection — copied into the extraction's target-configuration
      directory before generation, so generation replays as a first-class
      pipeline step rather than a one-time act whose output is frozen;
      `Configure` with the
      per-version audited flag set (including `no-afalgeng` for 3.6.2) on
      that target, in-source in that extraction so generated files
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
      extractable fenced block so the reproduction gate executes the same
      bytes a human pastes rather than a re-encoding, the 3.6.2 pin as the
      worked example, including the explicit warning about what the
      validation-tree proxy does not certify, documenting that
      `vendir.yml`'s `excludePaths` must stay aligned with the flag set —
      the third leg of the encoding ADR 0003 names — and documenting the
      new-candidate variant alongside the pinned reproduction flow: when
      the input is a release nobody has pinned yet, the signature is what
      authorizes it as a candidate, the archive hash is computed locally
      and *proposed* for adoption, and the version metadata binding is
      checked, exactly as FR-008 distinguishes the two moments. Every
      input the candidate flow resolves at run time — the archive source,
      the verification keyring's content, the published key-distribution
      endpoint, and the pin metadata the candidate is evaluated against,
      whose fingerprints and versions the fixtures can never share with
      the committed pin — is read from a documented file or variable
      rather than embedded in the commands, because the controlled-input
      verification matrix injects its fixtures at exactly those points
      without altering a byte of the extracted blocks. The
      candidate variant also carries the acceptance audits as their own
      copy-pasteable steps: the key-distribution comparison of FR-007
      before any candidate
      acceptance — the pinned primary's certificate fingerprints, validity
      windows, and revocation state against what upstream publishes about
      that key, the published primary set required to equal the pinned
      primary plus the pin file's known-primaries list exactly, appearance
      and disappearance both stopping acceptance, and the whole comparison
      failing closed on an unavailable or unparsable distribution,
      the published material inspected read-only so the verification
      keyring never gains unreviewed keys — and standing as its own
      designated extractable unit rather than only a step inside the
      candidate-variant section, because the scheduled monitor executes
      the comparison alone between human-performed updates. The remedy the
      comparison points at is documented with the same mechanical care as
      the detection: the human-reviewed key refresh is its own
      copy-pasteable sequence — the published distribution inspected
      read-only, the divergence identified exactly (new subkey, advanced
      validity, revocation state), the refreshed certificate verified
      mechanically against the pinned primary-key fingerprint before any
      import, because a certificate that does not chain to the pinned
      primary is not a refresh at all but the deliberate primary pin
      change the maintainer decides separately — so the sole authorization
      path for new key material is never improvised at the moment it
      matters most; and
      the divergence audits of FR-013, for which an update is the only
      moment they can run: the base-versus-candidate
      pre-filter inventory comparison classifying every file upstream
      newly publishes within the selection's scope as copied or
      intentionally excluded, an unclassified file stopping acceptance,
      and the algorithm-surface diff between pin and candidate, whose
      divergence receives a documented human decision rather than drifting
      in with an otherwise routine update. The candidate flow's mutation
      discipline is part of the documented contract: the working tree is
      verified clean in the managed paths before any mutation step —
      vendored content is committed by definition and never legitimately
      dirty, so a dirty managed path is leftover state rather than work
      in progress — and tracked mutation begins only after every
      security-evidence gate needing no copying output has passed:
      signature verification, the key-distribution comparison, archive
      inspection, extraction, generation, the validation tree, and the
      algorithm-surface audit all precede it, while the copying step, the
      inventory audit that needs its physical output, the build, and the
      tests follow — and the pin-file update is the final human act,
      dead last. Rollback is documented exact git operations rather than
      improvisation — the vendored trees being committed by definition,
      restoration is complete and mechanical — because a failed gate is
      never a tree to fix forward. Because
      the guide carries more command blocks than any one consumer executes
      — prerequisites, the validation tree, the candidate variant — the
      designated section is the atomic unit of extraction, and a flow's
      extraction contract is an ordered composition of sections rather
      than any single one, so a unit two consumers share exists exactly
      once: the pinned-reproduction contract composes the prerequisites
      section and the pinned-reproduction section, which is what the
      reproduction gate (T008) executes; the candidate-variant contract
      composes prerequisites, the key-distribution comparison section,
      and the candidate-variant section, which is what a human performing
      an update executes; the monitor (T023) composes the comparison
      section with whatever prerequisite sections its execution requires —
      whole sections, never fragments, however finely the guide sections
      them — and narrative blocks are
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
      `Development/Guides/vendoring.md` (FR-006, FR-007, FR-008, FR-013, FR-015)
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
      only permission since it executes third-party code.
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
      with the project-owned target and commit the artifacts, updating the runbook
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
      arrangement, and `.github/AGENTS.md` still describes the retired
      drift check in the present tense as what verifies sync state — the
      header rewrite is comment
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
      for patch updates). `Development/Guides/vendoring.md` (verifies
      FR-010)
- [ ] T013 [P] Vector coverage audit for migration-exercised primitives:
      identify which primitives the package's API exercises that change
      behavior-relevant code paths in 4.x (HPKE's defect family is the
      known case), add published-vector coverage for those.
      `Tests/OpenSSLTests/`
- [ ] T022 [P] Candidate-flow controlled-input verification: the runbook's
      candidate-variant contract exercised end-to-end against controlled
      inputs before the migration trusts it with a real update. Fixtures
      are injected through the guide's documented override points — the
      archive source, the verification keyring, and the published key
      distribution are inputs the command blocks read, never hard-coded
      live-upstream endpoints — because the matrix must run the same
      mechanically extracted bytes a human pastes against fixtures rather
      than re-encoding the commands or depending on the live network.
      Throwaway OpenPGP keys generated in scratch: an unexpired control,
      an expired signer, and a revoked signer in both compromise and
      retirement shapes — each state exercised at both levels, the
      signing subkey's own and the certifying primary's alike, because
      strict parsing must surface an expired or revoked primary through
      the same tokens and a matrix varying only the subkey would pass a
      verifier blind to primary-level state — every fixture primary
      certifying a signing
      subkey and every controlled signature made by that subkey, never
      the primary itself, because upstream's current release stream signs
      with subkeys — the pinned 3.6.2 primary-signed — and a
      primary-signed fixture leaves the valid-signature report's first
      and final fields identical, so a verifier reading the wrong field
      would pass the whole matrix and then reject every real
      current-stream release;
      controlled archives signed by each — the archive the unexpired
      control signs being the positive control the whole matrix
      calibrates against: validly signed, correctly labeled, strictly
      newer, it passes verification and reaches exactly the proposed-hash
      adoption point FR-008 describes and nothing further, because a
      green path never exercised leaves open that the flow simply refuses
      everything; and a
      validly signed archive whose `VERSION.dat` version differs from the
      release label it is fetched as. A structurally malicious archive — entries with absolute paths,
      `..` components, or link types — is refused at the entry-listing
      step before extraction begins. Every rejection case is refused
      before any vendored write occurs — the expired signer, crucially,
      signed with an asserted creation timestamp *inside* the key's
      validity window while verification happens after its expiry,
      because FR-007's no-temporal-leniency rule exists exactly for
      signer-asserted timestamps and a fixture signed after expiry would
      test nothing — plus the revoked signers, the version-mismatched
      archive, and a bad signature or wrong key. The acceptance-side
      asymmetry is proven green in the same matrix: re-verifying an
      adopted pin whose signer has since expired or been revoked — at
      either level, the subkey's or the primary's — still
      passes, the `EXPKEYSIG`/`REVKEYSIG` reports read as context exactly
      as FR-007 directs — a verifier implemented naively on token absence
      bricks every pin after routine rotation, so that pass case is the
      one the matrix exists to protect. The key-distribution comparison
      is exercised in both directions and at every boundary: the passing
      fixture is a distribution in exactly the shape upstream really
      serves — multiple primaries, the pinned one current alongside the
      list's retired predecessors — because a positive control testing a
      single-certificate fantasy certifies a comparison that would halt
      on its first contact with reality; and the inverted bootstrap
      shape passes just the same — the pinned primary expired with the
      current primary present only as a list entry — because that is the
      real state the comparison runs against for the entire pre-migration
      window, and a matrix certifying only the post-rotation shape would
      bless a comparison that fails its first months of production; a diverging pinned-certificate
      state stops acceptance pending the reviewed refresh, an unknown
      primary's appearance stops acceptance as primary rotation, a listed
      primary's disappearance stops it just the same — the set-equality
      rule has no silent direction — an unavailable or unparsable
      distribution stops acceptance exactly as divergence does, and the
      verification keyring is byte-for-byte unchanged after the comparison
      runs, since importing published material into it would bypass the
      reviewed-refresh discipline entirely. The divergence audits are
      exercised with equal force: a controlled upstream tree publishing a
      new in-scope source file outside the committed selection stops
      acceptance unclassified, while one whose only new files are
      outside the structural scope entirely — documentation, build
      metadata, upstream's own test tree, none of which the selection's
      subtrees draw from — passes, because scope discipline is what keeps
      the loud failure a signal. The boundary cases are exercised with
      the same force, because they are where a silent drop would hide:
      a test-named source inside a covered subtree matching the committed
      exclusion patterns passes as intentionally excluded — the patterns
      are the exclusion record — while one matching no exclusion stops
      acceptance unclassified whatever its name, since treating any
      source file as categorically out of scope would bless exactly the
      silent drop the audit exists to catch; and the algorithm-surface diff has its cases across every
      layer — an unchanged surface passes; a changed option declaration
      stops acceptance, crucially the addition of a new default-on
      disablable, which is FR-013's named hazard and which no other layer
      can catch: it adds a declaration while leaving defaults, cascades,
      and the generated macro set untouched, since an algorithm enabled
      in both trees defines no `OPENSSL_NO_*` anywhere; a movement in the
      `%deprecated_disablables` registry stops acceptance, an option
      becoming a tolerated no-op being a semantic change wearing no
      semantic clothes; a semantic textual delta stops acceptance (a
      flipped `%disabled` default or moved `@disable_cascades` edge with
      option declarations byte-identical, the shape a
      declarations-only diff would certify green); and an
      `OPENSSL_NO_*`-only macro drift stops acceptance through the
      effective layer. A pin file whose upstream-controlled fields carry
      shell metacharacters is validated or refused without any command
      execution — the proof the pin file never becomes a code path. The
      documented refresh sequence is exercised with the same force:
      rotated material chaining to the fixture primary — a new subkey or
      advanced validity under the same primary fingerprint — passes the
      chain verification, while material under a foreign primary is
      refused before any import, because that is the deliberate pin
      change no routine refresh may absorb. The revocation direction of
      the refresh is exercised for its mechanical parts exactly: a
      refreshed certificate chaining to the pinned primary and carrying a
      revocation passes chain verification and imports — revocation
      travels inside the key material, so the refresh importing it is the
      design, not a failure — after which candidates signed by the
      revoked material fail closed; the human re-pin-or-exception
      decision beyond that point is judgment no matrix can assert. And a
      validly signed, correctly labeled archive whose version is older
      than the pin it would succeed is refused before adoption, the
      downgrade case FR-008 names. The
      matrix executes in continuous integration against the guide's
      candidate-variant contract — the same mechanically extracted blocks
      a human pastes, composed exactly as the guide's extraction contract
      composes them for that flow — never a re-encoded harness that could certify
      behavior the documented commands do not have.
      `.github/workflows/vendoring-reproduction.yml` or the harness
      implementation selects (verifies FR-007, FR-008, FR-013, FR-015)
- [ ] T023 [P] Scheduled keyring-freshness monitor: a continuous-integration
      workflow on a daily cadence executing the runbook's documented
      key-distribution comparison — the committed release key against
      upstream's published key distribution, scoped exactly as FR-007
      specifies — failing loudly on divergence, on an unavailable or
      unparsable distribution, and on any change to the published primary
      set, appearance or disappearance alike. Daily because the threat it
      watches is measured in hours while the guaranteed detection points
      — human-performed updates — ride upstream's two-month patch
      cadence: a read-only job costing seconds of continuous-integration
      time has no business accepting a week of avoidable exposure. The
      schedule is documented best-effort — runs can be delayed or dropped,
      silently disabled in documented shapes — so days are the *expected*
      latency, while the worst case stays bounded only by the next
      human-performed update: exactly why the per-update comparison of
      FR-007 remains the guaranteed floor regardless. The comparison it executes is the
      guide's documented comparison step, mechanically extracted with the
      same machinery the reproduction gate uses — never a re-encoded
      copy, so the alarm proves the same commands the runbook teaches —
      and the guide therefore carries the comparison as its own designated
      extractable unit, shared by the candidate-variant flow and this
      monitor. The job holds `contents: read` as its only permission,
      executes no upstream code, writes nothing, and opens no pull
      requests — an alarm, not automation: its red run is the
      human-attention event that starts the review whose remedies FR-007
      divides — refreshed key material, an updated known-primaries list,
      or the deliberate pin change. Loud has a named recipient: the
      platform delivers scheduled-workflow failure notifications to
      whoever last modified the schedule, so landing includes confirming
      that notification path reaches a maintainer who acts on it — a red
      run nobody is notified of is exactly the silence this monitor
      exists to prevent. Landing
      it includes observing at least one real scheduled execution, because
      a schedule that never fires is indistinguishable from a passing
      monitor and silence must never be mistaken for health — and,
      symmetrically, an induced-divergence execution of the actual
      monitor workflow producing a visibly failed run: the comparison's
      negative cases in T022 exercise it inside the candidate-variant
      composition only, so the monitor's own composition — its section
      selection, its prerequisites, its nonzero-exit propagation into a
      red run — is proven here against a fixture distribution rather
      than assumed, since an alarm never observed red is no more proven
      than one never observed green.
      `.github/workflows/keyring-freshness.yml` or the workflow file
      implementation selects (verifies FR-014)

**Checkpoint:** all three validation layers exist and are green against the
current backend, and the candidate-flow verification matrix proves the
runbook's update contract against controlled inputs; the migration
inherits them rather than inventing them under pressure. The
keyring-freshness monitor is deliberately no part of this gate: the
migration never uses it, its structural comparison watches only the
pinned primary — blind to the switch-target key for the entire
pre-migration window — and its own landing criterion in T023 already
requires observing a real scheduled execution.

## Phase 6 — The atomic migration

- [ ] T014 Scratch reconnaissance: run the pipeline against 4.1.1 without
      committing; catalog compile breakage in the Swift overlay, vendored-
      defect PoC expectation flips, and generated-file set differences the
      3.6.2 proof could not reveal. Output is the review map for T015–T017.
- [ ] T015 The atomic replacement: pin bump to 4.1.1, verified runbook
      execution, vendored trees replaced in mechanical commits structured
      per the review map — verification inputs, mechanical vendored churn,
      and handwritten repair strictly separated. The replacement carries
      the trust-anchor switch as a specified step, because 4.1.1 is
      signed under the current primary while the committed pin trusts
      the predecessor — the candidate correctly fails closed until the
      switch lands. The switch is the deliberate pin change FR-007
      reserves for primary rotation, and it is its own commit ahead of
      the pin bump: the pinned fingerprint moves to the current primary,
      the predecessor joins the known-primaries list in its place, and
      the committed key file is replaced with the current primary's
      certificate — key file and pin metadata in the same commit, because
      the freshness monitor reads both and a split change turns the
      alarm red on the project's own commit. The evidence authorizing
      the switch is recorded in the commit: the cross-certification
      verified in a scratch inspection keyring used for that check alone
      — the current primary carries a certification made by the pinned
      predecessor inside its validity window, measured present in the
      published distribution — while the isolated verification keyring
      keeps holding only the pinned key until the reviewed key-file
      replacement, so the
      key the project already trusts vouches for its successor, and the
      website-published fingerprint as the independent-channel
      cross-check, since the distribution channel alone can never
      authorize. The switch commit is a handwritten trust decision, not
      one of the mechanical commits FR-012 holds independently
      reproducible — at it the pin still names 3.6.2 while the key file
      already carries the successor, so reproduction at that commit
      cannot verify by construction: the two halves of the trust move
      are interdependent, neither verifies without the other, and the
      reproduction gate's meaning lives at the migration head. The first
      scheduled monitor run after the merge — if the monitor has landed
      by then, which the pull-request ordering does not guarantee — is
      watched as a post-merge observation, the first time the alarm
      watches the new key in full — never a gate on the merge itself.
      `vendir.yml`,
      the pin file, `Sources/libcrypto/**`, `Sources/libssl/**`
      (FR-001, FR-005, FR-012)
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
      the backend-version wording moving to 4.x now that `main` vends it
      — retiring the surviving half of the vendoring section's transition
      notice, whose backend-wording caveat exists only while the migration
      is in flight — with the amendment process's semantic-version bump
      and Version History entry. `Development/constitution.md`,
      `Sources/OpenSSL/OpenSSL.docc/` et al.

**Checkpoint:** ⟶ wait on the full verification battery — SC-001 through
SC-005 all green on the migration head — plus the constitution's
security-review process (documented implications, review window,
`security-reviewed` label) before merge.

## Pull-request slicing

Merge state is tracked in the pull requests themselves, never here — this
table is ordering and sizing only.

| # | Pull request | Tasks | Changed lines | Depends on |
|---|---|---|---|---|
| 0 | This specification | T001 | ~2,100 | — |
| 1 | Constitutional amendment part one with transitional backend language | T002 | ~60 | 0 |
| 2 | Pin metadata, machine-readable flags, and the committed release public key | T003 | ~60 | 1 |
| 3 | Validation-helper walking skeleton and signature-evidence evaluation | T024 | ~2,300 | 2 |
| 4 | Archive-entry inspection in the validation helper | T025 | ~750 | 3 |
| 5 | Pin-metadata validation and version binding in the validation helper | T026 | ~750 | 3 |
| 6 | Key-distribution comparison in the validation helper | T027 | ~1,200 | 3 |
| 7 | Divergence audits in the validation helper | T028 | ~1,100 | 3 |
| 8 | The vendoring runbook guide and the committed Configure target | T004 | ~330 | 3, 4, 5, 6, 7 |
| 9 | Diff ergonomics for generated and vendored content | T005 | ~15 | — |
| 10 | swift-tor downstream validation job | T012 | ~80 | — |
| 11 | Probe tests plus the 3.6.2 regeneration proof — module decision, afalgeng, public-ABI inventory, platform defines; security-relevant under the constitution | T006, T007 | ~350 plus small vendored diff | 8, 10 |
| 12 | Byte-for-byte reproduction job on macOS and Linux with negative-path gates | T008 | ~90 | 11 |
| 13 | VendirSync retirement including ADR revision and the DocC sweep | T009 | ~−1,300 (nearly all deletion) | 12 |
| 14 | The 4.x feature matrix | T010 | ~300 | 11 |
| 15 | Validation-tree timing, evidence, and documented tiering | T011 | ~60 | 8 |
| 16 | Vector coverage for migration-exercised primitives | T013 | ~200 | — |
| 17 | Candidate-flow controlled-input verification | T022 | ~120 | 8, 12 |
| 18 | Scheduled keyring-freshness monitor | T023 | ~40 | 2, 8, 12 |
| 19 | The atomic OpenSSL 4.1.1 replacement including amendment part two | T014–T018 | vendored churn plus ~250 handwritten | 1, 9, 10, 13, 14, 15, 16, 17 — deliberately not 18: the freshness monitor guards the keyring on whichever backend is current, so it is independent of the migration by design |

## Deferred

- Update automation — Dependabot-like proposals of verified upstream
  releases as reviewable pull requests, its own future feature with its own
  spec. Deliberately cut to keep this feature a single migration: nothing
  here depends on it, its credential mechanism was never validated, and the
  investigation is preserved in research §7–§8 for the spec that will own
  it. The scheduled keyring-freshness monitor (T023) is no part of that
  automation: it proposes nothing, holds no credential beyond read-only
  checkout, and never acts on what it detects — it is an alarm inside
  this feature, while everything that would *answer* an alarm
  automatically stays deferred. That future spec also owns writing the
  positive automation-credential guidance into `.github/AGENTS.md` — whose
  older `BOT_TOKEN` shape is already disclaimed there as research §7
  records — since the correct replacement depends on the design that spec
  will choose.
  The documented runbook is the update mechanism in the meantime;
  upstream's published cadence is one scheduled patch release every two
  months.
- Consumer-facing feature subtraction — architecturally impossible through
  SwiftPM traits (research §6); any alternative packaging mechanism is its
  own future feature.
- Binary-size analysis of the 4.x feature surface — roadmap phase 5 owns it.
- Vector coverage beyond migration-exercised primitives — the `Tests` backlog.
- Post-quantum re-enablement — a future constitutional decision.
- GitHub release-attestation verification — optional defense in depth,
  addable later without redesign.
