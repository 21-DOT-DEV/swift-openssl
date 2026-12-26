# Tasks — 002 · Provenance-verified migration to OpenSSL 4.1.1

Ordered work for [the plan](./plan.md); requirements cited as `FR-NNN` from
[spec.md](./spec.md); rationale in [research.md](./research.md).

Ordered by dependency: governance and the reconnaissance already behind the
feature first, the vendoring gate proven against the current 3.6.2 pin
second, the atomic migration third, and the platform-defect correction —
pre-existing in both trees, coupled to neither — last. `[P]` marks tasks
independent of their wave-mates. Task numbers are stable identifiers, not
execution order; numbers of retired tasks are never reused.

## Phase 0 — Specification, governance, and reconnaissance

- [x] T001 Author this specification —
      `Development/Specs/002-openssl-4-migration/{plan,spec,research,tasks}.md` —
      validated with the checker before any implementation. Enabling work.
      Result: specification authored and validated with the checker.
- [x] T002 Constitutional amendment, part one: the vendoring-procedure
      requirements rewritten with explicit transitional language covering
      both transitions, amended as 1.2.0 with the Version History entry.
      `Development/constitution.md`
      Result: transition notice in force; the charter never contradicts the
      vendored content.
- [x] T003 Pin metadata for the current 3.6.2 backend in small reviewable
      files — version, archive SHA-256, the pinned predecessor-primary
      fingerprint with the known-primaries list, the vendir version and
      binary hashes, the machine-readable Configure flag set — plus the
      committed release public key. `Development/Vendoring/openssl-upstream.json`,
      `Development/Vendoring/openssl-release-key.asc` (FR-008)
      Result: pin file and committed key in force.
- [x] T024 Validation-helper walking skeleton and signature-evidence
      evaluation: the committed validation helper as a zero-dependency
      nested SwiftPM package at `Development/Vendoring/Verifier/`, carrying
      strict `--status-fd` parsing with an exhaustive fail-closed token
      model, the valid-signature report matched against the pinned
      primary-key fingerprint in its final field, and the pin-versus-candidate
      acceptance semantics of FR-007 — its only operation at adoption,
      the scope freeze [ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md)
      then carried, since narrowed by that record's own first correction
      with the inspector and canonical-evidence surfaces landing as T041
      and T042 below.
      Result: helper merged; real 4.1.1 evidence accepted for both tag and
      tarball, and refused under the committed predecessor-primary pin —
      proving the trust-anchor switch is required on any path.
- [x] T014 Migration reconnaissance: the pipeline executed against 4.1.1
      ahead of any commitment, inventorying what breaks. Result: fulfilled
      by the spike — the migration built, tested, and reproduced
      byte-identically on macOS and Linux with the Configure flag set
      unchanged and zero Swift-overlay changes; the breakage inventory, the
      sync-pattern changes it forced, and the verification ledger are
      [research.md](./research.md) §2–§3, and the nine-file handwritten diff
      is the review map for T033.
- [x] T029 Correct this specification in place around the spike-proven
      path: the migration sequenced bump-first on the existing pipeline,
      verification compressed to the architecture
      [ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md)
      records, the feature-surface decision table written into the spec,
      and vendoring-tool retirement decoupled into deferred work. The
      correction's operational-guidance ripples land with it:
      `.github/AGENTS.md` loses the claim that this migration introduces
      a keyring-freshness monitor — false under the corrected design —
      and its drift-check guidance records what the migration actually
      does to it: the check retires in the gate pull request, the
      byte-for-byte reproduction gate replacing it as the strictly
      stronger control, because the pure-input sidecar abolishes the
      bookkeeping the check compared; and its credential-analysis pointer
      moves to [research.md](./research.md) §10.
      Result: specification corrected; the deep-verification design it
      replaces is preserved as rejected alternatives in
      [research.md](./research.md) §9.

**Checkpoint:** the specification describes the path the evidence supports,
and every merged artifact it builds on is already on `main`.

## Phase 1 — The vendoring gate

- [x] T030 Pin metadata evolution for the tag route: the pin file gains the
      tag-object SHA and commit SHA fields — for the current 3.6.2 pin,
      tag object `f800a53185a76d633d469607937c3c55383f0fff` peeling to
      commit `fe686e15d84334b284f883118ed92f64b409b3aa`, both measured
      against the live upstream after the signer's expiry — so the
      measurement needs an anchor rather than a second bootstrap
      exception, and it has two: the commit SHA is required to equal the
      pin's recorded `bootstrapWitness.upstreamCommit`, the in-window
      subtree-pull adoption witness, and the task performs the archive
      cross-check for 3.6.2 — the pinned SHA-256 compared against a
      freshly fetched release archive whose signature evaluates accepting
      in pin mode — corroborating the two independent adoption records
      against each other, both outcomes recorded in the commit message —
      while the archive SHA-256 remains as the
      cross-check anchor FR-012 verifies at adoption. The legacy sidecar
      (`scripts/vendir-upstream.json`) keeps its operational role for the
      existing tool; the pin file remains the reviewable provenance of
      record. The same task reconciles the pin's machine-readable
      Configure flag set with the tool's operational one — the pin
      carried `no-afalgeng` the tool had never used — because the gate's
      pin match asserts exact equality and lands in this same pull
      request: unreconciled, the phase-1 checkpoint's green gate could
      never happen. The reconciliation's direction — dropping the pin
      entry or adding the flag to the tool — was the maintainer's
      ask-first Configure-flag decision under the repository's
      `AGENTS.md` boundaries, recorded in the commit message; generation
      output under the current `darwin64-arm64-cc` target was measured
      unchanged with the flag ([research.md](./research.md) §3), while
      the gate's first run remains the end-to-end reproduction proof.
      `Development/Vendoring/openssl-upstream.json` (FR-008)
      Result: schema version 2 records the signed tag object and the
      commit it points to as explicit SHA-1 identifiers; `no-afalgeng`
      joined the tool's operational Configure flag set as the
      maintainer-approved reconciliation. The live object identifiers
      matched the bootstrap witness, the fresh archive hash matched the
      pinned anchor, the archive and tag signatures evaluated accepting
      in pin mode, and the 5,844-file archive/export equality corroborated
      the independent adoption records. The full object identifiers,
      archive digest, and verifier outcomes are recorded in the commit
      message as required above.
- [x] T005 [P] `.gitattributes` diff ergonomics: `linguist-generated` for
      the vendored trees and generated content so the migration pull
      request's mechanical churn collapses in review, leaving the
      handwritten diff visible. `.gitattributes` (FR-006)
      Result: both vendored trees carry `linguist-vendored` and
      `linguist-generated`: the first records upstream provenance, and
      the second collapses output the vendoring pipeline can reproduce
      byte-for-byte. The four handwritten `Placeholder` files are
      explicitly marked neither vendored nor generated, so any edit
      remains visible; no generated output, `configuration.h` included,
      is carved out. The attribute comments record the continuing
      discipline: any future project-owned file inside the trees needs
      the same false overrides; otherwise it inherits the
      pipeline-output classification. The prior three-entry
      generated-header list is removed as redundant. Validation:
      `git check-attr` classifies 1,506 of 1,510 tracked vendored-tree
      files generated, exactly the four placeholders excepted; in the
      spike it classifies all 1,209 changed vendored-tree paths
      generated and none of the nine handwritten paths, all of which
      live outside the vendored trees. Ordinary text diffs remain
      enabled (`diff=c` on representative C inputs; no `-diff`).
- [ ] T031 The vendoring-gate continuous-integration workflow, on macOS and
      Linux, shaped as an always-running selector whose expensive
      reproduction jobs are conditional but whose aggregate check never
      skips: every pull request and every push to `main` runs a cheap
      changed-file selection job, because a path-filtered workflow made
      required later would stay "Pending" forever on unrelated diffs
      while a conditional job inside an always-running workflow reports
      success, and the macOS and Linux reproduction jobs run when the
      selection matches the vendored trees, the build manifest,
      `vendir.yml`, the pin or sidecar metadata, the committed release
      key and anything else under `Development/Vendoring/`, the preserve
      manifest `scripts/vendir-preserve.txt`, the helper, the vendoring
      tool's own sources, the gate workflow itself, or the repository's
      `.gitignore` — a pull request touching only exclusions must not
      escape it — with the aggregate check initially advisory but
      promotion-ready, one stable status the merge rules can later
      require without redesigning the topology, since GitHub-only
      orchestration is evidence fixtures cannot produce and its first
      real runs are the measurement of whether it belongs in the
      required set. The selection logic lives in the workflow's shell —
      membership in a path list, nothing more — while every security
      decision below lives in the vendoring tool's Swift, testable
      locally and identical in continuous integration. On every push to
      `main` the full reproduction runs regardless of selection, the
      continuous re-verification the control exists for, and the same
      workflow or its self-test sibling runs on a weekly schedule and
      manual dispatch, because only real runs catch drift in upstream's
      build machinery, the runner image, or vendir. In
      authentication-before-execution order: install vendir
      pinned by the SHA-256 already recorded in the
      pin metadata — an ask-first item under the repository's `AGENTS.md`
      boundaries, maintainer-approved in this exact scope by the approval
      of this specification: downloading the release binary and verifying
      it against the recorded hash, with any other installation mechanism
      (a third-party action, a package repository) a fresh ask;
      evaluate the release tag's signature
      through the committed verifier helper, in the mode the pull
      request's diff selects against the base branch — candidate mode
      when the diff moves what the pin authorizes, the pinned
      fingerprint, version, tag object, commit, or archive anchor
      changing value, or the committed key material changing bytes;
      pin mode otherwise, including pin-file edits that move no
      authorization — this pull request's own metadata backfill in
      T030, which records the already-adopted release's own objects,
      and the known-primaries maintenance FR-007 prescribes — because
      pin mode's leniency toward expired and revoked signers exists
      for re-verifying what was adopted while the signer was valid,
      and a file-presence trigger would refuse this pull request's own
      first run: T030 edits the pin file in this same pull request,
      and candidate mode refuses the expired 3.6.2 signer the first
      green run depends on ([spec.md](./spec.md) FR-008). Mode logic
      derives from the base branch, never the pull request's own
      workflow edits — a diff touching both the gate workflow and the
      pin or key material fails closed into candidate mode — and push
      events on `main` evaluate in pin mode, no candidate being under
      review there — `gpg` invoked
      directly, never through `git verify-tag`, whose exit status is
      git's own version-dependent verdict rather than the `gpg` exit
      status the helper consumes ([research.md](./research.md) §4) — in
      an isolated keyring holding only the committed key, the transcript
      and `gpg`'s own exit status the helper's inputs; then assert the pin match — the fetched tag object equals the
      recorded tag-object SHA and peels to the recorded commit SHA, and
      the pipeline's operational inputs agree with the pin metadata: the
      legacy sidecar's ref names the pinned tag, its recorded commit SHA
      equals the pin's, and the tool's Configure
      flag set equals the pin's machine-readable flag set — and the
      third leg of the algorithm-selection encoding asserted on every
      run as a production dependency-closure oracle: the same
      `configdata.pm` the real generation is about to use is queried
      for the recursive source closure rooted at `libcrypto` and
      `libssl` — the two roots load-bearing because upstream builds
      the legacy provider as a loadable module whose files must stay
      outside — through a small project-owned Perl serialization
      embedded as a constant in the tool's own Swift and handed the
      `configdata.pm` path as an argument, never interpolated into the
      program text — because loading that file is not inert: Perl
      processes its `use` statements at compile time wherever they sit,
      so the load pulls upstream modules from the checkout, and the
      file's own `use lib '.'` places the process working directory on
      the module search path while it loads — which is why the
      evaluation runs only after the pin match has authenticated the
      tree, with the verified checkout as its working directory and
      nothing else, while the closure walk and every verdict live in
      the tool's tested Swift. The scan
      covers the vendored compilable source files minus the package's own
      compile exclusions, generated `.c` files included under their generated
      paths because the closure names them there, and any vendored
      file outside the closure is dead weight the copying filters
      never should have admitted — the correspondence reproduction
      cannot detect, both sides of it reading the same `vendir.yml`,
      a pull request loosening an exclusion and committing the
      regenerated trees passing green without it. Because the oracle
      exists only after Configure has run, the ordering contract is
      three refusal stages rather than a single pre-execution wall:
      signature, pin, and sidecar refusals happen before any upstream
      execution; the closure scan refuses after Configure and before
      make, with nothing copied; reproduction refuses after make when
      the tree differs. The closure is target-independent while
      `no-asm` stays in the flag set — measured identical across five
      upstream targets — so the macOS and Linux jobs scan the same
      set. At the 3.6.2 pin the scan carries exact pins in both
      directions, each keyed by upstream-relative path: the debt
      ledger — ten entries, the positive set must equal the ledger
      exactly, an added positive or a stale entry each failing — and
      the intentional-omissions pin — eleven entries, the closure
      members the copying filters deliberately never admit, whose set
      must match exactly so a pull request loosening a `vendir.yml`
      exclusion for a file upstream already compiles fails the gate
      rather than reproducing green. The ledger mechanism itself is
      removed in the swap, whose exclusions make all ten removals
      plain, so the exception list cannot accrete silently or outlive
      the debt it names. Every pin
      value the gate interpolates into shell is shape-validated before
      use and passed as a quoted argument, never eval'd — the
      consumption contract the retired strict parsers once carried,
      restated because the gate performs this interpolation on every
      run; and only
      then execute `swift run VendirSync --regenerate`, failing unless
      `git status --porcelain` is empty afterward, with no unexpected
      file — untracked or ignored — appearing beneath the vendored
      roots: the scoped check, not a repository-wide `--ignored`
      emptiness the build directory and the cache would never pass.
      Regeneration itself is time-invariant, which upstream's tools
      are not: 4.x generates its error tables through `util/mkerr.pl`,
      which writes the wall-clock year into 107 generated files'
      copyright lines — 108 counting the `obj_dat.h` generator that
      reaches the clock through git-less fallback — with no reference
      to `SOURCE_DATE_EPOCH`, so reproduction of any pin would fail
      the first January after its adoption year, forever. The copy
      step therefore clamps to the pin epoch's UTC year every year a
      copyright line carries adjacent to the marker — range
      end-years, but range start-years and bare years alike, because
      the invariant is about years rather than range shapes: no
      generated output can legitimately carry any copyright year later
      than the release that produced it, upstream being unable to ship
      static text from the future. The adjacency is deliberate, not
      incidental: anchoring to the marker is what keeps a copyright
      line's other numeric content — RFC numbers, word sizes, hex
      constants — from rewriting, the measured instance being `RFC
      8446-8447` clamping to `RFC 2026-2026` under the unanchored
      pattern, and the cost is exotic shapes no generator in scope
      emits: years later in the line, behind holder names, or in
      comma-lists.
      The clamp is a byte-for-byte no-op against the existing trees
      because both pins carry a 2026 epoch in a 2026 generation —
      the first deliberate transformation of generated content, named
      as such, converting the output into what upstream's generator
      would have emitted at the pin date rather than on the
      generation day. The clamp alone cannot raise a year a generator
      derived too low, which is what the constructed environment's
      `OSSL_COPYRIGHT_YEAR` closes upstream of it; and because the
      clamp repairs only copyright lines, a future generator writing
      a date in any other form would pass it silently — so the
      adoption-time evidence includes one regeneration under a
      clock shifted a year forward, requiring a byte-identical tree,
      the shifting shim living in the test path only and never in
      production generation. The upstream report for `mkerr.pl`'s
      clock dependence is filed as a complement, not a dependency.
      The same task makes
      the sidecar inputs rather than outputs, ending the self-certifying
      overwrite measured in [research.md](./research.md) §5: the
      pipeline's rewrite machinery is removed, and with it the
      wall-clock fetch timestamp no check reads, the redundant ISO
      commit-timestamp form — generation consumes only the epoch — and
      the regeneration bookkeeping hash, the local drift check retiring
      with that hash because the byte-for-byte gate is the strictly
      stronger control replacing it. In place of the rewrite, the
      prefetch verifies what the adoption wrote against a checkout it
      prepares fresh on every run, because the pipeline carries no
      persistent cache for unexplained state to accumulate in: the
      upstream cache path is deleted unconditionally before every
      fetch — the residue of a crashed run never inspected, never
      trusted, harmless by construction, and no failure-path cleanup
      existing — and the pinned tag is cloned shallow with user and
      system git configuration disabled and no template directory,
      the clone's home redirected at a private empty directory and the
      system attributes file disabled — attributes are not
      configuration, git reading per-user attribute files outside
      every configuration knob —
      because a maintainer's own git settings change checkout bytes
      without touching any object — `core.autocrlf` measured altering
      5,962 files between two clones of the same tag while the commit,
      the signature, and the epoch all still matched, and a per-user
      attributes rule measured reproducing the same rewrite with
      configuration already isolated, a host leak no
      cleanliness inspection would have caught since the converted
      clone reports clean. On that fresh clone, and refusing before
      any sync or generation step, the prefetch asserts the checkout
      resolves to the sidecar's recorded commit SHA — names do not
      bind objects — and that the commit's own committer timestamp
      equals the sidecar's recorded epoch, the hand-written field
      generation consumes, which only this comparison protects against
      a mistyped adoption: a wrong epoch would otherwise reproduce
      green everywhere, wrong in the same way on every host. The
      working tree is exact by construction rather than by inspection:
      no host transformation can reach it, configuration and attribute
      files both neutralized at the clone; upstream's own attributes
      carry no content filters, and its
      gitlinks — eleven at both pins — stay unpopulated because the
      prefetch never recurses, their content outside the pin's
      binding entirely. Inspection is retained only as secondary
      tripwires — porcelain status empty including ignored entries,
      every index entry unflagged — honest about the blind spots
      construction alone closes, and freshness is bound in the API:
      one public entry owns deletion, clone, verification, and
      minting, so no caller composes the legs against a cache the
      pipeline did not just make. A failed run leaves the clone in place for
      the maintainer to inspect, the next run's unconditional
      deletion making that convenience safe — the debugging residue
      a persistent cache once provided, without the verification
      machinery persistence cost. The chain thereby closes from the
      evaluated signature through the pin and the sidecar to the object
      regeneration executes — authentication first
      because regeneration executes upstream's build machinery and
      unverified input never reaches it. The same task moves the
      environment scrub inside the tool: the pipeline's own git and
      vendir invocations spawn under constructed environments of their
      own rather than inheriting the caller's — git's built from
      nothing plus fixed values and a redirected empty home, `PATH`
      fixed, host configuration and attribute files neutralized, the
      one inherited value `TMPDIR` because scratch placement is a host
      fact rather than a git input, and repository-local configuration
      — content the cache itself controls, which no environment
      construction can reach — held outside the trust boundary in
      two layers matched to what each mechanism can cover:
      command-scope overrides on every inspection invocation for the
      execution surfaces whose keys are fixed names (`core.fsmonitor`,
      `core.hooksPath`), because `-c` outranks repository config; and
      for the surface `-c` structurally cannot cover — filter keys
      indexed by attacker-chosen driver names, which both execute
      inside `git status` and decide what its comparison sees — a
      refusal leg ahead of every git invocation including the identity
      lookup, because even `rev-parse` loads the repository
      configuration it answers from (include directives resolve at
      load time, and a missing object in a promisor-configured clone
      sends git to the network, where transport helpers execute —
      `GIT_NO_LAZY_FETCH` fixed in the environment as the belt to that
      suspenders). The leg asks git nothing: it parses the bytes
      itself, strictly rather than approximately — a stricter grammar
      than git's own, because every divergence between two
      interpretations is a smuggling lane — refusing carriage returns
      outright, keys riding on section-header lines, every key a fresh
      clone never writes including any remote but `origin`, and
      sweeping `.git`'s top-level entries with lstat semantics against
      the exact measured set a `--template=` clone writes, so
      `commondir` redirection, `config.worktree`, an `info` directory
      arming attributes, and a symlinked `.git` all convict as the
      shapes clone never produces — but
      the generation subprocesses — Configure, make, and the closure
      dump's Perl — spawn with a constructed minimal environment
      inheriting nothing, never a blocklist of generation-affecting
      names upstream's Configure can always outgrow: `PATH` fixed to
      `/usr/bin:/bin` — measured sufficient for the complete generated
      set of both pins on macOS, and strict enough that runner-image
      reordering cannot silently substitute a different Perl or make —
      `LC_ALL=C` and `TZ=UTC0` fixed, `SOURCE_DATE_EPOCH` fixed to the
      sidecar's recorded epoch, and `OSSL_COPYRIGHT_YEAR` fixed to that
      epoch's UTC year — upstream's own hook, measured a zero-change
      no-op against the spike tree, binding the six generators that
      read `OpenSSL::copyright` against clone-depth and git-availability
      accidents — with `HOME` and `TMPDIR` absent, no measured need
      existing on either version, and any future measured requirement
      added as a controlled value rather than an inherited one.
      `OPENSSL_LOCAL_CONFIG_DIR` is never set: the project-owned target
      arrives through Configure's `--config=` argument, so no reader
      ever judges when the variable that loads additional Perl may be
      present. The macOS compiler shim's selected developer directory
      remains a host input the scrub does not remove — measured not to
      affect output here — and the policy names it outside the
      boundary rather than implying the toolchain is pinned. The scrub
      prints one line per inherited variable dropped and names the
      constructed replacements as replacements, recognition-free:
      what is dropped is known by subtraction from what the child
      receives, never by a list of generation-affecting names, which
      would itself be the forbidden blocklist — so the ignoring is
      visible and a maintainer's shell can
      no longer leak compiler facts into committed output the way
      [research.md](./research.md) §5 measures it leaking today; and the
      gate carries no second allowlist — two lists can drift apart, and
      a gate-side scrub would mask a broken tool scrub — but proves the
      scrub on every run by executing the pipeline with a
      generation-affecting variable deliberately set and requiring the
      clean tree regardless. The gate's first green run against the
      3.6.2 pin is itself evidence: scrubbed generation reproducing the
      committed tree byte-for-byte proves the scrub changes no committed
      byte.
      Proven as layered permanent evidence rather than a one-time
      transcript, because a security control that cannot regress is
      the only kind worth building. The first layer is ordinary Swift
      unit tests for the decision tables — pin, sidecar, and flag
      equality, shape validation, mode selection, closure-ledger exact
      equality, and environment construction — in the repository's
      normal test path, never a separate ignorable lane. The second is
      hermetic fixture-backed integration tests executing the real
      gate orchestration against temporary git repositories, fixture
      metadata, and instrumented miniature upstream trees — which the
      current target layout makes impossible, because the
      orchestration lives in the executable while the test target
      reaches only the library: this task moves prefetch, stage
      ordering, and generation into `VendirSyncLib` with `main.swift`
      a thin entry point, so the code under test is the code the gate
      runs, not a helper beside it. The fixture seam is the
      repository root taken as a parameter with the fixture's own
      sidecar naming a `file://` upstream — never a skip-verification
      switch, the control path staying intact end to end. A fixture
      `Configure` and `configdata.pm` prove the gate stops at the
      right stage; they do not prove the closure dump reads a real
      one, which the ordinary green gate run covers. These tests
      assert the ordering contract's three refusal stages directly —
      before any upstream execution, signature, pin, and sidecar
      refusals mean Configure never started; after Configure and
      before make, a closure violation means make never started and
      nothing was copied; after make, reproduction refusal means the
      tree differs — covering a bad or wrong-key tag signature, a
      tag-object or commit SHA mismatch, sidecar ref, commit, and
      epoch mismatches, a Configure flag-set mismatch, an exclusion
      loosened in `vendir.yml` with the trees regenerated to match —
      reproduction green on both sides of it, the closure assertion
      alone refusing — a vendir binary-hash mismatch, and a hostile
      maintainer git configuration the isolated clone must ignore.
      The third layer is real-pipeline controls in CI, running on the
      weekly schedule and whenever the gate machinery changes, because
      only real runs catch drift in upstream's build machinery, the
      runner image, or vendir: an induced tamper of a generated file,
      asserting regeneration runs and the tree comparison refuses —
      the split the tamper experiment in [research.md](./research.md)
      §5 measured — and the two cases that make the runner's gpg a
      tested control rather than a trusted one, neither requiring any
      private key material: the real pinned tag verified against a
      keyring lacking the signer, which must refuse, and the real tag
      object with one byte changed verified against the correct
      keyring, which must refuse. The mode branch is exercised in both
      directions — expired-signer evidence pin mode accepts refused
      under candidate mode when the diff moves the pinned
      authorization values or the key bytes, while a metadata-only
      pin diff against the same evidence still evaluates in pin mode,
      the positive control the first green run depends on — and the
      GitHub-only topology, the selector, the aggregate check, and the
      permissions, is validated by static review plus first-real-run
      evidence, never claimed as fixture-tested.
      `.github/workflows/vendoring-gate.yml` plus its self-test
      sibling carrying the real-pipeline negative controls,
      `Sources/VendirSync/`,
      `Sources/VendirSyncLib/`, `Tests/VendirSyncLibTests/` — the
      drift-check and bookkeeping retirement reaches the tool's own
      test suite, which exercises both — `vendir.yml`, whose head
      comment claims the prefetch writes provenance after every fetch,
      and the root `AGENTS.md` vendoring lines, whose sync and bump
      commands describe the drift check and the pre-guide procedure:
      all three become false the moment the tool changes merge, so they
      correct in this pull request rather than the later documentation
      sweep. Every workflow run logs the tool versions attribution
      needs — gpg, git, Perl, make, vendir, and Swift versions, the
      hosted runner's image version, and the resolved digest of the
      container image — so "the toolchain moved" is a read rather
      than a bisection, without the manual bumps version pinning
      would cost. The six floating `actions/checkout@v6` uses across
      `apple-builds.yml` and `docker-builds.yml` are pinned to the
      same commit the two pinned uses already record, unifying the
      repository on one action-pinning convention in the pull request
      meant to establish it, with the lockfile question deferred under
      a written revisit trigger: adopt `.github/workflows/actions.lock`
      when a second action or any composite action enters the
      dependency surface, or when the tool reaches 1.0 — Dependabot
      for action updates remaining a separate decision. The
      content-free `vendir.lock.yml` — vendir's own
      bookkeeping, regenerated on every sync, already gitignored yet
      still tracked — leaves the index with `git rm --cached` in this
      same pull request, the hygiene the retired FR-009 once carried;
      and the workflow itself is least-privilege per the repository's
      CI conventions — `permissions: {}` at the workflow level,
      `contents: read` at the job — because it executes a downloaded
      vendir binary plus upstream's Configure, Perl, and make, strictly
      more third-party code than the downstream job that already pins
      exactly these permissions (verifies FR-006, FR-007, FR-008)
- [ ] T041 [P] The strict archive inspector in the committed validation
      helper: a zero-dependency Swift tar reader for exactly the measured
      OpenSSL release shape, exposed as `verifier inspect-archive --tar-file`
      and emitting the complete payload-member allow-list NUL-separated on
      acceptance — regular files and directories only, effective per-file
      pax `path` overrides modeled, global and per-file override-key
      refusal, strict numeric/checksum/pax/end-marker framing, path and
      collision safety, tree structural safety, and reviewed count, depth,
      and size ceilings. Its fixture corpus is induced in-memory in the
      helper's tests — each refusal shape T037 names plus the positive
      global-`comment` control — and the real 3.6.2 and 4.1.1 archives are
      measured through it, with constrained extraction shown byte-identical
      to unconstrained extraction. `Development/Vendoring/Verifier/**`
      (verifies FR-012)
- [ ] T042 [P] Canonical key-distribution evidence in the committed
      validation helper: `verifier canonicalize-key-material --listing-file`
      consuming a captured
      `gpg --show-keys --with-colons` listing and emitting stable canonical
      primary and subkey records — record type, algorithm, key length,
      creation time, expiry time, full fingerprint, lowercase capabilities,
      and the revoked flag — with computed validity, uppercase usability
      letters, and owner-trust deliberately absent so the artifact does not
      move with the clock. The command prints evidence and exits zero; it
      never compares or decides. Tests use the committed predecessor key,
      the published distribution, and clock-shifted captured shapes to pin
      the normalization. `Development/Vendoring/Verifier/**` (verifies
      FR-007)
- [ ] T043 The vendoring tool's adoption-test mode and Configure-evidence
      extractor, sequenced after T031 because both touch
      `Sources/VendirSync{,Lib}`: the regeneration implementation gains an
      output-destination parameter; the adoption-test mode statically refuses
      deletion-list overlap with the vendored upstream roots or
      `Configurations/`, `util/perl/`, and `external/perl/` — and refuses any
      tag-only entry that is neither a regular file nor a submodule gitlink —
      before any regeneration executes upstream code, then runs normal
      verified prefetch and baseline regeneration unchanged, validates every
      listed path as a tracked regular file in the verified checkout, copies
      that checkout to a disposable directory, deletes the paths there,
      reuses the same generation path into a second disposable destination,
      and compares the generated outputs byte-for-byte with the baseline —
      reporting Configure or make failure as a consumed tag-only path with
      the failing step named. The verified cache is never mutated or
      restored. The Configure extractor walks upstream's evaluated
      `configdata.pm` and emits exactly the two audit evidence lists FR-011
      names — compiled-source inventory paths not vendored, and the disabled
      feature set with option/default/cascade reasons — printing lists and
      exiting zero, never a machine verdict; the reviewed
      intentional-omissions reference for the production configuration is
      committed with it. `Sources/VendirSync/**`, `Sources/VendirSyncLib/**`,
      `Tests/VendirSyncLibTests/**`, `Development/Vendoring/**` (verifies
      FR-011, FR-012)
- [ ] T037 [P] The update-procedure operational guide,
      `Development/Guides/vendoring-update.md`: the adoption procedure
      documented end to end with the exact commands each step runs — the
      one-time prerequisites (`gpg` through the platform's verified package
      channel, vendir pinned by the recorded hashes, the validation helper
      compiled from its committed source with its archive-inspection and
      canonical key-evidence subcommands); the candidate tag's signature
      evaluation with `gpg` invoked directly in an isolated keyring holding
      only the committed key, its exit status and transcript the helper's
      inputs, the exact split of the tag object's payload from its embedded
      signature written as the commands that produce both — the payload
      the bytes up to the armor header, the signature the armor itself;
      the
      adoption cross-check — the release archive and its signature fetched
      and verified, the archive's SHA-256 computed — recorded as the
      adoption's anchor for a new candidate, compared against the pinned
      anchor when re-verifying an adopted version — the verified compressed
      archive decompressed once through a byte-counting cap into a fresh
      private temporary file, overflow past the reviewed uncompressed-size
      ceiling refusing before that file is complete, the
      helper's exact `inspect-archive` command run against that uncompressed
      byte stream before extraction, and extraction then constrained to its
      NUL-separated allow-list with the exact system `tar --null
      --no-recursion -T` command in a fresh empty private directory — the
      inspection procedure proven against induced fixtures when the guide
      lands: a crafted archive per refusal shape (absolute path,
      parent-directory component, dot or empty path component, link entry,
      a `path` override to an absolute or parent-directory effective path —
      benign overrides FR-012 permits being validated as entry names, not
      refused — a `path` or `linkpath` key in a global header, a per-file
      `linkpath` override, a non-link special entry type, an unrecognized
      override key, malformed or consecutive extended headers, duplicate or
      case-colliding paths, a member beneath a regular file, and trailing
      data), each documented command shown to refuse before any byte is
      extracted, plus the positive control: a well-formed release-shaped
      archive carrying a pax global header passing, because upstream's real
      tarballs carry one and a procedure that refuses the real archive is a
      broken control rather than a strict one — the guide recording the
      real archives' measured shapes alongside: 3.6.2 has 5,844 regular
      files and 306 directories in 139,601,920 uncompressed bytes; 4.1.1
      has 6,063 regular files and 324 directories in 143,493,120 bytes,
      maximum depth eight, no links, and one global `comment` header naming
      the release commit — because an undemonstrated refusal is a hope
      rather than a control —
      and the extracted tree diffed against the tag
      commit's full tree as `git ls-tree` enumerates it — never the
      attribute-controlled `git archive` export — the diff read in FR-012's
      tiers, the guide recording the measured reference sets for both
      verified versions, the hard content-overlap refusal, the static
      vendored-root and support-directory refusal, the exact adoption-test
      invocation whose disposable-copy deletion differential must reproduce
      the baseline generated files byte-for-byte, and the classification
      step for novel entries inside the benign categories with the
      deliberate reference-set update it produces; the comparison of the
      committed key material against upstream's published key distribution
      as exact canonical artifacts — every read in a disposable `GNUPGHOME`
      created for that invocation and deleted afterward, the helper's
      canonical key-evidence command removing the clock-dependent fields,
      and plain diffing left to the reviewer — with FR-007's three readings
      written as distinct procedures: identical evidence proceeds; a
      same-primary refresh (an added subkey or extended expiry) requires the
      disposable-keyring check that the pinned primary's own signatures bind
      the change before the reviewed replacement of the committed key file
      and candidate re-verification; a primary rotation requires the full
      chain validation T032 executes — including the certification date
      recorded against the predecessor's expiry and revocation state — plus
      one independent channel named for the new fingerprint, written as
      reusable commands rather than migration one-offs; and the pin's
      known-primaries list update for primary-set divergence — a new,
      dropped, or revoked published primary — its commands written with the
      same exactness, a deliberate pin change recorded with its evidence
      rather than a routine refresh;
      the upstream validation build — the host-native, test-enabled
      throwaway build of upstream's own test suite, the exact configure
      and test commands recorded, the test count captured as the evidence
      that tests actually ran, and a failure stopping the adoption;
      the divergence audits as exact commands whose output the reviewer
      reads — the regular-file inventory unit defined precisely, every new
      in-scope file classified, the Configure extractor's compiled-source
      and disabled-feature evidence diffed with plain commands against the
      committed references, sorted-list comparisons covering the headers
      and `.inc` files outside that inventory, the algorithm surface diffed
      at every layer FR-011 names, the local triple encoding compared as one
      surface, and every evidence tool printing lists without a machine
      verdict; the preserve manifest's
      mechanical derivation recorded as the exact commands that produce
      it, so no future bump rediscovers the procedure; the version binding —
      the signed tag object's internal tag name and the version metadata
      the tree itself carries each compared against the claimed version,
      the numeric ordering strictly newer than the pin it succeeds, the
      exact commands recorded; the pin-bump discipline — computed
      candidate values are proposals for human adoption, never pre-verified,
      a rollback refused — including the sidecar hand-write the pure-input
      design requires: the exact commands deriving the commit SHA and the
      commit epoch from the verified checkout (`git rev-parse` and `git
      show -s --format=%ct` against the pinned tag's commit), written
      into the sidecar as part of the adoption commit, with the prefetch
      refusal documented for what it is — evidence that the checkout or
      the hand-written values are wrong, never a condition to repair by
      letting the pipeline write — and the generation environment noted
      as no procedure step at all: the tool scrubs it internally and
      prints one line naming each variable dropped, so a
      maintainer who sees the notice knows what it means and has nothing
      to prepare; and the regeneration finishing in a clean
      working tree, plus the manual dispatch of the self-test workflow
      before the bump is reviewed — the weekly schedule being
      detection-only rather than load-bearing, so each adoption
      guarantees the signature-refusal cases a real run even if the
      schedule has silently stopped —
      with the procedure's honesty boundaries stated: the
      validation build is a proxy, machine checks never substitute for
      review. The migration pull request executes this procedure in T035,
      so the guide precedes it. (FR-007, FR-008, FR-009, FR-011, FR-012)
- [ ] T012 [P] `swift-tor` downstream continuous-integration job: clone
      `swift-tor` at a pinned revision — a fixed commit written in the
      workflow itself, bumped only deliberately, never a floating ref —
      with the resolved commit recorded in the run output so a failure is
      attributable to the candidate, not to a drifting consumer, override
      its dependency to the candidate commit, build and test — proven green
      against `main` before the migration depends on it, which the
      pull-request wiring alone cannot provide (the migration is the first
      pull request whose diff qualifies), so the workflow additionally runs
      on pushes to `main` and on manual dispatch to make that provisioning
      run possible; wired to run on
      pull requests whose diff touches the vendored trees or the build
      manifest, with `contents: read` as its only permission since it
      executes third-party code.
      `.github/workflows/downstream-swift-tor.yml` (verifies FR-010)

- [ ] T040 Constitutional amendment, part two-A: the vendoring-procedure
      half of part two, landing in the gate's own pull request because the
      pull request retires the drift check the charter's transition notice
      relies on — and the charter never describes a process that does not
      exist. In its three pieces: the dormant archive-provenance and
      runbook-production Update Procedures rewritten to the signed-tag
      architecture [ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md)
      records — end-state norms the gate and the update-procedure guide
      now actually satisfy; the transition notice reworded so its
      procedure half's regeneration obligation rests on the reproduction
      gate rather than the retired drift check, its tool-retirement
      half no longer names this migration as its vehicle, and its
      project-owned-files sentence written as the timeless discipline —
      limited to what the pipeline restores or adds per the carve-out —
      rather than an enumeration of today's instances, because T039's
      vendored license file joins the placeholder stubs inside the
      trees with the swap and the charter must not describe a state the
      swap falsifies; and Principle
      VI's drift-verification mention corrected to the gate — with the
      semantic-version bump and Version History entry the constitution's
      own amendment process requires. The backend-version wording is
      deliberately absent: it describes the vendored content and moves
      only with the swap, in T033's part two-B.
      `Development/constitution.md`
      Result: the charter describes the gate-enforced procedure before
      the swap executes under it.

**Checkpoint:** the gate is green on `main` against the 3.6.2 pin — the
expired signer passing exactly as pin-mode re-verification intends — and
the reproduction control is enforced before it is trusted with a major
version.

## Phase 2 — The atomic migration

One pull request, three review-mapped commits, subject to the constitution's
security-review process. The commits are review artifacts, not independently
viable states: the intermediate commits pair 4.1.1 inputs with the
unreplaced 3.6.2 trees and flip version-coupled test expectations ahead of
the content that satisfies them, so they neither build green nor reproduce
in isolation — the pull request is the atomic unit of the replacement,
which is what the phase name means.

- [ ] T032 Trust-anchor switch and pin bump (commit 1) — executed only
      after the update procedure's archive inspection and complete
      tag/archive cross-check have run green for 4.1.1, because this
      commit records what they verify: the committed key
      file moves to the current primary
      (`B146647E45A7B33947AB226B2A2C87D161692D40`) — the change's evidence
      recorded in its commit message: the certification the predecessor
      primary made of its successor (certification dated 2026-06-01, before
      the predecessor's expiry on 2026-09-08 and with no revocation then in
      evidence) as the chain-of-trust authorization,
      plus the canonical website-published fingerprint as the independent
      cross-check. The pin file records the 4.1.1 version, tag object
      `084cfcafe95b030d95397788996ddcd5a2130e80`, commit
      `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, and the archive SHA-256
      cross-check anchor; the known-primaries list moves the retired
      predecessor in per the pin file's set discipline; the `bootstrapWitness`
      retires with this bump, its own `retireAfterFirstNormallyVerifiedPin`
      condition met by the first normally verified pin; the legacy sidecar
      is hand-written complete in this commit — the ref, the commit SHA,
      and the commit epoch each derived from the verified 4.1.1 tag with
      the exact commands the update-procedure guide records — pure input
      the pipeline never writes.
      `Development/Vendoring/openssl-release-key.asc`,
      `Development/Vendoring/openssl-upstream.json`,
      `scripts/vendir-upstream.json` (FR-007, FR-008)
- [ ] T033 Handwritten inputs, documentation, and amendment part two (commit
      2) — the review map is the spike's nine-file handwritten diff
      ([research.md](./research.md) §3): the `vendir.yml` sync-pattern
      changes — an ask-first item under the repository's `AGENTS.md`
      boundaries, maintainer-approved in this exact scope by the approval
      of this specification: the eleven pattern lines the spike validated,
      verbatim, with any pattern beyond them a fresh ask. The eleven, as
      the spike wrote them: include additions `ssl/ech/*.c` and
      `ssl/ech/*.h` (the new Encrypted ClientHello subtree),
      `include/crypto/**/*.inc` and `include/internal/**/*.inc` (the 4.x
      `.h`-to-`.inc` renames), `include/arch/**/*.h` (the moved
      `*_arch.h` headers), and `crypto/**/*.inc` (the same rename inside
      `crypto/`); exclude changes narrowing `**/lms_*` by extension into
      `**/lms_*.c` and `**/lms_*.inc` (4.x encoder code includes
      `prov/lms_codecs.h` unconditionally), plus the new platform-only
      excludes `**/sha_loongarch.c`, `**/msvc2013_snprintf.c`, and
      `**/chacha_e2k.c`; the stale `vendir-upstream.lock.json` filename in
      `vendir.yml`'s header comment corrected to the sidecar's real path;
      the regeneration-aware restore fix in
      `Sources/VendirSync/main.swift`; the `include/internal/` rewrite
      mapping in `Sources/VendirSyncLib/Configure.swift`; the `providers`
      header search path in `Package.swift`; the mechanically derived
      preserve manifest replacing the hand-kept one; the four test
      expectations the version flip updates — including the defect
      proof-of-concept that becomes a regression test with its expectation
      inverted, upstream having fixed the traced parser; if T030's
      reconciliation added `no-afalgeng` to the tool, evidence that
      4.1.1's Configure accepts it — the spike exercised only the 28 —
      surfaced from the regeneration output into the commit message; the documentation
      sweep across README, `AGENTS.md`, snippets, and DocC for 4.x wording
      — the root `AGENTS.md` bump command among them, rewritten from
      edit-refs-and-regenerate to the guide's adoption procedure with its
      hand-written pin fields;
      and the constitutional amendment part two-B — the backend-version
      wording alone moving to
      4.x, the piece that describes the vendored content and therefore
      cannot land before the swap does, part two-A's procedure half having
      landed with the gate pull request in T040 — with the
      semantic-version bump and Version History entry the constitution's own
      amendment process requires.
      `vendir.yml`, `Package.swift`, `Sources/VendirSync/main.swift`,
      `Sources/VendirSyncLib/Configure.swift`, `scripts/vendir-preserve.txt`,
      `Tests/`, `README.md`, `AGENTS.md`, `Snippets/`,
      `Sources/OpenSSL/OpenSSL.docc/**`, `Development/constitution.md`
      (FR-001, FR-002, FR-005)
- [ ] T034 Mechanical regeneration output (commit 3): `swift run VendirSync
      --regenerate` executed from the committed pins — never before the
      cross-checks commit 1 records, regeneration consuming what they
      authenticate — its output committed
      without hand edits — reproducible by the gate and by any reviewer
      exactly as FR-006 requires, and collapsed in review by T005's
      ergonomics. The commit carries the pipeline's complete mechanical
      footprint — exactly the vendored trees: the sidecar is handwritten
      input in the first commit now, so nothing outside the trees changes
      and a reviewer's re-run reproduces the commit writing nothing
      anywhere. `Sources/libcrypto/**`, `Sources/libssl/**` (FR-006)
- [ ] T035 Adoption evidence assembled in the pull request — produced
      earlier, never after: the archive inspection and the complete
      tag/archive cross-check are prerequisites to T032's pin bump and
      T034's regeneration, because the pin records what they verify and
      regeneration consumes what they authenticate. This task assembles
      what executing the guide's procedure produced: upstream's own
      test suite executed in a host-native, test-enabled build with the
      test count recorded (FR-009); the adoption cross-check — the strict
      archive inspection acceptance, the constrained-extraction control, and
      the tag commit's full tree diffed against the signature-verified
      release archive — classified per FR-012, including the deletion
      differential's byte-identical output or refusal and any novel
      publication-machinery entries examined individually in the pull
      request, the archive's computed SHA-256 recorded as the new pin's
      adoption anchor (FR-012); the per-bump canonical key-distribution
      comparison performed with its output and any refresh or rotation
      evidence in the pull request (FR-007); and the divergence audits'
      evidence attached for review — every new in-scope file classified,
      the compiled-source omissions and disabled-feature surface diffed
      against their committed references, and the header and `.inc`
      inventories compared as sorted lists (FR-011).
- [ ] T038 [P] The new-surface compile-and-link fixture, landing in the
      swap pull request's handwritten commit: test code
      referencing the raw Encrypted ClientHello and DTLS 1.3 entry points
      the decision table promises, so a header or object absence fails the
      build loudly at compile or link rather than letting consumers
      discover the gap — proven by inducing one broken reference and
      watching the build fail — joined by the loopback runtime fixture:
      handshakes completed against the vendored `libssl` on macOS and
      Linux, asserting DTLS 1.3 negotiation with a capable peer and the
      TLS 1.2 finite-field key exchange, the negotiation behavior the
      migration makes consumer-visible exercised against the vendored
      build rather than assumed from upstream's host-native suite.
      `Tests/` (verifies FR-005)
- [ ] T039 [P] The vendored-license compliance gap closed, landing in the
      swap pull request's handwritten commit so the mechanical commit
      stays exactly the vendored trees: the constitution
      requires Apache-2.0 license text for the vendored OpenSSL, the
      vendored trees carry none, and the repository's only license file is
      the wrapper's MIT — a pre-existing charter violation the migration
      ends rather than inherits. Upstream's `LICENSE.txt` lands inside the
      vendored trees as project-owned content outside vendir's management —
      the mechanism, a committed copy protected as the placeholder stubs
      are or an explicit sync-pattern addition recorded as the ask-first
      change it is, decided at implementation — with the license file's
      provenance traceable to the pinned upstream in review.
      `Sources/libcrypto/`, `Sources/libssl/`

**Checkpoint:** wait on the full verification battery — SC-001 through
SC-004 — plus the constitution's security-review window and the
`security-reviewed` label before merge.

## Phase 3 — The platform-defect correction

- [ ] T006 Platform-fact probe tests, written and seen failing first.
      Prerequisite inside this task: the Linux container build pipes
      `swift build`/`swift test` through `tail` with status preservation
      already in place — demonstrate it rather than assume it: an induced
      failure must fail `docker build` first, or the red paths below
      certify nothing.
      Compile-time assertions observing the same preprocessor facts the
      vendored compile units see, living in a regular target the
      compile-only device builds actually compile — never a test target,
      which `xcodebuild build` does not build. Each platform's assertion is
      stated per what truth requires there: presence of
      `OPENSSL_SYS_MACOSX` exactly on macOS, presence or deliberate absence
      per the consumption audit on iOS, absence-only assertions on tvOS,
      watchOS, and visionOS, and absence of `OPENSSL_SYS_LINUX` on every
      Apple platform. Red paths are platform-honest: the width probe passes
      as a control on LP64 and is red only in the compile-only watchOS
      device (`arm64_32`) build, while the OS-identity probe is red in the
      Linux container build; the watchOS width split is exercised on both
      sides, device and simulator — the compile-only device build
      already in continuous integration, and a watchOS Simulator
      destination added to `.github/workflows/apple-builds.yml` with
      this task, none existing today. `Sources/`,
      `.github/workflows/apple-builds.yml` (verifies FR-003, FR-004)
- [ ] T036 The generation correction: one small project-owned Configure
      target — committed in `Development/Vendoring/`, inheriting upstream's
      `linux-x86_64`, overriding nothing but the bignum-width selection — an
      ask-first change under the repository's `AGENTS.md` boundaries,
      deliberately **not** pre-approved: it requires maintainer decision at
      the pull request, when the consumer-impact inventory provides the
      evidence, because the change's own shape is among the things the
      inventory decides. The consumer-impact inventory comes first and
      decides with evidence: the `BN_ULONG` type-identity consequence
      (uniform `unsigned long long` everywhere versus a compiler-conditional
      block preserving `unsigned long` on LP64), the `RC4_INT` pairing the
      target choice already constrains, the honest restoration of platform
      identity for raw-C consumers, whether `OPENSSL_SYS_iOS` is
      consumed anywhere that matters, the `DSO_EXTENSION` flip a
      Linux-inheriting target introduces on Apple platforms — `.dylib`
      semantics becoming `.so` in the one irreducible macro, with the
      module-loading decision [research.md](./research.md) §7 assigns —
      and the `OPENSSL_NO_ASYNC` propagation question, which iOS generation
      carries and other platforms do not, with consumers of
      feature-dependent code needing the correct value — the inventory validated end-to-end by
      the `swift-tor` job, an Apple provider-loading regression test
      covering the module-loading outcome, and the documented outcome
      landing in release
      notes rather than surprising consumers. The correction reaches the
      generated tree mechanically, not by implication: the tool passes
      upstream's Configure the project-owned target through the
      `--config=` argument — `OPENSSL_LOCAL_CONFIG_DIR` never set, the
      variable that
      loads additional Perl absent from the constructed environment
      rather than admitted as the controlled exception, matching the gate
      task's consumption contract — `swift run VendirSync
      --regenerate` runs with the corrected target, and the regenerated
      artifacts are committed as the corrected tree FR-004 requires,
      without which the task could complete having changed inputs while
      never producing the correction. `Development/Vendoring/`,
      `Sources/VendirSyncLib/Configure.swift`, `Sources/libcrypto/**`
      (FR-003, FR-004)

**Checkpoint:** probes green on every platform-plus-ABI combination,
completing SC-005; the migration's verification battery is fully green;
and the generation correction — a change to the cryptographic build
configuration — passes the constitution's security-review process with
documented security implications, the review window, and the
`security-reviewed` label before merge, exactly as the backend replacement
did.

## Pull-request slicing

Merge state is tracked in the pull requests themselves, never here — this
table is ordering and sizing only.

| # | Pull request | Tasks | Depends on |
|---|---|---|---|
| A | The specification corrected in place, with ADR 0005 | T029 | — |
| 1 | The vendoring gate, the downstream job, the adoption-evidence machinery, the update-procedure guide, and the procedure-half constitutional amendment | T030, T031, T005, T012, T041, T042, T043, T037, T040 | A |
| 2 | The atomic OpenSSL 4.1.1 replacement in three commits | T032, T033, T034, T035, T038, T039 | 1 |
| 3 | The generation correction with probes | T006, T036 | 2 |

Tagging a release between the second and third pull requests is permitted
at maintainer judgment: the defects the third corrects are byte-identical
in the already-shipping tree, so the intermediate state deprives consumers
of nothing they have today — while withholding a tag would keep them on
the same defects plus an unsupported backend, and a branch or commit pin
is not an equivalent fallback, since only tagged commits drop the
development tooling for consumers. Any release tagged in that window
states both uncorrected defects in its release notes — the wrong
OS-identity macro and the bignum-width selection — naming the affected
platforms and recording that both predate the migration, at measured
strength: the generated header asserts a 64-bit `long` on a 32-bit-`long`
ABI, so bignum arithmetic is wrong by construction on Apple Watch
hardware — read from the generated header, never observed on device. The user
journey's every-platform promise is the feature's end state, reached with
the third pull request.

## Deferred and dropped

- **Vendoring-tool retirement and the plain-command runbook** — deferred
  with triggers per the plan; the abandoned deep archive-inspection
  implementation (~3,000 lines against a 750-line estimate, never merged)
  remains abandoned with it, its cost analysis now input to the narrow
  inspector rather than evidence against all archive parsing.
- **General-purpose strict machine parsers** — dropped per
  [ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md) and its
  2026-12-23 correction: narrow evidence parsers are adopted where shell
  cannot preserve exact semantics, while general archive parsing and any
  machine acceptance verdict beyond the three gate checks remain rejected.
- **The scheduled keyring-freshness monitor** — dropped; the accepted risk
  and its reasoning are recorded in the decision record. The per-bump
  comparison inside the update procedure survives as a documented human
  step.
- **Candidate-flow controlled-input verification as bespoke machinery** —
  absorbed: the helper's own test suite already covers the negative paths
  its evaluation can take, and the candidate flow's remaining strictness is
  human review.
- **General-purpose archive machinery beyond the narrow inspector** —
  deferred with its trigger per the plan; the human-supervised extraction in
  FR-012 is constrained by the inspector's exact allow-list, while support
  for arbitrary tar shapes and unattended extraction remains future work.
- **Validation-tiering calibration** — absorbed: the adoption validation is
  two documented commands whose measured cost is minutes, so no tiering
  decision needs making.
- **Published-vector coverage for migration-exercised primitives** —
  subsumed rather than dropped: the constitution's Exception E3 already
  registers smoke-only vector coverage as a tolerated deviation with
  remediation anchored to roadmap phases 2 and 3, and the migration
  neither worsens nor owns that obligation. The migration-scoped
  prioritization question — which exercised primitives changed most under
  the backend swap — rides that backlog. The migration's own correctness
  evidence is upstream's test suite at adoption (FR-009) and the
  downstream consumer validation (FR-010).
