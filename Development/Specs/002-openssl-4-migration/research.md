# Research — 002 · Provenance-verified migration to OpenSSL 4.1.1 with plain-command vendoring

Evidence and rejected alternatives for [the plan](./plan.md). Spec in
[spec.md](./spec.md); ordered work in [tasks.md](./tasks.md).

## 1. Lineage and relationship to the `OPENSSL-4` branch

**This spec is a fresh design, citing the `OPENSSL-4` branch specification as
reference; that branch is never merged.** The earlier specification (visible at
`git show OPENSSL-4:Development/Specs/002-openssl-4-migration/plan.md`) was
written before the evidence below existed. It chose an integration branch, a
canonical evidence bundle, retained `VendirSync` as the ingestion boundary, and
per-platform generated-configuration dispatch — all defensible given what was
known then, and all reversed or narrowed here on stronger evidence. Its
security-impact inventory work and its analysis of the constitutional amendment
requirement remain valid input and are reused rather than repeated. The
decision to start fresh rather than amend in place follows the maintainer's
instruction; the branch name collision is deliberate because the feature — the
4.1.1 migration — is the same one.

## 2. Continuous-merge shape

**Small preparatory pull requests, then one atomic backend replacement.** The
source replacement is a correctness boundary: `Sources/libcrypto/**` and
`Sources/libssl/**` are configured, tested, and released upstream as one tree,
so a half-migrated tree is an untested hybrid rather than a smaller safe step.
Evidence:

- Apple's `swift-nio-ssl` lands exactly this shape: pull request #483 changed
  476 files (+63,282/−28,660) as three review-oriented commits — vendoring
  script, mechanical vendored output, handwritten API-break repair — and #633
  repeats the pattern. `swift-crypto` #406 is the same shape, and #396 added
  explicit revision pinning afterwards.
- Google's One Version Rule documents that two copies of one C/C++ dependency
  in one link graph produce static-link symbol collisions; OpenSSL upstream
  (`openssl/openssl` issue 20766) confirms there is no clean coexistence
  story. `swift-nio-ssl` survives this only by wholesale symbol namespacing,
  which a raw bindings package cannot do without defeating its purpose.
- vendir 0.47.0 stages and replaces each managed output directory
  independently (`pkg/vendir/directory` `Sync` then `Replace` per directory);
  there is no cross-directory transaction, so the atomicity boundary must be
  the Git commit or pull request, never the vendir invocation.
- GitHub's `linguist-generated` attribute collapses generated files in pull
  request diffs while `linguist-vendored` does not; the current `.gitattributes`
  underuses it, so diff ergonomics are a preparatory slice rather than a reason
  to avoid an atomic replacement.

Alternatives rejected: side-by-side 3.6.2 + 4.1.1 copies (symbol collisions,
untested hybrid, double build cost); a long-lived integration branch (defers
rather than solves reviewability, and is not continuous merging).

## 3. Command-tooling end state

**Delete `VendirSync` entirely; the vendoring procedure is a documented
plain-command runbook.** The decisive experiment (run against the real 4.1.1
release tree): running OpenSSL `Configure` and `make build_all_generated`
inside the upstream checkout *before* `vendir sync` makes the copying layer
absorb generated files through the existing include/exclude rules with no
project-owned machinery.

- Measured: exact-tag shallow clone 10.45 s (55 MB `.git`); `make
  build_all_generated` 17.22 s; `vendir sync` 7.64 s. The whole mechanical
  pipeline is roughly half a minute before compilation.
- Measured: 259 generated C/header files exist under the vendored roots in
  4.1.1 before filtering; 241 survive the current filters — while
  `scripts/vendir-preserve.txt` tracks only 100 generated files (104 entries
  counting the project-local stubs). The generated set is not stable across
  versions: `include/openssl/asn1err.h` is upstream-tracked in 3.6.2 but
  generated in 4.1.1, while `providers/implementations/kdfs/hkdf.c` moves
  the other way. The preserve manifest is brittle exactly at migration
  time, which is when it matters most.
- vendir-native `git:` fetching is a poor fit regardless: it fetches all tags
  (measured 46.14 s, 182 MB before checkout versus 10.45 s/55 MB for the
  exact-tag shallow clone), initializes OpenSSL's large test-only submodules
  unless `skipInitSubmodules` is set (one experiment grew past 700 MB of
  transient data), and — fatally — gives no opportunity to generate files
  inside the checkout before copying. Its lock file would record provenance,
  but the feature cannot be used with the winning pipeline shape.
- The extraction location is `.vendir-cache/openssl` by deliberate reuse,
  not coincidence: `.vendir-cache/` is already gitignored, the committed
  `vendir.yml` `directory.path` already names exactly that path, and a
  committed file cannot encode per-run scratch locations — so reusing it
  means the copying configuration needs no path change at all, no
  `.gitignore` addition, and no repoint step in the migration. Production
  generation configures in-source there so generated files land inside the
  single tree the mapping consumes; only the validation tree isolates
  elsewhere.
- The existing Configure flag set was accepted by 4.1.1 with one deprecation
  warning (`no-padlockeng`, consistent with engine removal); the flag audit is
  part of the runbook task, not a blocker.
- The flag set is not version-portable by assumption. Measured against 3.6.2:
  a Linux-target generation *enables* `afalgeng`, dropping
  `OPENSSL_NO_AFALGENG`; `crypto/init.c` then references
  `engine_load_afalg_int`, whose implementation (`engines/e_afalg.c`) is not
  vendored, so the link fails. `no-afalgeng` must join the flag set for the
  3.6.2 proof; whether 4.1.1 — where engines are gone — accepts or rejects the
  flag is part of the per-version audit. The runbook therefore documents the
  flag set per upstream version with evidence, never as one inherited list.
- Deleting `VendirSync` deletes the only machine-readable home of the
  Configure flag set; if flags then live in the runbook's prose, in workflow
  YAML, and in the generated header, the triple-encoding desync that
  [ADR 0003](../../ADRs/0003-algorithm-selection-triple-encoded.md) documents
  is recreated rather than retired. The pin metadata therefore carries the
  flag set in machine-readable form per version — one file the runbook and
  every workflow read — and the reproduction gate asserts the committed
  generated header agrees with it.
- The same desync logic applies to the command sequence itself: if the
  reproduction workflow re-encodes the pipeline in YAML, the gate verifies
  the YAML rather than the documented runbook, and the two drift. The
  runbook is therefore written so its command blocks are mechanically
  extractable — one fenced block per step, no inline prose interleaved —
  and the workflow extracts and executes those blocks verbatim. Because
  the guide documents more than one flow, extraction is scoped
  structurally: each flow lives in a designated section whose blocks are
  that flow's contract — the reproduction gate executes the
  pinned-reproduction section, the update flow's candidate-variant section
  is what humans and the automation read job execute — and narrative is
  documentation. One shared prerequisites section composes into every
  flow's contract rather than duplicating across them, because on an
  ephemeral runner nothing is pre-installed: the pinned copier acquisition
  and its hash check must execute on every run. The blocks of a full
  contract run in order in a single shell session of one named dialect,
  since `GNUPGHOME`, `SOURCE_DATE_EPOCH`, and the cache path are shell
  state that must survive across block boundaries. There is
  no helper script in the repository and no second encoding of the
  pipeline; the guide a human follows and the commands the gate executes
  are the same bytes.
- vendir replaces each managed directory wholesale, and four files in the
  vendored trees are project-local rather than upstream content — one
  `Placeholder.h` or `Placeholder.c` stub in each of
  `Sources/libcrypto/include`, `Sources/libcrypto/src`,
  `Sources/libssl/include`, and `Sources/libssl/src`, committed so SwiftPM
  never sees an empty
  target directory. Three of the four sit under managed paths and are wiped
  by `vendir sync`; `Sources/libssl/include` is outside every managed
  directory, so that stub survives — but the runbook must recreate the
  other three (or demonstrate and document that they are no longer needed).
  Silently losing them makes the reproduction gate fail for reasons
  invisible to anyone who does not know this history.

Alternatives rejected: keeping a slim Swift generation-only helper (retains
development targets and compilation cost for logic that is now three
commands); a POSIX shell helper (the runbook must be copy-pasteable and
auditable line by line; a script is precisely what automation cannot reference
in review); refactoring `VendirSync` around vendir-native git fetching (keeps
the wrapper while losing the pre-generation property that makes deletion
possible).

## 4. Proof of origin

**Verify the signed release archive and use the archive as the vendoring
source; pin its SHA-256 in reviewable metadata.** Evidence:

- `openssl-4.1.1.tar.gz` SHA-256
  `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`; the
  detached signature verifies against release-automation subkey `C46E D3F2
  CBEF DA1F DAAD A442 64ED 7B1D CCE7 1CB2`, certified by primary key `B146
  647E 45A7 B339 47AB 226B 2A2C 87D1 6169 2D40`. OpenSSL's artifact-signing
  policy covers detached archive signatures and explicitly excludes tags; the
  website-published fingerprint is the canonical trust anchor.
- Measured: the 4.1.1 archive and the signed git tag export contain identical
  content — 6,063 files each, zero differences — so the archive costs nothing
  in fidelity while gaining the contractual signature.
- The hash and the signature do different jobs: the pinned hash proves later
  downloads match the reviewed bytes; the signature proves the bytes were
  authorized upstream. Automation that pins hashes without verifying
  signatures can faithfully record a malicious artifact.
- Distribution practice converges: Arch's `openssl` 4.1.1 package update uses
  the archive, its `.asc`, a pinned SHA-256, and `validpgpkeys`; Gentoo
  verifies the same signature through a dedicated keyring; Debian's watch
  configuration verifies via `pgpsigurlmangle`. Hash-only consumers (Nix,
  Homebrew) demonstrate the baseline, not the ceiling, for a cryptographic
  library.
- vendir cannot be the verification layer in this pipeline: its `http:` and
  `githubRelease:` sources support SHA-256 checksums but no OpenPGP; only
  `git:` sources verify signatures — unusable here because generation must
  precede copying (section 3).
- OpenSSL's release is GitHub-immutable (assets and tag cannot change after
  publication) — verified live: the release API reports `immutable: true`
  for `openssl-4.1.1` — and `gh release verify-asset` verifies GitHub's
  release
  attestation — measured succeeding on the real asset, whose attested digest
  matches the pinned SHA-256 and whose tag resolves to the pinned tag object.
  It attests GitHub's
  publication, not upstream authorization, so it is optional defense in depth
  in continuous integration, never the primary check.
- The archive's `VERSION.dat` carries `RELEASE_DATE="1 Dec 2026"`, which
  feeds `SOURCE_DATE_EPOCH` for reproducible generated files. Reproducibility
  inputs must be controlled explicitly: the epoch derivation, and ambient
  `CC`/`CFLAGS` — which otherwise leak host-specific facts into generated
  files such as `buildinf.h` — are pinned or cleared by the runbook, and the
  reproduction gate runs on both macOS and Linux because the host toolchain
  is part of the input surface. The copying tool is part of that surface
  too: vendir's include/exclude and replacement semantics determine which
  bytes land in the tree, so the pin metadata records the exact vendir
  version and how it is obtained rather than leaving the copier floating.
- Cross-host reproducibility is measured, not hoped for: the identical
  extraction, target, flags, and epoch produce a generated tree that is
  byte-identical between macOS and Linux *except one line of one file* — the
  `DATE` in `crypto/buildinf.h`. `util/mkbuildinf.pl` computes it as
  `gmtime($ENV{SOURCE_DATE_EPOCH} // time())`, so the mechanism is sound and
  the hazard is the derivation: BSD `date` on macOS leaks the invocation's
  time-of-day when no time component is formatted (measured producing a
  value 31.5 hours off), and GNU `date` yields midnight in the *host's*
  timezone, correct only by accident in UTC containers. The runbook's
  derivation must therefore be explicitly timezone-independent — Perl, which
  the pipeline already requires, offers `timegm` — and the reproduction gate
  on two host families is what proves the pipeline immune to this class of
  mistake rather than merely configured against it.
- Verification semantics are normative, not incidental — and the rule they
  are normative as is FR-007: this section records the measured evidence
  behind that requirement rather than specifying it a second time, so if
  the two ever disagree, the requirement wins. A bare `gpg --verify`
  accepts a signature from *any* trusted key in the user's keyring, so the
  runbook requires an isolated `GNUPGHOME` containing only the pinned key,
  with strict `--status-fd` parsing keyed on the verifier's good-signature
  verdict plus a `VALIDSIG` match against the pinned primary-key
  fingerprint — the expiry and revocation reports are context feeding that
  verdict, with semantics measured below. The matching field matters and was
  verified against the live 4.1.1 signature: upstream signs with a subkey —
  the real `VALIDSIG` line opens with the signing subkey's fingerprint
  (`C46ED3F2…`) and carries the primary (`B146647E…`) only in its final
  field — so the match is specified against the primary-key field, and an
  implementation matching the first field would reject every legitimate
  release. The same measurement confirmed the end-to-end design: the
  downloaded archive hashes to exactly the pinned SHA-256 and verifies
  good in an isolated keyring. `gpgv` is deliberately *not* an
  accepted verifier — its own manual states it assumes every keyring key is
  trustworthy and does not check expired or revoked keys, so it cannot
  implement the fail-closed semantics this design requires. The OpenSSL
  release public key is committed to the
  repository and checked against the fingerprint, in preference to a keyserver
  fetch, so that what verifies is what was reviewed. Verification fails
  closed in every state that is not the verifier's own good-signature
  verdict from the pinned key — a bad or missing signature, a signer the
  committed material cannot answer for, an expired or revoked signer on a
  never-seen candidate — never a relaxed check, a different keyring, or a
  bypass flag. Validity-window states have measured semantics rather than blanket
  rules, because the blanket forms brick the pipeline on a schedule: the
  live signing subkey upstream expires in May 2027, and a controlled
  experiment — signature created one second before subkey expiry, verified
  after it — shows GnuPG emits `EXPKEYSIG` and `KEYEXPIRED` for
  *verification-time* expiry even when the signature was made inside the
  key's validity window, while `VALIDSIG` still appears and the verdict
  stays good. The same shape holds for revocation, measured with a scratch
  key revoked for compromise after signing: a pre-revocation signature
  verifies with `REVKEYSIG` and `KEYREVOKED` emitted *alongside* `VALIDSIG`,
  exit zero, and a "Good signature" verdict — GnuPG evaluates the
  signature's creation against the key's validity and revocation windows
  itself, so the window reports are context feeding its verdict, not stop
  conditions of their own. The acceptance criterion is therefore the
  verifier's good-signature verdict plus a `VALIDSIG` match against the
  pinned primary fingerprint — not the absence of expiry or revocation
  reports, since those reports accompany good verdicts by design. And
  revocation is not hypothetical upstream behavior: the published
  `pubkeys.asc` already carries a retirement-revoked key ("reason: key is
  no longer used", comment "Key roll-over"), so upstream's rotation
  practice demonstrably includes soft revocation, while the reason itself
  appears only in human-oriented output, not the machine-readable status
  stream. What the states mean divides by what is being verified, because
  OpenPGP creation timestamps are signer-asserted, not trusted timestamp
  evidence. When *re-verifying an already-adopted pin* the backdating
  question is moot — the pinned hash binds the bytes, adoption-time
  verification is the control, and an attacker gains nothing by forging a
  timestamp — so expiry and revocation states do not fail re-verification
  at all, and rotation or revocation are surfaced instead by the write
  job's per-run freshness comparison, whose divergence hard-stops for
  human adjudication: a reviewed key refresh cures rotation and
  expiry-advance outright, while a revocation travels inside the key
  material, so the refresh imports rather than cures it — genuinely new
  valid material makes the refresh the remedy as with rotation, and
  otherwise the human re-pins to releases signed by valid material or
  records a documented exception. When *authorizing a new
  candidate* the signature is the sole gate, and anyone holding compromised
  retired-subkey material could sign a malicious release today with a
  creation timestamp backdated into the retired key's validity window —
  which the verifier's own temporal leniency cannot distinguish from a
  legitimate artifact, because it trusts the same signer-asserted
  timestamps. A new candidate therefore requires the signer unexpired and
  unrevoked *at verification time* — which costs nothing in the legitimate
  flow, since a current release is signed by the then-current subkey, and
  when upstream has rotated past the committed key the human-reviewed key
  refresh is the remedy exactly as designed. One
  definitional precision: OpenPGP revocation travels inside the key material
  itself — a revoked key carries its revocation certificate — so "revocation
  state" is evaluated relative to the committed key, not a live lookup.
  "Unknown revocation state" therefore means the committed key material
  cannot answer for the signer (a subkey the committed key does not carry,
  or malformed or partial key material), never a network consultation. The
  cost of a static committed key is that *future* upstream rotation is
  invisible until signatures start failing — fail-closed makes that loud
  rather than silent, and the write job additionally compares the committed
  key against upstream's published key on each run — placement matters,
  because the read job executes untrusted upstream code that could suppress
  the signal, while the comparison executes none. The comparison is pinned
  and structural rather than a fetch-anything byte match: upstream
  distributes its release keys as `pubkeys.asc` — the canonical endpoint is
  `https://openssl-library.org/source/pubkeys.asc`, measured serving the
  keyring while the legacy `www.openssl.org` path answers 404 — linked
  from the release-download page, verified live during this research,
  carrying the
  pinned primary and already showing revocation state evolving in the
  published material — the same channel the committed key is imported
  from, and the comparison is over the key material's structure (primary
  and subkey fingerprints with their validity windows and revocation
  state), since armor exports are not byte-stable across versions. The
  channel's residual risk is stated rather than assumed away: key
  material distributed over TLS alone is not cryptographically bound to
  anything already trusted, so the comparison can never *authorize* —
  divergence only ever hard-stops the pipeline, and authorization enters
  exclusively through the human-reviewed refresh, exactly as it did for
  the initial committed import.
  Divergence is a hard stop, not a logged warning: it blocks even releases
  the committed key still verifies, and that is correct rather than
  unfortunate — a change in upstream's published key material is precisely
  the human-attention event this channel exists to catch, and the cost is
  one trivial reviewed key refresh per rotation instead of rotation
  surfacing only as unexplained verification failure.
- The pinned hash and the signature divide labor across time. For the
  currently vendored release, the pinned SHA-256 proves later executions match
  the reviewed bytes. For a newly published candidate the automation has never
  seen, no pin can exist yet: the signature is what authorizes the candidate,
  the computed hash is recorded in the pull request as a *proposed* pin, and
  human review adopts it. A design that treats the hash as pre-verifiable for
  unseen releases is self-contradictory.

Alternatives rejected: commit-only pinning (no upstream authorization proof);
signed-tag verification as the primary mechanism (outside the signing policy's
coverage); dual tag-plus-archive verification with a retained evidence bundle
(redundant — same key, identical content — and recreates the heavyweight
ceremony this design deliberately leaves behind; verification output lives in
continuous-integration logs and the small pin metadata, not in committed
transcripts).

## 5. Generated-configuration correctness

**Generate once from a neutral Linux ILP32-flavored Configure target, plus
per-platform `.define(..., .when(platforms:))` in `Package.swift`.** The
measurement behind this was run on real 4.1.1 output: identical flag sets
configured as `darwin64-arm64-cc`, `linux-x86_64`, `ios64-xcrun`, and
`linux-arm64ilp32` produce `configuration.h` files differing only in the
OS-identity macro, `OPENSSL_NO_ASYNC` (iOS targets), the bignum-width
selection, and `RC4_INT`; `dso_conf.h` differs only in `DSO_EXTENSION`.
Everything else is byte-identical.

`RC4_INT` is not a performance-only detail: RC4 is
enabled, `RC4_INT` is the field type of the *public* `RC4_KEY` struct, and
`linux-arm64ilp32` carries `RC4_CHAR` — so the neutral target emits
`unsigned char` where the current vendored configuration has `unsigned
int`, silently changing the struct's layout on every platform. The width
correction and this ABI break pull in opposite directions for target
choice, so the regeneration must either select a target that pairs the
correct width with a compatible `RC4_INT`, or normalize `RC4_INT` during
generation as a documented transformation — never adopt the layout change
silently. This belongs to the same public-ABI inventory as the `BN_ULONG`
typedef change below.

Measured defects of the current fixed-`darwin64-arm64-cc` output:

- `OPENSSL_SYS_MACOSX` is baked into the public header, so Linux compile units
  see it alongside the auto-detected `OPENSSL_SYS_LINUX` (the latter comes
  from compiler predefines via `e_os2.h`). A correction relative to the
  `OPENSSL-4` branch's analysis, verified here against the generated output:
  TCP Fast Open is default-disabled upstream (`OPENSSL_NO_TFO` is emitted
  even without flags), so the macOS-first branch hazard in `bio_tfo.h` is
  dormant rather than live — but the wrong-identity macros remain incorrect
  input to any code that inspects them, now and as upstream evolves.
- `SIXTY_FOUR_BIT_LONG` asserts `unsigned long` is 64-bit. Apple Watch
  hardware (`arm64_32`) is ILP32 — 32-bit longs — so `BN_ULONG`/`BN_BYTES`
  misdescribe the type and bignum arithmetic is silently wrong on device.
  Crucially, watchOS *simulator* is LP64: the ABI split happens inside one
  SwiftPM platform, so no `.when(platforms:)` condition can ever express it.
  Generating with an ILP32-flavored target emits `SIXTY_FOUR_BIT` (`unsigned
  long long`, 64-bit on every supported ABI) — the configuration upstream
  itself uses on 64-bit Windows — eliminating the variance instead of
  dispatching it.
- `OPENSSL_SYS_MACOSX` and `OPENSSL_NO_ASYNC` are `#ifndef`-guarded in the
  generated header, so a generation that does not bake them in can receive
  them per-platform from `Package.swift` — the same mechanism the project
  already uses for `_GNU_SOURCE`. Two refinements measured against upstream
  target definitions:
  - The platform mapping must be exact, not familial. Upstream's own targets
    emit `OPENSSL_SYS_MACOSX` for macOS only; `ios-common` sets
    `sys_id => "iOS"` (emitting `OPENSSL_SYS_iOS`); and 4.1.1 has *no* tvOS,
    watchOS, or visionOS targets and therefore no upstream identity macros for
    them — silence is upstream's own answer there, pending an audit of whether
    `OPENSSL_SYS_iOS` is consumed anywhere that matters. `OPENSSL_NO_ASYNC`
    belongs on every non-macOS Apple platform, since the iOS-family targets
    are the only upstream guidance for them. Note that the current tree bakes
    `OPENSSL_SYS_MACOSX` into *every* platform's compile — including iOS — so
    correcting this changes real preprocessor selection on the iOS family
    (for example in `o_time.c`), which is the intent of the fix but must be
    documented as a behavioral delta rather than treated as a no-op.
  - Moving the identity macro out of the baked public header is
    consumer-visible in a way that is easy to get wrong: `Package.swift`
    compile settings apply to the package's own targets only and do not
    propagate to dependents, and `e_os2.h` auto-detects Linux but no Apple
    platform — so a raw-C consumer such as `swift-tor`, left to itself, sees
    *no* identity macro at all after the fix, having previously seen the
    (wrong-on-most-platforms) baked one. The honest restoration is a
    compiler-conditional identity block normalized into the generated header
    during generation — the same philosophy as upstream's own
    compiler-predefine detection — or a documented consumer requirement;
    the regeneration task decides with the `swift-tor` inventory as evidence.
- The width correction changes a public type on every platform, not just the
  broken one: `BN_ULONG` becomes `unsigned long long` where LP64 platforms
  previously had `unsigned long`. Width and value range are identical, but
  type identity is not — Swift imports the type differently (`UInt` versus
  `UInt64`), and C consumers with `unsigned long *` aliasing assumptions get
  incompatible-pointer diagnostics. The uniform width is the default rather
  than a foregone conclusion: no `.when(platforms:)` condition can express
  the arm64_32 split, but a compiler-conditional width block keyed on
  `__LP64__` — preserving `unsigned long` where it is already correct and
  correcting only the ILP32 half — is a transformation of the same
  generation-time class this design already accepts for the identity macros
  and `DSO_EXTENSION`, and upstream's own UEFI escape hatch shows the header
  structure anticipates width varying within one configuration. What the
  uniform choice buys is one type everywhere and no additional normalization
  surface; what it costs is the LP64 type-identity break. The regeneration
  task decides between them with the inventory as evidence — an inventory
  covering the impact on the raw bindings and on `swift-tor`'s usage, whether
  the `no-asm` 128-bit multiply path in `bn_local.h` (`BN_ULLONG`-gated)
  changes code selection, and the documented outcome, all before the probes
  are declared green.
- The measured "four-macro delta" above is a 4.1.1 measurement. It does not
  transfer to the 3.6.2 proof: engine-era differences (section 3's
  `afalgeng` link failure being the concrete instance) mean the 3.6.2
  regeneration has its own version-specific delta, discovered empirically
  during that task rather than extrapolated from the target version.
- The one irreducible macro is `DSO_EXTENSION` — an unguarded string literal.
  Dynamic provider-module loading is in scope (`MODULESDIR` is a live
  `cSettings` define today), so the decision cannot wait for the feature
  matrix: the 3.6.2 regeneration task must first decide module-loading policy
  with evidence and either normalize `dso_conf.h` compiler-conditionally
  during generation or document the chosen alternative, verified by an Apple
  provider-loading regression test. Otherwise the "known-good" proof itself
  regresses Apple provider loading by baking `.so` where `.dylib` belongs.
- Upstream itself sanctions multi-architecture single configurations: the UEFI
  escape hatch in `configuration.h` deliberately skips the width macros so one
  Configure run can serve both widths.

Alternatives rejected: status quo (silent cryptographic corruption on watchOS
hardware is not a documentation problem); Node.js-style per-architecture
copies with preprocessor dispatch — Node pays a documented heavy tax (a 197-file
deduplication refactor, per-arch regeneration for ~20 targets) because it ships
assembly across a huge matrix; the measured delta here is four macros with
`no-asm`; normalization-only patching (unnecessary once the correct typedef is
universal and the guarded macros are externally supplied).

## 6. OpenSSL 4.x feature policy

**Upstream defaults, with constitution-gated exceptions documented case by
case; consumer-facing feature subtraction through Swift package traits is
rejected as architecturally impossible.** The inventory was measured rather
than assumed:

- Genuinely new default-enabled surface in 4.x: Encrypted ClientHello (new
  public header `ech.h`, absent from the vendored 3.6.2 tree, with `no-ech`
  opt-out — measured default-on in 4.1.1, since `ech` sits in Configure's
  disablables and a default-flags generation compiles no `OPENSSL_NO_ECH`),
  DTLS 1.3 (`DTLS1_3_VERSION` appears nowhere in upstream 3.6.2 — the
  feature slipped the entire 3.x series — and exists in 4.1.1), the
  ECH-grease options (`SSL_OP_ECH_GREASE` et al., likewise absent from
  3.6.2), TLS 1.3 PSK/0-RTT client behavior — a pre-existing feature since
  long before 3.x, reviewed for behavior change rather than novelty — and
  new KDFs such as IKEV2KDF.
- Not new: QUIC (default-enabled since 3.2, already enabled in the vendored
  3.6.2 build); HPKE (`hpke.h` already present in 3.6.2).
- Default-disabled upstream, so no decision is needed: TFO, KTLS, SCTP,
  compression, `sslkeylog`, CT validation, weak ciphers, and — newly tightened
  in 4.x — deprecated elliptic curves in TLS negotiation.
- Upstream's dependency cascades resolve some interactions for free: the
  project's `no-blake2` already cascades to disable Argon2 in both versions.
- Forced removals (no choice exists): engines and SSLv3 are gone in 4.0.

The trait investigation produced a correction rather than a design. The
maintainer asked for trait flexibility following `swift-secp256k1`'s
`ENABLE_MODULE_*` pattern, but the models are incompatible at a
specification level, not merely in implementation detail:

- SwiftPM's documented contract is that traits are strictly additive —
  *enabling a trait must not remove API* — and trait enablement unions across
  the whole dependency graph. OpenSSL's feature macros are negative:
  `OPENSSL_NO_X` *removes* surface. An opt-out trait defining such a macro
  therefore violates the contract directly, and the graph-wide union means
  one dependent enabling it strips the raw API out from under every other
  dependent that uses it. There is no scoping mechanism — a dependent cannot
  even express "subtract this for me alone".
- The inversion does not exist either: code compiled out at generation time
  cannot be recompiled in by a downstream define, and the generated
  `OPENSSL_NO_*` definitions cannot be undefined from outside. No additive
  trait can enlarge the compiled feature set beyond the generation-time
  ceiling, and no valid trait may shrink it. Feature selection is therefore
  generation-time and uniform for all consumers; the feature matrix records
  decisions, and consumers needing different surface need a different
  packaging mechanism (deferred — see tasks).
- `swift-secp256k1` can use its pattern because its macros are positive
  (`ENABLE_MODULE_X` compiles *additional* self-contained modules in) and its
  defaults compile them out. Nothing about that success transfers to
  negative-macro feature subtraction.

Alternatives rejected: freeze at 3.6.2's effective surface (accumulates parity
debt and fights upstream's tested defaults); keep upstream defaults with no
governance (abdicates the constitution's documented-exception discipline);
disable new surface by default (reduces consumer capability — ECH is a privacy
feature the industry is actively deploying — for marginal attack-surface gain
in code that is dormant unless the application opts in); subtractive opt-out
traits (violates SwiftPM's additive-trait contract, removes API graph-wide).

## 7. Automation credential model

**`GITHUB_TOKEN` with re-triggering; a personal access token only if that
proves unworkable — with the mechanism explicitly unproven until a spike
validates it.** GitHub documents that events caused by `GITHUB_TOKEN` do not
start new workflow runs (whether such pull requests instead surface
approval-required runs is disputed in the literature and must be observed
empirically — the spike owns this question). The documented exception is
that `workflow_dispatch` and `repository_dispatch` events *do* start runs
even when the actor is `GITHUB_TOKEN`. Three further documented constraints
shape the design:

- GitHub's required-status-checks documentation states that checks from
  `workflow_dispatch` runs do not appear in a pull request's checks section
  and do not satisfy required checks in a branch ruleset — only
  `push`/`pull_request`-family events count. The dispatch mechanism can
  therefore produce green runs that cannot gate a merge; whether this
  repository's protection configuration makes that fatal is exactly what the
  spike must determine before the design hardens. The human
  close-and-reopen fallback — or the recorded escalation to a personal
  access token — is a designed path, not an embarrassment.
- Creating pull requests with `GITHUB_TOKEN` at all requires the repository
  or organization setting "Allow GitHub Actions to create and approve pull
  requests"; enabling it is a permission broadening that the repository's
  Actions policy requires to be justified and recorded.
- `.github/AGENTS.md` currently records a `BOT_TOKEN` requirement that this
  design contradicts; the file reflects an older understanding of the
  dispatch rules and is updated with evidence as an automation deliverable
  rather than silently violated or blindly obeyed.

Independently of credentials, least privilege forces a job split: the job
that runs untrusted upstream build code (Configure, `make`, tests on a
downloaded archive) is read-only and holds no write token; the job that
creates the pull request and dispatches validation never executes upstream
code. A valid signature proves authorship of the archive, not benignity of
its build system. Because the pull request must carry regenerated vendored
trees — a pin-only proposal cannot pass the byte-for-byte reproduction gate
and would not exercise the downstream job — the trees cross the trust
boundary as continuous-integration artifacts: the write job verifies the
hand-off against a manifested hash list and re-verifies the archive's hash
and signature itself (neither executes upstream code), while the deeper
integrity backstop is the reproduction gate itself — triggered on the pull
request, it regenerates independently from the pinned inputs and fails on
any divergence. Test outcomes need the same independence: the upstream
validation suite executes as its own dispatched read-only workflow against
the pin the branch carries, because the read job's own validation-tree run
is read-job output — fail-fast triage, never authority — and a compromised
read job reporting green tests that never ran green would otherwise hold
the one evidence channel no control covers. But the backstop has a circularity that must be designed
out, not admired past: the pin file crosses the same trust boundary, and
it *controls the inputs the gate regenerates from* — a compromised read
job writing flags, fingerprint, or copier fields into the pin would be
faithfully reproduced rather than caught. The write job therefore treats
the committed base pin — human-reviewed, on the default branch — as the
only trusted input: it rebuilds the candidate pin itself from that base,
updating solely the fields it verifies with its own hands (the version
and the archive hash, against the *committed* key), and it refuses to
cross any change to the Configure flag set, the signing fingerprint, or
the copier pin — those are algorithm-selection and trust-anchor decisions
automation may never make, so a release that genuinely needs them never
becomes a mergeable-looking proposal: a removed option the carried flags
still name fails generation into the tracking issue, a changed option
surface holds the proposal at the audit-required label, and a human
authors the flag change first either way. Within
this model the read job's Configure option-surface diff is advisory
evidence for the reviewer, never authority: the write job computes the
two-layer comparison itself — the textual layer diffing the disablable
declarations, defaults, cascades, and deprecation registry of the
candidate archive it verified with its own hands, the effective layer
diffing the generated `OPENSSL_NO_*` macro set — and forces
audit-required whenever the series changes or either layer differs, per
the semantic-surface analysis in section 8. What the backstop then genuinely guarantees is
strong but honestly stated: a compromised read job cannot smuggle anything
through the vendored churn, and its only remaining influence is the small,
fully human-reviewable pin diff — which is exactly the surface a reviewer
reads line by line. One boundary rule is load-bearing and easy to miss: a
dispatched
workflow executes the workflow files *of the ref it is dispatched on*, so if
upstream-influenced artifacts could carry `.github/workflows/**` changes
onto the proposal branch, the dispatched validation would run
attacker-controlled automation with repository permissions. The hand-off is
therefore path-allowlisted to exactly the vendored trees and the pin file —
nothing else may cross — restricted to regular files only, with `.git*`
control files rejected at any depth and no `..` path components, because a
symlink escapes the prefix's intent and a nested `.gitattributes` is a
regular file *inside* an allowlisted path that a prefix-plus-regular-file
check accepts while it rewrites how the churn renders for reviewers — and
the entry types are validated before any extraction into a scratch
location outside the checkout, since a hardlink or symlink archive entry
is not the regular file it would materialize as, and member contents the
automation only needs to read are streamed non-extractingly; and
the write job asserts the branch it
assembles carries no changes outside those paths *before pushing
anything*, not merely before dispatching. Pull-request bodies are
templated from verified metadata rather than upstream-controlled strings.

Four operational truths keep that model honest. First, the reproduction
backstop exists only if it actually runs: `GITHUB_TOKEN`-opened pull
requests do not start `pull_request` runs, so the write job must dispatch
the reproduction gate onto the branch explicitly and treat a missing or
failed dispatch as a failed run — the backstop is a mandatory asserted
step, not a comforting diagram. And a started run is not a merge-visible
result: since dispatched conclusions cannot satisfy required checks, they
are bound back to the pull request as commit statuses on the head SHA —
posted by the write job awaiting completion or by a `workflow_run`
listener executing default-branch code, which consumes only the conclusion
and head SHA of the triggering run because that run executed
proposal-branch content — so the gate's verdict surfaces
where the merge decision happens rather than only on the run's own page.
Second, reproducibility is not benignity:
a malicious upstream release reproduces byte-for-byte just as faithfully
as a good one, so the pipeline's guarantee is *attributable, reviewable
input* — the residual risk is exactly what human review of the migration
class diff and the security-review process exist to cover, and the design
claims nothing more. Third, everything dispatched onto a proposal branch
executes that branch's content — build scripts included — so every such
workflow, not only the downstream job, runs with `contents: read` and no
secrets. Finally, one allowlist consequence must be honest: automation can
never carry a `vendir.yml` change, so a release whose file set outgrows the
committed filters must fail loudly rather than silently drop — and the
loud failure needs a detector, because both sides of the byte-for-byte
comparison reuse the same committed filters, so a dropped file reproduces
green and failure would otherwise depend on an incidental compile or link
error. The hazard is measured, not hypothetical: the committed `ssl` block
enumerates subdirectories (`ssl/statem`, `ssl/record`, `ssl/rio`,
`ssl/quic`) rather than globbing recursively, and 4.1.1 ships a new
`ssl/ech/` subtree — five implementation files behind a default-on feature —
that the enumeration does not cover. The detector is the selection-coverage
audit: the read job runs the generation stages of the pinned base pipeline
alongside the candidate and emits both post-build pre-filter file lists as
evidence; the write job fetches the base archive too, verifies it against
the committed base pin, cross-checks the source-file portion against its
own non-extracting listings of the two verified archives, computes the
delta of files upstream newly publishes, and classifies each as copied into
the vendored output or covered by a committed exclusion entry. The audit's
scope is derived from the committed selection — source-extension files
under the subtrees `includePaths` draws from, plus any top-level entry
upstream newly introduces — rather than hand-maintained, because a fourth
encoding of the selection would desync exactly as ADR 0003 warns, and an
unscoped audit would fail on every release: upstream adds test and
documentation files constantly, none of them copied or exclusion-covered,
so scope discipline is what keeps the loud failure a signal rather than
weekly noise — within the vendored extensions, upstream build metadata and
documentation never match, while every file that could belong in the
vendored build does. The write job's audit is the fail-fast triage leg —
it routes innocent drift to the tracking-issue path before any proposal
opens — but its generated-file evidence is read-job output, and an audit
whose honesty depends on the job it audits would defeat its own purpose:
a compromised read job suppressing a new file from its listing is exactly
the silently-incomplete tree the audit exists to catch. The authoritative
leg is therefore the reproduction gate, which regenerates anyway and can
classify from evidence nobody hands it: executing against a proposal
branch, it additionally regenerates the base pin's generation stages,
emits both pre-filter listings itself, and re-evaluates the coverage
classification as part of its verdict — suppression in the read job's
listing then turns the gate red rather than passing silently, the same
division of labor as the byte-for-byte comparison, where the write job's
artifact checks are triage and independent regeneration is the control.
An unclassified new file means the
trees are silently incomplete, so no proposal opens at all — the
tracking-issue mechanism carries the file list as evidence, and a human
lands the filter change first: extending the selection or recording the
intentional exclusion. Alternatives rejected: a GitHub
App (ruled out by the maintainer despite being the Renovate/Dependabot
industry default — the operational complexity is not wanted); a personal
access token as primary (standing user-scoped credential with a wide blast
radius, kept only as the documented escalation).

## 8. Automatic-update version policy

**All stable releases including majors — with candidate-flag provenance
defined rather than assumed.** OpenSSL's versioning since 3.0 makes patch
releases fix-only and minor releases API/ABI-compatible within a major
line, so most automated proposals are small and reviewable. A major-version
pull request cannot pass continuous integration without migration work, but
the maintainer explicitly values it as a persistent trigger rather than noise.
The 4.1 series is upstream-supported until 2027-11-23, so even if minor
proposals stall, the patch stream does not silently dry up. Pre-releases are
out of scope: automation filters to stable tags.

The per-version flag audit creates an apparent paradox here: flags are
audited per version with evidence and never inherited blindly, yet
automation must build versions nobody has audited. The resolution is that
automation never chooses at all: the write job carries the human-reviewed
base pin's flag set forward verbatim — it cannot do anything else, since
the flag fields are not automation-writable — so inheritance is mechanical
copying of a reviewed decision, not silent adoption. The audit question
then is whether upstream's option surface moved underneath an unchanged
flag set — and the surface is deeper than the option names alone. The
write job compares the candidate against the audited version on two
independent layers, both computable without executing anything upstream.
The first is textual: there is no dedicated machine-readable option list
upstream, but Configure's disablable declarations are not the whole
semantic surface — the `%disabled` defaults table, the
`%disable_cascades` dependency table, and the `%deprecated_disablables`
registry where options become tolerated no-ops are equally plain-text
Perl structures, and all four diff mechanically. A default flipping or a
cascade edge moving — the `no-blake2`-to-Argon2 cascade is a live example
of the shape — changes what the same carried flags *mean* while leaving
every option declaration byte-identical, so a declarations-only diff
would certify nothing. The second layer is effective: the candidate's
generated `configuration.h` rides inside the integrity-bound vendored
tree, so the write job diffs its `OPENSSL_NO_*` macro set against the
committed base's generated header directly — the ground truth of what the
carried flags actually produced, independent of how upstream rearranged
the machinery that produced it. If both comparisons are empty, the
carried-forward flags mean what the audit established, and the proposal
proceeds normally with the comparisons as attached evidence. Any delta —
the expectation for a new minor or major series — still produces the
proposal, but the write job itself forces the audit-required label: the
pull request carries the machine-generated diffs, stays clearly marked as
unaudited, and the human review the process already requires becomes a
real flag audit rather than a rubber stamp. What automation never does is silently pick flags — and
under the pin-rebuild model it cannot even be tricked into it. Equally,
the watcher proposes
only candidates strictly newer than the current pin — a patch published
for an older series must not produce a downgrade proposal — and the
archive's own `VERSION.dat` version string must match the candidate it was
fetched as, so a mirror replaying an older validly-signed archive under a
new name fails closed instead of being pinned under the wrong label.
Alternatives rejected: patch-only (silent aging within the series);
patch-plus-minor (the maintainer preferred total visibility).

## 9. Validation depth

**Both upstream-reference validation and downstream `swift-tor` validation.**
Evidence:

- Every distribution that rebuilds OpenSSL runs its test suite as a build
  gate — Debian's `debian/rules` runs it per configuration, Fedora in
  `%check`, and OpenSSL's own packaging project gates on `RUN_TESTS=1`;
  upstream's `INSTALL.md` recommends it before production use. But the naive
  integration is a silent no-op under this project's own flag set, and the
  corrected design is a *separate validation tree*:
  - The production Configure flags include `no-apps` and `no-tests`, and
    upstream documents that the former cascades to the latter — a `make
    test` in the generation tree builds and runs nothing, so a green result
    certifies nothing. Enabling tests in the same Configure run is not a
    fix either: it would bake `OPENSSL_NO_APPS`/`OPENSSL_NO_TESTS` out of
    the generated `configuration.h` that gets vendored.
  - The measured candidate generation target (`linux-arm64ilp32`, subject
    to the RC4 pairing-or-normalization decision above) injects
    `-mabi=ilp32`, so its tree cannot even compile or execute tests on the
    macOS and LP64-Linux hosts where validation runs.
  - The validation tree is therefore a second, host-native, test-enabled
    Configure+build — and it must be physically isolated from the production
    generation. Configure writes `Makefile`, `configdata.pm`, and the
    generated headers into its build location, so a second in-source
    Configure would overwrite the production output: the subsequent `vendir
    sync` would then vendor the host-native validation configuration
    (LP64 width, host compiler facts) instead of the neutral target's.
    The consistent arrangement: production generation stays in-source in
    the extracted copy, exactly as today, so generated files land inside
    the one tree vendir's `directory.path` mapping already consumes — and
    the *validation* generation is the one that isolates, in an out-of-tree
    build directory off the pristine source (upstream officially supports
    out-of-tree builds) or a second independent copy. What the validation tree
    certifies: the upstream release, under the feature-relevant subset of
    the migration's flag decisions, is self-consistent on a real host. What
    it does not certify: the vendored generated configuration, the neutral
    target's correctness, the SwiftPM build, or any platform behavior —
    those are covered by the package matrix and the downstream job. The
    runbook requires evidence that tests actually executed (a test-count or
    log artifact), never a bare exit status.
- Reverse-dependency validation is the established practice for exactly this
  failure mode: Debian's Britney blocks library migration when any dependent's
  tests regress; Fedora's Testing Farm runs downstream suites as pull-request
  status checks; Rust's Crater and Apple's Swift source-compatibility suite
  measure ecosystem impact rather than argue it. The implicit contract of the
  raw `libcrypto`/`libssl` products lives in `swift-tor`'s C code — OpenSSL
  4.0's removed APIs are precisely what in-repository tests cannot catch. One
  consumer is one continuous-integration job, so the sustainability caveats of
  ecosystem-scale fleets do not apply.
- The closest peer cannot be the model: `swift-nio-ssl` validates vendored
  BoringSSL through its own test suite because its Swift API *is* the vendored
  surface; here the idiomatic layer is thin by design and `Tests/AGENTS.md`
  already labels current coverage "smoke tests only".
- Published vectors (Wycheproof, NIST CAVP) are `swift-crypto`'s bar for
  primitives and the constitution's own Principle II commitment; the migration
  honors them where exercised surface changed rather than inventing a new
  oracle. Costs are tiered: full depth on migration-class and minor-version
  pull requests, lighter validation on patch automation.

Alternatives rejected: existing continuous integration only (no industry
precedent for a rebuilt cryptographic library; structurally blind to the raw
surface); upstream-reference-only or downstream-only (each catches a disjoint
failure class — input incoherence versus vendored-reality breakage).

## 10. Open implementation questions

These are deliberately left to implementation with verification, not
undecided design: the exact timezone-independent `SOURCE_DATE_EPOCH`
derivation command (the hazard is understood — section 4 — the spelling is
implementation); the `DSO_EXTENSION` / module-loading decision the
regeneration task owns with evidence; the bignum-width choice — one uniform
type everywhere versus a compiler-conditional block preserving `unsigned
long` on LP64 — decided with the same inventory (section 5); whether
`OPENSSL_SYS_iOS` is consumed
anywhere that matters and what tvOS/watchOS/visionOS silence implies in
practice; the empirical behavior of `GITHUB_TOKEN`-opened pull requests and
dispatched runs under this repository's protection settings (the automation
spike's explicit output); whether `buildinf.h`'s fixed-target metadata is
acceptable as-is for consumers (it describes the Configure target, not any
host — the audit confirms rather than assumes).
