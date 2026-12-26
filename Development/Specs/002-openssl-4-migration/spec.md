# Spec — 002 · Provenance-verified migration to OpenSSL 4.1.1

Feature 002 · Status lives in [plan.md](./plan.md) · Design rationale and
evidence in [research.md](./research.md) · Ordered work in
[tasks.md](./tasks.md)

## Summary

The package's embedded cryptographic backend moves from OpenSSL 3.6.2 — whose
series left upstream support on 2026-11-01 — to the signed, verified OpenSSL
4.1.1 release, traveling on the existing vendoring tool the constitution's
transition notice already permits. Verification is compressed to what machines
must carry: strict signature evaluation by the committed verifier helper,
byte-for-byte reproduction enforced in continuous integration, and the pin
match — while documented human review carries everything shell output can
honestly show. Consumers gain a supported backend with correct per-platform
behavior and 4.x TLS capabilities; the maintainer gains a migration whose
every input is pinned and whose every machine check is enforced.

## User journey

A maintainer performing an upstream adoption follows the documented update
procedure: verify the signed tag through the helper in an isolated keyring,
cross-check the tag tree against the direct-signed release tarball, compare
the committed key material against upstream's published keyring, run the
audits, bump the pin, regenerate, and confirm the working tree comes back
clean — each step a small number of plain commands whose evidence the pull
request records. A reviewer of the migration pull request reads the small
handwritten commit line by line, confirms the mechanical regeneration commit
reproduces from the pinned inputs exactly, and reviews the adoption evidence
— the pipeline makes input attributable and reviewable; it does not make a
malicious upstream impossible, and human review is the control for that
residual risk. A consumer upgrading the package finds the same three
products, a runtime version string reporting the 4.1 series, and — for the
first time — 4.x TLS surface such as Encrypted ClientHello in the raw
bindings. Correct behavior on every platform including Apple Watch hardware
is the feature's end state, reached with the platform-defect correction
pull request: the intermediate state carries the pre-existing platform
defects byte-identical to what the package already ships, and any release
tagged in that window states them in its release notes at measured
strength — the generated header asserts a 64-bit `long` on a 32-bit-`long`
ABI, so bignum arithmetic is wrong by construction on Apple Watch
hardware — read from the generated header, never observed on device.

**Independent test:** the migration head is proven by the verification
battery — the reproduction gate regenerating the committed trees byte-for-byte
on macOS and Linux, the full platform matrix green, upstream's own test suite
executed with recorded evidence, and `swift-tor` building and testing against
the head commit.

### Acceptance scenarios

1. **Given** the committed repository at the migration head, **when** the
   vendoring pipeline executes from the pinned inputs in a clean checkout,
   **then** the working tree after regeneration is byte-for-byte clean on
   macOS and on Linux — covers FR-006.
2. **Given** a release tag whose signature does not verify against the pinned
   OpenSSL primary-key fingerprint, **when** the update procedure processes
   it, **then** the evaluation refuses before any byte enters the vendoring
   pipeline — covers FR-007.
3. **Given** a Linux build of the package, **when** any vendored compile
   unit's preprocessor view is inspected, **then** `OPENSSL_SYS_MACOSX` is
   not defined — covers FR-003.
4. **Given** a watchOS device build (`arm64_32`), **when** the bignum
   configuration is inspected at compile time, **then** the word type is a
   64-bit type with matching size constants — covers FR-004.
5. **Given** a consumer of the raw `libssl` bindings, **when** they compile
   code against Encrypted ClientHello or DTLS 1.3 entry points, **then** the
   symbols and headers are present — covers FR-005.
6. **Given** a candidate release nobody has pinned yet, **when** the update
   procedure processes it, **then** the signature verification must pass
   while the computed pin values are proposed for human adoption — never
   treated as pre-verified — covers FR-008.
7. **Given** a pull request that alters the vendored backend, **when** its
   checks run, **then** one of them builds and tests `swift-tor` against the
   candidate commit — covers FR-010.
8. **Given** the atomic 4.1.1 replacement pull request, **when** a reviewer
   re-executes the documented inputs, **then** the vendored content
   reproduces byte-for-byte with no metadata written by the pipeline at
   all, leaving only the small handwritten commits for line
   review — covers FR-006.
9. **Given** the migration head commit, **when** continuous integration runs,
   **then** tests pass on macOS and Linux and the compile-and-link builds
   pass for iOS, tvOS, watchOS, and visionOS — covers FR-001.
10. **Given** the 4.1.1 adoption, **when** its evidence is inspected,
    **then** upstream's own test suite has executed in a host-native build —
    with a recorded test count proving tests actually ran — and the diff
    between the signed tag commit's full tree and the signature-verified
    release tarball's extracted tree classified per FR-012 — no overlapping
    content divergence, no tag-only path shown to shape generation, and every
    remaining tag-only entry publication machinery — covers FR-009 and
    FR-012.
11. **Given** a consumer calling the library's runtime version information,
    **when** they read it, **then** it reports the vendored 4.1.x version —
    covers FR-002.
12. **Given** an upstream release publishing new in-scope source files the
    committed selection does not copy, **when** the update procedure's audits
    run, **then** acceptance stops until each new file is classified as
    copied or intentionally excluded — covers FR-011.
13. **Given** upstream has refreshed, rotated, or revoked signing material
    since the committed keyring was last refreshed, **when** the update
    procedure's canonical key-distribution comparison runs, **then** the
    reviewer sees the divergence classified as refresh or rotation — or sees
    acceptance stop because the divergence fits neither reviewed shape —
    covers FR-007.
14. **Given** a release archive carrying a hostile entry shape — a payload
    entry whose effective path is absolute or carries a parent-directory
    component, a link entry of any kind, or extended-header keys outside
    the inspection's accepted modeled-or-inert vocabulary, including a
    `path` override smuggled past a name-only listing — **when** the adoption
    cross-check's inspection runs, **then** the step refuses before any byte
    is extracted — covers FR-012.

## Functional requirements

- **FR-001** The package builds for every advertised platform and its test
  suites pass where tests execute — macOS and Linux — with vendored OpenSSL
  4.1.1; the device-family platforms (iOS, tvOS, watchOS, visionOS) verify by
  compile-and-link in continuous integration.
- **FR-002** The runtime version information the library exposes reports the
  vendored 4.1.x version accurately.
- **FR-003** No compile unit is compiled with an OS-identity macro that does
  not match its target platform.
- **FR-004** The bignum word type is 64-bit, with size constants that match
  the type, on every supported platform ABI including watchOS `arm64_32`.
- **FR-005** Feature surface OpenSSL 4.1.1 enables by default is compiled in,
  except where a documented constitution-gated exception disables it. Every
  genuinely new default-on item carries its adopt-or-disable decision in this
  specification's feature-surface decision table below, and the items whose
  compiled presence can change negotiated behavior for existing consumers
  without any action of theirs — DTLS 1.3 for every datagram consumer with a
  capable peer, finite-field key exchange for legacy TLS 1.2 connections by
  peer preference — are documented as exactly that.
- **FR-006** The vendored trees reproduce byte-for-byte from the pinned
  inputs through the documented pipeline — `swift run VendirSync
  --regenerate` in a clean checkout, with the generation inputs controlled —
  verified by a continuous-integration gate on macOS and Linux that fails
  unless the working tree is clean afterward. The atomic backend
  replacement's mechanical commit reproduces its vendored content
  byte-for-byte from the documented inputs; the pipeline's metadata is
  inputs, never outputs — written entirely at the human adoption step —
  so reproduction writes nothing at any commit where pin and trees
  agree, which is every commit but the swap's intermediate ones: the
  swap's first and second commits knowingly pair 4.1.1 inputs with the
  3.6.2 trees they have not yet replaced, because the pull request —
  never the single commit — is the atomic unit of the replacement, and
  review covers inputs, commands, and handwritten
  changes rather than vendored churn.
- **FR-007** The vendoring procedure refuses input whose OpenPGP signature
  does not verify: the release tag's signature is verified in an isolated
  keyring containing only the pinned OpenSSL key, and the machine-readable
  transcript is evaluated strictly by the committed validation helper —
  anything unrecognized failing closed — with the valid-signature report
  matched against the pinned primary-key fingerprint in its final field.
  The acceptance criterion is the verifier's own good-signature verdict plus
  that fingerprint match, not the absence of expiry or revocation reports:
  the verifier emits those reports even when it judges the signature good,
  because it evaluates the signature's creation against the key's validity
  and revocation windows itself. What the states mean divides by what is
  being verified. Re-verifying an already-adopted pin does not fail on
  expiry or revocation states at all — the pin binds the bytes and
  adoption-time verification is the control. Authorizing a candidate nobody
  has pinned requires the signer unexpired and unrevoked at verification
  time, because OpenPGP creation timestamps are signer-asserted and no
  temporal leniency can be trusted; rotation surfaces loudly when candidates
  fail closed against the committed key, and the remedy divides by what
  upstream published. Rotation — new material signing the release
  stream — is remedied by a human-reviewed refresh of the committed key
  material, never a relaxed check, a different keyring, or a bypass
  flag. Revocation is the case a refresh cannot cure, because the
  revocation travels inside the refreshed material itself: where
  upstream continues publishing releases signed by still-valid material
  the remedy is re-pinning to those, and where nothing validly signed
  remains it is the superseding release or the documented exception,
  exactly as the expiry case. A candidate first seen
  after its signer expired upstream-side cannot be cured by any refresh:
  the remedy is the superseding release, or — when exactly that release
  is required — a hand-authored pin adopted under the constitution's
  documented-exception discipline: the exception named, evidenced, and
  anchored in its commit message and pull request — the repository's
  own record — with an entry in the constitution's Exception Register
  when the act violates a binding constitutional rule. Rotation of the primary
  itself is a deliberate pin change the maintainer decides, authorized by
  chain-of-trust certification where upstream provides it plus the canonical
  website-published fingerprint as the independent cross-check, all recorded
  with the change. Because a compromise revocation that leaves the release
  stream signing with the same material produces no candidate failure
  anywhere, every execution of the update procedure includes a documented
  human-performed comparison of the committed key material against upstream's
  published key distribution. The comparison has two halves. Exact set
  equality, by fingerprint, between the primaries upstream publishes and the
  pinned primary together with the pin's known-primaries list detects primary
  rotation. A structural comparison of the pinned primary itself detects the
  event set equality cannot see — a compromise revocation changing the key's
  own structure while the release stream keeps the same material. That
  structural evidence is canonical, never raw key-listing output whose
  meaning moves with the clock: each primary or subkey record retains only
  what is stored in the key material — record type, algorithm, key length,
  creation time, expiry time, full fingerprint, lowercase capabilities, and
  a revoked flag — while the computed validity letter apart from revocation,
  the uppercase usability capability letters, and owner-trust are dropped.
  A failed fetch or unreadable distribution stops acceptance rather than
  passing silently. Inspection is read-only in the operational sense: every
  read runs in a disposable `GNUPGHOME` created for that invocation and
  deleted afterward, because even key-listing commands create keyring state;
  the verification keyring itself is built only from committed material.
  The comparison has three readings. Identical evidence proceeds. A
  refresh — the same primaries, with divergence confined to an added subkey
  or an extended expiry — requires disposable-keyring evidence that the
  pinned primary's own signatures bind the change. A rotation — a primary
  added, removed, or revoked — requires full chain validation plus
  independent evidence: the reviewer records any predecessor certification's
  date against the predecessor's expiry and revocation state, and names one
  independent channel for the new fingerprint. Divergence outside the
  reviewed refresh and rotation shapes stops acceptance; it is never waved
  through as approximately routine. Verifiers that do not
  inspect expiration and revocation at all (such as `gpgv`) are not
  accepted, because they cannot implement this requirement.
- **FR-008** The vendored release is pinned in reviewable metadata: the
  version, the tag object SHA, the commit SHA the tag peels to, the release
  archive's SHA-256 as the cross-check anchor, and the pinned primary-key
  fingerprint. An already-adopted pin is matched before reuse — the fetched
  tag object must equal the recorded tag-object SHA and peel to the
  recorded commit — and the pipeline's operational inputs must agree with
  the metadata: the legacy sidecar names the pinned tag, its recorded
  commit SHA equals the pin's, and the tool's
  Configure flag set equals the machine-readable flag set — and because
  reproduction reads the same copying filters on both sides and cannot
  detect their desynchronization, the flag set's correspondence to the
  copying filters, whether through explicit exclusions or omission from the
  include selection, is asserted mechanically on every run: a pull request
  that loosens an exclusion and commits the
  regenerated trees reproduces green, and only this assertion fails it.
  Names do not
  bind objects, and neither do commit identities alone, because the
  pipeline consumes the checkout's working tree rather than the commit
  object: a tracked edit to a generation script changes neither the
  commit nor its timestamp. The pipeline therefore carries no persistent
  cache for unexplained state to accumulate in: every run deletes the
  upstream cache path unconditionally before fetching — the residue of
  a crashed or interrupted run is never inspected, never trusted, and
  harmless by construction, so no failure-path cleanup exists — and
  clones the pinned tag fresh, with user and system git configuration
  disabled and no template directory, and with the clone's home
  redirected at a private empty directory and the system attributes
  file disabled — attributes are not configuration, git reading
  per-user attribute files outside every configuration knob, so
  configuration isolation alone cannot stop them — because a
  maintainer's own git settings change checkout bytes without
  changing any object: line-ending conversion measured altering
  5,962 files between two clones of the same tag while the commit,
  the tag signature, and the epoch all still matched, and a per-user
  attributes rule measured reproducing the same rewrite on a host
  whose configuration was already isolated — and the shallow
  exact-tag clone carrying
  the annotated tag object authentication requires. On that fresh
  clone the pin match closes: the tag object equals the recorded
  tag-object SHA and peels to the recorded commit, whose own
  committer timestamp equals the sidecar's recorded epoch — the
  hand-written value generation consumes, verified rather than
  trusted because a mistyped epoch would otherwise reproduce green,
  wrong in the same way on every host. The working tree those bytes
  form is exact by construction rather than by inspection: no host
  transformation can reach the checkout, its configuration and its
  attribute files both neutralized at the clone; upstream's own
  attributes carry binary markers and export rules but no content
  filters, and its gitlinks — eleven at both the 3.6.2 and 4.1.1
  pins — stay unpopulated because the prefetch never recurses, their
  content outside the pin's binding entirely, so the bytes sync
  copies and generation executes are the authenticated ones and
  nothing else. Inspection survives beside the construction only as
  secondary tripwires — porcelain status empty including ignored
  entries, every index entry unflagged — and the records do not
  pretend otherwise: the tripwires are blind by construction to the
  host transformation (the converted tree matches its own index),
  which is exactly why construction is the control, and because the
  flow always clones fresh they can never inspect a hand-crafted
  cache — what they actually convict is tampering in the window
  between the clone's completion and the inspection, and clone-time
  state git itself never produces, so any entry they surface means
  the machine's own behavior has already departed from the flow's
  one legitimate shape. The freshness itself is bound
  in the API rather than trusted to ordering: verification and
  minting run in the same public entry as the deletion and the
  clone, so no caller can verify a cache the pipeline did not just
  make. A failed run leaves the clone in place for the
  maintainer to inspect, and the next run's unconditional deletion
  makes that convenience safe — completing the chain from
  the evaluated signature through the pin and the sidecar to the object
  reproduction executes. The sidecar is inputs, never outputs: written
  complete by hand at adoption, it carries no wall-clock or bookkeeping
  fields, and the pipeline writes none of it. The pin match authorizes
  nothing when the pin or the key is itself the change under review:
  a pull request that moves what the pin authorizes — the pinned
  fingerprint, version, tag object, commit, or archive anchor — or the
  committed key material is a
  trust-anchor transition no machine check can self-authorize — the
  gate evaluates the candidate under candidate-mode strictness and
  reports its verdict, but the transition's authorization is the
  documented human review the adoption commit carries, the machine
  check's role there being to make the transition loud rather than to
  bless it. Pin-file edits that move none of those values — metadata
  backfill recording an already-adopted release's own objects, or the
  known-primaries maintenance FR-007 prescribes — authorize nothing
  new and evaluate in pin mode, whose leniency exists for exactly such
  re-verification of what was adopted while its signer was valid. A new candidate's computed values
  are treated as a proposal for human adoption, never as pre-verified. The
  claimed version is bound to the artifacts' own contents: the signed tag
  object's internal tag name and the version metadata the tree itself
  carries must both agree with it, so a replayed or mislabeled older
  artifact fails closed even when every signature verifies. The
  candidate's version must be strictly newer than the pin it succeeds: a
  validly signed older release is still a rollback and is refused like any
  other rejection, unless the human deliberately documents a downgrade as
  the exception it is, under the constitution's documented-exception
  discipline — the Exception Register.
- **FR-009** Minor and major adoptions validate upstream before acceptance:
  upstream's own test suite executes in a host-native, test-enabled build
  distinct from the production generation configuration, with evidence that
  tests actually ran recorded in the adoption pull request, and its failure
  stops the vendored output from being accepted.
- **FR-010** A continuous-integration job builds and tests `swift-tor`
  against pull requests that alter the vendored backend.
- **FR-011** Accepting a candidate release includes the divergence audits
  against the pin it succeeds, run as documented commands whose evidence the
  reviewer reads. Evidence-generating tooling prints complete normalized
  lists and exits zero; it never renders a pass-or-fail verdict, which stays
  with the reviewer and the three machine checks. The file audit's inventory
  unit is exact: regular-file payload member paths as the validated archive
  inspector emits them, with the release root prefix stripped and directory
  entries excluded. Every file upstream newly publishes within the vendored
  selection's scope is classified — copied into the vendored trees, or
  intentionally excluded with the exclusion recorded — and an unclassified
  file stops acceptance: both sides of the byte-for-byte reproduction share
  the committed filters, so a silently dropped file reproduces green on an
  incomplete tree and only the classification can catch it. The compiled-C
  half of that classification uses upstream's evaluated build data rather
  than shell inference: the Configure extractor emits the compiled-source
  inventory's not-vendored list, the reviewed whole-tree set of intentional
  omissions is committed and diffed at every adoption, a newly compiled but
  unvendored file stops for the reviewer's decision, and a vendored file
  upstream does not compile is dead content the gate's compiled-source scan
  refuses. Headers and `.inc` files are not part of upstream's compiled-source
  inventory, so their inventories are still compared as sorted regular-file
  lists. Upstream's configurable algorithm surface is diffed between pin and
  candidate with the same force — a minor release can add default-on
  disablable algorithms, and any divergence receives a documented human
  decision before acceptance rather than drifting in silently. The surface
  evidence is upstream's evaluated disabled-feature set with reasons —
  option, default, or cascade — rather than a raw `Configure` source diff,
  because that evaluated set makes declarations, defaults, cascade edges,
  and removed options visible in one form; deprecated-option behavior
  visible in generation output and the generated feature macros are compared
  with it. The same audit pass compares the local triple encoding as one
  surface — the Configure flag set, the copying filters' exclusions, and the
  generated `OPENSSL_NO_*` macros — since reproduction shares those inputs
  on both sides and cannot detect their desynchronization.
- **FR-012** Every adoption of a new version cross-checks the signed tag's
  full tree content against the signature-verified release archive: the
  archive signature is verified under the same isolated-keyring discipline,
  the archive's SHA-256 computed — recorded as the adoption's anchor when
  the candidate is new, compared against the pinned anchor when re-verifying
  an already-adopted version, a mismatch refusing the step — and the verified
  compressed archive is decompressed once through a byte-counting cap into
  a fresh private temporary file, any output beyond the reviewed
  uncompressed-size ceiling refusing the step before the file is complete,
  so inspection and extraction consume the same uncompressed byte stream.
  Before any extraction, the committed validation helper strictly
  inspects that stream and emits its complete payload-member allow-list in
  NUL-separated form. The inspection evaluates effective paths as the
  extractor computes them — a per-file pax `path` override is the extraction
  name and is validated under the same rules — while a `path` or `linkpath`
  key in a global header, any `linkpath` override anywhere, and any override
  key outside the accepted modeled-or-inert vocabulary each refuse the step
  unread. Payload entries are accepted only as regular files and directories
  whose effective paths are printable-ASCII relative paths without empty,
  dot, or parent-directory components, glob-significant characters, leading
  dashes, or host-dependent separator or drive-letter forms; links and every
  special entry type, duplicate or case-colliding paths, members nested
  beneath a regular file, malformed pax framing, consecutive extended
  headers, implementation-specific numeric encodings, trailing data, and the
  reviewed count, depth, and size ceilings each refuse unread. Extraction
  then uses
  the system tar constrained to the inspector's exact approved member names
  with `--null --no-recursion -T` into a fresh empty private directory,
  never an unconstrained extraction, and never an unattended pipeline step.
  The extracted tree is diffed against the tag commit's complete tree as
  `git ls-tree` enumerates it, never the `git archive` export, because
  export-ignore attributes are read from the tree being archived and a
  substituted tree would control its own exclusions. The diff is the verdict
  surface, and entries present in both trees come first: any file the tag
  commit and the archive both carry whose content differs — or any path
  whose object type differs — refuses the adoption outright, measured to
  never occur across both verified versions and unreviewable when it does,
  because the two directly signed artifacts diverging is the substitution
  this cross-check exists to catch. The tag-only remainder is controlled by
  a deletion differential, not a generation-input closure. Its regular files
  form the deletion list; submodule gitlinks are never deletion entries, and
  any other non-regular tag-only entry — a symlink most importantly — refuses
  the adoption outright rather than entering the differential. Before any
  regeneration executes upstream code, any deletion-list path under a
  vendored upstream root as `vendir.yml` maps one, or under `Configurations/`,
  `util/perl/`, or `external/perl/`, refuses the adoption with no exceptions —
  those are the locations where execution can shape output without leaving a
  byte difference. The vendoring tool's adoption-test mode validates that every
  deletion-list entry is a tracked regular file in the verified checkout,
  copies that checkout to a disposable directory without ever mutating the
  verified cache, deletes the listed paths there, runs the tool's own
  generation path against the copy with its output directed to a second
  disposable directory, and compares those outputs byte-for-byte with the
  baseline regeneration's generated files. Any difference refuses the
  adoption; a Configure or make failure in the copy is reported as a
  consumed tag-only path, naming the failing step, and likewise refuses —
  never as an ordinary tool failure to retry around. No closure artifact is
  recorded, because the measured evaluated build data omits the very support
  modules whose inclusion a closure would most need to prove. This is why
  `util/mktar.sh` needs no named exception: it is publication machinery in
  both measured versions and passes the differential, while a file that does
  shape generation cannot escape by classification. Any archive-only entry
  refuses pending human review, no benign instance being known. Every
  remaining tag-only entry must classify as upstream's publication
  machinery — repository metadata and dotfiles, development tooling,
  submodule entries — measured to be nothing else across both verified
  versions. Because upstream measurably evolves that membership between
  releases, the update procedure records the reference sets per version: a
  novel entry inside the benign categories does not refuse the adoption but
  must be individually examined, its classification recorded in the adoption
  evidence, and the reference set updated deliberately in the same reviewed
  change; an entry outside them refuses the adoption.
  The vendoring pipeline consumes the git checkout, so nothing outside
  this comparison can reach the vendored trees or the generation
  machinery. The extraction this step performs is
  human-supervised and is never part of an unattended pipeline.

## Feature-surface decisions

The decision table FR-005 requires. "Inert" means the surface is unreachable
unless a consumer deliberately invokes it; nothing changes for existing
consumers. Evidence for each row lives in [research.md](./research.md) §6.

| Surface | Decision | Basis |
|---|---|---|
| Encrypted ClientHello (`ssl/ech/`, `ech.h`) | **Adopt** — compiled in at upstream default | IETF Proposed Standard RFC 9849, deployed at scale in browsers and by Cloudflare; strictly opt-in at runtime, so inert for existing consumers; a headline capability the migration exists to deliver |
| ECH grease options (`SSL_OP_ECH_GREASE`, `SSL_OP_ECH_GREASE_RETRY_CONFIG`) | **Adopt** — compiled in | Same evidence as ECH; runtime-opt-in only |
| TLS GREASE (RFC 8701, `SSL_OP_GREASE`) | **Adopt** — compiled in | Runtime-opt-in injection of reserved values against protocol ossification, new in 4.1; inert unless a consumer sets the option |
| DTLS 1.3 | **Adopt** — compiled in, **documented as a consumer-visible behavior change**: consumers speaking datagram TLS will negotiate 1.3 with capable peers without changing any code | RFC 9147 standards-track security improvement; negotiation behavior, not invocable surface, so the decision cannot hide behind inertness |
| TLS 1.2 FFDHE key exchange (RFC 7919) | **Adopt** — compiled in, documented as negotiation-behavior surface: TLS 1.2 connections can now key-exchange with finite-field groups when peers prefer them, which 3.x could not do | New in 4.0; the FFDHE groups already sat in upstream's default group advertisement — what changed is TLS 1.2's ability to use them. Affects only legacy-protocol connections, only by peer preference, and upstream orders the stronger modern groups first |
| cSHAKE (SP 800-185) | **Adopt** — compiled in | Inert provider algorithm, reachable only by explicit fetch |
| SNMP / SRTP / IKEv2 key-derivation functions | **Adopt** — compiled in | Inert provider algorithms, reachable only by explicit fetch |
| Additive APIs new in 4.x (DTLS listener configuration, Ed25519/Ed448 certificates in DTLS 1.2, new X.509 and CMS verification flags) | **Adopt** — compiled in | Inert — reachable only by explicit consumer invocation |
| RFC 8998 TLS surface (`sm2sig_sm3`, `curveSM2`, SM4 cipher suites) | **Remains disabled** — no new decision: the pre-existing `no-sm2`/`no-sm3`/`no-sm4` exclusions already cover it | Regional-standard surface the constitution's algorithm-selection policy excludes; the 4.0 addition never reaches compilation |
| Certificate Transparency (`crypto/ct/`, `ct.h`) | No decision — pre-existing compiled surface in both versions, constitution-required API; remains compiled in | Not new in 4.x and never retired upstream. `OPENSSL_NO_CT_VALIDATION` in the generated configuration is unrelated despite the name: it gates `ct-validation`, upstream's developer-only constant-time validation instrumentation for valgrind memory checking — default-off, never Certificate Transparency |
| Post-quantum families (LMS, ML-DSA, ML-KEM, SLH-DSA) | **Remain disabled** per the constitution's algorithm-selection policy — unchanged | The generated configuration's macro set is verified to carry all required disabling macros at every adoption audit |
| QUIC, HPKE | No decision — not new in 4.x | QUIC default-enabled since 3.2 and already compiled in the vendored 3.6.2; `hpke.h` already present |
| TLS 1.3 PSK / 0-RTT resumption | No decision — pre-existing surface, unchanged | Reviewed for behavior change rather than novelty; none found |
| Deprecated elliptic curves in TLS negotiation (`tls-deprecated-ec`) | No decision — upstream tightened to default-off in 4.x | Upstream's direction is the project's; nothing to enable or defend |
| Explicit (non-named) curve parameters in keys and certificates (`ec_explicit_curves`) | No decision — compiled out in the measured 4.1.1 generation with no project flag, upstream's own tightening | X9.62 explicit parameters essentially unused in real-world certificates and keys; upstream's direction is the project's |
| Process-exit cleanup (`atexit`) | No decision — upstream removed automatic `atexit()` cleanup in 4.0; the compatibility option is inert and always disabled | Operating-system process teardown reclaims the data; consumers with leak-detector noise can call `OPENSSL_cleanup()` explicitly |
| Engines, SSLv3 (`ssl3`, `ssl3-method`) | No decision — removed upstream in 4.0 | Forced removal; consumer fallout is the compatibility-repair concern the spike measured as empty |

Feature selection remains generation-time and uniform for all consumers:
SwiftPM traits are architecturally incapable of subtracting surface
([research.md](./research.md) §6), so no consumer-facing toggle exists or is
promised.

## Measurable outcomes

- **SC-001** Executing the vendoring pipeline from the committed pins in a
  clean checkout produces a zero file-content diff against the committed
  vendored trees, on both macOS and Linux.
- **SC-002** `swift test` passes on macOS and in the Linux Docker build, and
  the compile-and-link builds pass for the device-family Apple platforms, at
  the migration head.
- **SC-003** Upstream's test suite executes — with a recorded test count or
  log artifact proving tests ran — and passes in the host-native validation
  build for 4.1.1.
- **SC-004** `swift-tor` builds and passes its tests against the migration
  head commit.
- **SC-005** Preprocessor probe tests pass for every distinct macro
  configuration the supported platforms imply, including both halves of the
  watchOS width split — the `arm64_32` device build and the LP64 simulator
  build.

## Edge cases

- **The currently pinned signer is expired, and that is fine for exactly as
  long as 3.6.2 is current** — 3.6.2's tag was signed by the predecessor
  primary, which expired in 2026-09. Re-verification of an adopted pin does
  not fail on signer expiry (FR-007), so the vendoring gate, once continuous
  integration carries it, is expected green against the 3.6.2 pin in pin
  mode from its first run — the expectation the measured components
  support, the gate itself never yet run: the reproduction, the pin-mode
  acceptance, and the candidate-mode refusal all passed end-to-end against
  current `main`
  ([research.md](./research.md) §4–§5), no bootstrap exception needed —
  the git-object SHAs are measured after the signer's expiry, but the
  commit equals the `bootstrapWitness` the in-window adoption already
  recorded, and T030's archive cross-check corroborates the two
  independent adoption records against each other, so the measurement
  inherits the witnessed trust instead of bootstrapping a second time;
  the candidate-mode strictness applies only when authorizing new
  releases, which is why the trust-anchor switch to the current primary is
  part of the migration itself rather than a prerequisite.
- **Upstream signing-key refresh and rotation** — subkeys rotate roughly
  yearly under the stable primary, and the current signing subkey measured
  for 4.1.1 expires years before its primary: the routine divergence is
  therefore a subkey refresh, not a primary rotation. The canonical
  comparison distinguishes the two before any remedy runs — a same-primary
  subkey addition or expiry extension authorized by the pinned primary's own
  binding signatures, versus a primary addition, removal, or revocation
  requiring the full chain and independent-channel evidence. A compromise
  revocation that leaves the release stream signing with the same material
  announces itself nowhere else, which is what the comparison exists for,
  and the latency of that detection is bounded only by the next adoption, a
  risk accepted in writing with the dropping of any scheduled monitor.
- **Vendored-defect proof-of-concept tests flip** — measured in the spike,
  not hypothetical: upstream rewrote the TLS 1.2 raw-public-key trace parser
  in 4.x, so the tracked defect's reproduction becomes a regression test
  with its expectation inverted. Expectations are reviewed against upstream
  evidence rather than automatically treating either outcome as a
  regression.
- **`swift-tor` fails for reasons unrelated to the migration** — the failure
  is classified as theirs or ours in the pull request; neither silent waiver
  nor automatic blame is acceptable.
- **DTLS 1.3 silently upgrades existing datagram-TLS consumers** — a consumer
  speaking DTLS against a capable peer negotiates 1.3 after the migration
  with no code change. The negotiation is standards-tracked and a security
  improvement, and the decision table records it deliberately; the migration
  documents it in release notes rather than letting consumers discover it.
- **Public type and layout identities may shift with the corrected generation** —
  if the inventory chooses the uniform type, the width correction makes
  `BN_ULONG` `unsigned long long` even on LP64
  platforms where it was `unsigned long`; width and range are unchanged but
  Swift and strict C consumers see different types, and the generation
  target is chosen precisely so `RC4_INT` keeps its current type. The
  post-migration correction inventories every such consequence — including
  the uniform-type versus compiler-conditional decision — and documents the
  outcome rather than letting consumers discover it.
- **Raw-C consumers lose platform identity unless it is restored honestly** —
  `Package.swift` compile settings do not propagate to dependents, and
  upstream's auto-detection header recognizes Linux but no Apple platform, so
  removing the baked `OPENSSL_SYS_MACOSX` without replacement leaves
  downstream C consumers with no identity macro at all. The correction
  restores identity either by a compiler-conditional block in the generated
  header or by a documented consumer requirement — decided with the
  `swift-tor` inventory, never by accident.
- **Correcting OS identity changes real preprocessor selection on the iOS
  family** — the current tree compiles every platform with
  `OPENSSL_SYS_MACOSX` baked in; the fix means iOS-family compiles no longer
  take macOS-first branches. The change is the correction working as
  intended, is covered by the package matrix and the downstream job, and is
  documented in release notes.
- **The upstream validation build is a proxy** — it certifies the upstream
  release's self-consistency on the host, not the vendored configuration or
  any platform behavior; treating its green result as broader evidence than
  that is a category error the update procedure warns against explicitly.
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
  The tag trust chain's reliance on git's SHA-1 object identity is
  measured and accepted as residual risk —
  [research.md](./research.md) §4 — the adoption cross-check bounding
  the exposure to the one moment it matters.
- No new runtime dependency is acceptable; new third-party GitHub Actions
  require explicit approval.
- The existing disabled-algorithm policy is unchanged; only newly appearing
  or reorganized surface receives fresh decisions, recorded in the decision
  table above.
- The update procedure works on macOS and Linux with plain `git`, `gpg`,
  `tar`, Perl, `make`, `curl` and the platform's SHA-256 tool for the
  downloads and hash comparisons the procedure performs, `vendir` pinned
  by the recorded hashes, the existing
  `VendirSync` tool, and the committed validation helper — compiled from its
  reviewed source with the same Swift toolchain building the package already
  requires, and carrying the strict signature evaluation, archive
  inspection, and canonical key-distribution evidence format. `gpg` is not
  stock on macOS and is obtained through the platform's verified package
  channel as a one-time prerequisite; it is treated as platform trust base
  narrowed to a cryptographic oracle — every verification-policy decision
  enforced by the helper's strict evaluation rather than trusted to the
  verifier.
- The constitution's security-review process applies to the migration merge;
  the constitution itself is amended for the 4.x backend as a migration
  deliverable.
- Pre-existing maintainer-owned uncommitted files are never folded into
  migration work.
