# Research — 002 · Provenance-verified migration to OpenSSL 4.1.1

Evidence and rejected alternatives for [the plan](./plan.md). Spec in
[spec.md](./spec.md); ordered work in [tasks.md](./tasks.md).

## 1. Target selection and lifecycle

The lifecycle facts, verified against upstream's published roadmap and
release records: the 3.6 series reached end of support on 2026-11-01, so the
vendored backend already receives no security fixes — and is stale even
within its series, 3.6.2 vendored while 3.6.5 exists. The 4.1 series (4.1.0
released 2026-10-23, 4.1.1 on 2026-12-01) is a non-LTS series upstream
supports until 2027-11-23. Upstream's roadmap designates 4.2 as the next
LTS — due April 2027, supported into 2032. The alternatives considered:
waiting for 4.2 was rejected because months on an unsupported cryptographic
backend is the worse risk, and because upstream's versioning policy since
3.0 keeps minor releases within a major line API/ABI-compatible — the 4.1→4.2
move is a routine update, not a second migration; retreating to the 3.5 LTS
series (supported until 2030) was rejected as a downgrade from the
already-vendored 3.6.2 that merely postpones the same major jump. Upstream
publishes a patch cadence of one scheduled release every two months,
skipping releases with no security fixes — the rhythm the documented update
procedure must comfortably support. The bound on key-compromise detection
latency is the next adoption, as
[ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md) records
— typically within that cadence, longer whenever upstream skips a release
or adoption is delayed.

## 2. The spike: the migration executed experimentally

The decisive evidence for this specification's shape: the migration was
executed end-to-end in a scratch worktree on the existing vendoring tool,
unmodified except where breakage forced a change. What broke, in order, and
what it means:

- The preserve manifest is version-shaped and brittle exactly at migration
  time: regeneration failed on `include/crypto/bn_conf.h` — a 3.6.2-era
  generated file with no 4.1.1 rule — after the restore step had already
  checked out the 3.6.2 manifest's 104 entries — 100 generated files plus
  the four project-owned placeholder stubs — over the 4.1.1 tree without
  error,
  and `git checkout` cannot restore manifest entries that do not exist in
  `HEAD` yet when a bump *grows* the generated set. The generated set itself
  is unstable across versions: 259 generated files exist under the vendored
  roots in 4.1.1 before filtering, 241 survive the filters, against 100
  generated files in the hand-kept 3.6.2 manifest — 4.x stopped committing every error table,
  `obj_mac.h`, `obj_dat.h`, and `bn_prime.h`. Conclusion carried into the
  tasks: the manifest is derived mechanically, never hand-kept, and the
  restore step must skip regeneration-bound entries on a regenerate run.
- `ssl/ech/ech_local.h` not found: 4.x ships a new `ssl/ech/` subtree —
  four implementation files plus their local header, behind a default-on
  feature — that the
  committed selection's enumerated subdirectories do not cover. This is the
  selection-coverage hazard operating exactly as predicted: it surfaced as a
  compile failure here, but a quieter omission could have reproduced green
  on an incomplete tree, which is why the classification audit in FR-011
  exists.
- `.inc` renames: 4.x renamed textually-included headers under
  `include/crypto/`, `include/internal/`, and `crypto/` from `.h` to `.inc`,
  and moved `crypto/*_arch.h` to `include/arch/` — new sync patterns, plus
  one new `providers` header search path for generated parameter tables.
- Three new platform-only sources (`sha_loongarch.c`,
  `msvc2013_snprintf.c`, `chacha_e2k.c`) needed exclusion, and the broad
  `**/lms_*` exclude had to narrow by extension because 4.x encoder code
  includes `prov/lms_codecs.h` unconditionally — an over-broad exclusion
  silently breaking enabled code, the inverse hazard of an over-narrow one.
- Four test expectations flipped with the version: the preserve-manifest and
  generated-map counts, the runtime-version prefix, and one defect
  proof-of-concept — upstream rewrote the TLS 1.2 raw-public-key trace
  parser (`ssl/t1_trce.c` now skips the length prefix correctly), so the
  reproduction becomes a regression test with its expectation inverted.

What did **not** break: all 28 Configure flags were accepted unchanged (one
deprecation warning for `no-padlockeng`, consistent with engine removal);
the Swift overlay compiled untouched; `swift-tor` built and passed its tests
on macOS. The verification ledger, executed against the real artifacts: tag
signature `VALIDSIG` under release-automation subkey `C46ED3F2…` belonging to
primary `B146647E…`, exit 0; tag object and commit matching the values the
spec pins; the archive SHA-256 matching upstream's published `.sha256`;
macOS arm64 build and tests green; Linux arm64 and x86_64 Docker builds and
tests green; iOS, tvOS, watchOS, and visionOS compile-and-link green
(watchOS building 974 `arm64_32` objects); a second clean run byte-identical
(1,567 files, one tree hash across the worktree, a fresh clone, a committed
default-mode re-sync, and a Linux-container run); runtime version reporting
`OpenSSL 4.1.1 1 Dec 2026` on all three host shapes; upstream's own suite
passing (`Files=404, Tests=3603`); and generated output identical between
Perl 5.34 and 5.38. Honestly unverified, and carried as residual limits:
real GitHub-hosted runners (Linux verification was Docker on Apple Silicon);
tests on macOS x86_64 (build only); `swift-tor` on Linux or iOS; an
independent-channel check of the new primary's fingerprint beyond the
predecessor's certification; and binary size.

## 3. The migration's handwritten inputs

The spike's non-vendored diff is nine files, and it is the review map for
the migration's handwritten commit: `vendir.yml` (the sync-pattern changes
enumerated in §2), `Package.swift` (one `providers` header search path),
`Sources/VendirSync/main.swift` (regeneration-aware restore filtering),
`Sources/VendirSyncLib/Configure.swift` (the `include/internal/` rewrite
mapping), `scripts/vendir-preserve.txt` (the derived manifest, 245 entries),
`scripts/vendir-upstream.json` (the sidecar bump), and three test files'
expectations. Everything else in the migration diff is mechanical vendored
churn the reproduction gate covers — which is what makes the migration
reviewable at all: the human reads nine files plus the adoption evidence,
and the machine vouches for the rest. The spike also confirmed a deeper
simplification the migration does not need to take: reordering the pipeline
to generate-then-sync would delete the preserve manifest entirely and yields
the same tree — recorded here as an option for the future vendoring-tooling
specification rather than scope for this one.

One further input beyond the spike's reach — the spike surfaces only
what breaks, and this broke nothing: the pin metadata's machine-readable
flag set carried `no-afalgeng`, which the tool's `Configure.flags` had
never used — 29 entries against 28,
the pin authored aspirationally in T003, the tool operational reality.
The reconciliation landed with the pin-metadata evolution in T030 — not
with the migration — because the gate's pin match asserts exact equality
and ships in the gate's own pull request: unreconciled, the green first
checkpoint could never happen. Its direction was the maintainer's
ask-first decision under the repository's `AGENTS.md` boundaries, and
the decision was to add the flag to the tool. The decisive reading is
version scoping: the pin being reconciled describes 3.6.2, where
`no-afalgeng` is a real switch. The reconnaissance measured the negative
case on a Linux target: without it, generation enables `afalgeng`, drops
`OPENSSL_NO_AFALGENG`, and leaves `crypto/init.c` referencing
`engine_load_afalg_int`; the implementation (`engines/e_afalg.c`) is
outside the vendored selection, so the link fails. The inertness
evidence is narrower than it first looks: `OPENSSL_NO_AFALGENG`
sits in the 3.6.2 generated configuration without the flag ever having
been passed because the `darwin64-arm64-cc` generation target is not
Linux. The opposite holds for a Linux-native target — the direction the
defect correction moves generation toward — so the accidental result is
no safe basis for dropping the entry.
Measured directly for the decision, a 3.6.2 generation under
`darwin64-arm64-cc` with and without `no-afalgeng` changed only
uncopied build-system outputs; every copied generated file,
including `include/openssl/configuration.h`, was byte-identical.
Upstream's removal of engines in 4.0 means the migration's target world
has no AF_ALG engine left to disable. Whether 4.1.1's Configure accepts
the now-pointless switch as a deprecated no-op is an expectation grounded
in the measured `no-padlockeng` precedent, not a measurement of
`no-afalgeng`: the spike exercised only the 28 pre-reconciliation flags.
T033's regeneration evidence is the proof, and that target-world question
belongs to the 4.1.1 adoption audit rather than backward onto the 3.6.2
pin. The same reconciliation review confirmed the pipeline never reads the
pin directly — the pin is provenance of record while the sidecar and the
tool's source are operational inputs — which is exactly why the pin match
extends to them rather than trusting them to agree.

## 4. Trust anchor: tag and tarball traceability

**The signed tag, cross-checked at adoption against the direct-signed
archive.** The measurements behind [ADR
0005](../../ADRs/0005-vendoring-verification-architecture.md)'s first
decision:

- Content equality is measured, not assumed: the 4.1.1 release archive and
  the signed tag's export contain identical content — 6,063 files each,
  identical tree hash; the same holds for 3.6.2 (5,844 files). The tag
  commit's full tree carries more, measured with `git ls-tree` against
  the export: 66 export-ignored blobs plus 11 submodule gitlinks for
  4.1.1, 60 blobs plus the same 11 gitlinks for 3.6.2 — repository
  metadata and dotfiles (the `.github/` tree largest among them), `dev/`
  release tooling, two test-tree `.gitignore` files, and `util/mktar.sh`,
  none under `ssl/`, `crypto/`, `include/`, or `providers/` — with
  `util/mktar.sh` the one entry inside a partially consumed directory and
  therefore the standing counterexample to whole-directory rules. Hand
  enumeration measurably fails here: the first hand-drafted consumption
  list omitted real consumers the measurement then caught — generation
  executes `util/mkbuildinf.pl`, the generator the committed `buildinf.h`
  names as its producer, and `util/file-from-stdout.pl`, which the `.in`
  template rules use, while Configure reads `VERSION.dat` at the tree root.
  The evaluated build data still cannot carry the closure FR-012 originally
  imagined: in a generated 4.1.1 `configdata.pm`, `util/mkbuildinf.pl`,
  `crypto/objects/objects.txt`, and `external/perl/MODULES.txt` are
  recorded, but the Perl modules that Configure and the generators actually
  load are not — `util/perl/OpenSSL/Template.pm`, `config.pm`,
  `fallback.pm`, `Glob.pm`, `Util.pm`, `Ordinals.pm`, `paramnames.pm`, and
  `OID.pm`; `Configurations/platform/Unix.pm` and
  `Configurations/gentemplate.pm`; `util/dofile.pl`; `VERSION.dat`; and
  `crypto/perlasm/x86_64-xlate.pl` are all absent. A closure built from
  that data would therefore omit exactly the paths where a tag-only
  addition would be most dangerous. The replacement control is measured
  directly: deleting all 66 tag-only files from a 4.1.1 checkout — the
  other 11 of the 77 tag-only entries are submodule gitlinks, empty in
  both trees — and running the unmodified production regeneration
  completed in 28.7 seconds with a byte-identical generated tree and an
  empty outer `git status`. That proves non-interference for the
  production target and flags, not for every configuration; T036's target
  correction reruns it. It does not detect a hypothetical execution that
  leaves output unchanged, which is why FR-012 adds the static refusal for
  the support directories `Configurations/`, `util/perl/`, and
  `external/perl/`; and a Configure or make failure in the deletion run
  is read as proof that generation consumes a tag-only path, not as an
  ordinary tool failure. The
  membership measurably churns between the two versions — workflow files
  added, renamed, and retired as upstream's CI evolves — so the set is a
  per-version reference, never a fixed expectation. Because export and
  archive are byte-identical, the diff
  between the tag commit's *full* tree and the archive is exactly that
  tag-only set — and the cross-check compares full trees, enumerated with
  `git ls-tree` rather than `git archive`, because export-ignore
  attributes are read from the tree being archived: a substituted tree
  would control its own exclusions and could hide additions the vendoring
  checkout — which applies no export-ignore rules — still consumes. The
  measured churn is what shapes FR-012's classification discipline: strict
  equality against a fixed recorded set would refuse every legitimate
  adoption, so content overlap and the deletion differential carry the hard
  refusal force, while novel entries inside the benign categories receive
  individual human examination.
- The extended-header inspection FR-012 requires is measured feasible only
  as a narrow first-party parser, not as a stock-command listing or a
  general archive library (2026-12-20, hostile fixtures crafted locally with
  `path` overrides and unrecognized keys): macOS's `tar` applies overrides
  and displays effective paths in its listing — the path half is
  stock-visible — but suppresses the metadata records themselves and every
  unrecognized key; core Perl's `Archive::Tar` exposes neither effective
  names nor record contents; Python 3's `tarfile` module exposes both
  surfaces, but exposing them is not the required evidence — the procedure
  needs one strict interpretation of framing, override precedence, entry
  type, collision, and end-marker behavior, not another extensible parser
  whose acceptance semantics must themselves be audited. The committed
  validation helper therefore owns the inspector. It is intentionally
  narrower than a general tar reader: regular files and directories only,
  printable-ASCII relative names, strict octal and checksum forms, strict
  length-exact pax records, one leading global header carrying only
  `comment`, modeled per-file `path` overrides, no links or special
  entries, no duplicate or case-colliding paths, no members beneath regular
  files, and reviewed count, depth, and size ceilings. Against the
  tar-minefield corpus (`spack/untar` at `b811253c6b17d31bff31cd0d2c19a5a1908438da`)
  it accepts the release-shaped global-`comment` positive control and has
  zero false accepts across the corpus's reject cases; the intentionally
  narrower shape rejects some archives the corpus labels acceptable, which
  is fail-closed behavior rather than a compatibility requirement. That
  corpus pass was a one-time measurement against the referenced commit, not
  a committed regression suite; the reusable controls are the helper's
  induced fixtures and the real-release measurements that follow. Both real
  releases pass the positive control exactly: 3.6.2 measures 5,844
  regular files and 306 directories in 139,601,920 uncompressed bytes;
  4.1.1 measures 6,063 regular files and 324 directories in 143,493,120
  bytes, maximum path depth eight, no links, and one global header whose
  sole `comment` is the release commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`.
  The constrained extraction mechanism is measured end-to-end on that real
  archive: system `tar` consuming the inspector's NUL-separated allow-list
  with `--null --no-recursion -T` produced a tree byte-identical to an
  unconstrained extraction, with no extraction warning.
- Both artifacts for 4.1.1 are signed by the same release-automation subkey
  (`C46ED3F2…` under primary `B146647E…`), three seconds apart. The archive
  signature covers the bytes directly; the tag signature binds content
  through git's SHA-1 object chain. Chosen-prefix SHA-1 collisions are
  practical for well-resourced attackers, though exploiting one here
  additionally requires substituting objects in transit or at the host —
  TLS and GitHub's immutable releases stand in the way, and git's own
  project treats signed tags as the integrity mechanism while its SHA-256
  transition matures. The cross-check eliminates even that narrow exposure
  at the one moment it matters: adoption.
- OpenSSL signs its release tags in practice despite a published signing
  policy that promises only archive signatures — measured directly on
  `openssl-3.6.2` (tag object `f800a531…`, signed by the predecessor primary
  `BA5473A2…`) and on `openssl-4.1.1` (measured `VALIDSIG` in the spike).
  Practice, not policy text, is what the verification consumes — and the
  strict evaluation never assumes the policy's shape.
- The 3.6.2 signer is the expired predecessor primary (expired 2026-09):
  re-verification of the adopted pin passes because GnuPG evaluates the
  signature's creation against the key's validity window — measured with
  controlled keys, `EXPKEYSIG`/`KEYEXPIRED` emitted alongside `VALIDSIG`,
  exit zero, the identical pattern holding for revocation and at primary
  level — which is why the vendoring gate, once continuous integration
  carries it, passes against the 3.6.2 pin in pin mode from its first run,
  and why
  candidate authorization may not extend the same leniency: OpenPGP creation
  timestamps are signer-asserted, so a compromised retired key could sign a
  backdated malicious release that verification-time leniency cannot
  distinguish. Hence the mode split the helper implements, and the
  candidate-first-seen-after-expiry case the original pin's documented
  exception resolved.
- The mode split measured end-to-end on production evidence (2026-12-20,
  `main` at `f546050`, an isolated keyring holding only the committed key
  file): the helper accepted the real `openssl-3.6.2` tag signature in pin
  mode — `EXPKEYSIG`, signer and primary `BA5473A2…`, exit 0 — and refused
  the identical evidence in candidate mode with the strict-semantics
  refusal, exit 1. The pair is the positive and negative control in one
  run: the pin-mode acceptance is meaningful precisely because the same
  bytes fail the mode they must fail.
- The candidate-direction measurement on real 4.1.1 evidence (2026-12-21,
  the same isolated-keyring shape): both artifacts verify through `gpg`
  with exit 0 — the tag object's split payload-and-signature, and the
  release archive against its detached signature, the archive's SHA-256
  measuring `cb6a1080…`, exactly the pin's recorded anchor — both
  `VALIDSIG` lines chaining to the current primary `B146647E…` three
  seconds apart. The helper in candidate mode accepts both transcripts
  under a pin naming the current primary — `accept: GOODSIG`, exit 0 —
  and refuses the identical transcripts under the committed
  predecessor-primary pin, exit 1: the 4.1.1 evidence is genuinely valid
  and genuinely unreachable through the committed anchor, which is what
  makes the trust-anchor switch required on any path rather than merely
  convenient.
- Verification invokes `gpg` directly rather than `git verify-tag`, and
  the helper consumes gpg's own exit status — because git's exit status is
  git's composite verdict, not gpg's, and its expired-key handling was
  upstream-broken until git commit `90695bb` (2026-02): deployments older
  than that report failure for exactly the expired-key signature shape the
  3.6.2 pin carries. Measured on this project's hosts (git 2.54): the
  command exits 0 with a transcript identical to direct `gpg` output, and
  the helper renders the same verdicts on either transcript — a
  version-dependent result, which is exactly why the design does not
  depend on it.
- The rotation's chain evidence is measured: the current primary's
  certificate carries a certification made by the predecessor primary on
  2026-06-01 — inside the predecessor's validity window, verifying good even
  now — so the trust-anchor switch is authorized primarily by the key the
  project already trusts vouching for its successor, with the
  website-published fingerprint as the independent-channel cross-check —
  that check performed and recorded at the switch in T032, honestly
  unverified until it is, exactly as §2 carries it.
- Upstream distributes its release keys as `pubkeys.asc` at
  `https://openssl-library.org/source/pubkeys.asc` — measured serving the
  keyring while the legacy `www.openssl.org` path answers 404 — the same
  channel the committed key was imported from, carrying the current primary,
  the expired predecessor, and the revoked 2014 original. The channel is
  TLS-only and cryptographically bound to nothing already trusted, so it can
  never *authorize* — authorization enters exclusively through the
  human-reviewed refresh — and the per-bump comparison's divergence
  detection inherits the same residual, stated openly.
- The raw colon listing is not a stable comparison artifact. The committed
  predecessor primary measured under gpg 2.5.24 lists `pub:e:4096:1:…:sc`
  after expiry and `pub:-:4096:1:…:scS` before it: the computed validity
  letter flips with the clock, and the uppercase “usable” capability letter
  disappears with it even though the stored key material did not change.
  The canonical form therefore keeps only stored fields — record type,
  algorithm, key length, creation time, expiry time, full fingerprint,
  lowercase capabilities, and the revoked flag — and drops owner-trust, the
  uppercase usability letters, and every other computed validity state.
  Whether gpg omits a subkey with an invalid binding signature from this
  listing was not verified; the refresh path's binding-signature check does
  not depend on that behavior, and the clock-dependent fields were measured
  on gpg 2.5.24 alone.
- The next routine divergence is measurably a refresh, not a rotation: the
  current signing subkey `C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2` was
  created 2026-05-26 and expires at epoch 1811344127, while its primary
  `B146647E45A7B33947AB226B2A2C87D161692D40` runs to 2031. That measured
  shape is why FR-007 distinguishes same-primary subkey refresh from
  primary rotation rather than sending every divergence down the rotation
  path. “Read-only” inspection also has a measured meaning: even
  `gpg --show-keys` creates `pubring.kbx` and `trustdb.gpg` under its
  `GNUPGHOME`, so the procedure's read-only surface is a fresh disposable
  home per invocation, deleted afterward, never the verification keyring.
- Distribution practice converges on adoption-time verification as the
  control: Arch's OpenSSL package verifies the archive signature against
  pinned keys at build time, Gentoo through a dedicated keyring, Debian
  through its watch configuration; the rpm maintainer documents treating
  revocation and expiry as mostly meaningless *in their threat model*. No
  mainstream distributor operates continuous surveillance of an upstream
  signing key — the practice survey behind the monitor's rejection.
- OpenSSL's release is GitHub-immutable — verified live: the release API
  reports `immutable: true` for `openssl-4.1.1` — and `gh release
  verify-asset` verifies GitHub's release attestation, measured succeeding
  on the real asset. It attests GitHub's publication, not upstream
  authorization: optional defense in depth, never the primary check.

## 5. Verification depth: what machines must carry

**Three machine checks; everything else human-read.** Evidence:

- The tamper experiment: a generated file was deliberately corrupted in a
  scratch clone. Default-mode re-sync reported only upstream-file drift;
  `--regenerate` reported the tampered file. Regeneration-and-compare is the
  control that catches modified content — it compares against the committed
  tree itself, so it cannot be bypassed by anything upstream of the copy
  step, and it is exactly what the gate executes.
- The reproduction measurement behind the epoch discipline: identical
  inputs produce a byte-identical generated tree across macOS and Linux
  except one line of one file — the `DATE` in `crypto/buildinf.h`, derived
  from `SOURCE_DATE_EPOCH` by `gmtime` — where the hazard is host-specific
  date implementations: BSD `date` leaks invocation time-of-day and GNU
  `date` yields midnight in the host's timezone. The pipeline's actual
  mechanism avoids host derivation entirely: the epoch is converted once
  at pin time and committed in the sidecar as `committedAtEpoch`, so
  regeneration consumes a frozen integer and no host date implementation
  is ever consulted — the epoch being the commit's committer timestamp,
  `%ct`, never the author timestamp or any wall-clock reading, measured
  equal on the 3.6.2 pin: commit `fe686e15…` carries committer timestamp
  1775564277, exactly the sidecar's recorded value — with the two-host gate proving the rest of the
  pipeline immune to the class rather than configured against it. Ambient
  compiler environment (`CC`, `CFLAGS`, and their ilk) does leak host
  facts into generated files — `buildinf.h` embeds compiler flags — and
  the leak is measured, not hypothetical: a regeneration executed with
  `CFLAGS=-DREVIEW_ENV_LEAK_TEST` set, in a scratch clone of `main`,
  completed with no error or warning and left exactly one file changed,
  the `buildinf.h` compiler-flags string losing `-O3 -Wall` and gaining
  the test value — a maintainer with `CFLAGS` exported would commit a
  different `buildinf.h` without any sign of it, and the first notice
  would be the gate's red. The exposure is wider than compiler flags:
  upstream's 4.1.1 Configure reads about twenty-five environment
  variables — `CC`, `CFLAGS`, `CPPFLAGS`, `LDFLAGS`, `CROSS_COMPILE`,
  `AR`, `RANLIB`, `PERL`, `BUILDFILE`, the seven `__CNF_*` names, and
  more — and one of them, `OPENSSL_LOCAL_CONFIG_DIR`, loads additional
  configuration templates, which are Perl code, from whatever directory
  it names. The scrub therefore lives inside the tool rather than in any
  procedure step a maintainer can forget: the tool passes its inherited
  environment through today, and the gate task teaches generation to
  spawn with a constructed fixed environment inheriting nothing —
  `PATH` fixed to `/usr/bin:/bin`, `LC_ALL=C`, `TZ=UTC0`,
  `SOURCE_DATE_EPOCH` and `OSSL_COPYRIGHT_YEAR` derived from the
  sidecar's epoch, `HOME` and `TMPDIR` absent — never a blocklist of
  variable names,
  which upstream's Configure can always outgrow — printing one line per
  variable dropped, recognition-free: the construction names what the
  child receives,
  so what is dropped is known by subtraction and never by a list of
  generation-affecting names, which would itself be the forbidden
  blocklist — so the ignoring is visible
  rather than silent. The gate itself deliberately carries no second
  allowlist: two lists can drift apart, and a gate-side scrub would mask
  a broken tool scrub. It proves the scrub instead, executing the
  pipeline with a generation-affecting variable deliberately set and
  requiring the clean tree regardless — and its first green run against
  the 3.6.2 pin doubles as the proof that scrubbing changes no committed
  byte, the committed tree having already reproduced in a near-empty
  container environment.
- The 3.6.2 reproduction measured end-to-end (2026-12-20): the full
  pipeline in a `swift:6.1-jammy` arm64 container from a fresh clone of
  `main` at `f546050` completed in 57.8 seconds, exit 0,
  `git status --porcelain` empty — the reproduction the gate enforces
  passes against the committed 3.6.2 tree, and it is fast because the
  pipeline builds only the generated files, never OpenSSL itself. Scope
  limits, stated honestly: Linux verification is Docker on Apple Silicon —
  GitHub-hosted runners remain unmeasured, as does Linux x86_64 for this
  3.6.2 reproduction (the x86_64 green in §2's ledger is the 4.1.1 spike's
  own measurement), and the gate's
  first run is that test; and the pin-match step was not exercisable,
  because the commit field it compares lands with T030 — the tool resolved
  the tag to `fe686e15…`, the value that task records.
- The prefetch's measured fetch behavior, and why the pin match extends
  past name equality: `PreSync` reuses the cache whenever `git describe
  --tags --exact-match HEAD` prints the configured ref — a tag *name* —
  and otherwise clones `--depth 1 --branch` that same mutable name, then
  rewrites the sidecar's `sha` and timestamps from whatever it fetched.
  Nothing ever compares the checkout against an independent record: the
  sidecar's fields — including the `lastRegenSha` the drift check trusts
  — are self-certifying bookkeeping of what was copied. Measured against
  the real pin the record is correct today: the sidecar names
  `fe686e15…`, the pinned commit. But correct-by-luck is not verified,
  and the binding is the design's addition — the gate's pin match
  requires the recorded commit to equal the pin's, and the prefetch is
  taught to refuse unless the checkout it prepares resolves to that
  recorded commit and the commit's own timestamp equals the recorded
  epoch, closing the chain from the evaluated signature to the object
  regeneration executes. The same measurement bounds what commit
  identity alone cannot close: the pipeline consumes the checkout's
  working tree, not the commit object — vendir copies the working
  tree's bytes, and regeneration executes its scripts — and a tracked
  edit to `Configure` or a build rule changes neither the commit nor
  its timestamp, while regeneration's own `git clean -fdx` removes
  untracked and ignored files but never tracked content, so an edited
  cache would pass a commit-only assertion with poisoned content
  intact. Inspection-based cleanliness was designed against exactly
  this class — strict status flags, index-flag checks, submodule
  state — and each refinement below remains measured rather than
  hypothetical. An ordinary `git status` omits ignored files, and
  upstream's ignore rules cover exactly the generated paths the sync
  copies, so a payload planted at a non-manifest ignored path copies
  into the vendored tree behind a clean ordinary status; and
  `git update-index --skip-worktree` hides a tracked edit from status
  and diff alike — reproduced locally, an edited file invisible in
  both. Then the inspection design collapsed under a measurement it
  had not anticipated: the maintainer's own git configuration changes
  checkout bytes without touching any object or tripping any leg.
  Two clones of the 4.1.1 tag, one plain and one with
  `core.autocrlf=true`, differ in 5,962 files — `Configure` itself
  gaining 3,965 carriage returns — while the converted clone's status
  reports clean and the commit, the tag signature, and the epoch all
  still match. Line-ending conversion comes from the host's
  configuration, not the repository: upstream's `.gitattributes`
  carries binary markers and export rules but no content filters. No
  inspection of the checkout can see a transformation its own host
  authored, so the pipeline instead removes both halves of the
  problem. It carries no persistent cache for state to accumulate in
  — every run deletes the upstream cache path unconditionally before
  fetching, residue of a crashed run never inspected and harmless by
  construction, the failed run's clone left in place for the
  maintainer to inspect and removed by the next run — and it clones
  with user and system git configuration disabled and no template
  directory, the clone's home redirected at a private empty directory
  and the system attributes file disabled — attributes are not
  configuration, git reading per-user attribute files outside every
  configuration knob, a host `* text eol=crlf` rule measured rewriting
  checkout bytes while configuration isolation already held — so host
  settings cannot reach the checkout at all. The
  shallow exact-tag clone carries everything authentication needs —
  measured against the real upstream at eight seconds, the annotated
  tag object present and peeling to exactly the sidecar's recorded
  commit — and the working tree it materializes is byte-exact by
  construction, upstream's eleven submodule gitlinks (at both pins)
  staying unpopulated because the prefetch never recurses. The cost
  accounting decided the design: the 57.8-second reproduction
  measurement started cold, so the clone is already inside every
  CI-shaped run and persistence only ever accelerates warm local
  reruns — a local-only code path the enforcement environment never
  exercises — while the attack demonstrations the persistent design
  required existed only because cross-run state existed. What the
  pipeline gives up is honest: every local run needs the network,
  including the routine idempotent sync, and an upstream outage
  blocks local regeneration where a persistent cache would not — no
  requirement covers offline operation, and the update guide says so.
  The addition inverts the sidecar's relationship
  to the pipeline entirely: written complete by hand at adoption — ref,
  commit, epoch — it becomes inputs the pipeline verifies and never
  writes. The rewrite machinery is removed rather than left dormant,
  because a write path that exists can fire; the wall-clock fetch
  timestamp no check reads and the redundant ISO timestamp form —
  generation consumes only the epoch — are deleted with it; and the
  drift check the bookkeeping hash supported retires in favor of the
  strictly stronger gate. The timestamp half of the refusal is not
  redundant with the hash half: the commit's own timestamp is fixed once
  the commit is pinned, but the sidecar's epoch is hand-written, and a
  mistyped epoch would otherwise flow into `buildinf.h` reproducing
  green — wrong in the same way on every host, invisible to the gate.
- The deletion differential's first measurement ran before the final
  cache design existed: 28.7 seconds end to end, deleting files in the
  real cache and re-running the whole pipeline. Nothing about that
  measurement needs excusing under the final design — the prefetch
  deletes the cache unconditionally on every run, never inspecting the
  residue, so a measurement that dirtied the cache violated nothing —
  but what it proves is narrower than its shape suggests: the 4.1.1
  property that the tag-only files are unreferenced, not the final
  mechanism, whose disposable-copy design had not been written yet. The
  adoption-test mode therefore statically refuses overlap with the vendored
  upstream roots or the three support directories before any regeneration
  executes upstream code, performs the normal verified prefetch and baseline
  regeneration unchanged, validates every listed path as a tracked regular
  file, copies the verified checkout to a disposable directory, deletes
  there, and reuses the tool's own generation implementation with the output
  destination parameterized — the seam
  already present at `Configure.regenerate(repoRoot:cacheURL:sourceDateEpoch:)`,
  whose cache location is a parameter while the destination copy into
  `Sources/` is not yet. Configure and make failure in the copy report a
  consumed tag-only path with the failing step named, distinct from a
  byte-different output tree. The verified cache is never mutated and never
  restored, so there is no sanctioned dirty-cache path and no restore step
  to get wrong.
- Strict machine parsing was costed, not assumed away: the abandoned
  general archive-inspection implementation grew to roughly 3,000 lines
  against a 750-line estimate — verification code that itself needs review
  and tests. That evidence still rejects a general tar parser. It does not
  reject the narrow inspector now measured in §4, which is small precisely
  because it refuses every shape outside OpenSSL's measured publication
  form, and which expresses a boundary shell cannot honestly express:
  effective pax paths, strict record framing, entry types, collision order,
  and end-marker behavior before any extraction. The same distinction
  governs the audit and key-distribution tooling. It normalizes evidence a
  reviewer cannot reliably transcribe — compiled-source and disabled-feature
  lists from upstream's evaluated build data, and clock-stable key fields
  from gpg's colon output — but prints lists and exits zero, never a
  pass-or-fail verdict. Verdicts stay with the three machine checks and the
  human reviewer. Shell string manipulation remains unacceptable for the
  signature transcript — a hand-rolled parser of a fail-closed security
  gate is exactly where spliced evidence would hide — which is why that
  evaluation stays in the compiled, test-covered helper.
- The sibling-project comparison, honestly taken: neither sibling vendoring
  pipeline verifies signatures, and neither has performed an upstream bump
  since migrating; one abandoned a 1,596-line check script for a ~60-line
  workflow. Their lock files do record upstream commit SHAs — vendir's own
  bookkeeping of what it fetched — but nothing ever checks those records
  against an independent source, so the bookkeeping is self-certifying:
  it documents what was copied without verifying any of it. This
  repository's lock file is the content-free one, for a structural reason:
  the pipeline prefetches into `.vendir-cache/` and vendir copies from
  that local directory, so no remote fetch exists for the lock to record,
  and provenance lives in the pin metadata instead. The siblings remain
  evidence that verification depth beyond adoption-time checking is not
  industry practice even among security-sensitive consumers — and this
  design still exceeds their posture on every axis.
- Why the audits survive as human-read rather than vanishing: the
  selection-coverage hazard is structural — both sides of the reproduction
  share the committed filters, so a file the filters omit reproduces green
  on an incomplete tree — and measured (the `ssl/ech/` gap, §2). The
  algorithm-surface audit is equally measured: the 4.1.1 generation carries
  all 21 constitution-required disabling macros *plus eight new ones*,
  including `OPENSSL_NO_CT_VALIDATION` — a developer-instrumentation gate,
  not Certificate Transparency (§6) — drift that only a diff surfaces.
  The migration-scale file audit shows why the evidence is generated rather
  than transcribed. With the inventory unit defined exactly — regular-file
  payload member paths, the release-root prefix stripped, directory entries
  excluded — 3.6.2→4.1.1 carries 570 newly published regular files (593
  payload member paths when the 23 new directories are included, the source
  of the earlier count discrepancy). Of the 107 new `.c` files under
  `crypto/`, `ssl/`, and `providers/`, 79 are compiled upstream and
  vendored, one is compiled upstream and not vendored —
  `providers/implementations/rands/seed_src_jitter.c`, the single file
  requiring a reviewer verdict — 23 are not compiled upstream and not
  vendored, and four are vendored despite upstream not compiling them, the
  dead-file class the gate's compiled-source scan refuses. The four
  reconcile with the closure passage's single added positive below: three
  of the four — `pbkdf1.c`, `pvkkdf.c`, and `template_kmgmt.c` — are
  newly published rather than new to the tree, generated from `.c.in`
  templates at 3.6.2 (whose tarballs ship no `.c` of them at all, the
  templates themselves retiring in 4.1.1) and already counted in that
  pin's dead weight, so `sha3_x4_avx512vl.c` is the only dead file the
  4.1.1 tree adds. Across the whole
  tree, not merely new files, the compiled-but-not-vendored set at the
  4.1.1 pin is small enough to commit as that pin's reviewed
  intentional-omissions reference: ten files — seven `crypto/evp/e_*.c`
  wrappers for disabled ciphers, `rand_win.c`, `ssl_rsa_legacy.c`, and
  the jitter file. This is the 4.1.1 count and differs from the
  committed scan pin by construction: the committed pin is measured at
  3.6.2, where the engine machinery 4.x removes still exists — its
  eleven entries, `engines/e_capi.c` among them, are enumerated in the
  closure-oracle passage below. The evaluated
  disabled-feature comparison is likewise small because it reads
  `configdata.pm` rather than diffing `Configure` source: fourteen lines,
  surfacing `ec_explicit_curves`, `tls-deprecated-ec`, and `atexit` as
  upstream-default-disabled in 4.1.1 and the disappearance of `ssl3` and
  `ssl3-method` with the removed protocol. The audit's limits are explicit:
  headers and `.inc` files are outside the compiled-source inventory and
  still need sorted-list comparison; the disabled-set measurement is from
  the macOS production target even though the compiled-source inventory
  matched across the five measured targets earlier; and the outputs are
  evidence lists, never machine verdicts.
- The closure oracle the FR-008 correspondence assertion becomes,
  reproduced on the signature-verified tarballs with production flags
  in a scrubbed environment: the recursive source closure rooted at
  `libcrypto` and `libssl` — the two roots load-bearing because the
  legacy provider builds as a loadable module whose files must stay
  outside — spans 971 `.c` files at 4.1.1, and the vendored tree
  carries dead weight outside it: thirteen files at 4.1.1
  (`LPdir_unix.c`, `ncbc_enc.c`, four `cipher_des*.c`,
  `ml_common_codecs.c`, `pbkdf1.c`, `pvkkdf.c`, `template_kem.c`,
  `template_kmgmt.c`, `rand_cpu_arm64.c`, `sha3_x4_avx512vl.c`),
  twelve at 3.6.2 (the same minus `sha3_x4_avx512vl.c`), with nothing
  else in the tree referencing their symbols. The closure is
  target-independent while `no-asm` holds — the identical set across
  the five measured upstream targets — so the macOS and Linux jobs
  scan one set. Two of the twelve are false positives of a mechanical
  sort: `LPdir_unix.c` and `ncbc_enc.c` are vendored and compiled
  transitively, `#include`d by `o_dir.c` and `cbc_enc.c` rather than
  compiled standalone, which is why the scan subtracts the package's
  own compile exclusions — leaving exactly ten positives at the 3.6.2
  pin, the debt ledger's initial entries, keyed by upstream-relative
  path with generated files named at their generated paths. The reverse
  direction is measured with the same exactness, through the scan
  implementation's own arithmetic against the real 3.6.2
  production-flags `configdata.pm`: closure 977 members, vendored keys
  976, positives exactly the ten ledger entries, and omissions exactly
  eleven — the seven disabled-cipher wrappers `crypto/evp/e_{aria,bf,
  cast,idea,rc2,rc5,sm4}.c`, `engines/e_capi.c`,
  `providers/implementations/rands/seed_src_jitter.c`,
  `providers/implementations/rands/seeding/rand_win.c`, and
  `ssl/ssl_rsa_legacy.c` — the intentional-omissions pin's entries,
  exact equality in both directions being what makes a loosened
  copying exclusion a refusal rather than a green reproduction. The
  cleanup cannot be partial repair at the current pin: `pbkdf1.c`,
  `pvkkdf.c`, and `template_kmgmt.c` are generated from `.c.in`
  templates on 3.6.2 rather than copied, so copying exclusions cannot
  remove them — the whole repair defers to the swap, whose exclusions
  then make all removals plain, and the ledger mechanism itself is
  deleted there so the exception list cannot outlive the debt.
  Mechanically the extraction is a small project-owned Perl
  serialization embedded as a constant in the vendoring tool's Swift,
  handed the `configdata.pm` path as an argument — never interpolated
  into the program text — and printing the `%unified_info` build graph
  as JSON for the tool's tested Swift walker. Loading that file is not
  inert: measured directly, a bare evaluation of the 3.6.2
  `configdata.pm` pulls six upstream modules into the Perl interpreter
  at compile time — `OpenSSL::Config::Query`, `OpenSSL::Template`,
  `OpenSSL::Util`, and `OpenSSL::fallback` from `util/perl`,
  `Text::Template` from `external/perl`, and `gentemplate` from
  `Configurations` — because Perl processes `use` statements at compile
  time regardless of the runtime guard around the file's interactive
  half, and the file's own `use lib '.'` places the process working
  directory on the module search path while it loads. The evaluation
  therefore happens only after authentication, with the verified
  checkout as the working directory and nothing else — and the walk
  itself is proven rather than trusted: the Swift walker was measured
  set-identical against the Perl extraction it replaced on the real
  3.6.2 configuration, both producing the same 977-file closure in
  byte-identical sorted order. Because the
  oracle exists only after Configure has run, the pipeline's ordering
  contract is three refusal stages: signature, pin, and sidecar
  refusals before any upstream execution; the closure refusal after
  Configure and before make, nothing copied; reproduction refusal
  after make when the tree differs.
- Generation is not time-invariant upstream, and the failure was
  measured rather than anticipated: 4.x generates its error tables
  through `util/mkerr.pl`, which writes the wall-clock year into
  copyright lines with no reference to `SOURCE_DATE_EPOCH`, so
  reproduction of any pin fails the first January after its adoption
  year. Measured with the Perl clock shifted 366 days forward on the
  4.1.1 spike: 108 generated files change, exactly one copyright line
  each — 107 of them mkerr output, the 108th `crypto/objects/obj_dat.h`,
  whose generator reaches the clock through a git-less fallback because
  one of its inputs is itself generated and untracked. Shifted clock
  plus `OSSL_COPYRIGHT_YEAR=2026` leaves 107 changed — the hook covers
  only the six generators that read `OpenSSL::copyright`, and mkerr is
  not one of them — while real clock plus the hook is a zero-change
  no-op, the byte-for-byte evidence that setting it costs nothing at
  the current pins. The repair is therefore two-part: the copy step
  clamps down to the pin epoch's UTC year every year a generated
  file's copyright line carries adjacent to the marker — range
  end-years, start-years, and bare years alike, because no generated
  output can
  legitimately carry any copyright year later than the release that
  produced
  it, upstream being unable to ship static text from the future, and
  with the adjacency itself the false-rewrite defense: unanchored, the
  pattern rewrote measured non-year numeric content on copyright lines
  (`RFC 8446-8447` becoming `RFC 2026-2026`), so years appearing later
  in the line behind holder text stay untouched by design, and
  a no-op against both existing trees since both pins carry a 2026
  epoch in a 2026 generation — and the constructed environment sets
  `OSSL_COPYRIGHT_YEAR` to the same year, closing the too-low case the
  clamp cannot raise. The clamp repairs only copyright lines, so a
  future generator writing a date in any other form would pass it
  silently; the adoption-time evidence therefore includes one
  regeneration under a clock shifted a year forward requiring a
  byte-identical tree, the shifting shim — twelve lines of Perl —
  living in the test path only, never in production generation.
- The constructed-environment measurements behind the scrub's exact
  shape: with `PATH` fixed to `/usr/bin:/bin`, `HOME` and `TMPDIR`
  absent, `LC_ALL=C` and `TZ=UTC0`, the full 259-file generated set
  of 4.1.1 completes byte-identical on macOS — the scrubbed
  environment needs nothing beyond the fixed values, and no
  generation-affecting variable need survive. Generation itself
  compiles nothing: all 96 generation recipe lines invoke Perl, though
  Configure still probes a compiler with `$cc -dM -E -x c /dev/null`,
  so a usable `cc` must exist in the fixed `PATH`. The boundary's
  named exception is the macOS developer directory: the compiler
  shim's selected path remains a host input, measured not to affect
  output here, and the policy names it outside the boundary rather
  than pretending the toolchain is pinned.
- The toolchain trust matrix, and why the runner supply is trusted
  rather than pinned: generation's output-affecting tools — Perl and
  make, never the compiler, since generation compiles nothing — are
  compared across two independently supplied hosts on every gate run,
  so drift turns the gate red rather than producing silently wrong
  bytes. The hosts are less diverse than the matrix suggests, honestly
  stated: macOS system Perl and the jammy container are both 5.34
  vintage, and the independence evidence for the Perl layer is a
  single measured run in which 5.34 and 5.38 produced identical
  output for all 259 generated files at 4.1.1 — one run, never
  repeated by the gate. The one verdict-sensitive tool is gpg, and
  behavior rather than supply is what controls it: the scheduled
  real-pipeline run verifies the real pinned tag against a keyring
  lacking the signer, and the real tag object with one byte changed
  against the correct keyring, both requiring refusal — because
  without those cases a wrongly-accepting gpg would turn nothing red,
  the transcript-level verifier tests never executing gpg itself. The
  existing supply already floats before any decision: `macos-26`
  image contents mutate continuously, `ubuntu-latest` is a floating
  alias, `swift:6.1-jammy` floats within its patch series, and macOS
  cannot be containerized at all — so pinning buys availability, not
  correctness, on at most half the matrix. What every run logs
  instead: gpg, git, Perl, make, vendir, and Swift versions, the
  hosted runner's image version, and the resolved digest of the
  container image, turning "the tag moved" into a recorded fact
  without manual digest bumps.
- The repository's action-pinning surface, measured for the lockfile
  decision: exactly one direct action dependency exists across every
  workflow — `actions/checkout`, a compiled node action with no
  transitive action dependencies — currently inconsistent, six
  floating `@v6` uses against two SHA-pinned uses at `v6.0.2`.
  `.github/workflows/actions.lock` would add transitive coverage,
  numeric repo-identity binding, and runner-verified provenance, but
  its transitive coverage is worth zero against a non-composite
  single dependency, it does not cover container images — the gate's
  largest floating supply — and the tool is pre-1.0, a poor fit for
  the one workflow that must stay boring. The uniform decision: pin
  all six floating uses to the commit the pinned two already record,
  with a written revisit trigger — adopt the lockfile when a second
  action or any composite action enters the dependency surface, or
  when the tool reaches 1.0.

## 6. OpenSSL 4.x feature policy

**Upstream defaults, with constitution-gated exceptions documented case by
case; consumer-facing feature subtraction through Swift package traits is
rejected as architecturally impossible.** The inventory was measured rather
than assumed, and the decision table in [spec.md](./spec.md) records the
outcomes:

- Genuinely new default-enabled surface in 4.x, audited against upstream's
  own change records: Encrypted ClientHello (new
  public header `ech.h`, absent from the vendored 3.6.2 tree, with `no-ech`
  opt-out — measured default-on in 4.1.1) together with its grease options
  (`SSL_OP_ECH_GREASE`, `SSL_OP_ECH_GREASE_RETRY_CONFIG` in the 4.1.1
  headers); general TLS GREASE (`SSL_OP_GREASE`, RFC 8701, new in 4.1 —
  opt-in injection of reserved values against ecosystem ossification);
  DTLS 1.3
  (`DTLS1_3_VERSION` appears nowhere in upstream 3.6.2 and exists in 4.1.1);
  negotiated FFDHE key exchange for TLS 1.2 (RFC 7919, new in 4.0 — the
  groups already sat in the default advertisement; what changed is
  TLS 1.2's ability to use them); cSHAKE (SP 800-185); and three new
  key-derivation families — IKEv2, SNMP, and
  SRTP — measured present in the 4.1.1 generation's name registry
  (`core_names.h` gains exactly `OSSL_KDF_NAME_IKEV2KDF`,
  `OSSL_KDF_NAME_SNMPKDF`, and `OSSL_KDF_NAME_SRTPKDF` over the vendored
  3.6.2 snapshot) with their implementations compiled in the provider.
  Additive inert APIs arrive in the same releases — DTLS listener
  configuration, Ed25519/Ed448 certificates in DTLS 1.2, new X.509 and CMS
  verification flags — all reachable only by explicit invocation. The
  RFC 8998 surface (`sm2sig_sm3`, `curveSM2`, the SM4 cipher suites) is
  new default-on upstream surface that never reaches compilation here:
  the constitution-gated `no-sm2`/`no-sm3`/`no-sm4` exclusions predate it.
- ECH's standards position, verified against the IETF record: published as
  Proposed Standard RFC 9849 after eight years of development, deployed at
  scale — Firefox and Chrome client-side, Cloudflare server-side, with
  implementations in OpenSSL, BoringSSL, and rustls — so it is mainstream
  standardized surface, not experiment. It is strictly opt-in at runtime: a
  consumer must deliberately configure it, so existing consumers are
  unaffected. It is also the headline capability the migration exists to
  deliver, and the original specification promised it to consumers.
- DTLS 1.3 is the significant item that is *not* inert: version negotiation is
  automatic, so consumers speaking datagram TLS will negotiate 1.3 with
  capable peers without changing any code. It is RFC 9147 standards-track
  and a security improvement, so adoption is the honest decision — but the
  decision cannot hide behind inertness, which is why the table documents
  it as a consumer-visible behavior change. TLS 1.2's negotiated FFDHE
  (RFC 7919) is the lesser second: it alters negotiation only for
  legacy-protocol connections, and only when the peer prefers the
  finite-field groups upstream's advertisement orders last — real enough
  to document, too marginal to gate on.
- Certificate Transparency needs no decision because nothing about it
  changed: the implementation (`crypto/ct/`, `ct.h`) is compiled in the
  vendored 3.6.2 and remains compiled in 4.1.1, the constitution lists CT
  among the required API surfaces, and upstream's 4.x change records
  neither deprecate nor remove it. The macro `OPENSSL_NO_CT_VALIDATION`
  in the generated configuration is unrelated despite the name: it gates
  `ct-validation`, a developer-only build mode instrumenting constant-time
  code for valgrind memory checking — Configure probes for
  `<valgrind/memcheck.h>` when the mode is explicitly enabled and
  hard-fails without it. Default-off upstream, so the macro's presence is
  stable across generation hosts and no consumer-facing surface is
  affected.
- Not new: QUIC (default-enabled since 3.2, already enabled in the vendored
  3.6.2 build); HPKE (`hpke.h` already present in 3.6.2).
- Pre-existing surface reviewed for behavior change rather than novelty:
  TLS 1.3 PSK and 0-RTT resumption, compiled in both versions — upstream's
  4.x change records carry no negotiation or acceptance-behavior change
  for them, so the review found none to document.
- Explicit (non-named) curve parameters (`ec_explicit_curves`): the measured
  4.1.1 generation carries `OPENSSL_NO_EC_EXPLICIT_CURVES` with no project
  flag — upstream's own tightening, compiling the X9.62 explicit-parameter
  form out of key and certificate handling. The form is essentially unused
  in real-world certificates and keys, which is what makes upstream's
  direction costless to adopt: nothing a consumer plausibly holds depends
  on it.
- Process-exit cleanup (`atexit`): upstream removed libcrypto's automatic
  `atexit()` cleanup in 4.0 and retains `no-atexit` only as an inert
  compatibility spelling, so the evaluated 4.1.1 disabled set carries
  `atexit=default` even though there is nothing left to enable. Operating
  system process teardown now reclaims the global data; upstream notes that
  leak detectors can report reachable memory at exit and that applications
  wanting quiet reports may call `OPENSSL_cleanup()` explicitly. That is a
  behavior note for consumers, not a feature decision the project can or
  should reverse.
- The post-quantum row's evidence lives in §5 rather than here: the 4.1.1
  generation carries all 21 constitution-required disabling macros,
  measured — the verification the decision table's "verified at every
  adoption audit" phrase operationalizes through FR-011's surface diff.
- Default-disabled upstream, so no decision is needed: TFO, KTLS, SCTP,
  compression, `sslkeylog`, weak ciphers, and — newly tightened in 4.x —
  deprecated elliptic curves in TLS negotiation (`tls-deprecated-ec`).
- Upstream's dependency cascades resolve some interactions for free: the
  project's `no-blake2` already cascades to disable Argon2 in both versions.
- Forced removals (no choice exists): engines and SSLv3 are gone in 4.0,
  with the evaluated `ssl3` and `ssl3-method` disable entries disappearing
  because the surface itself no longer exists.
- Distribution practice confirms the shape: Debian's packaging of the
  OpenSSL 4.0 alpha disables exactly the same small legacy set it has
  carried for a decade (`no-idea no-mdc2 no-rc5`) and nothing else — riding
  upstream defaults behind a small documented exception list is what a
  library serving unknown downstream consumers does, and the constitution's
  algorithm-selection policy is already exactly such a list. The
  least-functionality principle (NIST 800-53 CM-7, ENISA guidance) targets
  systems with a defined task; this package deliberately ships raw bindings
  for consumers it cannot enumerate, so its level of application is the
  algorithm family, where the constitution already applies it.
- The trait investigation produced a correction rather than a design.
  SwiftPM's documented contract is that traits are strictly additive and
  union graph-wide, while OpenSSL's feature macros are negative
  (`OPENSSL_NO_X` *removes* surface): an opt-out trait violates the contract
  directly and strips API from every dependent at once, and no additive
  trait can enlarge the compiled ceiling. Feature selection is therefore
  generation-time and uniform for all consumers; `swift-secp256k1`'s
  positive-macro module pattern does not transfer, because its macros
  compile additional self-contained modules in rather than carving surface
  out.

## 7. Generated-configuration correctness

The evidence base for the post-migration correction (tasks T006/T036),
measured on real 4.1.1 output: identical flag sets configured as
`darwin64-arm64-cc`, `linux-x86_64`, `ios64-xcrun`, and `linux-arm64ilp32`
produce `configuration.h` files differing only in the OS-identity macro,
`OPENSSL_NO_ASYNC` (iOS targets), the bignum-width selection, and `RC4_INT`;
`dso_conf.h` differs only in `DSO_EXTENSION`. Everything else is
byte-identical. The defects of the current fixed-`darwin64-arm64-cc` output:

- `OPENSSL_SYS_MACOSX` is baked into the public header, so Linux compile
  units see it alongside the auto-detected `OPENSSL_SYS_LINUX` — wrong
  input to any code that inspects it, now and as upstream evolves.
- `SIXTY_FOUR_BIT_LONG` asserts `unsigned long` is 64-bit. Apple Watch
  hardware (`arm64_32`) is ILP32 — 32-bit longs — so bignum arithmetic is
  silently wrong on device. Crucially, watchOS *simulator* is LP64: the ABI
  split happens inside one SwiftPM platform, so no `.when(platforms:)`
  condition can ever express it. Overriding the width selection to
  `SIXTY_FOUR_BIT` (`unsigned long long`, 64-bit on every supported ABI) —
  the width configuration upstream itself uses on 64-bit Windows —
  eliminates the variance instead of dispatching it.
- `RC4_INT` is the field type of the *public* `RC4_KEY` struct, and the
  stock `linux-arm64ilp32` target carries `RC4_CHAR` — which is why the
  correction does not adopt that target. Inheriting `linux-x86_64` keeps
  `RC4_INT` the `unsigned int` the current configuration already emits, so
  neither a silent layout change nor a generation-time `RC4_INT`
  normalization arises at all.
- The width correction changes a public type on every platform, not just the
  broken one: `BN_ULONG` becomes `unsigned long long` where LP64 platforms
  previously had `unsigned long` — width and range identical, type identity
  not (Swift imports `UInt` versus `UInt64`, and strict C consumers get
  incompatible-pointer diagnostics). The correction task decides between the
  uniform type and a compiler-conditional width block keyed on `__LP64__`
  with the consumer inventory as evidence.
- Moving the identity macro out of the baked header is consumer-visible:
  `Package.swift` compile settings do not propagate to dependents, and
  `e_os2.h` auto-detects Linux but no Apple platform — so a raw-C consumer
  such as `swift-tor` would see *no* identity macro at all after the fix.
  The honest restoration is a compiler-conditional identity block or a
  documented consumer requirement, decided with the `swift-tor` inventory.
- The platform mapping must be exact, not familial: upstream emits
  `OPENSSL_SYS_MACOSX` for macOS only, `OPENSSL_SYS_iOS` for iOS, and has
  *no* tvOS, watchOS, or visionOS targets at all — silence is upstream's own
  answer there, pending the consumption audit.
- The one irreducible macro is `DSO_EXTENSION` — an unguarded string
  literal, `.so` where Apple platforms need `.dylib` semantics — decided
  with module-loading policy evidence in the correction task.

Alternatives rejected: status quo (silent cryptographic corruption on
watchOS hardware is not a documentation problem); Node.js-style
per-architecture copies with preprocessor dispatch (a documented heavy tax
Node pays because it ships assembly across a huge matrix — the measured
delta here is four macros with `no-asm`); normalization-only patching
(unnecessary once the correct typedef is universal and the guarded macros
are externally supplied).

## 8. Validation depth

**Both upstream-reference validation and downstream `swift-tor`
validation.** Evidence:

- Every distribution that rebuilds OpenSSL runs its test suite as a build
  gate, and upstream recommends it before production use — but the naive
  integration is a silent no-op under this project's flag set: the
  production Configure flags include `no-apps` and `no-tests`, and the
  former cascades to the latter, so a `make test` in the generation tree
  runs nothing and certifies nothing. The validation build is therefore a
  separate, host-native, test-enabled Configure+build, physically isolated
  from the production generation (a second in-source Configure would
  overwrite the production output). What it certifies: the upstream release
  is self-consistent on a real host. What it does not: the vendored
  configuration, the SwiftPM build, or any platform behavior — those are
  the package matrix and the downstream job. The measured cost on the spike
  host was tens of seconds for the build and about a minute for the suite —
  cheap enough that no tiering decision is needed for adoption-time use.
- Reverse-dependency validation is the established practice for exactly
  this failure mode: Debian's Britney blocks library migration when any
  dependent's tests regress; Fedora's Testing Farm runs downstream suites
  as pull-request checks. The implicit contract of the raw
  `libcrypto`/`libssl` products lives in `swift-tor`'s C code — the
  removed-API and integration-class breakage that in-repository coverage,
  which exercises only the thinnest slice of the raw surface, cannot catch.
  One consumer is one continuous-integration job, so the sustainability
  caveats of ecosystem-scale fleets do not apply. The spike measured it
  green on macOS — `Build complete!` with all suites passing.
- Published vectors (Wycheproof, NIST CAVP) remain the constitution's
  Principle II commitment where exercised surface changed, anchored to
  Exception E3 rather than expanded here.

Alternatives rejected: existing continuous integration only (structurally
blind to the raw surface); upstream-reference-only or downstream-only (each
catches a disjoint failure class — input incoherence versus vendored-reality
breakage).

## 9. Rejected alternatives

**Verification-infrastructure-first sequencing** — the original
specification's ordering, seventeen preparatory pull requests gating the
swap. Rejected on the spike's direct evidence:
none of them was needed to make 4.1.1 build, test, and reproduce — they
gated by decision only — while every month of sequencing was a month
shipping a backend upstream stopped supporting. Running an end-of-life
cryptographic library is itself a security defect; the queue's marginal
assurance could not justify extending that exposure. What survives of the
queue's substance is folded into the migration path (the gate, the downstream
job, the probes) rather than lost.

**The plain-command runbook and vendoring-tool retirement as part of this
migration** — deferred, not disproven. The design analysis remains sound and
is preserved for the future specification whose triggers the plan records:
generation inside the verified checkout *before* copying measured at seconds
(`make build_all_generated` 17 s, sync 8 s, exact-tag shallow clone 10 s);
vendir's native `git:` fetching measured unsuitable (fetches all tags, large
test-only submodules, and no opportunity to generate before copying); the
extraction location deliberately reuses `.vendir-cache/openssl` so the
copying configuration needs no path change; the generated set measurably
unstable across versions, making any hand-kept manifest brittle exactly at
migration time; the desync argument that machine-readable pin metadata must
carry the flag set; and the project-local `Placeholder` stubs — the three
of the four under managed paths that vendir would wipe. The reordering simplification — generate-then-sync deleting the
manifest entirely — was confirmed to yield the same tree. None of this is
load-bearing for the migration, and the retirement decision now belongs to
the future specification the triggers summon.

**Tarball as the vendoring source of truth** — the distribution-standard
shape, and the original specification's anchor — rejected for the reasons
[ADR 0005](../../ADRs/0005-vendoring-verification-architecture.md) records:
the existing constitutionally-permitted pipeline is git-based, and forcing
the tarball route would have reintroduced the sequencing cost the evidence
showed unnecessary. The tarball retains its role as the adoption-time
cross-check, where its direct signature covers the SHA-1 exposure.

**Strict machine parsing for every verification surface, the scheduled
keyring monitor, and the deep validation-helper roadmap** — rejected per §5
and the decision record: the reproduction gate is the control that catches
tampering, the parsers duplicate reviewer-read output at measured cost, no
mainstream distributor runs continuous key surveillance, and scheduled
continuous integration can silently disable — an alarm that can be off
without anyone noticing is worse than an honest absence.

**A long-lived integration branch, side-by-side dual copies, and partial
migration** — all rejected on the original evidence, unchanged: the source
replacement is a correctness boundary because upstream configures, tests,
and releases the tree as one; two copies in one link graph produce
static-link symbol collisions with no clean coexistence story; and the
atomicity boundary must be the commit or pull request, never the vendir
invocation, since vendir replaces each managed directory independently.
`swift-nio-ssl`'s vendor-bump shape — mechanical commits apart from
handwritten repair — remains the reviewed model the migration's commit
structure follows.

## 10. Preserved for the update-automation specification

*This section is reference for the future feature the plan defers, not part
of this feature's design. The GitHub constraint analysis was expensive to
establish and is largely accurate still.*

The investigated design center was `GITHUB_TOKEN`-opened pull requests with
a personal access token only as escalation — never validated, and simplified
in prospect by documentation published since: `pull_request` events of the
`opened`, `synchronize`, and `reopened` types *do* create workflow runs when
`GITHUB_TOKEN` creates or updates the pull request, but the runs start in an
approval-required state a user with write access releases with one click.
Since a maintainer must review every update proposal in person regardless,
that click is nearly free, and the future automation spec should be
substantially simpler than the design first investigated. The further
documented constraints that shape it: checks from `workflow_dispatch` runs
do not satisfy required checks in a branch ruleset — only
`push`/`pull_request`-family events count; creating pull requests with
`GITHUB_TOKEN` at all requires the repository or organization setting, a
permission broadening the Actions policy requires to be justified; and
least privilege forces a job split in which the job executing untrusted
upstream build code holds no write token while the job creating the pull
request never executes upstream code — with the vendored trees crossing the
boundary as integrity-manifested artifacts, the committed base pin as the
only trusted input, and Configure-flag, fingerprint, or copier changes
refused crossing because those are decisions automation may never make. The
mechanical boundary rules are preserved with it: crossing artifacts are
restricted to the vendored trees by an exact path allowlist that rejects
`.git*` at any depth and any `..` component, the automation branch is
asserted before any push, and pull-request bodies are templated rather
than composed from upstream-controlled content. The
deeper backstop remains the reproduction gate itself, triggered on the
pull request: it regenerates independently from the pinned inputs and fails
on any divergence.
