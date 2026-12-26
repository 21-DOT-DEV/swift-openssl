---
adr: 5
title: Vendoring verification compressed to a signed-tag trust anchor, three machine checks, and human review
status: Accepted
date: 2026-12-20
---

## Context

The package vendors OpenSSL source into the repository, so every input must
be pinned in reviewable metadata and cryptographically verified before use,
and the vendored trees must reproduce byte-for-byte from the pinned inputs.
The migration specification for OpenSSL 4.1.1 originally designed a deep
verification apparatus ahead of the migration: a plain-command runbook
replacing the vendoring tool, strict machine parsers for pin metadata,
archive entries, key distribution, and divergence audits, and a scheduled
key-freshness monitor. Two bodies of evidence then arrived. A spike executed
the migration on the existing vendoring tool — modified only where the
breakage it inventoried forced a change — with build, tests, and
byte-identical reproduction green on macOS and Linux, demonstrating that
none of the planned infrastructure was a technical gate, while the vendored
3.6 series sat out of upstream support. And a controlled experiment showed
which control actually catches tampering: a tampered generated file
committed in a scratch clone was reported by regeneration-and-compare, not
by any metadata check. Meanwhile the strict-parser approach measurably
ballooned — the archive-inspection slice alone reached roughly 3,000 lines
against a 750-line estimate — and a survey of distribution practice (Arch,
Gentoo, Debian, rpm) found universal verification *at adoption time* and no
continuous key surveillance anywhere.

## Decision

1. **Trust anchor: the OpenPGP-signed git tag, cross-checked at adoption
   against the direct-signed release tarball.** The gate verifies the tag's
   signature in an isolated keyring holding only the pinned OpenSSL primary
   key, with strict transcript evaluation by the committed verifier helper
   (`Development/Vendoring/Verifier`). OpenSSL signs its release tags in
   practice — measured on both `openssl-3.6.2` and `openssl-4.1.1` — even
   though its published signing policy only promises archive signatures.
   Because the tag binds content through git's SHA-1 object chain, every
   adoption of a new version additionally cross-checks the tag commit's
   full tree against the extracted tree of the signature-verified release
   tarball — whose signature, unlike the tag's, covers the bytes directly.
   The archive's SHA-256 is computed at the same step: recorded as the
   adoption's anchor when the candidate is new, compared against the
   pinned anchor when re-verifying an already-adopted version, a mismatch
   refusing the step — the pin's one binding outside git's object chain.
   The comparison enumerates the tag commit's tree with `git ls-tree`,
   never `git archive`: export-ignore attributes are read from the tree
   being archived, so a substituted tree would control its own exclusions
   and could hide files the vendoring checkout would still consume. The
   diff is read in two tiers: any entry at a path the pipeline consumes
   refuses the adoption outright, and every other entry must classify as
   upstream's publication machinery — repository metadata, development
   tooling, submodule entries — whose membership upstream measurably
   evolves between releases, so novel entries inside those benign
   categories are examined individually and the recorded reference sets
   updated deliberately rather than enforced as fixed equality. What the
   pipeline consumes is measured, never derived: an exact generation-input
   closure cannot be computed from upstream's evaluated build data,
   because `configdata.pm` measurably omits the Perl modules and
   entry-point files whose inclusion would matter most — so consumption
   is proven by the deletion differential recorded in FR-012 (regeneration
   in a disposable copy with every tag-only file removed, byte-identical
   output required, non-regular non-gitlink tag-only entries refused
   outright, and the static refusal for the vendored roots and the three
   support directories applied before any regeneration executes upstream
   code; a Configure or make failure is read as consumption rather than
   tool breakage). This is one supervised step per
   adoption, never an unattended extraction.
2. **Exactly three machine checks.** Strict signature evaluation (the
   helper — shell cannot parse the status stream safely); byte-for-byte
   reproduction (`swift run VendirSync --regenerate` followed by a clean
   `git status`, enforced in continuous integration on macOS and Linux);
   and the pin match, whose full shape is: the fetched tag object and
   the commit it peels to must equal the recorded SHAs, and the
   pipeline's operational inputs — the sidecar's ref, the sidecar's
   recorded commit SHA, the tool's Configure flag set — must agree
   with the pin metadata, and the flag set's correspondence to
   `vendir.yml`'s exclusion patterns must hold — the one input
   agreement reproduction cannot see, production and reproduction
   reading the same filters. Because names do not bind objects — and
   commit identities do not bind working-tree bytes, which are what the
   pipeline actually consumes — authentication is bound to construction
   in a single public entry point: the cache path is deleted
   unconditionally before every fetch — the residue of a crashed run
   never inspected, never trusted, harmless by construction — guarded by
   the one shape an uninspected recursive delete permits, an allowlist
   requiring the cache to sit strictly beneath the repository's
   designated `.vendir-cache` root, because the cache lives inside the
   repository by design and every descendant-shaped blocklist still
   permits deleting the repository's own `.git`; then the pinned tag is
   cloned shallow and fresh with user and system git configuration
   disabled, the clone's home redirected at a private empty directory
   and the system attributes file disabled; and only then do the
   verification legs run, in the same call that mints the
   verified-checkout token generation requires. Verification of a cache
   the pipeline did not just make is verification of whoever controlled
   it beforehand, so there is no public verify-without-clone: freshness
   is a fact of the API, not a convention callers arrange. The object
   legs — the fetched tag object equal to its recorded SHA and peeling
   to the recorded commit, the checkout resolving to the sidecar's
   recorded commit, the commit's own committer timestamp equal to the
   sidecar's recorded epoch, the hand-written input generation consumes,
   verified rather than trusted — are the verification. Inspection
   survives only as cheap secondary tripwires on the fresh clone —
   porcelain status empty including ignored entries, every index entry
   unflagged — because a host line-ending conversion is invisible to
   any inspection of the tree it authored (`core.autocrlf` measured
   altering 5,962 files between two clones of the same tag while
   commit, signature, and epoch all still matched; the per-user
   attributes file measured reproducing the same rewrite with
   configuration already isolated), and because a tracked edit hidden
   behind `--skip-worktree` reports clean under every status and diff
   the host can run. Construction is the control; the tripwires merely
   cost a crafted cache one more thing to hide. The sidecar is
   inputs, never outputs: written complete at the human adoption step,
   the pipeline's rewrite machinery removed, the wall-clock and
   bookkeeping fields it wrote abolished, and the local drift check they
   supported retired in favor of the reproduction gate, the strictly
   stronger control. Everything else — the divergence audits, pin-field
   inspection, the per-bump keyring comparison — is human judgment
   reading evidence, two surfaces of which first-party tooling
   normalizes because shell transcription measurably fails at migration
   scale: the Configure extractor prints upstream's evaluated
   compiled-source-not-vendored list and its disabled-feature set with
   reasons, and the key-distribution comparison prints clock-stable
   canonical key records. These outputs exit zero and never decide
   acceptance; diffing and verdict remain reviewer work. Machine
   verification is limited
   to what shell cannot express and to the control that measurably catches
   tampering.
3. **Key-compromise detection at bump time, not on a schedule.** Every
   update procedure includes a human-performed comparison of the committed
   key material against upstream's published key distribution. No scheduled
   monitor: the exposure a compromise threatens between bumps is exactly
   the vendoring operations the comparison precedes, so detection rides
   the one moment exposure exists. What later detection cannot do is
   alter bytes already vendored — but a compromise that *predated* the
   most recent adoption could have authorized those very bytes, so a
   discovered compromise revocation also triggers immediate security
   review of the currently adopted pin and vendored content, not merely
   refusal of the next candidate. Detection latency is bounded by the
   next adoption — typically within upstream's two-month patch cadence,
   longer whenever upstream skips a release or adoption is delayed —
   a risk accepted in writing.
4. **Verification infrastructure beyond the three machine checks never
   gates a version bump.** The documented human steps of the update
   procedure — the cross-check, the keyring comparison, the audits —
   are the procedure itself and do refuse adoption when they diverge;
   what never gates is additional machine tooling.
   Migration and patch adoptions proceed on the existing vendoring tool,
   which the constitution's transition notice explicitly permits. The
   three machine checks are part of the vendoring pipeline itself, not
   the infrastructure this decision defers: deepening verification
   *beyond* them is incremental, independent work that must justify
   itself against measured risk, never a prerequisite.

## Alternatives considered and rejected

**Tarball as the vendoring source of truth** — the distribution-standard
shape (Arch pins the archive SHA-256 and verifies its signature; Gentoo and
Debian likewise) — rejected here because the existing, constitutionally
permitted pipeline is git-based and cannot consume a tarball this way:
adopting it would have forced pipeline replacement before the migration,
reintroducing exactly the sequencing cost the evidence showed unnecessary.
The tarball shape's zero SHA-1 exposure is not retained — the tag anchor
rests on git's object chain between adoptions — but the adoption-time
cross-check bounds that exposure to the window each adoption's review
closes.

**Signed tag alone, no tarball anywhere** — rejected because authenticity
would rest entirely on git's SHA-1 object chain with no direct-signature
anchor at any point. Chosen-prefix SHA-1 collisions are practical for
well-resourced attackers; the exposure is narrow (it additionally requires
substituting objects in transit or at the host, and git's own project
treats signed tags as the integrity mechanism regardless) but eliminating
it costs one supervised cross-check per adoption.

**Strict machine parsing for every verification surface** — rejected on
cost-benefit evidence: the parsers duplicate what a reviewer already reads
in shell output, they are themselves code requiring review and tests, and
the tamper experiment showed reproduction-and-compare is the control that
catches modified content. The archive-inspection parser lost its premise
entirely when the tarball left the unattended pipeline.

**Cleanliness inspection as the checkout control** — the original shape of
the second decision's prefetch verification: refuse unless the working
tree enumerates clean exactly, index flags and submodule state included —
rejected because the transformation it most exists to catch is invisible
to it. A host line-ending conversion, whether authored through
configuration or through per-user attributes, converts the checkout at
clone time and then reports clean under every inspection, because the
converted tree genuinely matches its index; no inspection of the checkout
can see a transformation its own host authored. Construction — delete
unconditionally, clone fresh and isolated, bind verification to that
clone in the API — is the control that answers it; the inspection legs
survive only as secondary tripwires, honest about their blind spots.

**A scheduled daily keyring-freshness monitor** — rejected because no
mainstream distributor operates continuous surveillance of an upstream
signing key; scheduled continuous integration is documented to delay, drop,
and silently disable runs, so the alarm can be off without anyone noticing;
and the marginal benefit over the per-bump comparison is thin: what a
monitor would buy is detection latency alone — the vendored bytes are
public continuously either way, and the comparison is where detection
actually happens.

**Verification infrastructure before the backend swap** — the original
specification's ordering — rejected because every preparatory pull request
was shown to gate nothing technically, and each month of sequencing was a
month shipping a cryptographic backend upstream no longer supports. Running
an end-of-life crypto library is itself a security defect; verification
depth cannot justify extending that exposure.

## Consequences

- The vendoring tool (`VendirSync`) and its preserve-manifest machinery
  remain operational; their replacement is deferred behind explicit
  triggers rather than bundled into a migration. The plain-command runbook
  design analysis survives as reference for the future specification that
  may own it.
- The committed verifier helper's scope is frozen at signature evaluation
  plus two narrow measured exceptions: a first-party tar inspector is
  required before the human-supervised extraction because stock `tar`
  suppresses the extended-header evidence and because exposing that
  evidence — as Python's `tarfile` can — is not the same as enforcing
  one strict interpretation of framing, override precedence, entry types,
  collisions, and end markers; and the helper produces canonical
  key-material evidence so clock-dependent gpg output is not diffed raw.
  The inspector is a refusal gate on one supervised extraction, not a
  continuous check, and the canonicalizer only prints evidence; neither
  is a fourth continuous machine verdict. Growth beyond this scope
  requires revisiting this record.
- The per-adoption cross-check is a manual, documented step that automation
  cannot enforce; discipline is carried by review, and the adoption
  evidence records the diff's two-tier classification — with the recorded
  reference sets updated deliberately when upstream's publication
  machinery legitimately evolves.
- The accepted risk is explicit: a compromise revocation of upstream's
  signing key that does not change the material in use goes unnoticed
  until the next bump — days-to-weeks detection is deliberately traded
  away for operational simplicity, in exchange for a comparison that
  exists exactly where the exposure does. Because detection can lag the
  compromise by a full adoption cycle, a discovered revocation also
  places the currently vendored content under immediate security review:
  the compromise may have predated, and authorized, the last adoption.
- The pin metadata carries both the tag-object and commit SHAs (what the
  gate matches) and the release-archive SHA-256 (what the cross-check
  verifies), so each artifact's role is visible in one reviewed file.
