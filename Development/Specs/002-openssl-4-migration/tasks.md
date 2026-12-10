# Tasks — 002 · Provenance-verified migration to OpenSSL 4.1.1

Ordered work for [the plan](./plan.md); requirements cited as `FR-NNN` from
[spec.md](./spec.md); rationale in [research.md](./research.md).

## Phase 0 — Specification and evidence contract

- [x] T001 Author this migration specification and validate its structure with
  the planning checker. (FR-013) · `Development/Specs/002-openssl-4-migration/`
- [x] T002 Define the canonical evidence-tree layout, deterministic filename
  rules, redaction rules, manifest schemas, approval-record schema, and
  reproducible secret scan before generating migration evidence. (FR-009,
  FR-012) · `Development/Specs/002-openssl-4-migration/evidence/README.md`,
  `Development/Specs/002-openssl-4-migration/evidence/betterleaks.toml`

**Checkpoint:** the spec passes `swift run --package-path Development/Tools plans --check` after index regeneration, and an auditor can identify where every required evidence artifact belongs.

## Phase 1 — Provenance verification gate

- [ ] T003 Write failing `VendirSync` tests and fixture data for signed-tag
  verification, archive digest verification, detached-signature verification,
  primary-key trust-anchor pinning, reviewed signing-key or subkey acceptance,
  primary-only historical signer acceptance, wrong-key rejection, wrong-subkey
  rejection, revoked-key and revoked-subkey rejection including apparently
  backdated signatures, expired-key handling at signature-creation time,
  tag-object/commit recording, missing OpenPGP-tool failure, and
  archive/git tree comparison failure cases including file type, executable-mode,
  and submodule-gitlink differences. Fixtures must not contain private key
  material and are covered by the documented final secret scan. (verifies
  FR-001, FR-004) · `Tests/VendirSyncLibTests/`
- [ ] T004 Implement fail-closed provenance verification in `VendirSync` while
  preserving the single shallow-cache `directory:` copy design. Use the
  version-controlled public keyring at `scripts/openssl-release-keys.asc`,
  treat a missing OpenPGP tool as a hard tooling failure, and apply the same
  primary-key, reviewed signing-key or subkey, expiry, and revocation
  expectations to both the git tag and release archive. Keyring refreshes for
  pin updates must review revocation state explicitly. Before the keyring is
  first committed, run the documented scans over the existing evidence tree,
  provenance fixtures, scan configuration, and keyring; a false-positive match
  on public key material must be resolved by tightening the responsible rule
  context when that detector supports a precise local rule change. If no sound
  tightening exists, the migration blocks pending a reviewed evidence-contract
  amendment rather than skipping either scan. (FR-001, FR-004) ·
  `Sources/VendirSync/`, `Sources/VendirSyncLib/`,
  `scripts/vendir-upstream.json`, `scripts/openssl-release-keys.asc`
- [ ] T005 Generate canonical OpenSSL 3.6.2 baseline and 4.1.1 target
  provenance evidence: release-line record, tag objects, commits, archive
  digests, primary and signing-key or subkey fingerprints, signer roles,
  creation, expiry, and revocation status, verification transcripts, and
  archive/git tree comparisons. (verifies FR-001) ·
  `Development/Specs/002-openssl-4-migration/evidence/provenance/`
- [ ] T006 Present the exact pin and vendoring-configuration edits plus the
  exact sync command for approval before overwriting any vendored tree; record
  the approval canonically. (FR-009, FR-011) ·
  `Development/Specs/002-openssl-4-migration/evidence/approvals/`

**Checkpoint:** verification tests are seen failing before T004 and passing after it; no vendored source tree has yet been overwritten.

## Phase 2 — Platform-aware generated configuration

- [ ] T007 Write failing compile-time probe tests for operating-system,
  dynamic-loading, integer-width, platform identity, honest build-metadata
  representation, LP64, Apple ILP32, x86_64, and arm64 configuration selection
  across every advertised operating system and applicable architecture.
  (verifies FR-003) · `Tests/VendirSyncLibTests/`,
  `Development/Specs/002-openssl-4-migration/evidence/generated/preprocessor-probes.tsv`
- [ ] T008 Present the exact exploratory OpenSSL Configure plus generated-file-
  build reference-generation commands for approval before running them; record
  the approval canonically.
  Exploratory reference output is prohibited from overwriting committed
  artifacts. (FR-009) ·
  `Development/Specs/002-openssl-4-migration/evidence/approvals/`
- [ ] T009 Produce separate clean OpenSSL Configure plus generated-file-build
  reference outputs for the evidence-selected platform and binary-interface
  combinations, using the pinned upstream commit timestamp as
  `SOURCE_DATE_EPOCH`; compare them and record the measured variant matrix.
  Configure alone is insufficient because some platform-sensitive artifacts are
  produced by generated-file build targets. (FR-003) ·
  `Development/Specs/002-openssl-4-migration/evidence/generated/configure-variants/`,
  `Development/Specs/002-openssl-4-migration/evidence/generated/configure-variant-matrix.tsv`
- [ ] T010 Implement reproducible generation of project-owned dispatching
  `configuration.h`, `bn_conf.h`, `dso_conf.h`, `buildinf.h`, and any required
  variant fragments, including preservation rules and drift detection. Any
  additional differing generated artifact is transformed or proven
  platform-independent. Do not preserve false single-host compiler metadata in
  `buildinf.h`; use only knowable dispatched facts or an explicit honest
  SwiftPM-build representation justified by evidence. (FR-003, FR-011) ·
  `Sources/VendirSyncLib/`, `scripts/vendir-preserve.txt`
- [ ] T011 Validate the dispatch design with compiler preprocessor probes for
  macOS x86_64 and arm64, iOS, tvOS, watchOS, visionOS,
  simulator-representative targets where applicable, and Linux x86_64 and
  arm64 before using it in the migration. Write raw results to
  `generated/preprocessor-probes.tsv` and the validation verdict to
  `validation/preprocessor-probes.md`. (verifies FR-003) ·
  `Development/Specs/002-openssl-4-migration/evidence/generated/`,
  `Development/Specs/002-openssl-4-migration/evidence/validation/preprocessor-probes.md`

**Checkpoint:** the generated-configuration probes are seen failing against the current hardcoded macOS output before T010 and passing against the new dispatch output after it; exploratory generation commands were approved before use.

## Phase 3 — Pre-migration analysis and governance on the integration branch

Create the migration integration branch from the row-2 merge result before
T012; no task in this phase is performed directly on the main branch.

- [ ] T012 Produce the pre-filter full-tree upstream inventory diff for
  OpenSSL 3.6.2 to 4.1.1, including files hidden by existing vendir exclusions
  or outside include-path coverage, before approving the migration content.
  Include upstream license and notice files in that inventory. (verifies
  FR-002) ·
  `Development/Specs/002-openssl-4-migration/evidence/inventories/upstream-prefilter-diff.tsv`,
  `Development/Specs/002-openssl-4-migration/evidence/inventories/license-notice.md`
- [ ] T013 Generate the public C API pre-analysis from the verified old and
  new upstream inputs and their generated public-header outputs, because the
  raw tags contain Configure templates rather than every final public header.
  Use upstream release notes and implementation inspection for semantic changes
  that declarations alone cannot expose. Classify expected additions, removals,
  deprecations, semantic changes, and downstream consequences before overwriting
  the vendored tree. (verifies FR-006) ·
  `Development/Specs/002-openssl-4-migration/evidence/api/`
- [ ] T014 Enumerate upstream Configure options and default-enabled feature
  surface new in 4.x, including non-algorithm surface such as ECH and the new
  `ssl/ech/` source directory, and obtain an explicit governance
  keep-or-disable decision for each before migration. Record that approval
  canonically. (verifies FR-005) ·
  `Development/Specs/002-openssl-4-migration/evidence/security/new-feature-decisions.md`,
  `Development/Specs/002-openssl-4-migration/evidence/approvals/`
- [ ] T015 Build the initial security-fix applicability matrix for advisories
  between OpenSSL 3.6.2 and 4.1.1, including severity, fixed versions,
  configured algorithm reachability, platform reachability, downstream
  relevance, and residual risk. (verifies FR-007) ·
  `Development/Specs/002-openssl-4-migration/evidence/security/security-applicability-matrix.tsv`
- [ ] T016 Present the exact constitution, README, DocC, agent-guidance,
  vendoring documentation, `Development/Guides/libcrypto-build-mapping.md`,
  license-or-notice resolution, and decision-record edits for approval before
  amending governance. The decision records must
  include durable ADRs for provenance-verified OpenSSL vendoring and
  platform-aware generated configuration because both outlive this feature.
  The constitution edits must include the required semantic-version bump and
  Version History entry. (FR-009, FR-010) ·
  `Development/Specs/002-openssl-4-migration/evidence/approvals/`
- [ ] T017 Apply the approved initial governance and documentation edits
  narrowly on the integration branch before the backend change, preserving
  algorithm, secret-handling, review, and platform requirements. Implementation-
  and validation-dependent documentation details are corrected before final
  merge within the final migration approval scope; substantive governance
  changes require renewed explicit approval. (FR-010) · `Development/constitution.md`, `README.md`, `AGENTS.md`,
  `Sources/OpenSSL/OpenSSL.docc/`, `Sources/VendirSync/README.md`,
  `Development/Guides/libcrypto-build-mapping.md`, `Development/ADRs/`

**Checkpoint:** API, inventory, security, and new-feature consequences are understood before migration; governance no longer forbids the approved backend within the integration branch; no migration slice is independently landable on the main branch.

## Phase 4 — Migration execution and compatibility repair on the integration branch

- [ ] T018 After explicit approval, update the upstream pin and run the exact
  approved regeneration and sync commands, overwriting vendored content only
  through `VendirSync` on the integration branch. Record the approval and exact
  command evidence canonically. If implementation changes alter the approved
  edits or commands after T006, the earlier approval is stale and must be
  renewed before execution. (FR-001, FR-002, FR-003, FR-005, FR-011) ·
  `vendir.yml`, `scripts/vendir-upstream.json`, `Sources/libcrypto/`,
  `Sources/libssl/`, `Development/Specs/002-openssl-4-migration/evidence/approvals/`
- [ ] T019 Write or update failing compatibility and vendored-defect
  proof-of-concept tests based on the pre-analysis and actual migrated
  behavior before applying compatibility fixes. Fixed-upstream expectations
  require explicit upstream evidence. (verifies FR-006) · `Tests/`,
  `Development/Specs/002-openssl-4-migration/evidence/api/defect-poc.md`
- [ ] T020 Apply the minimal package or Swift-overlay compatibility changes
  required by verified API consequences in the same integration branch as the
  backend migration. (FR-006) · `Package.swift`, `Sources/OpenSSL/`, `Tests/`
- [ ] T021 Produce canonical old/new post-filter source inventories and
  compile-unit inventories using the documented target-discovery rule, classify
  every addition, removal, modification, generated file, exclusion, non-selected
  upstream file, and preservation, and explain material changes. (verifies
  FR-002) · `Development/Specs/002-openssl-4-migration/evidence/inventories/`
- [ ] T022 Produce the generated-artifact diff, canonical hash manifest, and
  initial regeneration evidence, binding the manifests to the integration tree
  state. (verifies FR-003, FR-009) ·
  `Development/Specs/002-openssl-4-migration/evidence/generated/`,
  `Development/Specs/002-openssl-4-migration/evidence/regeneration/`
- [ ] T023 Audit the synchronized algorithm-selection triple — Configure
  flags, vendir exclusions, and generated `OPENSSL_NO_*` definitions — and
  document any upstream-caused difference against the approved new-feature
  decisions without otherwise changing policy. (verifies FR-005) ·
  `Development/Specs/002-openssl-4-migration/evidence/security/algorithm-triple-audit.md`
- [ ] T024 Finalize the API impact analysis and security applicability matrix
  using actual migrated build and test evidence. (verifies FR-006, FR-007) ·
  `Development/Specs/002-openssl-4-migration/evidence/api/`,
  `Development/Specs/002-openssl-4-migration/evidence/security/`

**Checkpoint:** the integration branch contains the backend migration, governance amendment, compatibility fixes, test-expectation updates, and inventory evidence together; no intermediate state is proposed as independently landable on the main branch.

## Phase 5 — Full validation and security-review merge gate

- [ ] T025 Make the repository's Linux Docker validation fail closed for Swift
  build and test failures, then prove the failure path with a deliberate
  failing command before relying on the gate. (verifies FR-008) ·
  `Dockerfile`, `Development/Specs/002-openssl-4-migration/evidence/validation/linux.md`
- [ ] T026 Run upstream OpenSSL reference validation in a throwaway build that
  preserves the cryptographic algorithm/feature exclusions while restoring the
  minimum test scaffolding normally suppressed by `no-apps` and `no-tests`.
  Record the exact flag delta, commands, external-test dependency skips,
  failures, and exit statuses; do not treat a `no-tests` no-op as validation.
  (verifies FR-008) ·
  `Development/Specs/002-openssl-4-migration/evidence/validation/upstream.md`
- [ ] T027 Run root `swift build` and `swift test` for macOS arm64 and x86_64,
  resolving migration-caused compile or test failures. If the local environment
  cannot execute the x86_64 test slice, record that as a blocking verification
  gap rather than treating it as inapplicable by default. (verifies FR-008) ·
  `Development/Specs/002-openssl-4-migration/evidence/validation/local.md`
- [ ] T028 Run Apple cross-compile validation for iOS, tvOS, watchOS, and
  visionOS plus macOS test coverage, recording toolchains, architectures, and
  destinations. (verifies FR-008) ·
  `Development/Specs/002-openssl-4-migration/evidence/validation/apple.md`
- [ ] T029 Run Linux validation for x86_64 and arm64 through the repository's
  Docker path and record platform, image, toolchain, command, and result.
  (verifies FR-008) ·
  `Development/Specs/002-openssl-4-migration/evidence/validation/linux.md`
- [ ] T030 Commit and build a small consumer fixture that imports and links
  `libcrypto`, `libssl`, and `OpenSSL` and exercises representative symbols, so
  the validation input is reviewable rather than ephemeral. The fixture must
  not embed private key material and is included in the documented tree and
  history scans. (verifies FR-008) ·
  `Development/Fixtures/three-product-consumer/`,
  `Development/Specs/002-openssl-4-migration/evidence/validation/consumer-fixture.md`
- [ ] T031 Build the real `swift-tor` consumer against the migrated package
  and record exactly which revision, clean or dirty working-tree state, local
  package override, command, and result were used. (verifies FR-008) ·
  `Development/Specs/002-openssl-4-migration/evidence/validation/swift-tor.md`
- [ ] T032 After explicit approval for the push or pull request, obtain hosted
  continuous-integration evidence from the migration pull request targeting
  the main branch, because the existing Apple and Docker build/test workflows
  do not trigger for a bare integration-branch push. Record workflow identities, commit, platforms,
  results, and run links. Record the push or pull-request approval canonically;
  any alternative workflow-trigger change requires separate explicit approval.
  (verifies FR-008) ·
  `Development/Specs/002-openssl-4-migration/evidence/validation/ci.md`,
  `Development/Specs/002-openssl-4-migration/evidence/approvals/`
- [ ] T033 Before the integration branch merges, complete the constitution's
  security-review process for the migration merge: security implications in
  the pull-request description, the 48–72 hour review window, and the explicit
  `security-reviewed` label. Preserve the evidence canonically rather than
  relying only on pull-request state. (verifies FR-014)
  · `Development/Specs/002-openssl-4-migration/evidence/validation/security-review.md`

**Checkpoint:** validation and security review are complete only when every required result is green and the constitutional security process is satisfied; otherwise the integration branch remains unmerged and the gap is explicit.

## Phase 6 — Evidence completion and convergence before final merge

- [ ] T034 Complete regeneration evidence: exact commands, generator versions,
  input/output hash bindings, secret-scan tool versions, scan invocation forms,
  Betterleaks configuration hash binding, reproducibility notes, and canonical
  manifest hashes. (verifies FR-009) ·
  `Development/Specs/002-openssl-4-migration/evidence/regeneration/commands.md`,
  `Development/Specs/002-openssl-4-migration/evidence/regeneration/manifest-sha256.tsv`,
  `Development/Specs/002-openssl-4-migration/evidence/regeneration/reproducibility.md`
- [ ] T035 Produce the risk register covering remaining risks, unsupported
  claims, unresolved verification gaps, impact, and ownership. (verifies
  FR-012) ·
  `Development/Specs/002-openssl-4-migration/evidence/risk-register.md`
- [ ] T036 Complete the pre-final evidence-bundle audit: verify presence,
  canonical ordering, schema conformance, hash binding, approval coverage,
  regeneration metadata, controlled-vocabulary conformance, consistency of
  duplicated provenance fields between `upstream-objects.tsv` and
  `provenance-manifest.json`, and absence of private key material or unrelated
  secret shapes using the documented staged-delta and full-tree scans.
  This pre-final audit cannot cover artifacts that do not yet exist and does
  not substitute for the final audit. (verifies FR-009, FR-012) ·
  `Development/Specs/002-openssl-4-migration/evidence/`
- [ ] T037 Run the final convergence audit comparing this spec with the
  resulting tree; classify every finding as missing, partial, contradicting,
  or unrequested and resolve or document each. (verifies FR-010, FR-011,
  FR-013) ·
  `Development/Specs/002-openssl-4-migration/evidence/convergence.md`
- [ ] T038 Compose the final migration report with decisions, exact commands,
  validation results, security impact, API impact, evidence index, residual
  risks, and unresolved verification gaps. (verifies FR-012) ·
  `Development/Specs/002-openssl-4-migration/evidence/final-report.md`
- [ ] T039 Present the final migration pull request and exact merge action for
  explicit maintainer approval after the validation, security-review,
  convergence, and final-report evidence is complete; record that approval
  canonically before the integration branch merges. Confirm that hosted
  continuous-integration evidence either matches the final head or that every
  post-validation difference is confined to non-build-input evidence and
  documentation paths; any build-input difference requires rerun validation
  and review. (verifies FR-009, FR-014) ·
  `Development/Specs/002-openssl-4-migration/evidence/approvals/`
- [ ] T040 After the final approval record and all other evidence writes,
  refresh `regeneration/manifest-sha256.tsv` for every hashed evidence change,
  rerun the complete evidence-bundle audit, full-tree scans, and
  migration-range history scans as the last pre-merge validation step, and
  block merge on any discrepancy. If resolving a discrepancy changes evidence
  or build inputs,
  the final approval is stale and the approval plus final-audit sequence is
  repeated. The manifest never hashes itself or approval records; it covers
  `risk-register.md`, `convergence.md`, `final-report.md`, and other stable
  evidence, while approval presence and schema are audited directly and bound
  by the final commit. (verifies FR-009,
  FR-012) ·
  `Development/Specs/002-openssl-4-migration/evidence/`

**Checkpoint:** an auditor starting from a fresh clone can reconstruct what was consumed, why it was trusted, what changed, what was validated, who approved each gated step, and what remains uncertain.

## Pull-request slicing

Rows 0–2 are ordinary preparatory pull requests because they do not change the
vendored backend. Rows 3–6 are stacked integration-branch reviews: their
`Landed` state means landed on the integration branch, never independently
merged to the main branch. Row 7 is the only migration merge to the main
branch and may occur only after rows 3–6, the full validation gate, governance
amendment, and constitutional security-review process are complete. Row 6
therefore involves two distinct pull requests: its own integration-branch
review and the final migration pull request used for hosted continuous
integration and security review; the final migration pull request remains
unmerged until row 7. Rows are ticked by the maintainer after the
corresponding merge occurs; this table does not require a successor row to
close the final row.

| # | Landed | Pull request | Tasks | Changed lines | Depends on |
|---|---|---|---|---|---|
| 0 | [ ] | Migration specification and evidence contract | T001–T002 | ~1200 | — |
| 1 | [ ] | Fail-closed provenance verification in VendirSync | T003–T006 | ~500 plus fixtures | 0 |
| 2 | [ ] | Platform-aware generated configuration machinery | T007–T011 | ~700 plus probes | 1 |
| 3 | [ ] | Integration-branch pre-analysis, new-feature decisions, and governance amendment | T012–T017 | ~800 plus evidence | 2, maintainer approval |
| 4 | [ ] | Integration-branch backend migration, compatibility repair, and inventory evidence | T018–T024 | vendored-tree scale | 3, maintainer approval |
| 5 | [ ] | Integration-branch local and downstream validation evidence | T025–T031 | ~600 plus evidence | 4 |
| 6 | [ ] | Integration-branch hosted continuous integration and security review | T032–T033 | ~200 plus evidence | 5, push approval |
| 7 | [ ] | Final evidence audit, convergence report, merge approval, and migration merge to main | T034–T040 | ~800 plus evidence | 6, security-review gate |

## Deferred

- Post-quantum algorithm-policy review — intentionally separate because it changes cryptographic feature policy rather than merely migrating upstream.
- Binary-size remeasurement and optimization — belongs to the existing roadmap phase unless migration causes an immediate regression.
- Reusable release-attestation formats — this migration commits canonical evidence but does not yet design a general signing or attestation system.
