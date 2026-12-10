# Spec — 002 · Provenance-verified migration to OpenSSL 4.1.1

Feature 002 · Status lives in [plan.md](./plan.md) · Design rationale in
[research.md](./research.md) · Ordered work in [tasks.md](./tasks.md)

## Summary

The package consumes a currently supported OpenSSL 4.1.1 backend whose source can be independently traced to OpenSSL's signed release materials. Consumers and auditors receive durable evidence describing exactly what changed, which security fixes apply, which API consequences exist, and which platforms passed validation. The migration is complete only when the real downstream consumer, hosted continuous-integration gate, and constitutional security-review process also pass.

## User journey

A maintainer or auditor opens the migration feature folder, inspects the canonical provenance and impact evidence, compares it with the committed vendored tree, and follows the recorded commands to reproduce or check the result. A consumer builds the package on an advertised platform and receives the same products as before, now backed by OpenSSL 4.1.1, with any incompatibility disclosed rather than discovered silently.

**Independent test:** verify the committed evidence bundle against the recorded upstream artifacts and committed tree, then run the migration validation matrix on a clean checkout.

### Acceptance scenarios

1. **Given** the pinned OpenSSL 4.1.1 tag and release archive plus the OpenSSL 3.6.2 comparison baseline, **when** ingestion or evidence generation runs, **then** target artifacts are verified before copying, baseline artifacts are retrospectively verified, and verification fails closed if any required artifact is invalid — covers FR-001, FR-004.
2. **Given** the old and new upstream and vendored source states, **when** the migration evidence is generated, **then** pre-filter upstream, post-filter source, and compile-unit inventory differences are enumerable and explained — covers FR-002.
3. **Given** supported Apple and Linux compiler targets, **when** generated configuration is preprocessed, **then** each target receives operating-system, dynamic-loading, integer-width, platform identity facts, and honest build metadata appropriate to its platform and binary interface — covers FR-003.
4. **Given** the existing algorithm-selection policy and upstream feature surface new in OpenSSL 4.x, **when** the migration completes, **then** no algorithm or newly default-enabled feature is enabled or disabled without an explicit reviewed decision — covers FR-005.
5. **Given** public C headers before and after migration, **when** the API analysis is reviewed, **then** added, removed, changed, and defect-fix-related consequences are classified for package and downstream consumers — covers FR-006.
6. **Given** OpenSSL security advisories after the old pin, **when** the security matrix is reviewed, **then** each applicable fix is mapped to the package's configured algorithms, platforms, and usage context — covers FR-007.
7. **Given** the completed implementation, **when** the merge gate runs, **then** upstream reference validation, package validation, the committed small consumer fixture, the real `swift-tor` build, and hosted continuous integration all pass or completion remains blocked — covers FR-008.
8. **Given** a fresh clone of the repository, **when** an auditor inspects the feature evidence, **then** the complete canonical inventories, manifests, transcripts, matrices, validation records, approval records, regeneration metadata, and risk register are present without requiring conversation history — covers FR-009.
9. **Given** project documentation after migration, **when** governance is reviewed, **then** the OpenSSL 4.x backend change is explicit and no security, algorithm, or platform rule is weakened by omission — covers FR-010.
10. **Given** vendored source directories, **when** the migration is audited, **then** every difference is attributable to verified upstream content or a reproducible project-owned generated transformation — covers FR-011.
11. **Given** evidence that cannot be completed, **when** the final report is reviewed, **then** the gap appears in the risk register with its impact and owner instead of being omitted — covers FR-012.
12. **Given** the finished tree, **when** the convergence audit runs, **then** every spec requirement is classified as satisfied, missing, partial, contradicting, or unrequested and each non-satisfied finding is resolved or documented — covers FR-013.
13. **Given** the migration is ready to merge, **when** the security-review gate is inspected, **then** the pull request documents security implications, has waited the constitutionally required review period, and carries the explicit `security-reviewed` label — covers FR-014.

## Functional requirements

- **FR-001** The migration must cryptographically verify the signed OpenSSL 4.1.1 git tag, signed release archive, archive digest, key fingerprints, tag object, commit, and archive/git tree relationship before trusting the new source; the OpenSSL 3.6.2 comparison baseline must receive equivalent retrospective verification as migration evidence.
- **FR-002** The migration must produce canonical pre-filter upstream, post-filter source, and compile-unit inventories for the old and new pins and must explain every material inventory difference, including upstream files newly hidden by exclusions or left outside vendir include-path coverage.
- **FR-003** Configure-generated artifacts must be regenerated reproducibly and must use compiler-visible preprocessor facts to represent supported operating systems, dynamic-loading properties, binary interfaces, integer widths, and platform identity rather than one hardcoded macOS host configuration. Build metadata must be honest about the SwiftPM compile rather than falsely attributing it to an upstream reference compiler invocation; every generated artifact differing between variants must be measured and either transformed or justified as platform-independent.
- **FR-004** `VendirSync` must make provenance verification fail-closed for every new upstream pin using a version-controlled OpenSSL release public keyring and the pinned OpenSSL primary-key fingerprint as trust anchor. It must accept only the reviewed signing key or subkey for that pin when it belonged to the expected primary key, was valid at signature-creation time, and was confirmed unrevoked in the reviewed keyring; unknown revocation state is a verification failure, and apparently backdated signatures must not bypass revocation rejection. The same signer expectation applies to tag and archive, and the efficient single-cache vendoring design is preserved.
- **FR-005** The existing disabled-algorithm policy must remain synchronized across Configure flags, vendir exclusions, and generated configuration, and upstream feature surface newly enabled by default in OpenSSL 4.x must receive an explicit keep-or-disable governance decision before migration.
- **FR-006** The migration must analyze public C API additions, removals, behavioral changes, and vendored-defect proof-of-concept consequences affecting this package or downstream consumers.
- **FR-007** The migration must evaluate security fixes between OpenSSL 3.6.2 and 4.1.1 for applicability to the package's enabled algorithms, platforms, and usage context.
- **FR-008** Completion must require the full validation merge gate: upstream reference validation under a documented test-enabled configuration, package build and tests, advertised-platform cross-compiles, Linux validation, a committed small consumer fixture, the real `swift-tor` consumer build, and hosted continuous integration.
- **FR-009** The repository must contain the complete canonical evidence bundle needed to audit the migration without relying on conversation history, ephemeral local output, or external pull-request state.
- **FR-010** Project governance and user-facing documentation must explicitly and narrowly reflect the approved OpenSSL 4.x backend transition.
- **FR-011** Vendored trees must contain only verified upstream content plus documented reproducible project-owned generated transformations, with pre-existing maintainer-owned working-tree changes left outside migration commits.
- **FR-012** Remaining risks, unsupported claims, and unresolved verification gaps must be explicitly documented with impact and ownership.
- **FR-013** A final convergence audit must compare the specification with the resulting repository and resolve or document every discrepancy.
- **FR-014** The migration merge must satisfy the constitution's security-review process: documented security implications, the required community-review delay, and the explicit `security-reviewed` label.

## Measurable outcomes

- **SC-001** The provenance record contains the expected OpenSSL 4.1.1 tag object `084cfcafe95b030d95397788996ddcd5a2130e80`, commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, archive SHA-256 `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`, signing fingerprints, verification commands, corresponding retrospective OpenSSL 3.6.2 baseline evidence, and zero unexpected archive/git differences in vendoring-relevant paths.
- **SC-002** Every file in the pre-filter upstream, post-filter source, and compile-unit inventories is classified as unchanged, added, removed, modified, generated, excluded, or intentionally preserved, with zero entries left unclassified.
- **SC-003** Generated-artifact hash manifests match the committed artifacts, and compile-time probes pass for every advertised operating system and for x86_64, arm64, LP64, and Apple ILP32 binary-interface combinations where those architectures are applicable.
- **SC-004** The local validation matrix records passing exit statuses for each required command, platform, and applicable Intel or ARM architecture, including the documented upstream reference-validation configuration, or the migration remains incomplete.
- **SC-005** The `swift-tor` consumer build and hosted continuous-integration matrix record passing results or the migration remains incomplete.
- **SC-006** The evidence bundle contains canonical provenance, inventory, generated-artifact, API, security, validation, approval, regeneration, and risk artifacts; the documented Betterleaks staged-delta scan, final Betterleaks and TruffleHog full-tree scans, and migration-range Betterleaks and TruffleHog history scans find no private key material or unrelated secret shapes within their documented scan scope.
- **SC-007** The final convergence audit reports zero unclassified or undocumented missing, partial, or contradicting implementation findings.
- **SC-008** The migration-merge evidence records the security implications, review-window start and end, and explicit `security-reviewed` label required by the constitution.

## Edge cases

- **The archive and git tag differ only in upstream packaging metadata** — the difference is recorded and excluded only when it cannot affect vendored paths.
- **An upstream defect proof-of-concept begins failing because the defect is fixed** — the test expectation is re-evaluated against upstream evidence rather than treated automatically as a migration regression.
- **OpenSSL has no exact Configure target for an Apple binary interface** — the migration uses measured reference outputs and compiler-visible binary-interface facts, documenting the lack of a first-class target as a residual risk.
- **Hosted continuous integration or the downstream consumer fails for unrelated pre-existing reasons** — the failure is reproduced, classified, and either fixed within scope or recorded as a blocking verification gap; it is not silently ignored.
- **Evidence generation depends on external artifacts that later become unavailable** — the committed canonical bundle remains sufficient for audit, while regeneration commands record the original locations and hashes.
- **The upstream package configuration disables applications and tests** — upstream validation uses a documented throwaway reference configuration with test scaffolding restored; the divergence is evidence and never an excuse to skip validation silently.
- **A new upstream source directory is outside existing vendir include-path coverage** — the pre-filter inventory makes the omission visible and the corresponding feature receives an explicit inclusion, exclusion, or disablement decision before migration.
- **The existing hosted build/test workflows do not trigger for an integration-branch push** — hosted evidence comes from the migration pull request targeting the main branch or from a separately approved workflow-trigger change; absence of either is blocking.
- **Evidence-only commits occur after hosted validation** — the validation remains valid only when those commits do not change build inputs; any build-input change requires rerun validation and renewed review rather than treating the older green run as sufficient.

## Assumptions and dependencies

- OpenSSL `openssl-4.1.1` remains available from upstream git and release distribution endpoints.
- The migration does not change the existing cryptographic algorithm-selection policy.
- The package continues to advertise macOS 13+, iOS 16+, tvOS 16+, watchOS 9+, visionOS 1+, and Linux unless the maintainer explicitly narrows support.
- `swift-tor` is available locally or through an approved read-only source for downstream validation.
- Hosted continuous integration requires a branch push or pull request and therefore a separate explicit maintainer approval.
- Provenance validation requires a GnuPG-compatible OpenPGP tool; its absence is a tooling failure rather than permission to bypass verification.
- Evidence secret scanning requires Betterleaks and TruffleHog; absence of either is a tooling failure rather than permission to use a single-detector gate.
