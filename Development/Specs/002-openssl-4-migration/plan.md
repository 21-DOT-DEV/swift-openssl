---
feature: 002
title: Provenance-verified migration to OpenSSL 4.1.1
phase: null
status: Planned
updated: 2026-12-09
adrs: [0003]
---

# Provenance-verified migration to OpenSSL 4.1.1

A vendored-backend migration and supply-chain hardening feature. The package moves its embedded cryptographic backend from OpenSSL 3.6.2 to OpenSSL 4.1.1 while proving the chain of custody for the new source, correcting platform-specific generated configuration, analyzing public API and security consequences, and preserving a complete canonical evidence bundle in the repository. Requirements and user-facing behavior: [spec.md](./spec.md). Ordered work: [tasks.md](./tasks.md). Evidence and rejected alternatives: [research.md](./research.md).

## Technical Context

**Language/Version**: Swift 6.1+, C99, OpenSSL 4.1.1 · **Upstream input**: signed git tag `openssl-4.1.1` pointing to commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`, cross-checked against signed release archive `openssl-4.1.1.tar.gz` with SHA-256 `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62` · **Build system**: Swift Package Manager plus `VendirSync`, vendir 0.47.0, OpenSSL Configure, a version-controlled OpenSSL release public keyring, a GnuPG-compatible OpenPGP tool, and reproducible project-owned generated-artifact transformations · **Platforms**: macOS 13+, iOS 16+, tvOS 16+, watchOS 9+, visionOS 1+, and Linux · **Constraints**: no manual edits inside `Sources/libcrypto/**` or `Sources/libssl/**`; no algorithm-policy change without separate governance; no push, pull request, hosted validation, vendored-tree overwrite, committed-artifact regeneration, exploratory Configure plus generated-file-build reference generation, or constitution amendment before the corresponding exact commands or edits are approved and recorded in the canonical approval evidence. Migration slices that alter the vendored backend remain on an integration branch until the full merge gate, governance amendment, and security-review process are complete.

## Constitution Check

- **Principle I** (swift-crypto-aligned API and backend governance): satisfied only by treating the move away from the constitution's current OpenSSL 3.x wording as an explicit amendment in this spec, with the maintainer's recorded target decision as its mandate; no silent backend change is permitted.
- **Principle II** (cryptographic correctness): satisfied by preserving upstream constant-time code, leaving the disabled-algorithm policy unchanged, revalidating vendored-defect proof-of-concept expectations rather than assuming regressions, and running upstream plus package validation.
- **Principle III** (key and secret handling): satisfied — no secret material is generated, embedded, logged, or added to evidence; verification keys are public keys and transcripts are scanned before they are relied on or committed.
- **Principle IV** (API design and safety): satisfied by measuring public C API consequences and constraining any required Swift overlay changes so raw C types still do not leak through the idiomatic `OpenSSL` product.
- **Principle V** (spec-first and test-driven development): satisfied — this spec precedes implementation, verification tooling gains failing tests before implementation where the repository owns the behavior, and migration checks are evidence-driven.
- **Principle VI** (cross-platform CI and quality gates): satisfied by requiring local platform validation, Intel and ARM coverage where applicable, Linux validation on x86_64 and arm64, Apple cross-compiles, downstream consumer validation, and hosted continuous integration before completion.
- **Principle VII** (open source excellence): satisfied by committing durable evidence, updating documentation and governance honestly, auditing upstream license and notice coverage instead of assuming the current layout is compliant, and recording remaining risks rather than overstating certainty.

## Design

**Provenance gate.** `VendirSync` remains the ingestion boundary and vendir remains the copying mechanism. Before filtered source copying, the tool must verify the signed OpenSSL git tag and release archive against the version-controlled public keyring at `scripts/openssl-release-keys.asc`, verify the archive digest, compare archive and git-tag trees for all vendoring-relevant paths, and fail closed on missing, invalid, unexpected, or materially different evidence. The trust anchor is the exact expected OpenSSL primary-key fingerprint. The accepted signer is the reviewed signing key or subkey recorded for that pin: the 4.1.1 target uses the current signing subkey, while the 3.6.2 baseline was signed directly by its primary-only historical release key. In either case the signer must belong to the expected primary key, must have been valid when the signature was created, and must be confirmed unrevoked in the reviewed keyring; unknown revocation state is a verification failure, and revocation rejection cannot be bypassed by an apparently backdated signature. Key expiry is evaluated at signature-creation time and recorded explicitly rather than causing an already valid historical signature to fail merely because verification happens later. The same signer expectations apply to the git tag and archive. Both the OpenSSL 3.6.2 comparison baseline and the OpenSSL 4.1.1 target receive this verification; the old key's historical expiry is evidence, not a bypass. If the baseline signer is found revoked, the retrospective verification fails closed and requires a reviewed provenance-pin and keyring decision rather than discretionary acceptance. A missing OpenPGP tool is a tooling failure, never a reason to skip verification. The machine-readable provenance record expands beyond the current commit-only sidecar because vendir records nothing for `directory:` inputs.

**Platform-aware generated configuration.** OpenSSL Configure plus the minimum generated-file build targets run separately for representative platform and binary-interface combinations in clean build directories. Their differences are measured rather than assumed. Project-owned generated dispatch artifacts then select correct operating-system, dynamic-loading, integer-width, and platform identity facts using compiler-provided preprocessor information. `buildinf.h` receives special treatment: compiler invocations and build dates recorded by an upstream reference build do not truthfully describe the consumer's SwiftPM compile, so the migration must either dispatch only facts that are knowable or replace false single-host metadata with an honest reproducible SwiftPM representation. The measured set explicitly includes `configuration.h`, `bn_conf.h`, `dso_conf.h`, and `buildinf.h`; any additional differing generated artifact is either transformed or documented as platform-independent with evidence. This follows the swift-bitcoinkernel precedent for replacement build headers surviving vendoring through explicit preservation rules, while keeping the transformation reproducible rather than handwritten into upstream source.

**Evidence bundle.** Canonical evidence lives under this feature folder in `evidence/`, organized by provenance, inventories, generated artifacts, API impact, security impact, validation, approvals, regeneration, and risk. Files use deterministic ordering and stable text formats suitable for code review. They record generator identity, exact commands, input versions, timestamps where meaningful, and hashes binding evidence to the vendored tree. Inventory evidence includes a pre-filter upstream diff so newly excluded upstream files cannot disappear silently, plus the post-filter inventories needed to audit what entered the package. Raw compiler or test output is normalized into result manifests; unbounded logs remain continuous-integration artifacts unless a focused excerpt is itself evidence. Secret scanning uses the committed Betterleaks configuration and documented direct scanner invocations, supplemented by TruffleHog's independent built-in detectors, across staged, tree, and migration-history modes. The scan contract is therefore reviewable and reproducible without maintaining a repository-owned detection engine.

**Governance.** The initial constitutional amendment is prepared from pre-migration API, inventory, security, and new-feature analysis and must be present no later than the backend change on the integration branch. Documentation details that depend on implementation or validation outcomes are corrected before the final merge rather than frozen prematurely; those corrections fall within the final migration approval scope, and substantive governance changes require renewed explicit approval. The amendment includes the constitution's required semantic-version bump and Version History entry. It is deliberate and limited to the approved OpenSSL 4.x backend transition; it does not weaken algorithm, secret-handling, review, or platform requirements. The migration merge is also subject to the constitution's security-review process, with the security implications, review window, and `security-reviewed` label preserved as canonical evidence rather than left only in pull-request state.

## Verification

- [ ] Provenance evidence records the expected tag object, commit, archive digest, signing fingerprints, verification exit statuses, and archive/git comparison result for the OpenSSL 3.6.2 baseline and OpenSSL 4.1.1 target (SC-001)
- [ ] Pre-filter upstream, post-filter source, and compile-unit inventories are complete, canonically ordered, and diffed against OpenSSL 3.6.2 with no unexplained differences (SC-002)
- [ ] Generated-configuration preprocessor probes and hash manifests pass for every advertised operating system and applicable x86_64, arm64, LP64, and Apple ILP32 binary-interface combination (SC-003)
- [ ] The package validation matrix passes locally: upstream reference validation under the documented test-enabled configuration, `swift build`, `swift test`, Apple cross-compiles, Linux validation on x86_64 and arm64, macOS Intel and ARM validation where applicable, and the committed small consumer fixture (SC-004)
- [ ] The real `swift-tor` consumer build and hosted continuous-integration matrix pass, or completion is blocked with the gap explicitly documented rather than waived silently (SC-005)
- [ ] The committed canonical evidence bundle contains the complete required inventories, manifests, transcripts, matrices, result records, approval records, regeneration metadata, and risk register; the Betterleaks staged-delta scan, final Betterleaks and TruffleHog full-tree scans, and migration-range Betterleaks and TruffleHog history scans find no private key material or unrelated secrets within their documented scan scope (SC-006)
- [ ] A final convergence audit confirms the committed tree matches the spec, the pre-existing maintainer-owned uncommitted files remain outside migration commits, and every unresolved gap is explicitly classified (SC-007)
- [ ] The migration-merge record contains documented security implications, the 48–72 hour review window, and the explicit `security-reviewed` label before the backend change merges (SC-008)

## Risks

- OpenSSL 4.x may remove or alter public C interfaces used by the package or downstream consumers.
- OpenSSL's upstream target table may not directly represent every Apple platform and binary-interface combination, requiring carefully evidenced dispatch conditions.
- Generated artifacts and compile-unit selection may differ in ways that expose latent Swift Package Manager source-discovery assumptions.
- Vendored-defect proof-of-concept tests may fail because upstream fixed the defect, requiring expectation review rather than automatic rollback.
- Hosted validation may expose runner, Xcode, Docker, or downstream-consumer failures outside the migration itself; these must be classified rather than hidden.

## Deferred work

- Re-enabling standardized post-quantum algorithms or otherwise changing the cryptographic feature policy.
- Binary-size optimization beyond what is necessary to preserve the existing algorithm-selection policy.
- Generalizing evidence generation into a reusable release-attestation format beyond this migration's needs.
- Updating the roadmap's long-term validation phases based on lessons from this migration.

## Division of labor

The assistant researches, implements verification tooling, prepares exact commands and edits, runs approved validation, and drafts evidence. The maintainer approves destructive or costly steps, reviews governance amendments, decides whether any unexpected API or algorithm-policy consequence is acceptable, and controls staging, committing, pushing, pull requests, and any AI-jury review.

## Complexity Tracking

- **Principle I deviation before amendment**: the current constitution names OpenSSL 3.x as the sole backend while this feature's approved target is OpenSSL 4.1.1. The deviation is warranted because OpenSSL 3.6 is out of upstream support and 4.1.1 is the selected supported feature line; it is controlled by making the constitutional amendment an explicit, reviewable migration deliverable rather than treating the backend change as routine vendoring.
