# Constitution for swift-openssl

## Preamble

This constitution governs the **swift-openssl** package, a Swift package providing modern, type-safe bindings for OpenSSL cryptographic operations using Swift's C interoperability.

**Scope**: This repository only. Covers the `OpenSSL` Swift wrapper module and its underlying C targets (`libcrypto`, `libssl`), plus the vendored OpenSSL 4.x source managed via vendir (`vendir.yml` + the `VendirSync` tool).

**Philosophy**: Principles are technology-agnostic where possible. This is a cryptographic library wrapping a battle-tested C implementation — correctness, safety, and API clarity take precedence over features.

---

## Core Principles

### I. Scope & swift-crypto Alignment

**Statement**: The package MUST provide Swift-native, type-safe bindings for OpenSSL cryptographic operations, matching swift-crypto's API style where applicable. OpenSSL 4.x is the sole cryptographic backend.

**Rationale**: A familiar API design (inspired by swift-crypto) lowers adoption friction and reduces misuse. Using OpenSSL as the sole backend avoids fragmentation and leverages its extensive algorithm support and audit history.

**Practices**:
- **MUST** provide high-level Swift APIs for OpenSSL cryptographic operations (hashing, HMAC, HKDF, AEAD, RSA-PSS, X.509, CT)
- **MUST** align API naming and patterns with swift-crypto conventions where applicable
- **MUST** use OpenSSL 4.x as the sole source of cryptographic primitives
- **MUST** maintain zero runtime dependencies beyond OpenSSL C bindings
- **MUST NOT** add Swift dependencies without constitutional review and explicit justification
- **MUST NOT** implement novel, unreviewed cryptographic constructions outside of OpenSSL
- **SHOULD** expose `libcrypto` and `libssl` as separate products for advanced users requiring full control
- **MAY** extend scope to additional OpenSSL capabilities that fit naturally into the swift-crypto API model

**Compliance**: PRs adding new algorithm families or dependencies MUST include justification and constitutional review.

---

### II. Cryptographic Correctness

**Statement**: All primitives MUST be mathematically correct, using vetted algorithms and parameters from OpenSSL and recognized cryptographic standards. Implementation safety (constant-time behavior) MUST be preserved at wrapper boundaries.

**Rationale**: Cryptographic correctness is non-negotiable. Leveraging OpenSSL's battle-tested core reduces the risk of subtle bugs. The Swift wrapper layer must not introduce timing side channels or weaken OpenSSL's guarantees.

**Practices**:
- **MUST** preserve constant-time behavior for all operations on secret data by using OpenSSL's constant-time utilities (e.g., `CRYPTO_memcmp` for MAC comparison)
- **MUST** avoid data-dependent branches and memory access patterns on secrets in the Swift wrapper layer
- **MUST** validate against published test vectors (Wycheproof, NIST CAVP, RFC test vectors) for every algorithm family
- **MUST** validate inputs rigorously and reject malformed encodings, invalid keys, and out-of-range parameters
- **MUST** use OpenSSL's EVP (high-level) APIs rather than deprecated low-level functions
- **MUST NOT** implement custom cryptographic constructions ("don't roll your own crypto")
- **MUST NOT** use deprecated OpenSSL APIs (`SHA256_Init`, `SHA256_Update`, `SHA256_Final`, etc.) in new code
- **SHOULD** backfill Phase 1 code with proper test vectors and EVP API migration during Phase 2
- **SHOULD** incorporate third-party security reviews for significant changes
- **MAY** add property-based tests for edge cases beyond test vector coverage

**Compliance**: Test vector validation runs on every PR. PRs modifying cryptographic code require explicit review.

---

### III. Key & Secret Handling

**Statement**: Private keys, symmetric keys, nonces, and other secrets MUST be managed in OpenSSL memory via pointer wrappers and never exposed as raw `Data` through public APIs.

**Rationale**: OpenSSL's memory management functions (`*_free`, `OPENSSL_cleanse`) handle secret zeroing reliably. Swift's value semantics and ARC make zeroing guarantees imperfect for `Data` — keeping secrets in OpenSSL-managed memory avoids this fundamental tension.

**Practices**:
- **MUST** keep secrets in OpenSSL memory via reference-counted pointer wrappers with `deinit`-based cleanup
- **MUST** expose secret access only through `withUnsafeBytes` closures (prevents callers from holding persistent copies)
- **MUST** use cryptographically secure pseudo-random number generators (OpenSSL's CSPRNG) for key and nonce generation
- **MUST NOT** log private keys, symmetric keys, nonces, or intermediate secrets
- **MUST NOT** expose secrets in error messages, debug descriptions, or crash reports
- **MUST NOT** use predictable or hardcoded nonces (especially critical for AES-GCM where nonce reuse is catastrophic)
- **MUST NOT** expose raw `Data` representations of private key material through public API
- **SHOULD** use `OPENSSL_cleanse()` for any Swift-side temporary buffers holding secret material
- **SHOULD** document limitations of Swift ARC regarding secret lifetime guarantees
- **MAY** provide unsafe escape hatches for expert users, clearly documented as such

**Compliance**: Code review MUST verify secret handling. Pointer wrappers MUST call appropriate `*_free()` in `deinit`.

---

### IV. API Design & Safety

**Statement**: Public APIs MUST follow a Swift-native, swift-crypto-inspired design with safe defaults, top-level types, and `Sendable` conformance throughout.

**Rationale**: Familiar API design lowers learning curve and reduces misuse. Safe defaults protect typical users. `Sendable` conformance enables safe use in Swift's structured concurrency model.

**Practices**:
- **MUST** use top-level types within the `OpenSSL` module (e.g., `SHA256`, `RSA`, `HMAC<H>`, not `OpenSSL.SHA256`)
- **MUST** follow swift-crypto naming conventions (e.g., `SHA256.hash(data:)`, `HMAC<H>.authenticationCode(for:using:)`, `isValidSignature`)
- **MUST** ensure all public types conform to `Sendable`
- **MUST** provide `Bool`-returning fast paths for verification (`isValid*()` — no throws for invalid signatures/MACs)
- **MUST** use strongly-typed errors (`OpenSSLError` enum with `Equatable`, `Sendable`, `LocalizedError`)
- **MUST** ensure errors do not leak secret material in descriptions
- **MUST NOT** expose OpenSSL C types (`OpaquePointer`, `EVP_PKEY*`, etc.) in public API
- **SHOULD** provide both one-shot and incremental APIs where applicable (e.g., HMAC)
- **SHOULD** support PEM, DER, and certificate-based key initialization
- **SHOULD** document all public types and functions with Swift doc comments

**Compliance**: Code review enforces API naming conventions, `Sendable` conformance, and documentation requirements.

---

### V. Spec-First & Test-Driven Development

**Statement**: Every feature MUST start with a specification. All code MUST follow test-driven development: tests written first, verified to fail, then implementation proceeds. Existing code SHOULD be backfilled with proper test coverage.

**Rationale**: Specifications ensure alignment with user needs and provide measurable success criteria. TDD prevents regressions, enables confident refactoring, and documents expected behavior. Retroactive backfill ensures the entire codebase meets quality standards.

**Practices - Specification Requirements**:
- **MUST** create specifications (roadmap phase files or `spec.md`) for every feature before development
- **MUST** represent a single feature or small subfeature (not multiple unrelated features)
- **MUST** be independently testable (no dependencies on incomplete specs)
- **MUST** define user scenarios, acceptance criteria, and success metrics
- **MUST NOT** combine multiple unrelated features in one spec
- **MUST NOT** describe implementation details instead of user-facing behavior

**Practices - Test-Driven Development**:
- **MUST** write tests before implementation (red → green → refactor)
- **MUST** verify tests fail initially
- **MUST** validate against published test vectors (Wycheproof, NIST CAVP, RFC vectors) for cryptographic operations
- **MUST** maintain separate unit and integration tests where appropriate
- **SHOULD** backfill Phase 1 code with proper test vectors during Phase 2 refactoring
- **SHOULD** develop outside-in (user's perspective first)

**Compliance**: PRs MUST include tests written first. CI blocks merges if tests missing or immediately passing. Specs combining multiple features MUST be rejected in review.

---

### VI. Cross-Platform CI & Quality Gates

**Statement**: The package MUST maintain support for all advertised platforms with CI coverage ensuring features compile and tests pass on each. Linting MUST be enforced once infrastructure is in place.

**Rationale**: Cross-platform reliability is a core value proposition. Determinism is critical for testability and reproducibility. Consistent code style reduces friction in reviews and AI-assisted development.

**Practices**:
- **MUST** test across all supported platforms (macOS, iOS, tvOS, watchOS, visionOS, Linux) via the current build/test workflows (`apple-builds.yml`, `docker-builds.yml`) — upstream-sync drift is verified by the `VendirSync` tool
- **MUST** test on both Intel and ARM architectures where applicable
- **MUST** ensure deterministic behavior: given same inputs, operations produce same outputs across all platforms
- **MUST** pass all unit and integration tests before merge
- **MUST** enforce linting (SwiftLint, SwiftFormat) as merge gates once infrastructure is set up
- **MUST NOT** merge code that breaks any supported platform
- **SHOULD** set up SwiftLint and SwiftFormat infrastructure before Phase 2 development begins
- **SHOULD** run fuzzing on schedule for cryptographic functions
- **MAY** provide platform-specific optimizations where beneficial (e.g., assembly for specific architectures in future phases)

**Compliance**: CI pipeline enforces all MUST-level gates. Platform failures block merge. Linting becomes a MUST gate once tooling is configured.

---

### VII. Open Source Excellence

**Statement**: All development MUST follow open source best practices: comprehensive documentation, welcoming contributions, clear licensing, and simplicity over cleverness.

**Rationale**: Good documentation reduces friction. Clear decisions preserve knowledge. Simplicity encourages contributions and reduces maintenance burden.

**Practices**:
- **MUST** document architecture decisions
- **MUST** maintain clear README with setup instructions and usage examples
- **MUST** link to org-level contribution guidelines (see [21-DOT-DEV/.github CONTRIBUTING.md](https://github.com/21-DOT-DEV/.github/blob/main/CONTRIBUTING.md))
- **MUST** include LICENSE file (MIT for Swift wrapper; Apache 2.0 for vendored OpenSSL)
- **MUST** write clear, human-readable code (readability over cleverness)
- **MUST** apply KISS and DRY principles
- **MUST** document all public APIs with inline doc comments
- **MUST** include minimal, complete examples for each API family (hashing, HMAC, AEAD, RSA, X.509, etc.)
- **SHOULD** maintain security disclosure process (SECURITY.md)
- **SHOULD** maintain AI agent guidance (AGENTS.md)
- **SHOULD** respond to community contributions promptly and respectfully

**Compliance**: PRs MUST include documentation updates for new features or API changes. Code reviews enforce readability.

---

## Implementation Guidance

### Security Disclosure Process

**Statement**: A clear process for reporting vulnerabilities MUST be documented.

**Requirements**:
- **MUST** provide SECURITY.md with reporting instructions
- **MUST** include preferred contact method (GitHub Security Advisories)
- **MUST** define expected response timeline (e.g., acknowledgment within 48 hours)
- **MUST** commit to coordinated disclosure timeline
- **SHOULD** acknowledge reporters in release notes (with permission)

**Security-Relevant Changes**:
- Maintainer MUST document security implications in PR description
- 48-72 hour merge delay for community review opportunity
- Explicit "security-reviewed" label required before merge

---

### OpenSSL Vendoring (vendir)

**Purpose**: The vendored OpenSSL source — currently the 4.x series — is copied into this repository from upstream OpenSSL and requires careful governance, stated here as the end-state the transition notice below qualifies: every input pinned in reviewable metadata, provenance cryptographically verified before use, and the vendored trees reproducible byte-for-byte from the pinned inputs.

**Transition notice**: The vendoring procedure is mid-migration between two operational shapes, and this section is written so the charter never describes a process that does not exist. Of the Update Procedures below, exactly the first three — signature-verified provenance, the archive hash pin, and production through the plain-command runbook — are end-state norms the current tooling cannot satisfy: they bind in full for every vendoring operation once the documented plain-command runbook (`Development/Guides/`) is in force, and only then. Everything else in this section — the Algorithm Selection Policy and the remaining Update Procedures disciplines — binds today; nothing in this notice suspends it. The prohibition on editing files inside the vendored trees by hand elevates long-standing operational practice into the charter — it binds today exactly as the others do, and the current trees comply, the only project-owned files inside them being the placeholder stubs the carve-out names. Until the runbook is in force, vendoring operations follow the existing documented procedure — `swift run VendirSync` for a version update, with `swift run VendirSync --regenerate` mandatory after every upstream bump: the tool's own drift check refuses a bumped reference until regeneration runs, so no conditional narrowing of that obligation can describe a procedure that completes. This notice retires when the deferred vendoring-procedure migration replaces `VendirSync` with the runbook.

**Algorithm Selection Policy**:
- **MUST** disable legacy ciphers (RC5, RC2, IDEA, BF, CAST, SEED, Camellia)
- **MUST** disable legacy hashes (MDC2, Whirlpool, MD2, MD4)
- **MUST** disable regional standards (SM2, SM3, SM4, ARIA, GOST)
- **MUST** disable post-quantum algorithms until standardization matures (LMS, ML-DSA, ML-KEM, SLH-DSA)
- **MUST** build with `no-asm` for cross-platform portability
- **MUST** document all disabled algorithms with rationale in README
- **MAY** re-enable post-quantum algorithms in future phases after NIST standardization

**Update Procedures**:
- **MUST** vendor only from upstream release archives whose OpenPGP signature verifies in an isolated keyring containing only the committed OpenSSL release key, the valid-signature report matching the pinned primary-key fingerprint
- **MUST** pin the release archive's SHA-256 in reviewable metadata and match the pin before reusing an archive
- **MUST** produce the vendored trees through the documented plain-command runbook — copy-pasteable plain commands, no project-specific executable orchestrating the pipeline — reproducible byte-for-byte from the pinned inputs. The runbook's one committed validation helper is part of those plain commands rather than an exception to them: compiled from reviewed source in the repository, it performs no pipeline step, and its boundary is mechanical rather than aspirational — it spawns no subprocess, the evidence it evaluates arrives as command-line arguments — file paths and the verifying process's exit status — it writes no file at all (not the pin file, nor the vendored trees, nor the verification keyring), and its whole output is the verdict on its standard streams — acceptance on standard output, refusal and usage diagnoses on standard error — together with its exit code — it evaluates the machine-format verification evidence shell cannot express safely (strict status-stream parsing, archive-entry inspection, pin-metadata validation, the key-distribution comparison, the divergence audits)
- **MUST NOT** edit files inside the vendored trees by hand — the vendored trees being everything inside `Sources/libcrypto/` and `Sources/libssl/` except project-owned files the pipeline restores or adds there, whatever pipeline step produced each file: copied upstream source, Configure-generated output, and pipeline-restored generated files are all the vendored trees alike; corrections are made in the pipeline inputs (the Configure flag set, the copying filters, documented generation-time transformations) and regenerated
- **MUST NOT** commit Configure outputs anywhere other than `Sources/libcrypto/`; they are regenerated from upstream templates on every sync
- **MUST** verify all tests pass on all platforms after OpenSSL updates
- **SHOULD** track OpenSSL security advisories and update promptly for CVEs

**Binary Size**:
- **SHOULD** minimize compiled binary size through algorithm selection and provider trimming
- Phase 5 (Binary Size Optimization) defines specific targets and strategies

---

## Technology Stack (Current Implementation)

**Note**: Constitution defines technology-agnostic principles. This section documents current choices, which may change without constitutional amendments.

### Supported Platforms

- **macOS** 13+ (arm64, x86_64)
- **iOS** 16+ (arm64)
- **tvOS** 16+ (arm64)
- **watchOS** 9+ (arm64)
- **visionOS** 1+ (arm64)
- **Linux** (x86_64, arm64)

### Current Stack (2026-12-28)

**Language**: Swift 6.1
**Build**: Swift Package Manager (SPM)
**Testing**: Swift Testing (`import Testing`, `@Test`, `@Suite`, `#expect`, `#require`)
**CI**: GitHub Actions on `macos-26` + `ubuntu-latest`
 - `apple-builds.yml` — macOS `swift test` + iOS/tvOS/watchOS/visionOS xcodebuild
 - `docker-builds.yml` — Linux smoke via `docker build .`
 - `vendored-openssl-reproducibility.yml` — Linux clean-tree regeneration gate
**Linting**: TODO — SwiftLint + SwiftFormat setup required before Phase 2
**OpenSSL**: `openssl-4.1.1` (vendored via vendir; pin in `scripts/vendir-upstream.json`)

### Products

| Product | Type | Description |
|---------|------|-------------|
| `OpenSSL` | Swift wrapper | Primary high-level API (swift-crypto-style) |
| `libcrypto` | C bindings | Raw bindings to OpenSSL crypto library |
| `libssl` | C bindings | Raw bindings to OpenSSL SSL/TLS library |

### Dependencies

**Runtime**: Zero Swift dependencies beyond OpenSSL C bindings
**Development only**: swift-docc-plugin (documentation); `VendirSync` targets (in-repo vendored source management)

---

## Exception Register

Strict rules with zero exceptions enforcement-theater in practice; exceptions
here are **named, evidenced, and anchored to remediation** rather than silent.
Each was verified against the code on 2026-12-05. An exception is not a
permission — it is a debt with a named repayment plan.

### E1 — Deprecated low-level hashing interfaces in `SHA.swift`

**Rule violated**: Principle II — "MUST NOT use deprecated OpenSSL APIs
(`SHA256_Init`, `SHA256_Update`, `SHA256_Final`, etc.) in new code" and "MUST
use OpenSSL's EVP (high-level) APIs rather than deprecated low-level
functions".
**Evidence**: `Sources/OpenSSL/SHA.swift:149-158` drives SHA-256 through
`SHA256_Init`/`SHA256_Update`/`SHA256_Final` directly.
**Why tolerated temporarily**: the code predates the rule (Phase 1 extraction
era); the deprecated interface is functionally correct, merely unmaintained
upstream and inconsistent with the EVP-first design.
**Remediation anchor**: roadmap Phase 2 (Foundation Crypto) — the
constitution's own SHOULD already commits to "backfill Phase 1 code with
proper test vectors and EVP API migration during Phase 2".

### E2 — Private-key bytes exposed as `Data` through `pemData`

**Rule violated**: Principle III — "MUST NOT expose raw `Data` representations
of private key material through public API".
**Evidence**: `RSA.PrivateKey.pemData` (`Sources/OpenSSL/RSA.swift`) returns
the private key's bytes as a plain `Data` value — persistent, copyable,
outside OpenSSL-managed memory.
**Why tolerated temporarily**: PEM round-tripping is needed for
interoperability, and no OpenSSL-memory-backed export path has been designed;
see the parked amendment question below — the rule itself may be miswritten
relative to industry practice.
**Remediation anchor**: roadmap Phase 2 key-handling redesign; resolution
depends on the amendment decision.

### E3 — Smoke-only test-vector coverage

**Rule violated**: Principles II and V — "MUST validate against published test
vectors (Wycheproof, NIST CAVP, RFC test vectors) for every algorithm family".
**Evidence**: `Tests/` contains no Wycheproof, CAVP, or RFC vector fixtures;
the existing suites are smoke-level round-trips (see `Tests/AGENTS.md`'s own
test-vector backlog note).
**Why tolerated temporarily**: pre-1.0 phase ordering — the backfill is an
explicitly planned phase rather than a forgotten obligation.
**Remediation anchor**: roadmap Phase 2 (Wycheproof/NIST backfill, committed
in Principle II's SHOULD) and Phase 3 (Verification).

### Parked amendment question — is the private-key rule miswritten?

Principle III forbids exposing private-key bytes as `Data` outright, yet
Apple's own swift-crypto exposes PEM/DER representations of private keys, and
interoperability arguably requires *some* export path. The rule may overreach
— or the export may belong behind an explicitly unsafe interface. This is a
deliberate amendment decision for the maintainer: **out of scope for the
documentation migration, recorded here so it cannot be silently forgotten or
silently weakened.** E2's disposition follows from that decision.

---

## Governance

### Authority

This constitution supersedes all other development practices. Deviations MUST be explicitly justified and approved.

**Model**: Project owner (BDFL) can amend constitution directly. Community proposes changes via GitHub issues.

### Security-Relevant Changes

Changes affecting cryptographic behavior require additional scrutiny:

| Requirement | Purpose |
|-------------|---------|
| Document security implications in PR description | Creates audit trail |
| 48-72 hour merge delay | Allows community review |
| Explicit "security-reviewed" label | Signals intentional consideration |

**Security-relevant changes include**:
- New cryptographic algorithm families
- Changes to key/secret handling APIs
- OpenSSL version updates (especially security patches)
- Modifications to algorithm selection (Configure flags)

### Amendment Process

1. Project owner proposes amendment with rationale and impact analysis
2. Version updated (semantic versioning):
   - **MAJOR**: Backward-incompatible changes or principle removals
   - **MINOR**: New principle or materially expanded guidance
   - **PATCH**: Clarifications, wording fixes
3. Document changes in the Version History changelog
4. Commit with descriptive message

### Compliance Review Triggers

| Trigger | Action |
|---------|--------|
| Adding new cryptographic algorithm families | Full constitutional alignment check |
| OpenSSL upstream updates | Verify behavior consistency, security advisory check |
| Changes to key/secret handling APIs | Security review required |
| Breaking API changes (semver major) | Stability signaling review |
| Algorithm selection changes (Configure flags) | Binary size and scope review |

### Versioning & Stability

**Pre-1.0** (current):
- No stability guarantees
- Immediate breaking changes acceptable
- Users advised to pin exact versions

**Post-1.0** (future):
- Semantic versioning strictly enforced
- Deprecation period (one minor version) before removal
- Breaking changes require major version bump

### Enforcement

- PR reviewers verify constitutional alignment
- CI pipeline enforces MUST-level (blocking), SHOULD-level (warnings)
- Three-tier enforcement:
  - **MUST**: Blocks merge
  - **SHOULD**: Warning, requires override justification
  - **MAY**: Informational only

---

## Version History

**Version**: 2.0.0
**Ratified**: 2026-03-14
**Last Amended**: 2026-12-28

**Changelog**:
- **2.0.0** (2026-12-28): Major backend-governance amendment. The sole cryptographic backend requirement moves from OpenSSL 3.x to OpenSSL 4.x as the vendored backend moves to `openssl-4.1.1`; the old and new obligations are not backward-compatible with each other even though the broader OpenSSL-only principle continues. The plain-command vendoring runbook remains the deferred end-state and `VendirSync` remains the documented interim procedure, with the transition notice narrowed to that unfinished procedure migration. No algorithm-selection, secret-handling, platform-support, or security-review requirement is weakened.
- **1.3.0** (2026-12-18): Materially refined vendoring guidance, no principle changes. The runbook-production requirement's flat prohibition on project-specific executables is corrected into the distinction the migration's design review established: what the charter forbids is project-specific *orchestration* of the vendoring pipeline, and what it admits is the one small committed validation helper the runbook names — reviewed source compiled on use, performing no pipeline step, its boundary stated as mechanical fact rather than aspiration: it spawns no subprocess, takes the evidence it evaluates as command-line arguments — file paths and the verifying process's exit status — writes no file at all, and emits only the verdict on its standard streams — acceptance on standard output, refusal and usage diagnoses on standard error — together with its exit code — because strict machine-format parsing is exactly where shell string manipulation is unfit for a fail-closed security gate, and a blanket prohibition would have forced that parsing into the documented commands themselves. The auditability principle the original wording served is unchanged: every pipeline step remains a copy-pasteable plain command a reviewer reads line by line, and the helper's invocations are among them. The end-state norms remain gated on the runbook being in force exactly as 1.2.0 established; nothing already binding is altered.
- **1.2.0** (2026-12-13): Materially expanded vendoring guidance, no principle changes. The vendoring-procedure requirements are rewritten for the plain-command runbook end-state specified in `Development/Specs/002-openssl-4-migration` — OpenPGP-verified provenance against the pinned OpenSSL signing key, hash-pinned reviewable inputs, byte-for-byte reproducibility, no project-specific vendoring executable — and one immediately-binding discipline is newly elevated into the charter rather than carried over: the prohibition on editing files inside the vendored trees by hand, long-standing operational practice recorded as a rule, with explicit transitional language covering both in-flight transitions: `VendirSync` remains operational until the runbook is in force and the tool is retired, and the backend-version wording continues to describe OpenSSL 3.x for exactly as long as `main` vends it. This is the first of the migration's constitutional amendments; the transitional procedure language retires with the vendoring tool it acknowledges, and the backend-version wording itself moves to 4.x when the migration lands.
- **1.1.0** (2026-12-06): Materially expanded guidance, no principle changes. Added the Exception Register (E1–E3 plus the parked amendment question) with its verification date. Also recorded here: the legacy `Vendor/openssl` checkout, whose temporary retention 1.0.2 noted pending an owner decision, is removed — the vendir cache flow supersedes it and nothing referenced it anymore.
- **1.0.2** (2026-08-01): Mechanism alignment, no principle changes. Vendoring moved from git subtree to vendir: retired `subtree.yaml`, the `swift-plugin-subtree` dev dependency, and the subtree-automation workflows (`check-subtree-updates.yml`, `update-subtree.yml`); Preamble scope, Principle VI workflow enumeration, Implementation Guidance (now "OpenSSL Vendoring (vendir)"), and Technology Stack updated to match. The legacy `Vendor/openssl` checkout is retained temporarily pending owner decision on removal.
- **1.0.1** (2026-04-19): Editorial refresh aligning constitution with current implementation. Principle VII's `CONTRIBUTING.md` MUST reworded to reference the org-level guidelines (local file removed; guidelines live at 21-DOT-DEV/.github). Tech stack updated to Swift 6.1, Swift Testing (full XCTest migration complete), `macos-26` runners, and the four current CI workflows including BOT_TOKEN-gated subtree automation. No principle additions or removals.
- **1.0.0** (2026-03-14): Initial constitution with 7 core principles, three-tier enforcement, BDFL governance, OpenSSL subtree management, security-relevant change protocols. Modeled after swift-secp256k1 constitution v1.0.0.
