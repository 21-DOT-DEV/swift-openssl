# Roadmap

Phases of product work, one file per phase. Features cite their phase in
`plan.md` frontmatter; tooling work carries `phase: null`. Status emoji are
maintained by hand here — the machine-checked status of individual features
lives in `../Specs/README.md`'s generated index. Migrated from the spec-kit
memory layout on 2026-12-05 as v2.1.0 with two verified corrections (Ubuntu
floor aligned to the README; the missed CocoaPods freeze recorded honestly).

## Vision & Goals

Provide modern, type-safe Swift bindings for OpenSSL cryptographic operations — matching swift-crypto's API style — across Apple platforms and Linux. Enable verification-focused workflows (signatures, certificates, CT) with minimal binary footprint.

## Phases Overview

| Phase | Name | Status | File |
|-------|------|--------|------|
| 1 | Core Extraction | ✅ Complete | [phase-1-core-extraction.md](phase-1-core-extraction.md) |
| 2 | Foundation Crypto | ⏳ Planned | [phase-2-foundation-crypto.md](phase-2-foundation-crypto.md) |
| 3 | Verification | ⏳ Planned | [phase-3-verification.md](phase-3-verification.md) |
| 4 | Advanced Validation | ⏳ Planned | [phase-4-advanced-validation.md](phase-4-advanced-validation.md) |
| 5 | Binary Size Optimization | ⏳ Planned | [phase-5-binary-optimization.md](phase-5-binary-optimization.md) |
| 6 | Advanced Extensions | ⏳ Planned | [phase-6-advanced-extensions.md](phase-6-advanced-extensions.md) |
| 7 | Distribution Readiness | ⏳ Planned | [phase-7-distribution.md](phase-7-distribution.md) |

### High-Level Dependencies

- Phase 1 (extraction) is the foundation for everything
- Phase 2 (foundation crypto) must land before Phase 3 (shared types: SymmetricKey, HashFunction, error types, pointer wrappers)
- Phase 3 (verification) depends on Phase 2 foundation types; X.509 basic from Phase 2 enables RSA-PSS + CT
- Phase 4 (chain validation) depends on Phase 3 X.509 + RSA-PSS + CT
- Phase 5 (binary optimization) is independent — can be done anytime after Phase 1
- Phase 6 (extensions) depends on Phases 3–4 for base verification APIs
- Phase 7 (distribution) is independent — XCFramework packaging can start once Phase 1 artifacts are stable

**Infrastructure note (2026-08-01)**: vendir-driven vendoring is this repo's current upstream-sync mechanism (adopted 2026-05); the remaining subtree machinery is being retired. Phase 7 is scheduled in the 2026 funding window (Q8 of the shared 2026 roadmap). **Correction (2026-12-05)**: the CocoaPods trunk-freeze deadline of 2026-12-02 passed with no podspec published — that half of the calendar-bound goal is missed, not in progress; the self-hosted specs-repo path is now the only CocoaPods-continuity route and is no longer schedule-bound.

## Product-Level Metrics & Success Criteria

- **API Coverage**: ≥ 7 cryptographic API families shipped (HMAC, HKDF, AEAD, RSA-PSS, CT, X.509, X.509 Chain)
- **swift-crypto Parity**: API patterns recognizable to swift-crypto users (same naming, generics, static methods)
- **Platform Support**: All APIs build and test on macOS 13+ and Ubuntu 22.04+
- **Test Vector Coverage**: Wycheproof or RFC test vectors for every shipped algorithm
- **Binary Size**: Measurable reduction after Phase 5 optimizations vs. baseline
- **Documentation**: Every public type and method has Swift doc comments

## Deferred / Out of Scope

| Item | Description | Rationale |
|------|-------------|-----------|
| **ASM Optimization** | Platform-specific assembly | Complexity vs. portability tradeoff |
| **FIPS Module** | FIPS 140-2 compliance | Not needed for typical embedded use |

