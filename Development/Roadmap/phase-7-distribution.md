# Phase 7: Distribution Readiness

**Goal**: Pre-built artifacts for non-SPM consumers — XCFramework where applicable, and CocoaPods continuity through the trunk freeze  
**Status**: ⏳ Planned  
**Last Updated**: 2026-12-05  
**Funding**: Inside the 2026 funding window (shared 2026 roadmap, Base Packages commitment)

> **Status correction (2026-12-05)**: the CocoaPods trunk freeze passed on 2026-12-02 with no podspec published — the "final trunk podspec" goal below is **missed**, not in progress. The self-hosted specs repo remains actionable and is now the only continuity path.

---

## Features

### XCFramework (where applicable)

**Purpose & User Value**: Pre-built `libcrypto`/`libssl` (with the `OpenSSL` Swift API) for consumers outside Swift Package Manager (React Native, Flutter).

**Success Metrics**:
- XCFramework build reproducible in CI (macOS + iOS slices)
- Published as a release artifact with the tagged version
- Consumption documented

**Dependencies**: Phase 1 (complete)

### CocoaPods Continuity (calendar-bound)

**Purpose & User Value**: CocoaPods trunk went permanently read-only on **2026-12-02** with no final podspec published (missed — see the status correction above). The continuity path is a self-hosted specs repo with a documented consumption path.

**Success Metrics**:
- ~~Final trunk podspec published before the freeze~~ — **missed** (freeze passed 2026-12-02); superseded by the self-hosted specs repo below
- Self-hosted specs repo live with a documented `source` line
- Clean-consumer install verified from the specs repo

**Dependencies**: XCFramework artifact (the pod wraps the binary)

---

## Sequencing

1. XCFramework build + CI job
2. Self-hosted specs repo + documented consumption path — the only remaining continuity path, independent of the passed freeze date

---

## Metrics

| Metric | Target |
|--------|--------|
| XCFramework CI reproducibility | Byte-stable per tag |
| Specs repo published | Clean-consumer install documented |
| Specs-repo install | Clean-consumer install passes |

---

## Risks

| Risk | Mitigation |
|------|------------|
| The freeze has already landed | The trunk path is gone; the specs repo is the mitigation, sequenced ahead of the funding quarters |
| Binary size of prebuilt artifacts | Coordinate with Phase 5 (binary-size optimization) baselines |
