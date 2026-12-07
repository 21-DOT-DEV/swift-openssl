# Tasks — 001 · Planning artifacts consolidated under Development/

Feature 001 · Status in [plan.md](./plan.md) · Requirements in
[spec.md](./spec.md) · Evidence in [research.md](./research.md)

Ordered by dependency: baseline measurement, checker first, the migration spec
second, content third, enforcement fourth, teardown last and gated. `[P]`
marks tasks independent of their neighbors.

## Wave 1 — Baseline and checker

- [x] T001 Measure the pre-migration baseline without modifying anything:
      `swift build` then `swift test` at the repository root; stop and report
      if red. Result: build green, 23 tests in 3 suites pass, including the
      pre-existing vendored-defect PoC suite. (FR-013, FR-014)
- [x] T002 Scaffold `Development/Tools` as a nested SwiftPM package —
      `Package.swift` (swift-yaml commit-pinned, swift-argument-parser exact
      1.6.2, library target `PlanIndex` + executable `plans` + test target),
      `Sources/PlanIndex/{Schema,Indexer,Command}.swift`,
      `Sources/plans/main.swift`, `README.md` — ported from the hardened
      sibling implementation. (FR-002, FR-011)
- [x] T003 Merge the requirement-coverage pass into `Indexer.swift`:
      `checkSiblings`, FR/SC definition scanning, citation extraction,
      per-feature coverage maps, dangling-cite detection, verifies/scenario
      verification paths. (FR-003)
- [x] T004 Port and extend the checker test suite —
      `Tests/PlanIndexTests/*.swift` — including negative fixtures for
      malformed frontmatter, unknown keys, impossible dates, dangling record
      references, broken supersession chains, stale indexes, missing
      requirement coverage, sibling frontmatter, and template markers; adapt
      expectations to the merged implementation. Result: +117 tests.
      (verifies FR-002, FR-003)
- [x] T005 Scaffold the `Development/` skeleton: `README.md` charter,
      `Specs/README.md`, `ADRs/README.md`, `Specs/_template/{plan,spec,
      research,tasks}.md` — adapted for this repository, not copied raw.
      (FR-001)

## Wave 2 — The migration specifies itself

- [x] T006 Author this spec — `Development/Specs/001-development-docs/
      {plan,spec,research,tasks}.md` — and validate it with the new checker
      before any content migration or teardown. (FR-004)

## Wave 3 — Content migration

- [x] T007 Migrate the constitution to `Development/constitution.md`: strict
      promises preserved, the three verified violations (deprecated-interface
      use, private-key bytes exposed in a public representation, smoke-only
      test vectors) recorded as named exceptions with evidence and remediation
      anchors, and the private-key rule parked as an explicit future amendment
      question. (FR-005)
- [x] T008 Migrate the roadmap into `Development/Roadmap/` — slim README index
      plus per-phase files — correcting only verified claims: the CocoaPods
      trunk goal honestly against its now-past freeze date, the Linux floor
      consistent with the README's 22.04, uncertain claims marked uncertain.
      (FR-006)
- [x] T009 Run the decision-record candidate sweep and seed
      `Development/ADRs/`: the stable records (three-product split, conditional
      development dependencies, algorithm selection triple-encoded, this
      consolidation), dated to their decision dates; the vendir-mechanism
      record deferred; targeted maintainer questions asked for close-to-writable
      candidates. (FR-007)
- [x] T010 [P] Seed `Development/Guides/` with the stable reference material
      (upstream build-system mapping, the three-place algorithm-disable
      procedure); leave the sync runbook beside its tool as a linked entry
      point. (FR-001)
- [x] T011 Adapt the `Development/README.md` charter and the skeleton READMEs
      for this repository — no sibling-specific references (`004-sync-watch`,
      `Patches/`, demo-app phases), correct prose for a cryptography library.
      (FR-001)

## Wave 4 — Enforcement

- [x] T012 Add `.vale.ini` and `.vale/styles/` with the two proven rules, then
      `.github/workflows/development-docs.yml`: path-filtered, advisory,
      `permissions: {}` with job-level `contents: read`, Vale as a
      checksum-verified pinned release binary, tool tests + `plans --check` +
      vale, the required-check interaction documented in comments. (FR-008)
- [x] T013 Fold durable `.specify`/`.devin` knowledge into the `AGENTS.md`
      hierarchy as scoped deltas — root, `.github/`, `Sources/`, `Tests/`,
      `Vendor/` — nothing duplicated, nothing dropped silently. (FR-009)
- [x] T014 [P] Update plumbing: `.gitattributes` export-ignore entries follow
      the new layout (retire `.specify`/`specs`/`subtree.yaml` entries as
      appropriate), check `.dockerignore` applicability, update README and
      documentation references to the new homes. (FR-010)

## Wave 5 — Validation, then the gate

- [x] T015 Run the validation battery: checker tests, `plans --check`, double
      generation idempotent, vale on the real tree and on seeded canaries,
      root build + test, `docker build .`, zero-new-dependency proof against
      the root manifest, and the stale-reference search. The clean-worktree
      repetition could not run before the migration commit exists and is
      tracked on its own in the verification list (SC-008). The stale-reference
      search and Docker build exercise the plumbing updates directly.
      (verifies FR-001, FR-004, FR-010, FR-011) (FR-014)
- [ ] T016 Run the final convergence audit comparing this spec with the
      resulting tree; classify every finding missing, partial, contradicting,
      or unrequested; resolve or document each. (verifies FR-005, FR-006,
      FR-007, FR-009, FR-015)
- [x] T017 Present the migration ledger and validation results and stop for
      explicit maintainer approval before deleting `.specify/` and `.devin/`.
      (FR-012)
- [x] T018 [P] Compose the final report: lineage matrix, migration ledger,
      spec-kit semantic crosswalk, exact validation commands and results,
      decisions made and deferred, risks and open questions, scoped diff
      summary. (FR-015)

## Notes

- Every wave lands unstaged; the maintainer reviews, stages, and commits.
- The 25 `.windsurf` workflow files are deleted outright — the maintainer
  decided neither `.windsurf/` nor `.devin/` is carried forward; their content
  survives in git history.
- Validation commands are run exactly as written in `plan.md` § Verification;
  a check that cannot run (for example a runner without Docker) is reported,
  not silently skipped.
