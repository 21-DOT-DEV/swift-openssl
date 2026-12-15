---
feature: 001
title: Planning artifacts consolidated under Development/ with a checked, self-contained workflow
phase: null
status: Implemented
updated: 2026-12-15
adrs: [0004]
---

# Planning artifacts consolidated under Development/ with a checked, self-contained workflow

A process migration, not a library change. The spec-kit scaffolding
(`.specify/` scripts, templates and memory, and the stock `.windsurf/`
command prompts — audited, found free of project-specific content, and
deleted outright with no successor home) is replaced by a single
`Development/` directory holding the constitution, the roadmap, one `plan.md`
per feature, decision records, operational guides, and a checker that validates
the conventions from inside the repository. Tooling work, no roadmap phase.
Requirements and user-facing behavior: [spec.md](./spec.md). Ordered work:
[tasks.md](./tasks.md). Evidence, lineage, and the ADR candidate sweep:
[research.md](./research.md). Produces
[ADR 0004](../../ADRs/0004-planning-artifacts-consolidated-under-development.md).
Outstanding verification at merge, unticked in §5: the clean-worktree repeat
of the documentation checks (SC-008) and the final convergence audit (T016).

## Technical Context

**Language/Version**: Swift 6.1+ for the checker (matches the root package's
toolchain floor) · **Tooling**: nested SwiftPM package at `Development/Tools`,
dependencies `swift-yaml` (commit-pinned) and `swift-argument-parser` (exact
1.6.2), both development-only · **Process**: the migration is its own first
spec in the new format, validated by the new checker before any old scaffolding
is retired · **Constraints**: zero new runtime or consumer-facing dependencies;
no public API, runtime behavior, or vendored-content changes; the pre-existing
uncommitted vendoring migration and vendored-defect PoC tests are input
evidence and are never modified.

## Constitution Check

- **Principle I** (swift-crypto-aligned API): not applicable — no public API
  surface changes.
- **Principle II** (correctness, EVP-first, test vectors): not applicable to
  cryptographic code — no cryptographic code changes. The checker's own tests
  are the verification discipline applied to process tooling.
- **Principle III** (key handling and memory safety): not applicable — no key
  material is touched.
- **Principle IV** (modern Swift, no namespace enums, no leaked C types):
  satisfied — the checker is internal tooling, not shipped API; it uses strict
  Swift 6 concurrency and no C interop of its own beyond what swift-yaml
  requires inside the nested package.
- **Principle V** (spec-first, TDD): satisfied — this migration is itself
  planned as a spec with machine-checked requirement coverage before
  implementation, and the checker was built test-first from a ported suite.
- **Principle VI** (CI across platforms, linting, documentation): satisfied
  with one scoping note — the documentation gate this spec adds is advisory by
  design (see Design); platform CI for the library itself is unchanged.
- **Principle VII** (zero runtime dependencies): satisfied — `Development/Tools`
  is a standalone nested package outside the root package's consumer graph;
  verification includes proving the root manifest gained nothing.

No violations; nothing to justify in Complexity Tracking.

## Design

**Enforcement.** `Development/Tools` is a nested manifest; nothing in the root
build touches it. The `plans` executable (`PlanIndex` library plus a thin
entry point) decodes frontmatter against a schema that refuses unknown fields,
validates real calendar dates and status enumerations, checks feature/ADR
number agreement with folders and filenames, resolves `adrs:` references and
supersession chains at both ends, scans every table row skipping fenced code,
and rebuilds the index tables between generated-index markers. Where a feature
earns a `spec.md`, the checker additionally enforces the citation contract —
every `FR-NNN` cited by a task, every `SC-NNN` cited in the plan's
verification, no dangling cites — and prints a coverage map: requirements →
citing tasks → test tasks (`verifies` cites) → acceptance scenarios. Uncited
requirements error; scenario-only verification warns, since it is an honest
state worth seeing rather than a defect.

**Lineage.** The schema, indexer hardening (real dates, CRLF, fence-aware
tables, supersession chains, index escaping), and workflow shape come from
swift-secp256k1's migration (#1182) as refined through its vendir migration
(#1183–#1193). The requirement-coverage pass comes from swift-bitcoinkernel
(#54), the one sibling that machine-checks it. The consolidation itself was
proven first in bitcoinkernel (#40) and independently re-proven in websites
(#82). What each sibling has that the others lack was treated as a decision,
not a default — see [research.md](./research.md) §1.

**Decisions recorded at planning.** Six questions were put to the maintainer
before implementation, each researched against industry practice where the
evidence base was thin: (1) adopt the two proven checker dependencies;
(2) keep the constitution's strict security promises and register the three
verified violations as named exceptions with remediation anchors, parking the
private-key rule as an explicit future amendment question; (3) machine-check
requirement-to-test coverage only where a `spec.md` exists; (4) measure the
build/test baseline first and never touch the in-flight work; (5) seed
decision records split by stability — stable decisions now, the vendir
mechanism record after the vendoring transition settles — asking targeted
questions where a record is close to writable; (6) seed `Guides/` with stable
reference material now and consolidate the sync runbook later.

**The gate is advisory.** `development-docs.yml` runs only when documentation
paths change, with `permissions: {}` and job-level `contents: read`, Vale as a
checksum-verified pinned release binary, and no new third-party actions. It is
deliberately not a required check: a path-filtered required check stays
"Pending" forever on unrelated pull requests, so promotion would need an
always-running wrapper — a separate maintainer decision, documented in the
workflow and `Development/README.md`.

**Not adopted.** ai-jury (separate cost/threat-model decision), top-level
`Research/`/`Workflows/`/`Patches/` directories (no demonstrated need), the
reliable-clones CI machinery (this repo's dependency closure does not need
it), mandatory contract/data-model companions (earned only), per-guide
review-date metadata (the checker deliberately reads only plan and record
frontmatter).

**Teardown is last and gated.** `.specify/` is deleted only
after the migration ledger is complete, validation has passed, and the
maintainer explicitly approves the destructive step. The 25 `.windsurf`
workflow files have no successor home: the maintainer decided neither
`.windsurf/` nor `.devin/` is carried forward, so they are deleted outright
and their content survives in git history.

## Verification

- [x] `swift test --package-path Development/Tools` — +117 tests,
      including negative fixtures for malformed frontmatter, unknown keys,
      impossible dates, dangling references, broken supersession chains,
      stale indexes, and missing requirement coverage (SC-001)
- [x] `swift run --package-path Development/Tools plans --check` exits clean;
      running the generator twice produces no diff (SC-002)
- [x] `vale Development/` reports no errors on the real tree and fails on
      seeded canary violations (SC-003)
- [x] Root `swift build` and `swift test` pass unchanged — baseline before the
      migration: build green, 23 tests in 3 suites, including the pre-existing
      vendored-defect PoC suite (SC-004)
- [x] `docker build .` passes, since workflow files change (SC-005)
- [x] Root `Package.swift` gained no runtime or consumer-facing dependency
      (SC-006)
- [x] Repository search finds no unintended stale references to `.specify`,
      `.devin`, `.windsurf`, or legacy `specs/` paths after teardown (SC-007)
- [ ] The documentation checks repeat green in a clean worktree (SC-008)
- [ ] The final convergence audit classifies every finding as missing,
      partial, contradicting, or unrequested — each resolved or documented
- [x] `status:` flips to `Implemented` at merge — the field records a
      repository fact, not a claim about checks

## Risks

- **Knowledge lost in teardown** — mitigated by the systematic candidate
  sweep ([research.md](./research.md) §3): every artifact that records or
  implies a durable choice is inventoried, scored, seeded, or parked; anything
  missed survives in git history.
- **The exception register normalizes deviance** — the research on security
  exceptions is blunt that temporary exceptions fossilize. Mitigation: each
  exception names its remediation anchor (the roadmap phase that fixes it),
  and the roadmap itself tracks them; see [research.md](./research.md) §2.
- **The vendoring transition moves under the migration** — mitigated by
  split-by-stability: nothing is written into the permanent record before its
  evidence is solid, and the in-flight files are never modified.
- **Machine coverage becomes theater** — mitigated by scoping: only features
  that earn a `spec.md` pay the cost, and warnings (not errors) carry the
  unverified state so the signal stays honest.

## Deferred work

- The vendir-mechanism decision record — parked until the vendoring
  transition settles; the candidate sweep records what is missing.
- Consolidation of the vendoring sync runbook into `Development/Guides/` —
  same trigger.
- Whether the private-key rule in the constitution is miswritten (Apple's own
  frameworks expose PEM representations) — a deliberate amendment decision,
  outside this migration.
- Whether the advisory documentation gate ever becomes required — needs the
  always-running wrapper design; maintainer decision.
- ai-jury — separate explicit decision with cost, dependency, and
  threat-model implications.

## Division of labor

Single-author migration, agent-executed and maintainer-reviewed, landing as
one pull request. The maintainer answers targeted gap-filling questions during
the decision-record sweep and approves the destructive teardown step.
