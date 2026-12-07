# Spec — 001 · Planning artifacts consolidated under Development/

Feature 001 · Status lives in [plan.md](./plan.md) · Design rationale and
evidence in [research.md](./research.md) · Ordered work in
[tasks.md](./tasks.md)

## Summary

The project's development memory moves out of machine-generated scaffolding
into a repository-owned `Development/` tree whose conventions are enforced by
a checker anyone can run. A contributor can tell which documents are current
because a machine checks them; a reviewer can see which requirements of a
complex feature have tests because the coverage map is printed, not hoped for;
and nothing about how the project is governed depends on a tool-specific
scaffolding installation that drifted two versions behind its upstream.

## User journey

A contributor opens `Development/README.md`, learns what goes where, copies
`Specs/_template/` for a new feature, and runs one command —
`swift run --package-path Development/Tools plans --check` — to learn whether
the documentation is valid and the indexes current. CI repeats the same check
advisory on documentation-changing pull requests.

**Independent test:** the migration itself is the first feature planned in the
new format; its own validation is the end-to-end proof.

### Acceptance scenarios

1. **Given** a plan whose frontmatter misspells a field (`adr:` where `adrs:`
   was meant), **when** the checker runs, **then** the run fails naming the
   unknown field — no silent drop — covers FR-002.
2. **Given** a plan dated `2026-13-45`, **when** the checker runs, **then**
   the run fails naming the impossible date — a value YAML accepts but a
   calendar does not — covers FR-002.
3. **Given** a feature whose spec defines a requirement no task cites,
   **when** the checker runs, **then** the run fails naming the requirement;
   and a requirement cited but exercised by no test and no scenario fails
   likewise, while one covered by a scenario alone prints a visible warning
   without failing — covers FR-003.
4. **Given** a maintainer who wants to know which behaviors of a complex
   feature have test backing, **when** they run the checker, **then** the
   output includes a regenerable coverage map — each requirement, its citing
   tasks, its test tasks, its scenarios — covers FR-003.
5. **Given** a small feature with nothing to separate, **when** its folder
   carries only `plan.md`, **then** the checker passes — companions are
   earned, never mandatory — covers FR-001.
6. **Given** the migration's own pull request, **when** documentation files
   change, **then** the advisory workflow runs the checker's tests, the check
   itself, and the prose lint — visible on the pull request, blocking nothing
   — covers FR-008.
7. **Given** the pre-existing uncommitted vendoring work, **when** the
   migration completes, **then** every one of those files is byte-identical
   to before — covers FR-013.
8. **Given** the completed validation, **when** the teardown step arrives,
   **then** no deletion happens until the maintainer explicitly approves it —
   covers FR-012.
9. **Given** the validation battery, **when** each command in it runs, **then**
   the results are recorded against the success criteria, and the
   clean-worktree repetition that cannot run before the migration commit
   exists is tracked openly rather than claimed — covers FR-014.

## Functional requirements

- **FR-001** `Development/` is the single planning surface: `README.md`
  charter, `constitution.md`, `Roadmap/`, `Specs/` (one required `plan.md`
  per feature plus earned companions, `_template/`, generated index), `ADRs/`
  (numbered records, generated index), `Guides/` for operational material,
  and `Tools/` for the checker.
- **FR-002** The checker validates fail-closed: typed frontmatter, unknown
  fields rejected, real calendar dates, status enumerations, feature and
  record numbers agreeing with folders and filenames, generated index tables,
  `adrs:` reference resolution, supersession chains agreeing at both ends and
  terminating at a standing decision, malformed table rows detected with
  fenced code treated as data, and sibling companions carrying no frontmatter.
- **FR-003** Where a feature earns `spec.md`, every defined requirement is
  cited by a task (or by the plan when no tasks file exists), every defined
  outcome is cited in the plan's verification, no file cites an undefined
  identifier, and the checker prints a coverage map — requirements to citing
  tasks to test tasks to scenarios — failing on uncited or unverifiable
  requirements and warning on scenario-only verification.
- **FR-004** This migration is itself specified in the new format and
  validated by the new checker before any old scaffolding is retired.
- **FR-005** The constitution migrates with its strict security promises
  intact; each verified violation is recorded as a named exception with its
  evidence and remediation anchor, and the private-key rule is parked as an
  explicit future amendment question rather than silently weakened or kept
  unexamined.
- **FR-006** The roadmap migrates with corrections only where evidence
  verifies them: the CocoaPods trunk goal recorded honestly against its
  confirmed and now-past deadline, the Linux version floor consistent with
  the README, and uncertain claims marked uncertain rather than copied.
- **FR-007** Decision records are seeded only where evidence supports a
  durable decision with real alternatives: an inventory scores every
  candidate, stable decisions are written now, the vendir-mechanism record is
  deferred until its transition settles, and candidates close to writable get
  a targeted maintainer question rather than mechanical deferral.
- **FR-008** Enforcement is advisory and repository-shaped: two Vale rules,
  a path-filtered `development-docs` workflow with least-privilege
  permissions, checksum-verified pinned tools, no new third-party actions,
  and documented interaction between path filtering and required checks.
- **FR-009** Durable knowledge from the retiring scaffolding folds into the
  existing `AGENTS.md` hierarchy as scoped deltas — nothing duplicated, nothing
  dropped silently.
- **FR-010** Packaging plumbing is updated deliberately: `.gitattributes`
  export-ignore entries follow the new layout, and references in README and
  agent-guidance files point at the new homes.
- **FR-011** `Development/Tools` is a standalone nested package: it never
  enters the root package's consumer dependency graph, and validation proves
  the root manifest unchanged in that respect.
- **FR-012** `.specify/` is deleted only after validation has passed and
  the maintainer has explicitly approved the destructive step. `.devin/` is
  never created, so nothing of it is deleted.
- **FR-013** The pre-existing uncommitted work — the vendoring migration
  edits, the vendored-defect test files — is never modified, reverted,
  staged, or unstaged by this migration.
- **FR-014** The validation battery passes: checker tests, check mode,
  idempotent generation, prose lint positive and canary-negative runs, root
  build and test, Docker build, zero-new-dependency proof, stale-reference
  search, and a clean-worktree repeat.
- **FR-015** A final convergence audit compares this specification with the
  resulting tree and classifies every finding as missing, partial,
  contradicting, or unrequested — each resolved or explicitly documented.

## Measurable outcomes

- **SC-001** `swift test --package-path Development/Tools` passes with a
  negative fixture for each failure class: malformed frontmatter, unknown
  keys, impossible dates, dangling decision references, broken supersession
  chains, stale indexes, and missing requirement coverage.
- **SC-002** `swift run --package-path Development/Tools plans --check`
  exits clean on the real tree, and a second generator run produces no diff.
- **SC-003** `vale Development/` reports no errors on the real tree and fails
  on seeded canary violations.
- **SC-004** Root `swift build` and `swift test` pass unchanged — the
  pre-migration baseline is build green plus 23 tests in 3 suites.
- **SC-005** `docker build .` passes.
- **SC-006** The root `Package.swift` gains no runtime or consumer-facing
  dependency.
- **SC-007** After teardown, repository search finds no unintended references
  to `.specify`, `.devin`, `.windsurf`, or legacy `specs/` paths outside
  migration records.
- **SC-008** The documentation checks repeat green in a clean worktree.

## Edge cases

- **The baseline build is red before the migration starts** — the migration
  stops and reports rather than touching the in-flight work. (Measured:
  baseline is green — build plus 23 tests — so this edge did not trigger.)
- **A candidate decision record is nearly writable but missing one maintainer
  fact** — the sweep asks a targeted question rather than deferring or
  inventing the fact.
- **The vendoring transition finishes mid-migration** — stable content is
  unaffected; the deferred vendir record and runbook consolidation simply
  become unblocked sooner.
- **A document needs a horizontal rule or fence-like content in frontmatter
  position** — the frontmatter parser's fence rules (ported and test-covered)
  treat malformed fences as content, not terminators.

## Assumptions and dependencies

- The pre-existing in-flight vendoring migration is input evidence and is
  owned by the maintainer; this migration neither completes nor expands it.
- `swift-yaml` publishes no numbered release, so the checker pins a commit;
  `swift-argument-parser` is pinned exact — both are development-only and
  isolated inside the nested package.
- The advisory gate's runner image and Xcode version follow the existing
  workflow conventions of this repository.
