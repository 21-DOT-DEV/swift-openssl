# Research — 001 · Planning artifacts consolidated under Development/

Feature 001 · Status in [plan.md](./plan.md) · Requirements in
[spec.md](./spec.md) · Ordered work in [tasks.md](./tasks.md)

## Retired agent-prompt audit

The 25 `.windsurf/workflows/speckit.*` files were audited before deletion
rather than assumed worthless. Every file was grepped for project-specific
content (`openssl`, `libcrypto`, `libssl`): zero hits across all 25. They are
stock spec-kit slash-command machinery — generic agent procedure prompts
("the text the user typed after `/speckit.specify` is the feature
description"), not documentation of this project. Roughly a third
(`component`, `design-system`, `design-tokens`, the `forge.*` family) are the
websites design-system extension carried over with the scaffolding copy and
were never relevant here. The functional coverage maps as follows:
specify/plan/tasks are replaced by `Specs/_template/` plus the checker
(superior: typed and machine-enforced rather than prompt-ritual);
constitution and roadmap migrated with their content; analyze/checklist/
clarify are absorbed structurally — the checker enforces mechanically what
the prompts asked for ceremonially; retrospective and per-round review are
the conventions ADR 0004 deliberately rejects; review-code is superseded by
the ai-jury gate; review-design/review-ux and the forge extension have no
subject matter in a cryptography library; taskstoissues belongs to an
issue-tracker workflow the project does not use. Nothing project-specific
was lost because nothing project-specific was present.

## 1 · Lineage — what each sibling proved

Three sibling repositories have run versions of this migration; the design
adopts only what evidence supports, and the siblings are **not strict
supersets of one another**:

| Capability | bitcoinkernel | secp256k1 | websites |
|---|---|---|---|
| `Development/` consolidation first appears | PR #40 (`2ea9909`, 2026-09-02) | PR #1182 (`0f98a31`, 2026-10-06) | PR #82 (`da82afb`, 2026-11-04) |
| Self-hosting migration spec (`plan`/`spec`/`research`/`tasks`) | partial | **yes — best example** (`Development/Specs/001-development-docs/`) | yes |
| Hardened checker: unknown-field rejection, real dates, CRLF, fence-aware tables, supersession chains, index escaping | base | **yes — most hardened** | yes |
| Machine-checked FR/SC requirement coverage + printed coverage map | **yes — the only sibling** | no | no |
| Advisory `development-docs` workflow polish | yes | yes | **yes — most polished** |
| ai-jury, top-level `Research/`/`Workflows/`, reliable-clones machinery | some | some | yes — **deliberately not adopted here** |

Consequence: the checker is a **hybrid** — secp256k1's hardened schema/indexer
base merged with bitcoinkernel's coverage pass — which does not exist verbatim
in any sibling. The merge is validated by the checker's own suite, which
combines both lineages' fixtures, with expectations adapted where the hardened implementation
differs from the older one (for example the dangling-ADR-reference error
wording).

## 2 · External evidence gathered during planning

- **Vale**: latest observed release v3.29.0 (2026-11-26); siblings pin v3.24.0
  with SHA-256 `87b513f26499f6657c15cf7175ba5b058a7c1ff2bb2d4e07265db2dd43451e44`.
  This migration pins a checksum-verified binary rather than a package-manager
  install, following the sibling pattern; the version choice is recorded in the
  workflow itself.
- **actions/checkout**: latest observed v7.0.1
  (`3d3c42e5aac5ba805825da76410c181273ba90b1`); this repository's existing
  workflows mostly float `@v6`, and the workflow rules in `.github/AGENTS.md`
  forbid new third-party actions without asking — the documentation workflow
  therefore uses no actions beyond a commit-pinned checkout, matching the
  repository's existing pin style.
- **CocoaPods trunk** became permanently read-only at noon ET on 2026-12-02:
  new `pod trunk push` calls are refused. The roadmap's "before 2026-12-02"
  distribution goal is therefore stale-or-missed and is corrected honestly in
  the migration, per FR-006.
- **Operational-documentation placement** (researched when the maintainer
  asked for industry evidence): operational-excellence guidance (AWS
  Well-Architected) wants runbooks consolidated, owned, and current; the
  documented industry failure mode is exactly this repository's pre-migration
  state — procedures scattered across `Vendor/AGENTS.md`,
  `Sources/VendirSync/README.md`, `libcrypto-build-mapping.md`, and agent
  bullet points. The Diátaxis species boundary (reference vs. how-to)
  coincides with the stability boundary here, which is why `Guides/` seeds
  with the stable reference material and the in-flux sync procedure waits.
- **Security-exceptions research** (Unknown 2): strict-policy-plus-register
  beats both silent weakening and unenforced strictness; exceptions without
  remediation anchors fossilize. Hence the register names each exception's
  remediation anchor in the roadmap.

## 3 · Decision-record candidate sweep

The secp256k1-style sweep: inventory every artifact that records or implies a
durable choice, score it, seed or park — never manufacture a record without a
real rejected alternative.

| Candidate | Verdict | Evidence |
|---|---|---|
| Three-product split (`libcrypto`/`libssl` raw C bindings, `OpenSSL` idiomatic Swift, no raw C types through the public API) | **seed** | constitution-era structural decision; the alternative (single monolithic module, or namespace-enum Swift API) is real and rejected; enforced socially since founding |
| Conditional development dependencies gated on git-tag context | **seed** | `Package.swift` `Context.gitInformation?.currentTag` guard; alternative (unconditional dev deps in consumer graphs) visibly rejected with a mechanism built to avoid it |
| Algorithm selection triple-encoded across `Configure.flags`, `vendir.yml` `excludePaths`, and `OPENSSL_NO_*` in `configuration.h` | **seed** | three mechanisms that must move in lockstep; the alternative (single-point configuration) was considered and rejected because upstream's build offers no single lever |
| Planning artifacts consolidated under `Development/` | **seed** — this migration's own record | the spec-kit alternative is being retired by this very migration |
| vendir replaces git-subtree for upstream sync | **defer** | the transition is uncommitted and incomplete on disk; writing the record now would document a moving target. Revisit when the vendoring migration settles — the trigger is the maintainer's completion of that work |
| Configure-generated artifacts and the preserve list | **fold into guide, not ADR** | operational mechanism, not a decision with alternatives — belongs in the vendoring guide material |
| Zero runtime dependencies | **no ADR** — already constitutional | a constitution-level invariant; a record would duplicate the rulebook |
| Runtime fallback paths (`OPENSSLDIR`/`ENGINESDIR`/`MODULESDIR`) | **park** | plausibly a decision (macOS-centric defaults) but the rejected alternatives are unclear; needs evidence before writing |
| Static vendoring versus system OpenSSL | **needs more evidence** | the choice is real (vendored static build) but the alternatives analysis was never recorded; parked rather than invented |
| Post-quantum algorithms disabled until standardized | constitutional already | lives in the constitution's algorithm policy; no separate record |

Targeted maintainer questions were asked where a candidate was close to
writable but missing a fact only the maintainer could supply, per decision 5.

## 4 · Rejected alternatives for this migration's own shape

- **Adopt one sibling's setup verbatim** — rejected: no sibling is a superset;
  bitcoinkernel alone has coverage, secp256k1 alone has the hardened schema
  lineage this builds on, and each carries repository-specific assumptions
  (demo apps, patches, monorepo sites) that do not apply to a cryptography
  library.
- **Keep spec-kit and update in place** — rejected: the scaffolding is
  machine-generated, two versions drifted, tool-specific, and its conventions
  (status logs, per-round review sections) actively contradict the
  corrected-in-place discipline the project wants.
- **Make the documentation gate required immediately** — rejected: a
  path-filtered required check wedges every unrelated pull request; advisory
  first, promotion as a separate decision with the wrapper design.
- **Write the vendir record now** — rejected: violates the evidence discipline;
  the artifact it would describe is mid-transition.

## 5 · Open questions parked for the maintainer

- Is the private-key rule miswritten relative to Apple's own frameworks
  (which expose PEM representations)? A deliberate amendment decision —
  explicitly out of scope here.
- Does the documentation gate ever become required? Needs the always-running
  wrapper design.
