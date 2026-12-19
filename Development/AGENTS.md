# AGENTS.md (Development)

Guidance for working in the project's planning surface. Applies on top of the
root `AGENTS.md`; the nearest file wins. **Authority for what goes where and
why: [`README.md`](README.md)** — this file carries only operational commands
and agent-specific rules, never a restatement of the conventions.

## Commands

All run from the repository root:

```sh
swift run --package-path Development/Tools plans          # rewrite the index tables
swift run --package-path Development/Tools plans --check  # fail instead of rewriting
swift test --package-path Development/Tools               # checker unit tests
swift test --package-path Development/Vendoring/Verifier  # validation-helper unit tests
vale Development/                                         # prose rules (advisory)
```

`Development/Tools` is a standalone nested SwiftPM package — deliberately
outside the root package's dependency graph; see `Tools/README.md`.
`Development/Vendoring/Verifier` is a second one, zero-dependency by charter
— the vendoring pipeline's trust-path evaluator; see its own README.

## Rules

- **After any edit to a plan, record, or template, run `plans`** (rewrite
  mode) before finishing — the generated index tables in `Specs/README.md` and
  `ADRs/README.md` must never be hand-edited, and a stale table fails
  `--check`.
- **Status lives only in a plan's frontmatter.** Never write status into
  prose, headings, or sibling files.
- **Correct documents in place.** A plan whose design changed is rewritten so
  it describes what ships — never appended to with a note saying an earlier
  section is wrong. No status logs, review logs, or changelogs anywhere in
  this tree.
- **Frontmatter discipline:** only `Specs/*/plan.md` and `ADRs/*.md` carry
  frontmatter. Companion files (`spec.md`, `tasks.md`, `research.md`) and
  everything under `Roadmap/`, `Guides/` carry none.
- **Test counts are deltas** (`+7 tests`), never suite totals — Vale rejects
  the total phrasing.

## Scoped guidance

- [`Specs/AGENTS.md`](Specs/AGENTS.md) — spec-authoring rules, loaded when
  working inside `Specs/`.

Further nesting is **earned, never pre-created**: a subdirectory gets its own
file only when its rules genuinely diverge from this one's — the same test
spec companions are held to. `ADRs/`, `Guides/`, `Roadmap/`, and `Tools/`
deliberately have none: their rules are either enforced mechanically by the
checker or documented in their own READMEs.
