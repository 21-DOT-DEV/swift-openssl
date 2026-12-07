# AGENTS.md (Development/Specs)

Authoring rules for feature specifications, loaded on top of
`../AGENTS.md` and the repository root file. **Authority for the conventions
and their rationale: [`README.md`](README.md)** — this file is the operational
checklist for writing or editing a spec folder, not a restatement of it.

## Starting a feature

Copy `_template/` to `NNN-slug/` — the next unused three-digit number, stable
forever (never renumbered when the roadmap re-phases; a plan's phase lives in
its frontmatter, not its path). The template's own comment block describes
when each companion file earns its place; delete the comment and the unused
companions before committing.

## What the checker enforces — know before you write

These fail `plans --check`; write them right the first time:

- **Frontmatter** (`plan.md` only): `feature` digits must match the folder
  number exactly; `status` is one of `Planned` / `In Progress` / `Implemented`;
  `updated` is a real calendar date; unknown fields are rejected outright, so
  check spelling (`adrs`, not `adr`). `Implemented` means merged — it is a
  fact about the repository, not a claim.
- **`adrs:` references** must resolve to records that exist in `../ADRs/` —
  write or seed the record first.
- **The citation contract, when `spec.md` exists:** every `FR-NNN` the spec
  defines must be cited in `tasks.md` (or in `plan.md` when there is no tasks
  file); every `SC-NNN` must be cited in the plan's verification list; no file
  may cite an identifier the spec never defines. Cite another feature's
  requirement qualified — `003/FR-004` — so it is not read as dangling.
- **Verification paths:** a requirement with neither a `verifies FR-NNN` cite
  on a test task nor an acceptance scenario is an error; scenario-only
  verification warns. The definition form the checker counts is the bold
  `**FR-001**` / `**SC-001**` in spec.md's definition sections.
- **The "Delete this comment" template marker** is itself an error outside
  `_template/` — strip it when copying.

## Sibling files carry no frontmatter

`spec.md`, `tasks.md`, `research.md` begin with a title plus links to the
siblings — status never appears in them. One fact, one home: a rule stated in
`spec.md` is cited by ID elsewhere, never restated.
