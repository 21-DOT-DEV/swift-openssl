---
adr: 4
title: Planning artifacts consolidated under Development/ with a checked, self-contained workflow
status: Accepted
date: 2026-12-05
---

## Context

Development memory lived in machine-generated spec-kit scaffolding:
`.specify/` (scripts, templates, memory) plus agent-specific command prompts
(`.windsurf/` — deleted outright in this migration rather than rehomed; the
maintainer decided neither `.windsurf/` nor `.devin/` carries forward). The
scaffolding drifted two versions
behind its upstream, encoded conventions the project does not want (status
logs, per-round review sections), depended on tool-specific installations, and
had no machine checking any of its own rules. Three sibling repositories
(swift-bitcoinkernel #40, swift-secp256k1 #1182, websites #82) had already
proven a self-hosted alternative independently.

## Decision

Consolidate everything about how the project is developed under
`Development/`: the constitution, the roadmap, one `plan.md` per feature with
earned companions, numbered decision records, operational guides, and a
nested-package checker that validates the conventions from inside the
repository — typed frontmatter with unknown-field rejection, generated index
tables, supersession chains, and machine-checked requirement-to-test coverage
where a feature earns a `spec.md`. Enforcement in CI is advisory by design.
The migration itself is the first spec in the new format
(`Specs/001-development-docs/`, which carries the full evidence trail).

## Alternatives considered and rejected

Upgrading the spec-kit scaffolding to current upstream was rejected: the
drift was the symptom, not the disease — the scaffolding encodes conventions
the project does not want, depends on tool-specific installations, and checks
none of its own rules, so a fresher copy would drift again on the same
schedule. Adopting any one sibling's system verbatim was rejected: each
sibling variant lacks part of what this project needs — the merged result
(secp256k1's hardened base plus bitcoinkernel's coverage pass) exists in
none of them individually. Keeping the conventions as prose alone, without a
checker, was rejected: unenforced conventions are what the scaffolding had,
and they drifted.

## Consequences

Conventions are owned by the repository and checked by a tool anyone can run;
nothing depends on a scaffolding installation. The checker is a hybrid no
sibling has verbatim — secp256k1's hardened base merged with bitcoinkernel's
coverage pass — so its correctness rests on its own test suite. Cost: the
project maintains a small amount of tooling code, accepted deliberately. Not
adopted from the siblings: ai-jury, top-level `Research/`/`Workflows/`/
`Patches/` directories, reliable-clones CI machinery. What the migration
defers (vendir-mechanism record, sync-runbook consolidation, private-key-rule
amendment) is recorded in the spec's research file.
