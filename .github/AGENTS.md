# AGENTS.md (.github)

This directory contains GitHub configuration and CI workflows.

## Boundaries (strict)

- Do not broaden GitHub Actions `permissions` without a clear justification.
- Do not print or log secrets/tokens.
- Do not add new third-party actions without asking.

## Workflow conventions

- **Least-privilege pattern for private repos**: set `permissions: {}` at the **workflow** level (deny-by-default baseline for any job that omits its own block) and grant the **minimum** each job needs at the job level. For `actions/checkout` against a private repo, that minimum is `contents: read`. A bare `permissions: {}` at the job level strips `contents: read` and causes `actions/checkout` to fail with a 404 "repository not found" error on private repos.
- Workflows use `env:` blocks for context values — no inline `${{ }}` interpolation in `run:` scripts.
- Avoid fragile shell output capture for UTF-8 / multiline content; prefer temp files and tools like `jq` reading from files.
- The subtree-automation workflows were retired in 2026-08 when the repo moved to vendir, and their files are deleted in the documentation migration. The vendir flow (`swift run VendirSync`) carries a drift check that verifies sync state. Whether scheduled upstream polling returns at all is the deferred-automation spec's decision — the vendoring migration retires this drift check, and the keyring-freshness monitor it introduces does not ride it. The documented token rules for any such design: events caused by the default `GITHUB_TOKEN` do not start new workflow runs, with documented exceptions — explicit dispatch events, and `pull_request` opened/synchronize/reopened types landing in an approval-required state a user with write access releases. The credential shape of any future update automation is under revision in the deferred-automation follow-up to `Development/Specs/002-openssl-4-migration`, whose research §7 carries the verified documentation reading; do not rely on any older `BOT_TOKEN` guidance for new design until that spec lands.

## Validation

- After changing workflows, run `swift test` and `docker build .` locally, and push to trigger a real CI run (the private-repo `permissions` failure mode only appears on the GitHub runner, not locally).
