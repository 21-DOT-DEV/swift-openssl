# AGENTS.md (swift-openssl)

A Swift 6.1 wrapper around [OpenSSL 4.x](https://github.com/openssl/openssl) providing modern, type-safe bindings for cryptographic operations with a [swift-crypto](https://github.com/apple/swift-crypto)-aligned API. Supports macOS 13+, iOS 16+, tvOS 16+, watchOS 9+, visionOS 1+, and Linux. Uses Swift 6 strict concurrency (`swiftLanguageModes: [.v6]`). Three products: `libcrypto` (raw C bindings), `libssl` (raw C bindings), and `OpenSSL` (idiomatic Swift API).

## Commands

- Build: `swift build`
- Test: `swift test`
- Linux build: `docker build .`
- Upstream sync (idempotent; includes drift check): `swift run VendirSync`
- Bump upstream: edit the reviewed ref/sha/commit timestamp in `scripts/vendir-upstream.json` (and `vendir.yml` only when file selection changes), then `swift run VendirSync --regenerate`
- AI-jury review (run only when the maintainer asks, after completing a `Development/Specs/*/tasks.md` item — the maintainer reviews the unstaged work and stages the item's changes first; only staged content is reviewed, so never stage for this yourself): first write the review diff once — `git diff --cached > .tmp-jury-diff` (gitignored scratch; for vendored-sync-scale diffs add git-level `:(exclude)` pathspecs for the vendored trees so the raw bytes stay under the tool's ingest limit — the config's own exclusions filter what the panel reviews but not stdin size) — and scan exactly those bytes for secret shapes: `grep '^+' .tmp-jury-diff | grep -nE -f .jury/secret-patterns` must produce no output. An added-line hit means key material or a token is about to leave the machine — stop and report it. A hit confined to deletion lines means the shape was already committed previously, a different problem — still stop and report rather than proceed. Then `jury --config jury.toml --strict-config --diff-file - < .tmp-jury-diff` convenes the cross-model panel (an `xcode-claude` Claude Code seat plus `kimi`/`swe`/`deepseek` seats on `devin -p` via the `devin-stdin` prompt-file shim), steered by `.jury/policy.toml`. For a whole-branch pass pipe `git diff <merge-base>...HEAD` the same way; on a PR, `jury --pr` is the native mode. `--config` names the file explicitly — the trust path that works off a terminal: an auto-discovered `jury.toml` with `command` seats prompts `[y/N]`, and the recorded trust is keyed to the file's SHA-256 so every config edit re-asks once; `--strict-config` turns config warnings into errors. Secret redaction is off by config — this repo's key-material vocabulary trips the scrubber — so the pre-send grep above is the only scan: keep secrets out of staged changes. The vendored trees (`Sources/libcrypto/**`, `Sources/libssl/**`) are excluded from the panel's diff by config — their churn is upstream's review surface; vendoring decisions stay visible through `vendir.yml`, `scripts/`, and `Package.swift`. Exit 0 clean or skipped (no `jury` on PATH, empty diff) / 1 surviving critical-or-major findings remain — fix before the item counts as done, or the maintainer may waive a false positive with written justification in the commit message or PR body / 2 the review itself could not run — report it to the maintainer, do not retry-loop / 3 partial review — at least one diff chunk never reached cross-vendor consensus, and an abstention is not an approval: the report's findings stand for the chunks that did reach consensus, so fix or waive them and re-run on the changed diff; do not treat the pass as complete. The run spawns real agent sessions and can take several minutes. `jury.toml` and `.jury/` are committed so the panel's seats, diff exclusions and redaction-off setting are reviewable — a change to any of them shows in a diff. Because the seat commands are executable configuration and `.jury/policy.toml` steers the panel, reviewing any branch or pull request not authored locally begins with `git diff main -- jury.toml .jury/` — a non-empty diff is a finding to resolve with the maintainer before the panel runs, never a detail to review through the very machinery it reconfigures. The seat commands (`xcode-claude`, `devin-stdin`) are local helpers a clone must supply; without them the review cannot run.

## Non-obvious patterns

- **Conditional dev deps**: `Package.swift` uses `Context.gitInformation?.currentTag` to exclude development tooling (the `VendirSync` vendoring-tool targets, `swift-docc-plugin`) at tagged releases. Consumers resolving a tagged version get zero transitive dependencies; the package has no runtime dependencies.
- **Three-product split**: `libcrypto` + `libssl` are raw C bindings (consumable standalone); `OpenSSL` is the idiomatic Swift API with top-level types (`SHA256`, `RSA`, `SSL`, `Base64URL`) — no namespace enum, matching swift-crypto. Never leak raw C types (`OpaquePointer`, `EVP_PKEY*`) through `OpenSSL`'s public API.
- **Extraction flow**: OpenSSL upstream is synced via vendir (`vendir.yml` file selection, remote `openssl/openssl`, pin in `scripts/vendir-upstream.json`, currently tag `openssl-4.1.1`), orchestrated by the `VendirSync` dev tool: prefetch into `.vendir-cache/openssl/`, `vendir sync` into `Sources/libcrypto/**` + `Sources/libssl/**`, then restore the preserved files listed in `scripts/vendir-preserve.txt`. Do NOT edit `Sources/libcrypto/**` or `Sources/libssl/**` directly; changes are overwritten on the next sync. Manually maintained files live under `Sources/OpenSSL/`.
- **Configure-generated headers**: A subset of headers under `Sources/libcrypto/**` are NOT in upstream — they are generated from `.h.in` templates by OpenSSL's Perl-based Configure script (e.g., `include/openssl/configuration.h`, `include/openssl/cmp.h`, `crypto/buildinf.h`, `providers/fips/include/fips/fipsindicator.h`). Regenerate them with `swift run VendirSync --regenerate` whenever a bump changes a `.h.in` template or the `OPENSSL_NO_*` flag set (see `Sources/VendirSync/README.md`).
- **Bump tiering**: For patch releases (e.g., `4.1.0 → 4.1.1`), bump the reviewed ref/sha/commit timestamp in `scripts/vendir-upstream.json` and run `swift run VendirSync --regenerate`; edit `vendir.yml` only when upstream file selection changes. Regeneration (OpenSSL's Configure + generated-file build against the `.vendir-cache/` checkout) is required whenever `swift build` reports missing identifiers (indicates a `.h.in` template changed) or for minor/major upstream bumps.
- **Algorithm selection is triple-encoded**: `Configure.flags` in `Sources/VendirSyncLib/Configure.swift`, `vendir.yml` `excludePaths`, AND `OPENSSL_NO_*` defines in `Sources/libcrypto/include/openssl/configuration.h` must stay synchronized. Disabling a new algorithm requires updating all three (see `Sources/VendirSync/README.md`).
- **Runtime fallback paths**: `Package.swift` defines `OPENSSLDIR` (`/usr/local/ssl`), `ENGINESDIR` (`/usr/local/lib/engines`), and `MODULESDIR` (`/usr/local/lib/ossl-modules`) for OpenSSL's runtime path lookups. OpenSSL 4.x removed engines, so `ENGINESDIR` is now an inert legacy define; changing the live paths affects `x509_def.c` and `provider_core.c` defaults.
- **Linux-only C define**: `_GNU_SOURCE` is defined on Linux only, to enable glibc features like `pthread_rwlock_t` and full POSIX support.
- **iOS `clear_cache` shim**: Not applicable here (this is swift-openssl, not swift-tor). OpenSSL uses `OPENSSL_NO_ASM` to avoid platform-specific assembly.

## Boundaries

- **Never**: emit private keys or sensitive material; weaken constant-time code in vendored C sources; edit files under `Sources/libcrypto/**` or `Sources/libssl/**` directly; broaden GitHub Actions `permissions` without justification; add runtime dependencies; re-enable algorithms disabled by constitution (legacy ciphers, regional standards, post-quantum until standardized).
- **Ask first**: add new third-party dependencies (dev or runtime); modify `vendir.yml` sync patterns; change the `Configure` flag set; add a new platform.
- See the [21-DOT-DEV contributing guidelines](https://github.com/21-DOT-DEV/.github/blob/main/CONTRIBUTING.md) for branching and commit guidelines. See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Scoped guidance

Directory-specific `AGENTS.md` files provide additional context:

- `.github/AGENTS.md` — CI workflows and Actions security policy
- `Sources/AGENTS.md` — Swift targets, C bindings, extraction paths, header-search-path layout
- `Tests/AGENTS.md` — Swift Testing framework, cryptographic test-vector backlog
- `Development/AGENTS.md` — planning artifacts, checker conventions, roadmap and decision records

## Planning artifacts

Everything about how this project is developed lives under
[`Development/`](Development/README.md): the charter (`constitution.md`), the
phase plan (`Roadmap/`), one `plan.md` per feature (`Specs/`), decision records
(`ADRs/`), and operational guides (`Guides/`). That folder's README is
authoritative for what goes where and this file does not repeat it.

Two rules are worth knowing before writing anything there. A plan is
**corrected in place** when review changes its design, never appended to with
a note saying an earlier section is now wrong. A decision that outlives its
feature becomes an ADR. Plans carry no status log, review log, or
round-by-round history.

## Maintenance

- Keep scoped `AGENTS.md` files limited to deltas; avoid duplicating root guidance.
- Update when build/test workflows, toolchain versions, platform support, or extraction patterns change.
- Plan non-trivial features as `Development/Specs/NNN-slug/plan.md`, starting
  from `Development/Specs/_template/plan.md`. A feature's status lives in that
  plan's frontmatter and nowhere else; the index tables are generated by
  `Development/Tools` (`swift run --package-path Development/Tools plans`).
