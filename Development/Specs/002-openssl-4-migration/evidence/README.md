# Evidence — 002 · Provenance-verified migration to OpenSSL 4.1.1

Canonical evidence layout for [the plan](../plan.md). This directory is the
permanent audit record for the migration; it is not a scratch log directory.

## Layout

| Path | Canonical content |
|---|---|
| `provenance/` | Upstream release-line facts, signed-tag verification, release-archive verification, key fingerprints, archive/git tree comparison, and artifact identity records |
| `inventories/` | Pre-filter upstream inventories, post-filter source inventories, compile-unit inventories, classification tables, license-or-notice inventory, and explanatory inventory diffs |
| `generated/` | Configure variant measurements, generated-artifact diffs, hash manifests, dispatch-header generation records, and raw preprocessor probe results |
| `api/` | Public C API inventory diffs, compatibility consequences, downstream impact analysis, and vendored-defect proof-of-concept reclassification |
| `security/` | Security-advisory applicability matrix, algorithm-policy synchronization evidence, new-feature decisions, and residual security risk analysis |
| `validation/` | Validation-result manifests for upstream, local, Apple, Linux, consumer-fixture, `swift-tor`, hosted continuous-integration, preprocessor-probe, and security-review evidence |
| `approvals/` | Canonical maintainer approval records for destructive, costly, governance, push, and integration-merge steps |
| `regeneration/` | Exact regeneration commands, generator versions, input/output hash bindings, and reproducibility notes |
| `risk-register.md` | Remaining risks, unsupported claims, unresolved verification gaps, impact, and ownership |
| `convergence.md` | Final comparison of the specification with the resulting repository |
| `final-report.md` | Auditor-oriented migration report and evidence index |

Raw preprocessor probe results live in `generated/preprocessor-probes.tsv` because they are generated measurements. The pass/fail summary and platform coverage verdict live in `validation/preprocessor-probes.md` because that is validation evidence. No artifact is duplicated between the two homes.

## Canonical filenames

| File or pattern | Required content |
|---|---|
| `provenance/release-lines.md` | Table of candidate release lines with version, release date, support status, end-of-support date, source URL, and decision |
| `provenance/upstream-objects.tsv` | Columns: `artifact`, `tag_name`, `tag_object_sha`, `commit_sha`, `commit_time_utc`, `git_source_url`, `archive_source_url`, `verified_at_utc` |
| `provenance/tag-verification-<version>.txt` | Canonical transcript for one signed-tag verification, including key fingerprints, warnings, and exit status |
| `provenance/archive-verification-<version>.txt` | Canonical transcript for one archive download, SHA-256 verification, and detached-signature verification, including key fingerprints, warnings, and exit status |
| `provenance/archive-git-comparison-<version>.tsv` | Columns: `path`, `archive_type_mode`, `git_type_mode`, `content_compare`, `vendoring_relevant`, `classification`, `rationale` |
| `provenance/provenance-manifest.json` | Object with string fields `schema_version`, `generated_by`, and `generated_at_utc`; array field `artifacts`; array field `verification_files` containing repository-relative path strings in canonical order. Each artifact object uses string fields `artifact`, `tag_name`, `tag_object_sha`, `commit_sha`, `commit_time_utc`, `archive_filename`, `archive_sha256`, `primary_key_fingerprint`, `signing_key_fingerprint`, `signing_key_role`, `signing_key_created_at_utc`, `signing_key_expires_at_utc`, `signing_key_revocation_status`, `git_source_url`, `archive_source_url`, and `verified_at_utc`; `signing_key_role` is `primary` or `subkey`; `signing_key_expires_at_utc` is empty when the signing key has no expiration time; `signing_key_revocation_status` is `not-revoked`, `revoked`, or `unknown`; anything other than `not-revoked` blocks acceptance pending reviewed provenance remediation |
| `inventories/upstream-prefilter-openssl-3.6.2.txt` | Canonically ordered upstream git-tree entry list before vendir filtering |
| `inventories/upstream-prefilter-openssl-4.1.1.txt` | Canonically ordered upstream git-tree entry list before vendir filtering |
| `inventories/upstream-prefilter-diff.tsv` | Columns: `path`, `old_state`, `new_state`, `old_filter_classification`, `new_filter_classification`, `impact_classification`, `rationale` |
| `inventories/source-postfilter-openssl-3.6.2.txt` | Canonically ordered copied and preserved non-directory entry list for the old pin |
| `inventories/source-postfilter-openssl-4.1.1.txt` | Canonically ordered copied and preserved non-directory entry list for the new pin |
| `inventories/compile-units-openssl-3.6.2.txt` | Canonically ordered old product-target compile-unit list |
| `inventories/compile-units-openssl-4.1.1.txt` | Canonically ordered new product-target compile-unit list |
| `inventories/compile-unit-derivation.md` | Exact compile-unit derivation rule, target scope, source roots, exclusions, and generator command |
| `inventories/license-notice.md` | Upstream license and notice inventory, whether each file entered the repository, and the constitutional compliance decision or blocking gap |
| `inventories/inventory-classification.tsv` | Columns: `path`, `inventory_kind`, `old_state`, `new_state`, `old_sha256`, `new_sha256`, `classification`, `evidence_file`, `rationale` |
| `inventories/inventory-diff.md` | Human explanation of material source and compile-unit changes, referencing the TSV rows rather than restating them |
| `generated/configure-variant-matrix.tsv` | Columns: `variant`, `configure_target`, `os_family`, `architectures`, `pointer_width`, `long_width`, `register_width`, `input_hash`, `output_hash`, `notes` |
| `generated/configure-variants/<variant>/files-sha256.tsv` | Columns: `path`, `sha256`, `file_type` for the canonical generated outputs of one Configure plus generated-file-build reference variant |
| `generated/configure-variants/<variant>/{configuration.h,bn_conf.h,dso_conf.h,buildinf.h}` | Canonical copies of the platform-sensitive generated artifacts for one variant |
| `generated/configure-variants/<variant>/additional/<upstream-relative-path>` | Canonical copy of any additional generated output that differs between variants |
| `generated/generated-artifact-diff.md` | Human explanation of generated-artifact changes |
| `generated/generated-artifacts-sha256.tsv` | Columns: `path`, `sha256`, `producer`, `variant_scope`, `classification` |
| `generated/preprocessor-probes.tsv` | Columns: `probe`, `platform`, `architecture`, `binary_interface`, `compiler_command_hash`, `expected_macro_set`, `observed_macro_set`, `exit_status` |
| `generated/dispatch-generation.md` | How dispatch artifacts are generated, which inputs they use, and how drift is detected |
| `api/public-api-diff.tsv` | Columns: `symbol`, `symbol_kind`, `header`, `old_state`, `new_state`, `change_kind`, `package_impact`, `downstream_impact`, `evidence` |
| `api/api-impact.md` | Narrative compatibility consequences grouped by consumer impact |
| `api/defect-poc.md` | Vendored-defect proof-of-concept outcomes and fixed-upstream reclassification evidence |
| `security/security-applicability-matrix.tsv` | Columns: `advisory`, `severity`, `fixed_releases`, `affected_component`, `enabled_in_package`, `platform_reachable`, `package_exposure`, `downstream_relevance`, `residual_risk`, `evidence` |
| `security/algorithm-triple-audit.md` | Configure flags, vendir inclusions and exclusions, and generated defines compared in one table or linked tables |
| `security/new-feature-decisions.md` | New upstream Configure options and default-enabled feature surface with explicit keep-or-disable decisions, source-inclusion consequences, and governance references |
| `validation/upstream.md` | Validation-result manifest for upstream OpenSSL reference validation |
| `validation/local.md` | Validation-result manifest for root package build and tests, including macOS x86_64 and arm64 coverage |
| `validation/apple.md` | Validation-result manifest for Apple platform cross-compiles |
| `validation/linux.md` | Validation-result manifest for Linux x86_64 and arm64 validation |
| `validation/consumer-fixture.md` | Validation-result manifest for the committed small three-product consumer fixture |
| `validation/swift-tor.md` | Validation-result manifest for the real downstream consumer |
| `validation/ci.md` | Validation-result manifest for hosted continuous integration |
| `validation/preprocessor-probes.md` | Pass/fail summary and coverage verdict for raw probes in `generated/preprocessor-probes.tsv` |
| `validation/security-review.md` | Security implications, review-window timestamps, `security-reviewed` label evidence, reviewer or maintainer identity, and merge-pull-request identity |
| `approvals/YYYY-MM-DD-<scope>.md` | One approval record per approved destructive, costly, governance, push, or integration-merge step |
| `regeneration/commands.md` | Exact regeneration and validation commands in executable form, grouped by phase, including secret-scan tool versions, invocation forms, and the reviewed Betterleaks configuration SHA-256 |
| `regeneration/manifest-sha256.tsv` | Columns: `path`, `sha256`, `producer`, `scope` for canonical evidence files that bind repository state |
| `regeneration/reproducibility.md` | What can be exactly reproduced, what is historical evidence, external-service dependencies, and known nondeterminism |
| `betterleaks.toml` | Committed Betterleaks configuration supplying the migration's minimum secret-shape rules and evidence-path scope |

The `<version>` placeholder is the upstream version without the `openssl-`
prefix. The `<variant>` and `<scope>` placeholders use lowercase ASCII letters,
digits, and hyphens. If two approval records would otherwise share a filename,
append `-2`, `-3`, and so on in approval order.

TSV value vocabularies are controlled:

- `impact_classification` in `inventories/upstream-prefilter-diff.tsv` is one
  of `public-header`, `compile-unit`, `build-input`, `generated-input`,
  `test-or-fixture`, `documentation`, `license-or-notice`, `upstream-metadata`,
  or `not-vendored`. A row that fits none is a blocking classification gap.
- `vendoring_relevant` in `provenance/archive-git-comparison-<version>.tsv`
  is `yes` or `no`.
- `old_state` and `new_state` in `api/public-api-diff.tsv` are `absent` or
  `present`; deprecation is represented by `change_kind`, not by a third
  presence state. `change_kind` in that file is `added`, `removed`,
  `signature-changed`, `semantics-changed`, `deprecation-changed`, or
  `unchanged`. `package_impact` and `downstream_impact` are each `none`,
  `source-compatible`, `behavioral`, `breaking`, or `undetermined`;
  `undetermined` blocks the API-impact gate.
- `severity` in `security/security-applicability-matrix.tsv` uses the upstream
  severity label lowercase: `critical`, `high`, `moderate`, `low`, or
  `undetermined`. `enabled_in_package` and `platform_reachable` are `yes`,
  `no`, `partial`, or `undetermined`. `package_exposure`,
  `downstream_relevance`, and `residual_risk` are `none`, `low`, `moderate`,
  `high`, `critical`, or `undetermined`. An `undetermined` value is a blocking
  analysis gap unless the row's evidence explicitly establishes that upstream
  published no basis for determination.
- `classification` in `generated/generated-artifacts-sha256.tsv` is
  `platform-independent`, `expected-platform-variant`, `host-stamp-removed`,
  `generated-in-repository`, or `unexpected-difference`; the last value blocks
  generation acceptance.
- `symbol_kind` in `api/public-api-diff.tsv` is `function`,
  `macro-function`, `macro-constant`, `type-alias`, `struct-or-union`,
  `enum`, `global-variable`, or `other-declared-symbol`; inability to classify
  a public symbol is a blocking extraction gap rather than a use for
  `other-declared-symbol`.
- `file_type` in `generated/configure-variants/<variant>/files-sha256.tsv` is
  `generated-header`, `generated-source`, `generated-build-metadata`, or
  `generated-other`.
- `variant_scope` is `all-variants` or a semicolon-separated list of variant
  names already declared in `generated/configure-variant-matrix.tsv`;
  `all-variants` is reserved and must not be used as an individual variant
  name.
- `producer` is `manual` for a human-authored or human-normalized artifact, or
  a lowercase ASCII alphanumeric-and-hyphen generator identifier declared with
  its exact command in `regeneration/commands.md`. The value `manual` is
  reserved and must not be used as a generator identifier. The command file is
  maintained incrementally as soon as a generator first produces evidence and
  is completed at T034. `scope` uses lowercase ASCII letters, digits, and
  hyphens and names the artifact's evidence scope rather than carrying
  rationale; explanation belongs in the row's linked evidence.

## Inventory rules

- A pre-filter upstream inventory is the recursive `git ls-tree -r` entry set
  for the verified tag. Each line preserves the canonical git ordering and
  uses the `git ls-tree` format: mode, object type, object SHA, one horizontal
  tab, then path. The object SHA is a git object identifier, not a file-content
  SHA-256. Submodule gitlinks are entries in that inventory; their external
  contents are not part of this package's upstream input.
- A post-filter source inventory is the non-directory entry set under
  `Sources/libcrypto/` and `Sources/libssl/` after sync, restore, and any
  approved generated transformation. Each line is an inventory state, one
  horizontal tab, then the repository-relative path, so symlinks and
  executable files cannot disappear from classification.
- A compile-unit inventory covers only the `libcrypto` and `libssl` product
  targets. It is the sorted set of `.c` files beneath each target source root
  after applying the target's `Package.swift` exclusions, written as one
  repository-relative path per line. Test-support targets are outside this
  inventory. Files included textually by another `.c` file are compile units
  only when SwiftPM compiles them separately.
- Inventory state values are `absent`, `regular-file`, `executable-file`,
  `symlink`, or `gitlink`.
- Filter classifications are `included`, `excluded`, or
  `outside-include-paths`.
- Inventory kinds are `upstream-prefilter`, `source-postfilter`, or
  `compile-unit`.
- Inventory classifications are `unchanged`, `added`, `removed`, `modified`,
  `generated`, `excluded`, or `preserved`. Unknown is a blocking finding, not
  a convenience category.
- Hash fields are empty for absent entries and non-regular git objects. For a
  regular file, the hash is the SHA-256 of the file's bytes.
- Archive comparison type-or-mode fields use `absent`, the exact git mode
  (`100644`, `100755`, `120000`, or `160000`) for git entries, or the archive
  type and four octal permission digits in the form `regular-file:0644`,
  `executable-file:0755`, or `symlink:0777`.
- Archive content comparison values are `same`, `different`, or
  `not-comparable`. Archive comparison classifications are `match`,
  `expected-packaging-only`, `expected-submodule-gitlink`,
  `unexpected-archive-only`, `unexpected-git-only`,
  `unexpected-type-mode-difference`, or `unexpected-content-difference`.
- Archive comparison rows cover non-directory entries. Archive directory
  entries are packaging structure rather than independently comparable git
  objects because git does not preserve directory permission entries. For
  symlinks, content comparison compares the link-target bytes;
  submodule-gitlink and absent entries are `not-comparable`.
- `vendoring_relevant` is `yes` when a path matches at least one vendir
  `includePaths` glob for a content block targeting `libcrypto` or `libssl`,
  regardless of later exclusion patterns, because exclusions are themselves
  vendoring decisions that must remain auditable.

## Validation and approval schemas

A validation-result file may contain multiple independent results. Each result
starts with a `## <result-id>` heading, followed by a two-column Markdown table
with header `| Field | Value |`. Its required rows appear in this order:
`schema_version`, `result_id`, `command`, `working_directory`, `platform`,
`architecture`, `toolchain`, `destination_or_image`, `started_at_utc`,
`finished_at_utc`, `exit_status`, `result`, `git_commit_or_dirty_state`,
`operator`, `evidence_scope`, and `failure_summary`. Optional trailing rows are
`ci_run_url`, `focused_log_excerpt`, `redaction_notes`, and `environment_notes`.
The `result` value is `pass`, `fail`, `blocked`, or `skip`; a skip relevant to
a required gate is a blocking gap. `exit_status` is a non-negative decimal
integer or `not-run` when no command executed. `failure_summary` is `none` for
a pass and otherwise a concise causal summary or explicit unknown.

An approval record is a two-column Markdown table with header
`| Field | Value |`. Its required rows appear in this order: `schema_version`,
`approver`, `approved_at_utc`, `scope`, `exact_commands_or_edits`,
`constraints`, and `evidence_links`. Optional trailing rows are
`conversation_reference`, `pull_request_url`, and `redaction_notes`; neither
external reference substitutes for the canonical record.

## Canonical file rules

- Use UTF-8 text, LF line endings, deterministic ordering, and stable relative
  paths. Machine-readable evidence uses JSON, TSV, or deliberately simple
  Markdown tables; no format is introduced without its schema or field meanings
  being documented beside it.
- Sort paths and rows by their UTF-8 byte representation unless a schema gives
  a more specific order. JSON arrays either follow their schema's stated order
  or use that same canonical ordering.
- Record hashes as lowercase SHA-256 hexadecimal unless the artifact being
  verified is itself a git object identifier. OpenPGP fingerprint fields use
  uppercase hexadecimal with spaces removed.
- Schema versions in this contract are `1` unless a future reviewed amendment
  explicitly versions a schema.
- Record timestamps in UTC using ISO 8601 in the form
  `YYYY-MM-DDTHH:MM:SSZ`. A timestamp is evidence of when a command ran, not
  proof of source authenticity; provenance comes from the verified tag,
  archive digest, signatures, and hashes.
- Every generated evidence artifact names its generator, generator version or
  commit, exact command, significant input paths or URLs, input hashes where
  applicable, output scope, and exit status.
- `provenance/provenance-manifest.json` is the authoritative machine-readable
  binding for upstream object identity and verification metadata.
  `provenance/upstream-objects.tsv` is a human-review convenience view of the
  overlapping fields. The complete audit mechanically compares every duplicated
  `artifact`, `tag_name`, `tag_object_sha`, `commit_sha`, `commit_time_utc`,
  `git_source_url`, `archive_source_url`, and `verified_at_utc` value between
  the two artifacts; any mismatch is a blocking provenance inconsistency.
- `git_source_url` is the exact upstream git remote used for tag verification;
  `archive_source_url` is the exact release-archive download URL before any
  redirect resolution recorded in the verification transcript.
- TSV files use one header row and no quoting. Multi-value fields use
  semicolon separators and split only on unescaped semicolons. Unless a schema
  assigns meaning to list order, multi-value fields list values in canonical
  order. In TSV and Markdown-table scalar fields, encode a backslash as `\\`,
  a tab as `\t`, LF as `\n`, CR as `\r`, and a literal semicolon as `\;`;
  Markdown-table fields also encode a pipe as `\|`. Escape decoding scans left
  to right; an undefined escape sequence or trailing backslash is a schema
  error. Commands should normally be canonical shell commands; multiline
  command sequences belong in `regeneration/commands.md` or in a documented
  scan command whose exact line continuations are part of the contract.
- JSON files use two-space indentation and sorted object keys. Markdown tables
  use leading and trailing pipes.
- Verification transcripts preserve security-relevant tool output such as key
  fingerprints, signer identity, warnings, and exit status. ANSI control
  sequences are stripped.
- Validation artifacts are result manifests, not unbounded terminal logs.
  Focused log excerpts may be included when they are themselves evidence.
- Evidence must not contain private keys, symmetric keys, passwords, tokens,
  cookies, or unrelated local secrets. OpenSSL public signing keys are allowed
  because they are public verification material.
- Point-in-time verification transcripts are historical records and are not
  rewritten to look cleaner. If regeneration produces corrected evidence, the
  corrected artifact replaces the draft before the migration is approved; after
  approval, corrections are new verified evidence rather than silent history
  edits.

## Redaction and transcript normalization

- Prefer repository-relative paths. When an absolute path is unavoidable, use
  the stable placeholders `<repo-root>`, `<workspace>`, `<home>`, or `<tmp>`
  and record the substitution in `redaction_notes` or the artifact text.
- Remove credentials, userinfo, bearer tokens, cookies, and secret query
  values from URLs. Use `<redacted>` for the removed value. Do not redact key
  fingerprints, tag object hashes, commit hashes, archive digests, signer
  identity, or other security-relevant evidence.
- Produce canonical verification transcripts with `LC_ALL=C` and `TZ=UTC` so
  messages and dates do not depend on the operator's locale or timezone.
  Record the exact OpenPGP, git, archive, hash, and download tool versions.
- Redaction is not permission to weaken exactness. The canonical command or
  output must remain sufficient to understand and rerun the verification;
  secret-bearing raw output is never the solution.

## Evidence secret scans

Secret scanning uses two independent local detectors rather than a
repository-owned detection engine:

- Betterleaks, configured by the committed `betterleaks.toml` in this
  directory.
- TruffleHog, using its built-in detectors without a migration-specific
  detector configuration.

The Betterleaks configuration is security policy, not merely scanner input.
It extends the default ruleset with migration-specific minimum shapes for
private-key armor, generic secret assignments, vendor tokens, AWS access-key
identifiers, and JWTs. Its prefilter restricts Betterleaks to the evidence
tree, `Tests/VendirSyncLibTests`, `scripts/openssl-release-keys.asc`, and the
consumer fixture. The prefilter intentionally replaces the default broad file
exclusions so binary-looking input in that small scope is not exempt from
scanning. The configuration's exact contents require ordinary human review
whenever changed. It is a minimum tripwire, not proof that a file is safe.

The reviewed baseline versions are Betterleaks 1.10.1 and TruffleHog 3.100.1.
A missing tool is a blocking tooling failure. Exact tool versions and
invocation forms are recorded in `regeneration/commands.md`. Detection remains
local and deterministic: do not pass Betterleaks' `--validation` or
`--unsafe-auto-load-config`, and always pass TruffleHog's `--no-verification`
and `--no-update`. Scanner suppression syntax is not part of the evidence
contract: every Betterleaks invocation passes `--ignore-gitleaks-allow` and
uses `/dev/null` as its `--gitleaks-ignore-path`, while every TruffleHog
invocation passes `--no-ignore-tag`. An inline suppression comment or ignore
file must therefore not weaken the gate. A Betterleaks version or
configuration change must pass this check before reliance:

```sh
betterleaks config check \
  Development/Specs/002-openssl-4-migration/evidence/betterleaks.toml
```

A changed or added Betterleaks rule also requires synthetic positive probes
and negative boundary probes before reliance. The negative probes must cover
ordinary `risk-` and `task-` slugs, non-secret `sk-` prose, and hyphenated
`-sk-` slugs, while positive probes cover every custom rule family. A changed scan invocation form also
requires probes showing that inline suppression comments and ignore files do
not suppress findings. A changed history-scan command form likewise requires a
synthetic merged-side-branch probe in which a secret-shaped line is added and
deleted before the merge; the scan input must still contain that shape. Probe
input and scanner reports are ephemeral diagnostic material, never canonical
evidence.

Run scan commands from the repository root in Bash or Zsh with locale and
pipeline failure behavior established once:

```sh
export LC_ALL=C TZ=UTC
set -o pipefail
```

### Scan-policy consistency

Before any scan is relied on, establish that the scan configuration is
tracked in the index and that the working tree matches that indexed security
policy:

```sh
git ls-files --error-unmatch \
  Development/Specs/002-openssl-4-migration/evidence/betterleaks.toml \
  >/dev/null
git diff --quiet -- \
  Development/Specs/002-openssl-4-migration/evidence/betterleaks.toml
```

### Staged-delta scan

When evidence-bearing migration content is staged and before it is relied on
or committed, run exactly:

```sh
set -o pipefail
git diff --cached --no-color --no-ext-diff --no-textconv --no-renames --text -- \
  Development/Specs/002-openssl-4-migration/evidence \
  Tests/VendirSyncLibTests \
  scripts/openssl-release-keys.asc \
  Development/Fixtures/three-product-consumer |
betterleaks stdin \
  --config Development/Specs/002-openssl-4-migration/evidence/betterleaks.toml \
  --ignore-gitleaks-allow \
  --gitleaks-ignore-path /dev/null \
  --set-attr path=Development/Specs/002-openssl-4-migration/evidence/staged.diff \
  --no-banner --no-color --redact=100
```

The `path` attribute is scanner metadata, not an evidence file. The git side
of the pipeline is deliberately exact: `--text` keeps binary-looking payload
visible, `--no-renames` prevents a rename into scope from hiding content
behind rename-only diff output, and the pathspec limits the delta to the
evidence-bearing paths. The scan conservatively evaluates the resulting patch
as text, including deletion lines; a deletion-line match means the shape was
already committed and is still a blocking incident rather than permission to
proceed. Empty patch input means there was no scoped staged content; it is not
evidence that a required scan ran.

### Final full-tree scans

Earlier slices may scan the subset of roots that already exists. Before
completion, every required root must exist, keyring input must not be a
symlink, and no scan-root symlink may be present:

```sh
test -d Development/Specs/002-openssl-4-migration/evidence
test -d Tests/VendirSyncLibTests
test -f scripts/openssl-release-keys.asc
test -d Development/Fixtures/three-product-consumer
test ! -L scripts/openssl-release-keys.asc
find \
  Development/Specs/002-openssl-4-migration/evidence \
  Tests/VendirSyncLibTests \
  Development/Fixtures/three-product-consumer \
  -type l -print
```

The `find` command must produce no output. Then run both independent tree
scans:

```sh
betterleaks dir \
  Development/Specs/002-openssl-4-migration/evidence \
  Tests/VendirSyncLibTests \
  scripts/openssl-release-keys.asc \
  Development/Fixtures/three-product-consumer \
  --config Development/Specs/002-openssl-4-migration/evidence/betterleaks.toml \
  --ignore-gitleaks-allow \
  --gitleaks-ignore-path /dev/null \
  --no-banner --no-color --redact=100
```

```sh
trufflehog filesystem \
  Development/Specs/002-openssl-4-migration/evidence \
  Tests/VendirSyncLibTests \
  scripts/openssl-release-keys.asc \
  Development/Fixtures/three-product-consumer \
  --no-verification \
  --no-ignore-tag \
  --results=verified,unverified,unknown,filtered_unverified \
  --fail --fail-on-scan-errors --no-update --sarif
```

Betterleaks redacts matched values. TruffleHog's SARIF format avoids its
normal raw-secret-oriented output in the reviewed smoke tests, but scanner
output is still sensitive diagnostic material: inspect it locally, do not
commit it, and do not copy it into evidence. A binary file under `evidence/`
remains a blocking anomaly independently of scan output because canonical
evidence is UTF-8 text. Binary fixture or keyring content is acceptable only
when it is documented public-key material and produces no finding.

### Migration-range history scans

At T040, scan every migration commit because a current-tree scan cannot detect
a secret that was added in one migration commit and deleted in a later one.
Run from the final integration-branch head with the upstream main-branch ref
as the exclusion base. When that ref is `main`, first establish that the range
is nonempty:

```sh
test "$(git rev-list --count main..HEAD)" -gt 0
```

Then scan the exact evidence-bearing paths with Betterleaks:

```sh
set -o pipefail
git log --format=medium --no-color --no-ext-diff --no-textconv --no-renames \
  --text --full-history -m -p main..HEAD -- \
  Development/Specs/002-openssl-4-migration/evidence \
  Tests/VendirSyncLibTests \
  scripts/openssl-release-keys.asc \
  Development/Fixtures/three-product-consumer |
betterleaks stdin \
  --config Development/Specs/002-openssl-4-migration/evidence/betterleaks.toml \
  --ignore-gitleaks-allow \
  --gitleaks-ignore-path /dev/null \
  --set-attr path=Development/Specs/002-openssl-4-migration/evidence/history.diff \
  --no-banner --no-color --redact=100
```

The history pipeline uses the final reviewed configuration for every commit.
`--full-history` preserves commits reachable through merged side branches while
`-m` keeps merge-resolution patch content visible; `--no-renames` and `--text`
have the same meaning as in the staged scan. The conservative whole-patch
evaluation applies here as well.

Also scan the migration range with TruffleHog's independent detectors:

```sh
trufflehog git file://. \
  --since-commit main \
  --branch HEAD \
  --exclude-globs 'Sources/libcrypto/**,Sources/libssl/**' \
  --no-verification \
  --no-ignore-tag \
  --results=verified,unverified,unknown,filtered_unverified \
  --fail --fail-on-scan-errors --no-update --sarif
```

The TruffleHog history scan deliberately covers non-vendored migration content
beyond the evidence paths while excluding the two upstream-reviewed vendored
trees. This is a conservative second-engine sweep, not a substitute for the
exactly scoped Betterleaks scan. The vendored trees are governed by
provenance, inventory, and hash evidence rather than by secret-scan scope.

Non-evidence migration implementation content—such as `Package.swift`,
`vendir.yml`, `Sources/VendirSyncLib/**`, workflow files, and scripts other
than the keyring—therefore receives single-engine TruffleHog history coverage
plus ordinary human and jury review rather than dual-engine staged and tree
scanning. That asymmetry is deliberate: the Betterleaks configuration is a
small evidence-output tripwire, while implementation content remains review
input rather than canonical evidence. If later migration evidence is generated
outside the four Betterleaks roots, the scan roots and configuration prefilter
must be expanded together before that evidence is relied on.

A scan passes only when its complete command or pipeline exits 0 with no
finding. Any nonzero exit, scanner-reported finding, scan error, unreadable
required input, missing required root, disallowed symlink, empty migration
range, or failed configuration check is blocking. Routine byte-count or
scan-duration output is informational, but output saying that input was
skipped, unreadable, or malformed is blocking even if the scanner incorrectly
exits 0. A real secret found in committed content is compromised: removal
from later content is not remediation, and rotation or revocation is required
before the migration can proceed.

## Binding rules

Evidence must bind to the repository state it describes. Manifests that cover
committed or generated files include either the file's SHA-256 or a manifest
hash over a canonically ordered path-and-hash list. Provenance evidence records
both the OpenSSL tag object and dereferenced commit. Validation evidence records
the git commit or explicit dirty-tree state being tested.

`regeneration/manifest-sha256.tsv` never contains its own hash. It does hash
`convergence.md` and `final-report.md`: both are finalized before the final
manifest refresh and must not embed that manifest hash, so binding them is not
circular. Approval records are the exception. The final approval necessarily
precedes the final tree whose merge it authorizes, so hashing it into that
tree would make the approval and manifest mutually dependent. The git commit
and tree object bind approvals and the manifest together. The manifest also
covers `risk-register.md` and other stable evidence, so it is refreshed after
every hashed evidence write before the final audit. Any claim that the bundle
is complete therefore refers to the committed tree state, not to a
self-referential manifest.

## Scope rule

This bundle is complete for the migration decision and validation record. It is
not a general software bill of materials for every transitive Swift development
tool, and it is not a substitute for reproducible build attestation. Those gaps
are named in `risk-register.md` if still present at completion.
