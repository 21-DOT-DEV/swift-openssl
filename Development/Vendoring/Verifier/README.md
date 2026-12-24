# Verifier

A Swift package of its own, separate from the one at the repository root, and
the trust-path evaluator and evidence canonicalizer the vendoring runbook
delegates its machine-format parsing to. `gpg` and the other documented plain
commands produce evidence; this package evaluates or normalizes it, never
accepting a distribution by itself. It performs no pipeline step and writes
nothing — not the pin file, not the vendored trees, not the verification
keyring. Evaluation or machine-consumed evidence is its only output, nonzero
exit its only refusal.

```sh
swift build --package-path Development/Vendoring/Verifier            # build
swift test  --package-path Development/Vendoring/Verifier            # unit tests
swift run   --package-path Development/Vendoring/Verifier verifier \
  evaluate-signature --status-file <path> --gpg-exit <int> --pinned-primary <hex> --mode pin|candidate
swift run   --package-path Development/Vendoring/Verifier verifier \
  inspect-archive --tar-file <path>
swift run   --package-path Development/Vendoring/Verifier verifier \
  canonicalize-key-material --listing-file <path>
```

**Why a package outside the root graph.** The same reason as
`Development/Tools`, with one sharpening: SwiftPM has no way to mark a target
as development-only, so nothing vendoring-related may live in the
consumer-facing graph — and unlike that package this one takes zero
third-party dependencies and never will. Everything it compiles is reviewed
first-party source and nothing else, because its whole purpose is to be the
small, fully auditable surface the trust of a vendored release passes through.

**Why gpg is a cryptographic oracle here, not a verifier.** `gpg` couples
cryptographic verification to keyring trust machinery whose answers are
meaningless in a freshly-imported verification keyring — a valid signature
from an untrusted key is a verification failure in its own output, and its
human-readable stream is not a stable interface. The runbook therefore runs
`gpg --status-fd` purely to produce the machine-readable transcript and hands
that transcript here. Every policy decision — which fingerprint is acceptable,
whether an expired signer still passes re-verification of an adopted pin,
whether an unrecognized token means anything — lives in this package, in
reviewed Swift, under test. `TRUST_UNDEFINED` on a good signature is expected
noise from an isolated keyring and is correctly ignored.

**Why the valid-signature report is matched in its final field.** `VALIDSIG`
opens with the fingerprint of the key that signed — a subkey for every
current-stream OpenSSL release — and ends with the primary-key fingerprint it
belongs to. Matching the first field against the pinned primary rejects every
legitimate current-stream release; matching the final field is the correct
binding and is what the pin file records.

**Why key material is canonicalized field-wise.** The raw colon listing is
measuredly unstable across time: gpg computes part of it against the clock,
so the same unexpired-then-expired key changes its validity letter and loses
uppercase usability capability letters without any change in key material.
`canonicalize-key-material` keeps only the stored structure the adoption
review compares — primary versus subkey, algorithm number, key length,
creation time, expiry time, full fingerprint, lowercase capability letters,
and the revoked flag — and drops computed validity, uppercase usability
letters, ownertrust, and user identities. It preserves the listing's order:
the canonicalization is field-wise, not an opinion about how a distribution
should be sorted. Its standard output is evidence for plain diffing, never a
comparison or verdict; classification as identical, refresh, rotation, or
unreviewed divergence remains the reviewer's work. The parser is closed in
the same way as the signature parser: the measured `pub`/`sub`/`fpr`/`uid`
shape is accepted, a missing fingerprint or foreign record refuses, and
64-character version-5-or-newer fingerprints remain deliberately unsupported
so a key-generation migration halts for explicit review.

**Why pin and candidate are different evaluations.** Re-verifying an adopted
pin asks "is this still the artifact we already trust" — a signer who has
since expired or been revoked does not change what the release was when it was
pinned. Authorizing a release nobody has pinned yet asks the strict question,
and the `EXPKEYSIG` and `REVKEYSIG` verdicts refuse it there, at subkey and
primary level alike. `KEYEXPIRED`/`KEYREVOKED` are a different kind of line
entirely — informational key-state noise, which gpg emits even for keys
uninvolved in the signature and upstream declares unusable for answering the
verification question, so the evaluation never reads them: the verdict lines
carry those states authoritatively. The mode is a required argument precisely so
that no invocation gets a default answer to that question.

**Why anything unrecognized fails closed.** The `--status-fd` grammar is
parsed against an exhaustive token model: every token the verification
operation can legitimately emit is known, and anything else — a truncated
line, a token from a different operation, a field count that does not match —
is a refusal, never a silent skip. A parser that ignores what it does not
understand is how a spliced transcript becomes an accepted one. For the same
reason the command line itself is closed: an unrecognized flag is a usage
error, never a silent ignore, so a typo in automation cannot turn a
verification step into one that verified nothing and still reported green.

**Why archive inspection is narrow rather than general.** Extraction tools
have real, measured parser differentials around pax records, numeric fields,
long names, links, sparse files, end markers, and overwrite order. The update
procedure therefore never asks a stock `tar` to interpret the verified
release archive unconstrained. `inspect-archive` reads the uncompressed tar
in reviewed Swift, accepts only the measured POSIX ustar/pax shape OpenSSL
publishes — regular files and directories, printable-ASCII relative names,
at most one leading global pax header carrying only `comment`, and per-file
pax metadata only when every key is modeled or inert — and emits the complete
member list NUL-separated on standard output. The subsequent extraction is
constrained to that exact list. Absolute paths, parent or dot components,
glob-significant names, links and other special entries, unmodeled pax keys,
consecutive extended headers, malformed lengths, duplicate or colliding
paths, members beneath regular files, implementation-specific numeric
encodings, trailing garbage, and every other shape outside that narrow model
refuse unread. A well-formed archive outside the measured shape can therefore
refuse too; that is the intended fail-closed boundary, because extraction is
human-supervised and the correct remedy is review of the new shape, never a
looser ad hoc extraction. Accepting only ASCII and requiring directories in
upstream's canonical trailing-slash form are deliberate parts of that
boundary, not missing generality.

**Why the transcript is never the whole evidence.** A transcript cannot prove
its own completeness: a truncated stream ends wherever it ends, and nothing in
the stream says what should have followed. GnuPG's exit status is the
completeness evidence — it is the process's own judgment about how the
verification went — so it is a required argument rather than something the
runbook checks separately: a nonzero exit refuses whatever the transcript
says, and a zero exit is what licenses reading the transcript's content at
all. The same measurement settles the verdict shapes: `GOODSIG`, `EXPKEYSIG`,
and `REVKEYSIG` are the verdicts gpg itself exits zero on, at subkey and
primary level alike, while `EXPSIG` — a signature whose own lifetime has
passed — exits nonzero alongside `BADSIG` and is a not-good verdict in every
mode, not a temporal one the pin mode could overlook.
