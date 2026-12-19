# Verifier

A Swift package of its own, separate from the one at the repository root, and
the trust-path evaluator the vendoring runbook delegates its machine-format
parsing to. `gpg` and the other documented plain commands produce evidence;
this package evaluates it. It performs no pipeline step and writes nothing —
not the pin file, not the vendored trees, not the verification keyring.
Evaluation is its only output, nonzero exit its only refusal.

```sh
swift build --package-path Development/Vendoring/Verifier            # build
swift test  --package-path Development/Vendoring/Verifier            # unit tests
swift run   --package-path Development/Vendoring/Verifier verifier \
  evaluate-signature --status-file <path> --gpg-exit <int> --pinned-primary <hex> --mode pin|candidate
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
