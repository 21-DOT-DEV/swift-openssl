//
//  SignatureEvaluation.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

/// What the evaluation is being asked to decide. The same transcript is
/// acceptable evidence for one question and unacceptable for the other, which
/// is the entire content of FR-007's pin-versus-candidate split.
public enum EvaluationMode: String, Equatable, Sendable, CaseIterable {
    /// Re-verifying an already-adopted pin. The pinned hash binds the bytes and
    /// adoption-time verification is the control, so key-level expiry and
    /// revocation states do not fail re-verification at all: routine rotation
    /// must not brick every previously verified pin. The leniency covers
    /// exactly the key-level verdict tokens — `EXPKEYSIG` and `REVKEYSIG`,
    /// both of which gpg exits zero over — and nothing else.
    case pinReverification = "pin"
    /// Authorizing a candidate nobody has pinned yet. The signature is the sole
    /// gate and its creation timestamp is signer-asserted, so no temporal
    /// leniency can be trusted: the signer must be unexpired and unrevoked at
    /// verification time, which in token terms means the verdict is `GOODSIG`
    /// exactly — anything else is a refusal.
    case candidateAuthorization = "candidate"
}

/// Why a transcript was refused. The cases are ordered roughly by evaluation
/// sequence; each is a distinct, loggable fact about what was wrong.
public enum Refusal: Equatable, Sendable {
    /// The verifier process itself exited nonzero. This is the completion
    /// evidence failing: gpg writes its decisive terminal tokens only as it
    /// exits, and everything it judges a failure — a bad signature, an
    /// expired signature, unreadable input — exits nonzero, so a nonzero exit
    /// refuses before the transcript's content is ever read. It is also what
    /// closes the truncation hole: a transcript cut after its last good line
    /// is indistinguishable from a complete one, since successful
    /// verification emits no terminal marker — but a session whose omitted
    /// tail carried failure evidence exited nonzero, and the gate refuses it
    /// without reading anything.
    case verifierReportedFailure
    /// `ERROR`, `FAILURE`, `NO_PUBKEY`, `NODATA`, `BADARMOR`, or `TRUST_NEVER`
    /// appeared in the stream. Anything that went wrong anywhere in the
    /// session means the evidence is incomplete, however healthy the rest of
    /// it looks.
    case failureEvidencePresent
    /// The transcript's structure is inconsistent with one signature being
    /// verified: zero or several verdicts, or zero or several `VALIDSIG`
    /// reports where the evidence requires exactly one of each.
    case malformedTranscript
    /// The verdict token was `BADSIG`, `ERRSIG`, or `EXPSIG` — the verifier's
    /// own judgement is that this signature does not verify. `EXPSIG` belongs
    /// here rather than among the temporal states because gpg itself judges
    /// an expired signature a failure: real `EXPSIG` sessions end in
    /// `FAILURE gpg-exit` and exit one, which is also why no leniency covers
    /// it — the temporal states the pin-versus-candidate division is lenient
    /// about are key-level, never the signature's own.
    case verdictNotGood
    /// The `VALIDSIG` report's final field — the certifying primary's
    /// fingerprint — does not match the pinned primary. Matching the first
    /// field instead is the trap that rejects every legitimate current-stream
    /// release: upstream signs with a subkey, so the first field is the
    /// subkey's fingerprint and only the final field names the primary.
    case primaryFingerprintMismatch
    /// The key identifier in the verdict token is inconsistent with the
    /// signing key fingerprint in the `VALIDSIG` report — the two pieces of
    /// evidence do not describe the same signature.
    case signingKeyInconsistency
    /// Candidate authorization was asked for a transcript whose verdict is a
    /// key-level temporal state — `EXPKEYSIG` or `REVKEYSIG`. A new candidate
    /// requires the signer unexpired and unrevoked at verification time.
    case signerNotCurrentAtVerificationTime
    /// The transcript itself could not be parsed: unrecognized tokens,
    /// malformed lines, or a structurally invalid `VALIDSIG`. The parse
    /// failure travels with the refusal because the operator debugging a
    /// continuous-integration negative needs what the parser already knew —
    /// which line, and what was wrong with it.
    case unparsableTranscript(StatusStreamError)
}

/// The evaluation's answer. Acceptance carries the evidence summary so the
/// command can log what was accepted rather than merely that it was.
public enum EvaluationOutcome: Equatable, Sendable {
    case accepted(verdict: String, signingKey: String, primaryKey: String)
    case refused(Refusal)
}

/// The evaluation itself — the policy half of oracle narrowing. `gpg` produces
/// machine-readable evidence; every decision about what that evidence means
/// lives here.
public enum SignatureEvaluation {
    /// Evaluates parsed events against the pinned primary fingerprint under the
    /// given mode. Pure: same events, same answer, no clock, no environment.
    ///
    /// `gpgExit` is the exit status of the process that produced the
    /// transcript — the only completion evidence that exists, because a
    /// successful verification emits no terminal token. It is checked first:
    /// a nonzero exit refuses regardless of content, since every failure gpg
    /// can judge already failed the run that wrote this evidence.
    ///
    /// The remaining checks are ordered so the most fundamental defects are
    /// reported first: structure before quality, the verifier's own verdict
    /// before the session's health, evidence presence before what the evidence
    /// says. Every ordering produces refusal for bad input regardless — the
    /// sequence exists so the reported reason names the deepest problem rather
    /// than a symptom.
    public static func evaluate(
        events: [StatusEvent],
        gpgExit: Int32,
        pinnedPrimary: String,
        mode: EvaluationMode
    ) -> EvaluationOutcome {
        guard gpgExit == 0 else {
            return .refused(.verifierReportedFailure)
        }
        let verdicts: [(name: String, keyid: String, isGood: Bool)] = events.compactMap { event in
            switch event {
            case .goodsig(let keyid): return ("GOODSIG", keyid, true)
            case .expsig(let keyid): return ("EXPSIG", keyid, false)
            case .expkeysig(let keyid): return ("EXPKEYSIG", keyid, true)
            case .revkeysig(let keyid): return ("REVKEYSIG", keyid, true)
            case .badsig(let keyid): return ("BADSIG", keyid, false)
            case .errsig(let keyid): return ("ERRSIG", keyid, false)
            default: return nil
            }
        }
        // Exactly one signature per transcript: the pipeline verifies one
        // detached signature over one archive, so a second verdict means the
        // input was not what the pipeline shape says it is.
        guard verdicts.count == 1, let verdict = verdicts.first else {
            return .refused(.malformedTranscript)
        }
        // The verifier's own judgement first: a bad or uncheckable signature
        // is a refusal whatever else the session carries. EXPSIG sits among
        // the not-good verdicts because gpg exits nonzero over it — by the
        // verifier's own lights it is a failure, and FR-007's acceptance
        // criterion is the verifier's own good-signature verdict.
        guard verdict.isGood else {
            return .refused(.verdictNotGood)
        }
        // Then the session's health: any failure evidence anywhere means the
        // evidence is incomplete, however healthy the rest of it looks.
        if events.contains(where: { if case .failureEvidence = $0 { return true } else { return false } }) {
            return .refused(.failureEvidencePresent)
        }
        let validsigs = events.compactMap { event -> ValidSig? in
            if case .validsig(let validSig) = event { return validSig }
            return nil
        }
        guard validsigs.count == 1, let validSig = validsigs.first else {
            return .refused(.malformedTranscript)
        }
        // The identity check is the final field, never the first: upstream's
        // stream signs with a subkey, so only the final field names the
        // certifying primary.
        guard validSig.primaryKeyFingerprint == pinnedPrimary else {
            return .refused(.primaryFingerprintMismatch)
        }
        // Verdict and evidence must describe the same signature: the verdict's
        // key identifier is either the signing fingerprint itself or its
        // suffix.
        guard isConsistent(keyid: verdict.keyid, signingKeyFingerprint: validSig.signingKeyFingerprint) else {
            return .refused(.signingKeyInconsistency)
        }
        // The pin-versus-candidate split: a candidate is authorized by the
        // signature alone, and signer-asserted timestamps mean no temporal
        // leniency can be trusted — so the verdict must be GOODSIG exactly.
        // Re-verifying an adopted pin is lenient about key-level temporal
        // states by design: the pinned hash binds the bytes, and rotation must
        // not brick what was verified when the key was valid.
        if mode == .candidateAuthorization, verdict.name != "GOODSIG" {
            return .refused(.signerNotCurrentAtVerificationTime)
        }
        return .accepted(
            verdict: verdict.name,
            signingKey: validSig.signingKeyFingerprint,
            primaryKey: validSig.primaryKeyFingerprint
        )
    }

    /// Whether the key identifier a verdict carries can name the same key as
    /// the fingerprint the evidence carries: equal lengths must be equal
    /// strings, and a shorter identifier must be the fingerprint's suffix.
    /// Suffix semantics are correct here by construction rather than in
    /// general: a version-4 key ID is the trailing bits of the fingerprint,
    /// while version-5 and version-6 key IDs are the *leading* bits — and
    /// 64-character fingerprints are rejected at parse time precisely because
    /// of that difference, so only version-4 shapes ever reach this check.
    static func isConsistent(keyid: String, signingKeyFingerprint: String) -> Bool {
        if keyid.count > signingKeyFingerprint.count { return false }
        if keyid.count == signingKeyFingerprint.count { return keyid == signingKeyFingerprint }
        return signingKeyFingerprint.hasSuffix(keyid)
    }

    /// Parses and evaluates one transcript in one step. Parse failures are
    /// refusals, never exceptions across this boundary: the command's contract
    /// is a verdict, not a crash.
    public static func evaluate(
        transcript: String,
        gpgExit: Int32,
        pinnedPrimary: String,
        mode: EvaluationMode
    ) -> EvaluationOutcome {
        guard gpgExit == 0 else {
            return .refused(.verifierReportedFailure)
        }
        do {
            let events = try StatusStream.parse(transcript)
            return evaluate(events: events, gpgExit: gpgExit, pinnedPrimary: pinnedPrimary, mode: mode)
        } catch {
            // Typed throws make this statically a StatusStreamError — the
            // exact line and cause travel into the refusal for the operator
            // debugging it.
            return .refused(.unparsableTranscript(error))
        }
    }
}
