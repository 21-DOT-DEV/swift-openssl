//
//  SignatureEvaluationTests.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

import Foundation
@testable import VerifierLib
import Testing

// MARK: - Acceptance

@Test func acceptsASubkeySignedGoodTranscriptInCandidateMode() {
    // The current release stream's shape: signer is a subkey, first and final
    // VALIDSIG fields differ, and acceptance must still follow — matching the
    // first field instead is the trap that rejects every legitimate release.
    #expect(SignatureEvaluation.evaluate(
        transcript: Fixtures.subkeySignedGood,
        gpgExit: 0,
        pinnedPrimary: Fixtures.primary,
        mode: .candidateAuthorization
    ) == .accepted(verdict: "GOODSIG", signingKey: Fixtures.subkey, primaryKey: Fixtures.primary))
}

@Test func acceptsAPrimarySignedGoodTranscriptInCandidateMode() {
    // The former 3.6.2 pin's shape: the primary signed directly, so the two
    // fingerprint fields coincide and the final-field rule still matches.
    #expect(SignatureEvaluation.evaluate(
        transcript: Fixtures.primarySignedGood,
        gpgExit: 0,
        pinnedPrimary: Fixtures.directPrimary,
        mode: .candidateAuthorization
    ) == .accepted(verdict: "GOODSIG", signingKey: Fixtures.directPrimary, primaryKey: Fixtures.directPrimary))
}

@Test func acceptsKeyLevelTemporalStatesOnReverificationAtSubkeyAndPrimaryLevelAlike() {
    // FR-007's leniency, exercised against real captures at both levels —
    // T024 asks for subkey and primary alike because the evaluation relies on
    // gpg folding the primary's state into the verdict token, and reliance
    // without evidence is how a gate drifts. All four exited zero when
    // captured: gpg judges the signature good, with caveats.
    let cases: [(transcript: String, primary: String, label: String)] = [
        (Fixtures.expiredSubkeyVerdict, Fixtures.expiredSubkeyPrimary, "subkey-level expiry"),
        (Fixtures.expiredPrimaryVerdict, Fixtures.expiredPrimaryPrimary, "primary-level expiry"),
        (Fixtures.revokedSubkeyVerdict, Fixtures.revokedSubkeyPrimary, "subkey-level revocation"),
        (Fixtures.revokedPrimaryVerdict, Fixtures.revokedPrimaryPrimary, "primary-level revocation")
    ]
    for (transcript, primary, label) in cases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: primary,
            mode: .pinReverification
        ).isAccepted, Comment(rawValue: "pin re-verification must accept \(label)"))
    }
}

// MARK: - Candidate-mode temporal refusal

@Test func refusesKeyLevelTemporalStatesInCandidateModeAtBothLevels() {
    // The signature is the sole gate for a candidate and its creation
    // timestamp is signer-asserted, so no temporal leniency can be trusted:
    // the signer must be unexpired and unrevoked at verification time.
    let cases: [(String, String)] = [
        (Fixtures.expiredSubkeyVerdict, Fixtures.expiredSubkeyPrimary),
        (Fixtures.expiredPrimaryVerdict, Fixtures.expiredPrimaryPrimary),
        (Fixtures.revokedSubkeyVerdict, Fixtures.revokedSubkeyPrimary),
        (Fixtures.revokedPrimaryVerdict, Fixtures.revokedPrimaryPrimary)
    ]
    for (transcript, primary) in cases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: primary,
            mode: .candidateAuthorization
        ) == .refused(.signerNotCurrentAtVerificationTime))
    }
}

// MARK: - Completion evidence

@Test func refusesEveryTranscriptWhenTheVerifierReportedFailure() {
    // The exit status is the completion evidence: gpg writes its decisive
    // terminal tokens only as it exits, and everything it judges a failure —
    // a bad signature, an expired signature, an unreadable input — exits
    // nonzero. A nonzero exit therefore refuses before content is ever read,
    // in both modes, however healthy the transcript looks.
    for mode in EvaluationMode.allCases {
        for transcript in [Fixtures.subkeySignedGood, Fixtures.expiredSubkeyVerdict] {
            #expect(SignatureEvaluation.evaluate(
                transcript: transcript,
                gpgExit: 1,
                pinnedPrimary: Fixtures.primary,
                mode: mode
            ) == .refused(.verifierReportedFailure))
        }
    }
}

@Test func truncationCannotHideFailureEvidence() {
    // The truncation hole: a transcript cut at a line boundary right after
    // VALIDSIG is indistinguishable from a complete one — successful
    // verification emits no terminal marker. What makes the cut harmless is
    // the exit status: a session whose omitted tail carried FAILURE exited
    // nonzero, and the gate refuses it without ever reading the content.
    let truncated = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] SIG_ID XXgBvGM9Ti312JVclFK8/1EBh4k 2026-12-19 1797668346
    [GNUPG:] GOODSIG D416201D846B45C8 Fixture Primary <fix@example.invalid>
    [GNUPG:] VALIDSIG A9BC6E33A49C87C7CBA0FEEDD416201D846B45C8 2026-12-19 1797668346 0 4 0 22 10 00 457B5FA7736D56E3A18A4A9303037058A04C58C8

    """
    #expect(SignatureEvaluation.evaluate(
        transcript: truncated,
        gpgExit: 1,
        pinnedPrimary: Fixtures.primary,
        mode: .pinReverification
    ) == .refused(.verifierReportedFailure))
}

@Test func truncationAfterValidSigWithAZeroExitCarriesNoHiddenEvidence() {
    // The other half of the argument, enshrined so the reasoning is reviewed
    // rather than implicit: when gpg exited zero the run completed and was
    // judged good, and everything after VALIDSIG in such a session is key
    // lookup and trust computation — noise, because the isolated import-only
    // keyring is exactly what makes trust computation evidentiarily
    // meaningless here, positive or negative. There is no completeness
    // marker inside the transcript to require, so the exit status is the
    // completeness proof, and this acceptance is correct.
    let truncated = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] SIG_ID XXgBvGM9Ti312JVclFK8/1EBh4k 2026-12-19 1797668346
    [GNUPG:] GOODSIG D416201D846B45C8 Fixture Primary <fix@example.invalid>
    [GNUPG:] VALIDSIG A9BC6E33A49C87C7CBA0FEEDD416201D846B45C8 2026-12-19 1797668346 0 4 0 22 10 00 457B5FA7736D56E3A18A4A9303037058A04C58C8

    """
    #expect(SignatureEvaluation.evaluate(
        transcript: truncated,
        gpgExit: 0,
        pinnedPrimary: Fixtures.primary,
        mode: .candidateAuthorization
    ).isAccepted)
}

// MARK: - The expired-signature verdict

@Test func theRealExpiredSignatureShapeIsRefusedAtTheExitGateInBothModes() {
    // The real capture ends in FAILURE because gpg itself exits one on an
    // expired signature — the pin-mode leniency never applied to it, covering
    // key-level states alone, never the signature's own.
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: Fixtures.expiredSignatureReal,
            gpgExit: 1,
            pinnedPrimary: Fixtures.sigExpPrimary,
            mode: mode
        ) == .refused(.verifierReportedFailure))
    }
}

@Test func anExpiredSignatureVerdictWithAZeroExitIsInconsistentEvidence() {
    // Constructed EXPSIG without its trailing FAILURE: real gpg never emits
    // this pairing, so even though every line parses the evidence is
    // inconsistent with any session that could have produced it. gpg's own
    // judgment of the verdict is failure, so the refusal is verdictNotGood —
    // in pin mode too, the leniency never covering it.
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: Fixtures.expiredSignatureInconsistent,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.verdictNotGood))
    }
}

// MARK: - Fingerprint binding

@Test func refusesWhenTheFinalFieldNamesAForeignPrimary() {
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: Fixtures.subkeySignedGood,
            gpgExit: 0,
            pinnedPrimary: Fixtures.directPrimary,
            mode: mode
        ) == .refused(.primaryFingerprintMismatch))
    }
}

@Test func refusesTheFirstFieldTrap() {
    // The wrong-field trap inverted: the first field equals the pinned primary
    // while the final field names a foreign one. An implementation matching
    // the first field accepts this; only the final field names the certifying
    // primary, so the correct answer is refusal — in both modes, because only
    // the temporal leniency divides them, never the certifying key's identity.
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: Fixtures.firstFieldTemptsFinalFieldForeign,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.primaryFingerprintMismatch))
    }
}

// MARK: - Fingerprint-form verdict identifiers

@Test func acceptsAVerdictCarryingTheFullFingerprintForm() {
    // The parser admits both key-identifier lengths because gpg versions
    // emit both: the consistency check's equality branch — the 40-character
    // verdict identifier matching the signing fingerprint exactly — is as
    // much a valid shape as the suffix form the captures happen to carry.
    let transcript = Fixtures.subkeySignedGood.replacingOccurrences(
        of: "GOODSIG D416201D846B45C8", with: "GOODSIG \(Fixtures.subkey)"
    )
    // The acceptance below is indistinguishable from the unmodified fixture's,
    // so the substitution must be proven to have happened — otherwise a
    // fixture drift degrades this test into re-accepting the keyid form.
    #expect(transcript.contains("GOODSIG \(Fixtures.subkey) "))
    #expect(SignatureEvaluation.evaluate(
        transcript: transcript,
        gpgExit: 0,
        pinnedPrimary: Fixtures.primary,
        mode: .candidateAuthorization
    ) == .accepted(verdict: "GOODSIG", signingKey: Fixtures.subkey, primaryKey: Fixtures.primary))
}

@Test func refusesAForeignFingerprintFormVerdict() {
    // The same length-matched discipline in the negative: a 40-character
    // verdict identifier naming a different key is not approximately the
    // signer — equal lengths must be equal strings.
    let transcript = Fixtures.subkeySignedGood.replacingOccurrences(
        of: "GOODSIG D416201D846B45C8", with: "GOODSIG \(Fixtures.directPrimary)"
    )
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.signingKeyInconsistency))
    }
}

// MARK: - Verdict and session failures, in both modes

@Test func refusesFailureEvidenceInBothModes() {
    // Verdict-level and session-level failures know nothing of the
    // pin-versus-candidate divide — temporal leniency is the only leniency —
    // so each is exercised over both modes.
    let cases: [(String, Refusal, String)] = [
        (Fixtures.badSignature, .verdictNotGood, "bad signature verdict"),
        (Fixtures.missingPublicKey, .verdictNotGood, "keyring cannot answer"),
        (Fixtures.splicedVerdictAndEvidence, .signingKeyInconsistency, "spliced verdict and evidence")
    ]
    for (transcript, expected, label) in cases {
        for mode in EvaluationMode.allCases {
            #expect(SignatureEvaluation.evaluate(
                transcript: transcript,
                gpgExit: 0,
                pinnedPrimary: Fixtures.primary,
                mode: mode
            ) == .refused(expected), Comment(rawValue: "\(label) must refuse in \(mode)"))
        }
    }
}

@Test func refusesFailureEvidenceEvenAlongsideAGoodVerdict() {
    // Constructed: a good transcript with a FAILURE line appended — however
    // healthy the rest looks, something in the session went wrong.
    let transcript = Fixtures.subkeySignedGood + "[GNUPG:] FAILURE gpg-exit 33554433\n"
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.failureEvidencePresent))
    }
}

@Test func trustNeverIsFailureEvidenceNotNoise() {
    // The isolated keyring's only legitimate trust token is TRUST_UNDEFINED,
    // which the captures carry natively; a never-trusted mark cannot exist in
    // it at all — nothing in it is ever assigned ownertrust — so the token's
    // presence means the keyring is not the specified one and refuses even
    // when everything else is a good transcript.
    let transcript = Fixtures.subkeySignedGood.replacingOccurrences(
        of: "TRUST_UNDEFINED 0 pgp", with: "TRUST_NEVER 0 pgp"
    )
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.failureEvidencePresent))
    }
}

// MARK: - Structural consistency, in both modes

@Test func refusesATranscriptWithNoVerdict() {
    let transcript = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0

    """
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.malformedTranscript))
    }
}

@Test func refusesAGoodVerdictWithoutValidSigEvidence() {
    let transcript = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] GOODSIG D416201D846B45C8 Fixture Primary <fix@example.invalid>

    """
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.malformedTranscript))
    }
}

@Test func refusesDuplicateVerdicts() {
    let transcript = Fixtures.subkeySignedGood
        + "[GNUPG:] GOODSIG D416201D846B45C8 Fixture Primary <fix@example.invalid>\n"
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.malformedTranscript))
    }
}

@Test func refusesDuplicateValidSigEvidence() {
    let line = "[GNUPG:] VALIDSIG A9BC6E33A49C87C7CBA0FEEDD416201D846B45C8 2026-12-19 1797668346 0 4 0 22 10 00 457B5FA7736D56E3A18A4A9303037058A04C58C8\n"
    let transcript = Fixtures.subkeySignedGood + line
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.malformedTranscript))
    }
}

@Test func refusesUnparsableTranscriptsAsRefusalRatherThanCrash() {
    for mode in EvaluationMode.allCases {
        #expect(SignatureEvaluation.evaluate(
            transcript: "this is not a status stream\n",
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: mode
        ) == .refused(.unparsableTranscript(.malformedLine(lineNumber: 1))))
    }
}

@Test func theParseFailureDetailTravelsWithTheRefusal() {
    // The detail exists for the operator debugging a continuous-integration
    // refusal: which line, and what was wrong with it. A refusal that knows
    // the answer and discards it costs an incident response the parser
    // already paid for.
    var lines = Fixtures.subkeySignedGood.split(separator: "\n").map(String.init)
    lines.insert("[GNUPG:] FROBNOZZ unknown future token", at: 5)
    let transcript = lines.joined(separator: "\n") + "\n"
    #expect(SignatureEvaluation.evaluate(
        transcript: transcript,
        gpgExit: 0,
        pinnedPrimary: Fixtures.primary,
        mode: .pinReverification
    ) == .refused(.unparsableTranscript(.unrecognizedToken(lineNumber: 6, keyword: "FROBNOZZ"))))
}

// MARK: - Noise indifference

@Test func positiveTrustNoiseNeverInfluencesTheOutcome() {
    // The isolated keyring legitimately yields TRUST_UNDEFINED alone, which
    // the captures carry natively — but the validity-positive tokens are
    // noise exactly as it is, because validity computation is not evidence
    // in either direction: nothing the trust machinery concludes ever
    // accepts or refuses here.
    for token in ["TRUST_ULTIMATE", "TRUST_MARGINAL", "TRUST_FULLY"] {
        let transcript = Fixtures.subkeySignedGood.replacingOccurrences(
            of: "TRUST_UNDEFINED 0 pgp", with: "\(token) 0 pgp"
        )
        // The acceptance below is indistinguishable from the unmodified
        // fixture's, so the substitution must be proven to have happened —
        // otherwise a fixture drift degrades this test into re-accepting
        // the undefined form.
        #expect(transcript.contains("\(token) 0 pgp"))
        #expect(SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: 0,
            pinnedPrimary: Fixtures.primary,
            mode: .candidateAuthorization
        ).isAccepted, Comment(rawValue: "\(token) is noise and must not change acceptance"))
    }
}

extension EvaluationOutcome {
    fileprivate var isAccepted: Bool {
        if case .accepted = self { return true }
        return false
    }
}
