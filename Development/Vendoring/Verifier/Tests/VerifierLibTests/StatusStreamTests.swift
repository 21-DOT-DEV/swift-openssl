//
//  StatusStreamTests.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

import Foundation
@testable import VerifierLib
import Testing

// MARK: - Well-formed transcripts parse

@Test func parsesTheCapturedSubkeySignedTranscript() throws {
    let events = try StatusStream.parse(Fixtures.subkeySignedGood)
    #expect(events.contains(.goodsig(keyidOrFingerprint: "D416201D846B45C8")))
    #expect(events.contains(.validsig(ValidSig(
        signingKeyFingerprint: Fixtures.subkey,
        primaryKeyFingerprint: Fixtures.primary
    ))))
}

@Test func parsesEveryCapturedTranscriptWithoutThrowing() {
    for transcript in [
        Fixtures.subkeySignedGood, Fixtures.primarySignedGood,
        Fixtures.expiredSubkeyVerdict, Fixtures.expiredPrimaryVerdict,
        Fixtures.revokedSubkeyVerdict, Fixtures.revokedPrimaryVerdict,
        Fixtures.expiredSignatureReal,
        Fixtures.badSignature, Fixtures.missingPublicKey,
        Fixtures.firstFieldTemptsFinalFieldForeign,
        Fixtures.expiredSignatureInconsistent, Fixtures.splicedVerdictAndEvidence
    ] {
        #expect(throws: Never.self) { try StatusStream.parse(transcript) }
    }
}

@Test func classifiesFailureEvidenceTokens() throws {
    let events = try StatusStream.parse(Fixtures.missingPublicKey)
    #expect(events.contains(.failureEvidence(keyword: "NO_PUBKEY")))
    #expect(events.contains(.failureEvidence(keyword: "FAILURE")))
}

@Test func classifiesTrustNeverAsFailureEvidenceRatherThanNoise() throws {
    // The isolated keyring never assigns ownertrust to anything, so a
    // never-trusted mark cannot exist in it — the token's presence means the
    // keyring is not the one the procedure specifies. That is failure
    // evidence, never the ignored noise that TRUST_UNDEFINED legitimately is.
    let transcript = Fixtures.subkeySignedGood.replacingOccurrences(
        of: "TRUST_UNDEFINED 0 pgp", with: "TRUST_NEVER 0 pgp"
    )
    let events = try StatusStream.parse(transcript)
    #expect(events.contains(.failureEvidence(keyword: "TRUST_NEVER")))
}

@Test func toleratesTrailingWhitespaceBecauseGnuPGEmitsIt() throws {
    // A trailing space was observed on SIGINFO in a real capture; the fixture
    // literals cannot carry invisible whitespace legibly, so it is added here
    // — at a line end, which is the only position the tolerance covers. The
    // tab is exercised alongside because the tolerance is for trailing
    // whitespace rather than for the one observed character — a parser that
    // strips only spaces still rejects the tab as a control character.
    for whitespace in [" ", "\t"] {
        let transcript = Fixtures.subkeySignedGood.replacingOccurrences(
            of: "TRUST_UNDEFINED 0 pgp fix@example.invalid",
            with: "TRUST_UNDEFINED 0 pgp fix@example.invalid\(whitespace)"
        )
        // The tolerance is invisible by construction, so the substitution
        // must be proven to have happened — otherwise a fixture drift
        // degrades this test into re-parsing the untouched fixture.
        #expect(transcript.contains("invalid\(whitespace)\n"))
        #expect(throws: Never.self) { try StatusStream.parse(transcript) }
    }
}

@Test func refusesCollapsedWhitespaceInsideVerdictLines() {
    // A double space after the verdict keyword is not a shape gpg emits:
    // trailing whitespace is tolerated because gpg emits it, but interior
    // whitespace is positional structure — the key identifier is the first
    // field only while the fields stand exactly where the format puts them,
    // the same strictness `VALIDSIG` already enforces with non-omitting
    // splits. Anything else is malformed, never approximately parsed.
    let transcript = Fixtures.subkeySignedGood.replacingOccurrences(
        of: "GOODSIG D416201D846B45C8", with: "GOODSIG  D416201D846B45C8"
    )
    #expect(transcript.contains("GOODSIG  D416201D846B45C8"))
    #expect(throws: StatusStreamError.malformedLine(lineNumber: 4)) {
        try StatusStream.parse(transcript)
    }
}

// MARK: - Fail-closed parsing

@Test func refusesAnEmptyStream() {
    #expect(throws: StatusStreamError.emptyStream) {
        try StatusStream.parse("")
    }
}

@Test func refusesALineWithoutThePrefix() {
    let transcript = "NEWSIG\n"
    #expect(throws: StatusStreamError.malformedLine(lineNumber: 1)) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesAnUnrecognizedToken() {
    let transcript = "[GNUPG:] NEWSIG\n[GNUPG:] DECRYPTION_OKAY\n"
    #expect(throws: StatusStreamError.unrecognizedToken(lineNumber: 2, keyword: "DECRYPTION_OKAY")) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesATokenFromOutsideTheVerificationOperation() {
    // SIG_CREATED is legitimate GnuPG vocabulary — for signing, never for
    // verification. Operation vocabulary is part of the model, so this is not
    // noise but an unrecognized token in this context.
    let transcript = "[GNUPG:] SIG_CREATED D 22 10 00 1797630619 3E226F1A6C9ADDE1DB7069D97562EC5687ED4E52\n"
    #expect(throws: StatusStreamError.unrecognizedToken(lineNumber: 1, keyword: "SIG_CREATED")) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesAValidSigWithNineFields() {
    // The primary-key field is optional in the format for CMS signatures; for
    // this pipeline its absence means there is nothing to match against, so
    // the short line is malformed rather than a special case.
    let transcript = """
    [GNUPG:] GOODSIG 7562EC5687ED4E52 Fixture Primary <fix@example.invalid>
    [GNUPG:] VALIDSIG 3E226F1A6C9ADDE1DB7069D97562EC5687ED4E52 2026-12-18 1797630619 0 4 0 22 10 00

    """
    #expect(throws: StatusStreamError.malformedValidSig(lineNumber: 2)) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesAValidSigWithElevenFields() {
    // Positional integrity is the security property: with an eleventh field
    // the final position is no longer the primary field, so the line is
    // malformed — a deliberate halt, never a silent re-interpretation.
    let transcript = """
    [GNUPG:] VALIDSIG 3E226F1A6C9ADDE1DB7069D97562EC5687ED4E52 2026-12-18 1797630619 0 4 0 22 10 00 E385DE1210C195557611EEBAE173FA2ABE169BE6 EXTRA

    """
    #expect(throws: StatusStreamError.malformedValidSig(lineNumber: 1)) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesLowercaseHexInAFingerprintField() {
    let transcript = """
    [GNUPG:] VALIDSIG 3e226f1a6c9adde1db7069d97562ec5687ed4e52 2026-12-18 1797630619 0 4 0 22 10 00 E385DE1210C195557611EEBAE173FA2ABE169BE6

    """
    #expect(throws: StatusStreamError.malformedValidSig(lineNumber: 1)) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesSixtyFourHexFingerprintsBecauseVersionFiveIsDeliberatelyUnsupported() {
    // v5/v6 key IDs are the leading bits of the fingerprint, not the trailing
    // ones, so admitting 64-hex fingerprints would require key-ID semantics
    // this package deliberately does not implement. Upstream signs with
    // version-4 keys; a rotation to a new key generation must halt the
    // pipeline loudly for reviewed, deliberate support — never half-match
    // under rules written for version 4.
    let fingerprint64 = String(repeating: "A", count: 64)
    let transcript = "[GNUPG:] VALIDSIG \(fingerprint64) 2026-12-18 1797630619 0 4 0 22 10 00 \(fingerprint64)\n"
    #expect(throws: StatusStreamError.malformedValidSig(lineNumber: 1)) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesShortKeyIdentifiersInVerdicts() {
    // A 32-bit key ID is trivially collidable, so it is not evidence of
    // anything: gpg's status stream emits the long key ID or the fingerprint,
    // and the short form is malformed here rather than approximately matched.
    let transcript = "[GNUPG:] GOODSIG 7562EC56 Fixture Primary <fix@example.invalid>\n"
    #expect(throws: StatusStreamError.malformedLine(lineNumber: 1)) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesControlCharacters() {
    let transcript = "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 7562EC5687ED4E52 Fix\u{7}ture\n"
    #expect(throws: StatusStreamError.malformedLine(lineNumber: 2)) {
        try StatusStream.parse(transcript)
    }
}

@Test func refusesBlankInteriorLines() {
    let transcript = "[GNUPG:] NEWSIG\n\n[GNUPG:] KEYREVOKED\n"
    #expect(throws: StatusStreamError.malformedLine(lineNumber: 2)) {
        try StatusStream.parse(transcript)
    }
}

@Test func reportsTheCorrectLineNumberDeepInAStream() {
    var lines = Fixtures.subkeySignedGood.split(separator: "\n").map(String.init)
    lines.insert("[GNUPG:] FROBNOZZ unknown future token", at: 5)
    let transcript = lines.joined(separator: "\n") + "\n"
    #expect(throws: StatusStreamError.unrecognizedToken(lineNumber: 6, keyword: "FROBNOZZ")) {
        try StatusStream.parse(transcript)
    }
}
