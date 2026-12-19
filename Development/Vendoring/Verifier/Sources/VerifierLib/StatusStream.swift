//
//  StatusStream.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

/// The strict model of a `gpg --status-fd` transcript produced while verifying
/// a detached signature.
///
/// The vocabulary is closed on purpose. GnuPG's own documentation advises
/// parsers to ignore keywords they do not recognise for forward-compatibility;
/// this parser does the opposite, because it is a fail-closed security gate
/// rather than a forward-compatible consumer: a token outside the verification
/// vocabulary means the transcript is corrupted, spliced, or produced by a
/// verifier version nobody reviewed, and every one of those is a refusal. A
/// genuine GnuPG upgrade that adds tokens halts the pipeline loudly — the
/// correct response is a reviewed update of this model, never silent tolerance.
///
/// Noise tokens (key lookups, trust computations, plaintext bookkeeping) are
/// recognised and then ignored: they carry no evidence the evaluation reads,
/// and modelling them is what keeps the line between legitimate transcripts
/// and foreign bytes exact rather than approximate.
public enum StatusEvent: Equatable, Sendable {
    /// `GOODSIG` — the signature is good, with no validity caveats attached.
    case goodsig(keyidOrFingerprint: String)
    /// `EXPSIG` — the signature is good, but carries its own expired validity.
    case expsig(keyidOrFingerprint: String)
    /// `EXPKEYSIG` — the signature is good, but the signing key is expired at
    /// verification time.
    case expkeysig(keyidOrFingerprint: String)
    /// `REVKEYSIG` — the signature is good, but the signing key is revoked at
    /// verification time.
    case revkeysig(keyidOrFingerprint: String)
    /// `BADSIG` — the signature did not verify.
    case badsig(keyidOrFingerprint: String)
    /// `ERRSIG` — the signature could not be checked at all.
    case errsig(keyidOrFingerprint: String)
    /// `VALIDSIG` — the cryptographic-validity evidence, strictly parsed.
    case validsig(ValidSig)
    /// A recognised noise token, ignored by the evaluation.
    case noise
    /// Failure evidence — `ERROR`, `FAILURE`, `NO_PUBKEY`, `NODATA`,
    /// `BADARMOR`, or `TRUST_NEVER` — whose presence anywhere refuses the
    /// transcript.
    case failureEvidence(keyword: String)
}

/// The security-relevant fields of a `VALIDSIG` line.
///
/// Only two of the ten fields carry policy: the signing key's fingerprint in
/// the first position and the certifying primary's fingerprint in the final
/// one. Everything between them is positional filler whose only job is to be
/// exactly where the format puts it — which is why the field count is part of
/// the strictness rather than a detail: the final position is only the primary
/// field while the count is exactly ten.
public struct ValidSig: Equatable, Sendable {
    /// First field — the fingerprint of the key that produced the signature,
    /// a subkey of the primary for the current release stream.
    public var signingKeyFingerprint: String
    /// Final field — the fingerprint of the primary key certifying the signer,
    /// identical to the first field when the primary signed directly.
    public var primaryKeyFingerprint: String

    public init(signingKeyFingerprint: String, primaryKeyFingerprint: String) {
        self.signingKeyFingerprint = signingKeyFingerprint
        self.primaryKeyFingerprint = primaryKeyFingerprint
    }
}

/// A parse failure. Every case is a refusal: there is no recovery path from
/// malformed machine evidence because recovery would be leniency.
public enum StatusStreamError: Error, Equatable {
    /// The stream contained no usable lines at all.
    case emptyStream
    /// A line did not begin with the `[GNUPG:] ` prefix, carried control
    /// characters or non-ASCII bytes, or was structurally not a status line.
    case malformedLine(lineNumber: Int)
    /// A line carried a keyword outside the verification vocabulary.
    case unrecognizedToken(lineNumber: Int, keyword: String)
    /// A `VALIDSIG` line did not carry exactly ten fields, or a fingerprint
    /// field was not uppercase hexadecimal of a valid length.
    case malformedValidSig(lineNumber: Int)
}

/// Parses the text of a `--status-fd` transcript into typed events.
public enum StatusStream {
    /// The keywords recognised as noise — present in legitimate transcripts,
    /// read by nothing. The trust tokens divide deliberately rather than
    /// accidentally: validity computation is not evidence in either direction
    /// — nothing the trust machinery concludes ever accepts or refuses here —
    /// so `TRUST_UNDEFINED` and the validity-positive tokens are all noise,
    /// and the positive ones stay noise even though the specified keyring
    /// cannot produce them either: a documented `--trusted-key` invocation
    /// could, and tolerating them forecloses no legitimate shape. `TRUST_NEVER`
    /// is different in kind rather than degree — it is not a validity
    /// computation at all but a statement about explicit keyring content,
    /// a never-trusted mark no invocation of the documented procedure can
    /// create — so it belongs to failure evidence rather than here.
    static let noiseKeywords: Set<String> = [
        "NEWSIG", "SIG_ID", "SIGINFO",
        "KEYEXPIRED", "KEYREVOKED", "KEY_CONSIDERED",
        "TRUST_UNDEFINED", "TRUST_MARGINAL", "TRUST_FULLY", "TRUST_ULTIMATE",
        "FILE_START", "FILE_DONE", "PLAINTEXT", "PLAINTEXT_LENGTH",
        "VERIFICATION_COMPLIANCE_MODE",
        "NOTATION_NAME", "NOTATION_FLAGS", "NOTATION_DATA", "POLICY_URL",
        "ASSERT_SIGNER", "ASSERT_PUBKEY_ALGO"
    ]

    /// The keywords whose presence is failure evidence anywhere in the stream.
    /// `TRUST_NEVER` sits among them rather than among the trust noise: the
    /// isolated import-only keyring the procedure verifies in never assigns
    /// ownertrust to anything, so the token cannot arise in it — and measured
    /// against gpg 2.5, even a deliberate never-trusted mark does not surface
    /// in this verification shape. Its presence therefore means the keyring
    /// is not the one the procedure specifies, and evidence produced outside
    /// the specified shape refuses, however the rest of the transcript reads.
    static let failureKeywords: Set<String> = [
        "ERROR", "FAILURE", "NO_PUBKEY", "NODATA", "BADARMOR", "TRUST_NEVER"
    ]

    /// Parses one transcript, failing closed on the first line that does not
    /// belong. Trailing whitespace is stripped per line before anything else
    /// because GnuPG itself emits it (observed on `SIGINFO`); nothing else is
    /// tolerated.
    public static func parse(_ text: String) throws(StatusStreamError) -> [StatusEvent] {
        let prefix = "[GNUPG:] "
        var events: [StatusEvent] = []
        var sawLine = false
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        for (index, raw) in lines.enumerated() {
            let lineNumber = index + 1
            // A trailing newline produces one empty final piece, which is the
            // ordinary end of the stream rather than a line at all. Any other
            // empty piece is a hole in the evidence.
            if raw.isEmpty {
                if index == lines.count - 1 { continue }
                throw StatusStreamError.malformedLine(lineNumber: lineNumber)
            }
            var line = String(raw)
            while line.last == " " || line.last == "\t" {
                line.removeLast()
            }
            guard !line.isEmpty,
                  line.allSatisfy({ $0.isASCII && $0.asciiValue.map { $0 >= 0x20 && $0 <= 0x7E } == true }),
                  line.hasPrefix(prefix)
            else {
                throw StatusStreamError.malformedLine(lineNumber: lineNumber)
            }
            sawLine = true
            let rest = line.dropFirst(prefix.count)
            let keyword: String
            let arguments: Substring
            if let space = rest.firstIndex(of: " ") {
                keyword = String(rest[..<space])
                arguments = rest[rest.index(after: space)...]
            } else {
                keyword = String(rest)
                arguments = ""
            }
            switch keyword {
            case "GOODSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "BADSIG", "ERRSIG":
                // Non-omitting, exactly as in parseValidSig: the key
                // identifier is the first field only while the fields stand
                // where the format puts them, and a collapsed interior space
                // is positional damage rather than approximately-fine input.
                let keyid = arguments.split(separator: " ", omittingEmptySubsequences: false).first.map(String.init) ?? ""
                guard isKeyIdentifier(keyid) else {
                    throw StatusStreamError.malformedLine(lineNumber: lineNumber)
                }
                let event: StatusEvent
                switch keyword {
                case "GOODSIG": event = .goodsig(keyidOrFingerprint: keyid)
                case "EXPSIG": event = .expsig(keyidOrFingerprint: keyid)
                case "EXPKEYSIG": event = .expkeysig(keyidOrFingerprint: keyid)
                case "REVKEYSIG": event = .revkeysig(keyidOrFingerprint: keyid)
                case "BADSIG": event = .badsig(keyidOrFingerprint: keyid)
                default: event = .errsig(keyidOrFingerprint: keyid)
                }
                events.append(event)
            case "VALIDSIG":
                events.append(.validsig(try parseValidSig(arguments, lineNumber: lineNumber)))
            case _ where noiseKeywords.contains(keyword):
                events.append(.noise)
            case _ where failureKeywords.contains(keyword):
                events.append(.failureEvidence(keyword: keyword))
            default:
                throw StatusStreamError.unrecognizedToken(lineNumber: lineNumber, keyword: keyword)
            }
        }
        guard sawLine else { throw StatusStreamError.emptyStream }
        return events
    }

    /// A key identifier is uppercase hexadecimal in the lengths the pipeline
    /// actually admits: 16 for a long keyid, 40 for a version-4 fingerprint.
    /// The 8-character short form is excluded because a 32-bit identifier is
    /// trivially collidable and therefore evidence of nothing, and the
    /// 64-character version-5 form is excluded for the reason given on
    /// `isFingerprint` — this package implements version-4 semantics only.
    static func isKeyIdentifier(_ field: String) -> Bool {
        [16, 40].contains(field.count) && field.allSatisfy(\.isUppercaseHexDigit)
    }

    /// Uppercase hexadecimal of version-4 fingerprint length — exactly 40
    /// characters. Version-5 and version-6 fingerprints (64 characters) are
    /// rejected rather than admitted, deliberately: their key IDs are the
    /// *leading* bits of the fingerprint rather than the trailing ones, so
    /// admitting them would require key-identity semantics this package does
    /// not implement. Upstream signs with version-4 keys; a rotation to a new
    /// key generation must halt the pipeline loudly so support is added as a
    /// reviewed, deliberate change — never half-matched under rules written
    /// for version 4.
    static func isFingerprint(_ field: String) -> Bool {
        field.count == 40 && field.allSatisfy(\.isUppercaseHexDigit)
    }

    /// Parses the arguments of a `VALIDSIG` line. Exactly ten fields: the
    /// signing key's fingerprint in the first position, the certifying
    /// primary's in the final one, and positional filler between them whose
    /// only requirement is presence — an empty field would mean the positions
    /// have shifted, which is exactly what the count exists to exclude.
    static func parseValidSig(_ arguments: Substring, lineNumber: Int) throws(StatusStreamError) -> ValidSig {
        let fields = arguments.split(separator: " ", omittingEmptySubsequences: false)
        guard fields.count == 10,
              fields.allSatisfy({ !$0.isEmpty }),
              isFingerprint(String(fields[0])),
              isFingerprint(String(fields[9]))
        else {
            throw StatusStreamError.malformedValidSig(lineNumber: lineNumber)
        }
        return ValidSig(
            signingKeyFingerprint: String(fields[0]),
            primaryKeyFingerprint: String(fields[9])
        )
    }
}

extension Character {
    /// ASCII uppercase hexadecimal digit — the only alphabet fingerprints and
    /// key identifiers are ever written in. Lowercase is rejected rather than
    /// normalized: the pin metadata stores one exact casing, and tolerance
    /// here would be leniency in a parser whose whole purpose is strictness.
    var isUppercaseHexDigit: Bool {
        ("0"..."9").contains(self) || ("A"..."F").contains(self)
    }
}
