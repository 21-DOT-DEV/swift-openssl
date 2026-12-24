//
//  KeyMaterialCanonicalization.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

/// A canonicalization failure. Any defect means the captured evidence was not
/// in the exact machine shape the procedure says it consumes; there is no
/// partial evidence to recover from such a capture.
public enum KeyMaterialCanonicalizationError: Error, Equatable, CustomStringConvertible {
    /// The capture contained no key material at all.
    case emptyInput
    /// A line was empty inside the stream or carried a control character.
    case malformedLine(lineNumber: Int)
    /// A record type outside the measured `gpg --show-keys --with-colons`
    /// vocabulary appeared. The accepted vocabulary is deliberately small:
    /// `pub`, `sub`, `fpr`, and `uid`.
    case unsupportedRecordType(lineNumber: Int, recordType: String)
    /// A subkey appeared before any primary, so it has no structural owner.
    case subkeyWithoutPrimary(lineNumber: Int)
    /// A `pub` or `sub` record was not followed immediately by exactly one
    /// `fpr` record. The association is positional, so intervening content is
    /// ambiguity rather than harmless metadata.
    case missingFingerprint(lineNumber: Int)
    /// An `fpr` record appeared where no key record was waiting for one.
    case fingerprintWithoutKey(lineNumber: Int)
    /// A key or fingerprint field failed the strict shape checks.
    case malformedField(lineNumber: Int, field: String)
    /// One fingerprint appeared on two key records, making the distribution
    /// structurally ambiguous.
    case duplicateFingerprint(lineNumber: Int, fingerprint: String)

    public var description: String {
        switch self {
        case .emptyInput:
            return "the key-material capture is empty"
        case .malformedLine(let lineNumber):
            return "line \(lineNumber) is not a well-formed colon-listing line"
        case .unsupportedRecordType(let lineNumber, let recordType):
            return "line \(lineNumber) carries unsupported record type \(recordType)"
        case .subkeyWithoutPrimary(let lineNumber):
            return "line \(lineNumber) is a subkey before any primary key"
        case .missingFingerprint(let lineNumber):
            return "the key record at line \(lineNumber) has no following fingerprint record"
        case .fingerprintWithoutKey(let lineNumber):
            return "line \(lineNumber) is a fingerprint record with no waiting key record"
        case .malformedField(let lineNumber, let field):
            return "line \(lineNumber) has a malformed \(field) field"
        case .duplicateFingerprint(let lineNumber, let fingerprint):
            return "line \(lineNumber) repeats fingerprint \(fingerprint)"
        }
    }
}

/// Canonicalizes gpg's colon-form key-material listing for comparison.
///
/// The input shape is the output of `gpg --show-keys --with-colons` over one
/// or more ASCII-armored public-key files. gpg mixes fields stored in the key
/// material with fields computed against the current clock and keyring state:
/// validity letters change when time passes, and uppercase capability letters
/// appear only while the corresponding key is usable. Diffing the raw listing
/// therefore manufactures divergence without any key-material change.
///
/// The canonical form keeps only the stored structure FR-007 names: record
/// kind, algorithm number, key length, creation time, expiry time, full
/// fingerprint, lowercase capability letters, and whether the record is
/// revoked. Everything else is deliberately absent. The command consuming
/// this result does not compare anything and never renders a verdict; plain
/// diffing and the reviewer's three-way reading remain outside the machine.
public enum KeyMaterialCanonicalization {
    /// One canonical key record before rendering. Internal to the parser: the
    /// public contract is the rendered artifact plus counts, so reviewers
    /// never depend on a second representation.
    struct Record {
        var kind: String
        var algorithm: Int
        var length: Int
        var created: Int
        var expires: Int?
        var capabilities: String
        var revoked: Bool
        var fingerprint: String?
    }

    /// Canonicalizes one colon-listing capture, returning the rendered artifact
    /// and the record counts for the command's human-readable summary. The
    /// rendered artifact always ends in a newline and contains nothing but the
    /// canonical records, so it can be redirected and diffed directly.
    public static func canonicalize(
        _ text: String
    ) throws(KeyMaterialCanonicalizationError) -> (text: String, primaryCount: Int, subkeyCount: Int) {
        var records: [Record] = []
        var waitingForFingerprint: (recordIndex: Int, lineNumber: Int)?
        var sawPrimary = false
        var acceptsUid = false
        var fingerprints: Set<String> = []
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)

        for (index, raw) in lines.enumerated() {
            let lineNumber = index + 1
            if raw.isEmpty {
                // A trailing newline is the ordinary end of the capture. An
                // interior blank line is not part of gpg's machine format.
                if index == lines.count - 1 { continue }
                throw KeyMaterialCanonicalizationError.malformedLine(lineNumber: lineNumber)
            }
            let line = String(raw)
            guard !line.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
                throw KeyMaterialCanonicalizationError.malformedLine(lineNumber: lineNumber)
            }
            let fields = line.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard let recordType = fields.first, !recordType.isEmpty else {
                throw KeyMaterialCanonicalizationError.malformedLine(lineNumber: lineNumber)
            }

            switch recordType {
            case "pub", "sub":
                if let waiting = waitingForFingerprint {
                    throw KeyMaterialCanonicalizationError.missingFingerprint(lineNumber: waiting.lineNumber)
                }
                if recordType == "sub", !sawPrimary {
                    throw KeyMaterialCanonicalizationError.subkeyWithoutPrimary(lineNumber: lineNumber)
                }
                let record = try parseKeyRecord(fields: fields, kind: recordType, lineNumber: lineNumber)
                waitingForFingerprint = (recordIndex: records.count, lineNumber: lineNumber)
                acceptsUid = false
                sawPrimary = sawPrimary || recordType == "pub"
                records.append(record)
            case "fpr":
                guard let waiting = waitingForFingerprint else {
                    throw KeyMaterialCanonicalizationError.fingerprintWithoutKey(lineNumber: lineNumber)
                }
                let recordIndex = waiting.recordIndex
                guard fields.count >= 10 else {
                    throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "fingerprint")
                }
                let fingerprint = fields[9]
                guard StatusStream.isFingerprint(fingerprint) else {
                    throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "fingerprint")
                }
                guard !fingerprints.contains(fingerprint) else {
                    throw KeyMaterialCanonicalizationError.duplicateFingerprint(
                        lineNumber: lineNumber,
                        fingerprint: fingerprint
                    )
                }
                fingerprints.insert(fingerprint)
                records[recordIndex].fingerprint = fingerprint
                waitingForFingerprint = nil
                acceptsUid = records[recordIndex].kind == "pub"
            case "uid":
                // User identities are deliberately outside the compared
                // structure. They are accepted only where gpg emits them in the
                // measured listing: after a primary's fingerprint and before
                // that primary's first subkey or the next primary. A uid after
                // a subkey is valid OpenPGP in general but outside the measured
                // shape this closed parser claims to consume.
                guard acceptsUid else {
                    throw KeyMaterialCanonicalizationError.malformedLine(lineNumber: lineNumber)
                }
            default:
                throw KeyMaterialCanonicalizationError.unsupportedRecordType(
                    lineNumber: lineNumber,
                    recordType: recordType
                )
            }
        }

        if let waiting = waitingForFingerprint {
            throw KeyMaterialCanonicalizationError.missingFingerprint(lineNumber: waiting.lineNumber)
        }
        guard !records.isEmpty else {
            throw KeyMaterialCanonicalizationError.emptyInput
        }

        let rendered = records.map { record -> String in
            // Construction guarantees the fingerprint: `waitingForFingerprint`
            // cannot close while a record lacks one, and the empty-input guard
            // excludes a record-less success.
            let fingerprint = record.fingerprint ?? ""
            let expiry = record.expires.map(String.init) ?? "-"
            return "\(record.kind) fingerprint=\(fingerprint) algorithm=\(record.algorithm) length=\(record.length) created=\(record.created) expires=\(expiry) capabilities=\(record.capabilities) revoked=\(record.revoked)"
        }.joined(separator: "\n") + "\n"
        return (
            text: rendered,
            primaryCount: records.filter { $0.kind == "pub" }.count,
            subkeyCount: records.filter { $0.kind == "sub" }.count
        )
    }

    /// Parses the fixed positions a key record's canonical fields occupy.
    /// Positions follow gpg's colon format: validity is field 2, length 3,
    /// algorithm 4, creation 6, expiry 7, and capabilities 12. Later fields
    /// are ignored because gpg versions append compatibility metadata there;
    /// positions before them are fixed by the format itself.
    static func parseKeyRecord(
        fields: [String],
        kind: String,
        lineNumber: Int
    ) throws(KeyMaterialCanonicalizationError) -> Record {
        guard fields.count >= 12 else {
            throw KeyMaterialCanonicalizationError.malformedLine(lineNumber: lineNumber)
        }
        let validity = fields[1]
        let validValidity: Set<String> = ["", "-", "o", "i", "q", "n", "m", "f", "u", "e", "r", "d"]
        guard validValidity.contains(validity) else {
            throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "validity")
        }
        guard let length = strictDecimal(fields[2]), length > 0 else {
            throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "length")
        }
        guard let algorithm = strictDecimal(fields[3]) else {
            throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "algorithm")
        }
        guard let created = strictDecimal(fields[5]) else {
            throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "creation time")
        }
        let expires: Int?
        if fields[6].isEmpty {
            expires = nil
        } else if let value = strictDecimal(fields[6]) {
            expires = value
        } else {
            throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "expiry time")
        }
        let rawCapabilities = fields[11]
        // `D` is not an uppercase usability letter but a disabled-key marker.
        // The canonical form does not model that state, and silently dropping
        // it would erase structure; the unmeasured shape refuses instead.
        guard !rawCapabilities.contains("D"),
              rawCapabilities.allSatisfy({ character in
                  character.isASCII && character.isLetter
              })
        else {
            throw KeyMaterialCanonicalizationError.malformedField(lineNumber: lineNumber, field: "capabilities")
        }
        let capabilities = rawCapabilities.filter(\.isLowercase)
        return Record(
            kind: kind,
            algorithm: algorithm,
            length: length,
            created: created,
            expires: expires,
            capabilities: capabilities,
            revoked: validity == "r",
            fingerprint: nil
        )
    }

    /// Decimal integers exactly as gpg writes them: digits only, no sign, no
    /// leading zeros except zero itself. Normalizing spellings here would be
    /// one more place for two different inputs to collapse into one artifact.
    static func strictDecimal(_ field: String) -> Int? {
        guard !field.isEmpty,
              field.allSatisfy(\.isNumber),
              field == "0" || !field.hasPrefix("0"),
              let value = Int(field)
        else {
            return nil
        }
        return value
    }
}
