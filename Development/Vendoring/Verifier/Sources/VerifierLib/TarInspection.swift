//
//  TarInspection.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

import Foundation

/// Strict inspection of one uncompressed tar archive before the adoption
/// procedure lets any extraction tool touch it. This is deliberately not a
/// general-purpose tar reader. It recognizes the narrow POSIX ustar/pax shape
/// OpenSSL publishes, models exactly the pax `path` override because that key
/// chooses the extraction name, and refuses everything else that could make
/// two extraction implementations disagree about names, entry types, framing,
/// or overwrite order. The output is the complete list of payload-member
/// names; extraction is then constrained to those names rather than being
/// trusted to interpret the archive itself.
public enum TarInspection {
    /// The accepted archive, reduced to the facts the procedure uses.
    public struct Report: Equatable, Sendable {
        /// Payload member names in archive order — directories exactly as
        /// stored, including their trailing slash. This is the extraction
        /// allow-list, byte-for-byte.
        public var memberNames: [String]
        /// Count of regular-file members.
        public var regularFileCount: Int
        /// Count of directory members.
        public var directoryCount: Int
        /// Whether the archive carried the one accepted global pax shape: a
        /// single global header before all payload members, containing only
        /// `comment`.
        public var hasGlobalComment: Bool

        public init(
            memberNames: [String],
            regularFileCount: Int,
            directoryCount: Int,
            hasGlobalComment: Bool
        ) {
            self.memberNames = memberNames
            self.regularFileCount = regularFileCount
            self.directoryCount = directoryCount
            self.hasGlobalComment = hasGlobalComment
        }
    }

    /// Why inspection refused. The case names are part of the operator-facing
    /// evidence: they identify the shape that was rejected rather than
    /// collapsing every hostile or merely unusual archive into one error.
    public enum Refusal: Error, Equatable, Sendable, CustomStringConvertible {
        case emptyArchive
        case archiveTooLarge
        case truncatedArchive
        case malformedEndMarker
        case trailingDataAfterEndMarker
        case invalidChecksum(memberOffset: Int)
        case invalidNumericField(memberOffset: Int)
        case unsupportedFormat(memberOffset: Int)
        case nonzeroHeaderPadding(memberOffset: Int)
        case nonemptyLinkName(memberOffset: Int)
        case directoryWithPayload(memberOffset: Int)
        case unsupportedEntryType(memberOffset: Int)
        case unsupportedPathEncoding(memberOffset: Int)
        case unsafePath(memberOffset: Int)
        case duplicatePath(String)
        case pathUnderFile(String)
        case memberTooLarge(memberOffset: Int)
        case pathTooDeep(memberOffset: Int)
        case pathTooLong(memberOffset: Int)
        case tooManyMembers
        case malformedPax(memberOffset: Int)
        case duplicatePaxKey(memberOffset: Int, key: String)
        case unsupportedPaxKey(memberOffset: Int, key: String)
        case paxHeaderWithoutPayload(memberOffset: Int)
        case consecutivePaxHeaders(memberOffset: Int)
        case multipleGlobalHeaders(memberOffset: Int)
        case misplacedGlobalHeader(memberOffset: Int)

        public var description: String {
            switch self {
            case .emptyArchive:
                return "the archive is empty"
            case .archiveTooLarge:
                return "the uncompressed archive exceeds the reviewed size ceiling"
            case .truncatedArchive:
                return "the archive ends before a complete header, payload, or end marker"
            case .malformedEndMarker:
                return "the archive does not end with at least two zero blocks"
            case .trailingDataAfterEndMarker:
                return "nonzero data follows the archive end marker"
            case .invalidChecksum(let memberOffset):
                return "the header at byte \(memberOffset) has an invalid checksum"
            case .invalidNumericField(let memberOffset):
                return "the header at byte \(memberOffset) has a numeric field outside strict octal form"
            case .unsupportedFormat(let memberOffset):
                return "the header at byte \(memberOffset) is not POSIX ustar format"
            case .nonzeroHeaderPadding(let memberOffset):
                return "the header at byte \(memberOffset) carries nonzero padding bytes"
            case .nonemptyLinkName(let memberOffset):
                return "the header at byte \(memberOffset) carries a link name although links are forbidden"
            case .directoryWithPayload(let memberOffset):
                return "the directory header at byte \(memberOffset) carries a payload"
            case .unsupportedEntryType(let memberOffset):
                return "the header at byte \(memberOffset) is not a regular file, directory, or accepted pax header"
            case .unsupportedPathEncoding(let memberOffset):
                return "the member at byte \(memberOffset) has a path outside printable ASCII"
            case .unsafePath(let memberOffset):
                return "the member at byte \(memberOffset) has an absolute, parent-relative, ambiguous, or glob-significant path"
            case .duplicatePath(let path):
                return "two members compete for the path \(path)"
            case .pathUnderFile(let path):
                return "a member is nested beneath the regular file \(path)"
            case .memberTooLarge(let memberOffset):
                return "the member at byte \(memberOffset) exceeds the reviewed file-size ceiling"
            case .pathTooDeep(let memberOffset):
                return "the member at byte \(memberOffset) exceeds the reviewed path-depth ceiling"
            case .pathTooLong(let memberOffset):
                return "the member at byte \(memberOffset) exceeds the reviewed path-length ceiling"
            case .tooManyMembers:
                return "the archive exceeds the reviewed member-count ceiling"
            case .malformedPax(let memberOffset):
                return "the pax header at byte \(memberOffset) is not length-exact well-formed records"
            case .duplicatePaxKey(let memberOffset, let key):
                return "the pax header at byte \(memberOffset) repeats the key \(key)"
            case .unsupportedPaxKey(let memberOffset, let key):
                return "the pax header at byte \(memberOffset) carries the unmodeled key \(key)"
            case .paxHeaderWithoutPayload(let memberOffset):
                return "the pax header at byte \(memberOffset) has no following payload member"
            case .consecutivePaxHeaders(let memberOffset):
                return "the pax header at byte \(memberOffset) follows another extended header"
            case .multipleGlobalHeaders(let memberOffset):
                return "the pax header at byte \(memberOffset) is a second global header"
            case .misplacedGlobalHeader(let memberOffset):
                return "the global pax header at byte \(memberOffset) does not precede every payload member"
            }
        }
    }

    // Procedural ceilings, deliberately generous against the measured OpenSSL
    // shape: 6,063 regular files, 324 directories, depth eight, and about
    // 143.5 MB (roughly 137 MiB) uncompressed in 4.1.1. A future archive
    // crossing one of these is not declared malicious; it is outside the shape
    // this narrow inspector was reviewed for and stops for a deliberate update.
    static let maximumArchiveBytes = 512 * 1024 * 1024
    static let maximumMemberBytes: UInt64 = 256 * 1024 * 1024
    static let maximumMembers = 100_000
    static let maximumPathBytes = 1_024
    static let maximumPathDepth = 32
    static let maximumPaxBytes: UInt64 = 65_536

    /// The ceilings one inspection run applies. Tests use reduced values so a
    /// ceiling is exercised as logic rather than as an allocation stress test;
    /// production inspection always uses the reviewed set above.
    struct Limits: Equatable, Sendable {
        var maximumArchiveBytes: Int
        var maximumMemberBytes: UInt64
        var maximumMembers: Int
        var maximumPathBytes: Int
        var maximumPathDepth: Int
        var maximumPaxBytes: UInt64

        static let reviewed = Limits(
            maximumArchiveBytes: TarInspection.maximumArchiveBytes,
            maximumMemberBytes: TarInspection.maximumMemberBytes,
            maximumMembers: TarInspection.maximumMembers,
            maximumPathBytes: TarInspection.maximumPathBytes,
            maximumPathDepth: TarInspection.maximumPathDepth,
            maximumPaxBytes: TarInspection.maximumPaxBytes
        )
    }

    /// Inspects one complete uncompressed tar stream. A refusal is thrown —
    /// never a partially trusted list — so there is no success-shaped output
    /// for automation to consume after a malformed or hostile shape. `Data`
    /// slices preserve their origin index, so nonzero-based input is copied
    /// back to a zero-based value before the fixed offsets below apply.
    public static func inspect(data input: Data) throws(Refusal) -> Report {
        try inspect(data: input, limits: .reviewed)
    }

    static func inspect(data input: Data, limits: Limits) throws(Refusal) -> Report {
        guard !input.isEmpty else { throw Refusal.emptyArchive }
        guard input.count <= limits.maximumArchiveBytes else { throw Refusal.archiveTooLarge }
        let data = input.startIndex == 0 ? input : Data(input)
        guard data.count % 512 == 0 else { throw Refusal.truncatedArchive }

        var offset = 0
        var memberNames: [String] = []
        var collisionNames = Set<String>()
        var structuralAncestorPrefixes = Set<String>()
        var regularFilePaths: [String: String] = [:]
        var regularFileCount = 0
        var directoryCount = 0
        var sawPayloadMember = false
        var sawGlobalHeader = false
        var pendingPax: (records: [String: [UInt8]], memberOffset: Int)?

        while offset < data.count {
            if isZeroBlock(data, at: offset) {
                guard data.count - offset >= 1_024 else {
                    throw Refusal.malformedEndMarker
                }
                for byte in data[offset...] where byte != 0 {
                    throw Refusal.trailingDataAfterEndMarker
                }
                if let pending = pendingPax {
                    throw Refusal.paxHeaderWithoutPayload(memberOffset: pending.memberOffset)
                }
                guard sawPayloadMember else { throw Refusal.emptyArchive }
                return Report(
                    memberNames: memberNames,
                    regularFileCount: regularFileCount,
                    directoryCount: directoryCount,
                    hasGlobalComment: sawGlobalHeader
                )
            }

            let memberOffset = offset
            let header = try parseHeader(data, at: memberOffset)
            guard header.size <= limits.maximumMemberBytes else {
                throw Refusal.memberTooLarge(memberOffset: memberOffset)
            }
            let payloadBytes = Int(header.size)
            let paddedBytes = (payloadBytes + 511) / 512 * 512
            guard paddedBytes <= data.count - (memberOffset + 512) else {
                throw Refusal.truncatedArchive
            }
            let payloadStart = memberOffset + 512
            let payloadEnd = payloadStart + payloadBytes

            switch header.type {
            case ascii("g"):
                guard !sawGlobalHeader else {
                    throw Refusal.multipleGlobalHeaders(memberOffset: memberOffset)
                }
                guard !sawPayloadMember else {
                    throw Refusal.misplacedGlobalHeader(memberOffset: memberOffset)
                }
                if let pending = pendingPax {
                    throw Refusal.paxHeaderWithoutPayload(memberOffset: pending.memberOffset)
                }
                _ = try validatePath(header.pathBytes, isDirectory: false, memberOffset: memberOffset, limits: limits)
                guard header.size > 0, header.size <= limits.maximumPaxBytes else {
                    throw Refusal.malformedPax(memberOffset: memberOffset)
                }
                let records = try parsePax(data, payloadStart..<payloadEnd, memberOffset: memberOffset)
                guard !records.isEmpty else {
                    throw Refusal.malformedPax(memberOffset: memberOffset)
                }
                for key in records.keys {
                    guard key == "comment" else {
                        throw Refusal.unsupportedPaxKey(memberOffset: memberOffset, key: key)
                    }
                }
                sawGlobalHeader = true

            case ascii("x"):
                guard pendingPax == nil else {
                    throw Refusal.consecutivePaxHeaders(memberOffset: memberOffset)
                }
                _ = try validatePath(header.pathBytes, isDirectory: false, memberOffset: memberOffset, limits: limits)
                guard header.size > 0, header.size <= limits.maximumPaxBytes else {
                    throw Refusal.malformedPax(memberOffset: memberOffset)
                }
                let records = try parsePax(data, payloadStart..<payloadEnd, memberOffset: memberOffset)
                guard !records.isEmpty else {
                    throw Refusal.malformedPax(memberOffset: memberOffset)
                }
                for key in records.keys {
                    guard acceptedPerFilePaxKeys.contains(key) else {
                        throw Refusal.unsupportedPaxKey(memberOffset: memberOffset, key: key)
                    }
                }
                pendingPax = (records: records, memberOffset: memberOffset)

            case 0, ascii("0"), ascii("5"):
                sawPayloadMember = true
                let isDirectory = header.type == ascii("5")
                if isDirectory {
                    guard header.size == 0 else {
                        throw Refusal.directoryWithPayload(memberOffset: memberOffset)
                    }
                    directoryCount += 1
                } else {
                    regularFileCount += 1
                }

                // Even a header name overridden by pax is validated: the
                // narrow shape accepts no reliance on which layer a given
                // extractor examines first. The override then chooses the
                // effective name exactly, because `path` is the one pax key
                // with extraction-name semantics here.
                _ = try validatePath(header.pathBytes, isDirectory: isDirectory, memberOffset: memberOffset, limits: limits)
                var effectivePathBytes = header.pathBytes
                if let pending = pendingPax {
                    if let override = pending.records["path"] {
                        effectivePathBytes = override
                    }
                    pendingPax = nil
                }
                let effectivePath = try validatePath(
                    effectivePathBytes,
                    isDirectory: isDirectory,
                    memberOffset: memberOffset,
                    limits: limits
                )
                let collisionKey = collisionIdentity(for: effectivePath, isDirectory: isDirectory)
                guard collisionNames.insert(collisionKey).inserted else {
                    throw Refusal.duplicatePath(effectivePath)
                }
                for ancestor in ancestorPrefixes(of: collisionKey) {
                    if let filePath = regularFilePaths[ancestor] {
                        throw Refusal.pathUnderFile(filePath)
                    }
                }
                if !isDirectory, structuralAncestorPrefixes.contains(collisionKey) {
                    throw Refusal.pathUnderFile(effectivePath)
                }
                for ancestor in ancestorPrefixes(of: collisionKey) {
                    structuralAncestorPrefixes.insert(ancestor)
                }
                if !isDirectory {
                    regularFilePaths[collisionKey] = effectivePath
                }
                memberNames.append(effectivePath)
                guard memberNames.count <= limits.maximumMembers else {
                    throw Refusal.tooManyMembers
                }

            default:
                throw Refusal.unsupportedEntryType(memberOffset: memberOffset)
            }

            offset = payloadStart + paddedBytes
        }

        throw Refusal.truncatedArchive
    }

    /// Renders the extraction allow-list in the NUL-separated form
    /// `tar --null -T` consumes. Every name receives a terminator, including
    /// the final one, so concatenation and shell redirection cannot smear two
    /// names together.
    public static func nulSeparatedNames(_ names: [String]) -> String {
        names.map { $0 + "\0" }.joined()
    }

    // MARK: - Header parsing

    private struct Header {
        var type: UInt8
        var size: UInt64
        var pathBytes: [UInt8]
    }

    private static func parseHeader(_ data: Data, at offset: Int) throws(Refusal) -> Header {
        guard offset + 512 <= data.count else { throw Refusal.truncatedArchive }

        let numericRanges = [
            100..<108, // mode
            108..<116, // uid
            116..<124, // gid
            136..<148, // mtime
            329..<337, // devmajor — present only so the strict numeric shape is validated
            337..<345  // devminor
        ]
        for range in numericRanges {
            guard parseOctal(data, (offset + range.lowerBound)..<(offset + range.upperBound)) != nil else {
                throw Refusal.invalidNumericField(memberOffset: offset)
            }
        }
        guard let size = parseOctal(data, (offset + 124)..<(offset + 136)),
              parseOctal(data, (offset + 148)..<(offset + 156)) != nil
        else {
            throw Refusal.invalidNumericField(memberOffset: offset)
        }

        var computedChecksum: UInt64 = 0
        for index in 0..<512 {
            computedChecksum += UInt64((148..<156).contains(index) ? ascii(" ") : data[offset + index])
        }
        guard let storedChecksum = parseOctal(data, (offset + 148)..<(offset + 156)), storedChecksum == computedChecksum else {
            throw Refusal.invalidChecksum(memberOffset: offset)
        }

        // POSIX ustar exactly. v7 archives, GNU base-256 numeric extensions,
        // and implementation-specific use of the final padding bytes are all
        // parser-differential surfaces, so this narrow reader refuses them.
        guard data[offset + 257] == ascii("u"),
              data[offset + 258] == ascii("s"),
              data[offset + 259] == ascii("t"),
              data[offset + 260] == ascii("a"),
              data[offset + 261] == ascii("r"),
              data[offset + 262] == 0,
              data[offset + 263] == ascii("0"),
              data[offset + 264] == ascii("0")
        else {
            throw Refusal.unsupportedFormat(memberOffset: offset)
        }
        for index in (offset + 500)..<(offset + 512) where data[index] != 0 {
            throw Refusal.nonzeroHeaderPadding(memberOffset: offset)
        }

        let linkName = try fixedField(data, offset: offset + 157, width: 100, memberOffset: offset)
        guard linkName.isEmpty else {
            throw Refusal.nonemptyLinkName(memberOffset: offset)
        }
        let name = try fixedField(data, offset: offset, width: 100, memberOffset: offset)
        let prefix = try fixedField(data, offset: offset + 345, width: 155, memberOffset: offset)
        guard !name.isEmpty else {
            throw Refusal.unsafePath(memberOffset: offset)
        }
        var pathBytes = name
        if !prefix.isEmpty {
            pathBytes = prefix + [ascii("/")] + name
        }

        return Header(type: data[offset + 156], size: size, pathBytes: pathBytes)
    }

    /// Parses the strict octal form shared by the fields this shape uses.
    /// Leading spaces and either NUL or space termination are accepted because
    /// both appear in conforming writers; a digit after the first terminator,
    /// a field with no terminator byte at all, a non-octal digit, or a
    /// high-bit base-256 byte is not.
    private static func parseOctal(_ data: Data, _ range: Range<Int>) -> UInt64? {
        var value: UInt64 = 0
        var digits = 0
        var terminated = false
        var terminatedAfterDigits = false
        for index in range {
            let byte = data[index]
            if byte >= ascii("0"), byte <= ascii("7") {
                guard !terminated else { return nil }
                let (multiplied, multiplicationOverflowed) = value.multipliedReportingOverflow(by: 8)
                let (added, additionOverflowed) = multiplied.addingReportingOverflow(UInt64(byte - ascii("0")))
                guard !multiplicationOverflowed, !additionOverflowed else { return nil }
                value = added
                digits += 1
            } else if byte == 0 {
                terminated = true
                if digits > 0 {
                    terminatedAfterDigits = true
                }
            } else if byte == ascii(" ") {
                if digits > 0 {
                    terminated = true
                    terminatedAfterDigits = true
                }
            } else {
                return nil
            }
        }
        return digits > 0 && terminatedAfterDigits ? value : nil
    }

    /// Reads a fixed-width NUL-terminated field. Content may fill the field,
    /// but once NUL padding begins no nonzero byte may follow — otherwise the
    /// field has implementation-dependent string termination.
    private static func fixedField(
        _ data: Data,
        offset: Int,
        width: Int,
        memberOffset: Int
    ) throws(Refusal) -> [UInt8] {
        var end = offset
        while end < offset + width, data[end] != 0 {
            end += 1
        }
        for index in end..<(offset + width) where data[index] != 0 {
            throw Refusal.unsupportedFormat(memberOffset: memberOffset)
        }
        return Array(data[offset..<end])
    }

    // MARK: - pax parsing

    /// The only per-file keys this inspector either models or can ignore
    /// without changing extraction names, entry types, payload framing, or
    /// overwrite order. `path` is modeled; the metadata keys are ignored. In
    /// particular `size`, `linkpath`, device numbers, charset/encoding keys,
    /// and every vendor extension refuse even when an individual extractor
    /// would accept them, because they alter exactly those semantics.
    private static let acceptedPerFilePaxKeys: Set<String> = [
        "path",
        "atime",
        "ctime",
        "mtime",
        "uid",
        "gid",
        "uname",
        "gname",
        "comment"
    ]

    private static func parsePax(
        _ data: Data,
        _ range: Range<Int>,
        memberOffset: Int
    ) throws(Refusal) -> [String: [UInt8]] {
        var records: [String: [UInt8]] = [:]
        var cursor = range.lowerBound
        while cursor < range.upperBound {
            var lengthEnd = cursor
            while lengthEnd < range.upperBound, data[lengthEnd] != ascii(" ") {
                guard data[lengthEnd] >= ascii("0"), data[lengthEnd] <= ascii("9") else {
                    throw Refusal.malformedPax(memberOffset: memberOffset)
                }
                lengthEnd += 1
            }
            guard lengthEnd > cursor, lengthEnd < range.upperBound else {
                throw Refusal.malformedPax(memberOffset: memberOffset)
            }
            guard lengthEnd - cursor == 1 || data[cursor] != ascii("0") else {
                throw Refusal.malformedPax(memberOffset: memberOffset)
            }
            guard let recordLength = Int(String(bytes: data[cursor..<lengthEnd], encoding: .utf8) ?? ""),
                  recordLength > 0,
                  recordLength <= range.upperBound - cursor
            else {
                throw Refusal.malformedPax(memberOffset: memberOffset)
            }
            let recordEnd = cursor + recordLength
            guard data[recordEnd - 1] == ascii("\n") else {
                throw Refusal.malformedPax(memberOffset: memberOffset)
            }
            let contentStart = lengthEnd + 1
            guard contentStart < recordEnd - 1 else {
                throw Refusal.malformedPax(memberOffset: memberOffset)
            }
            let content = data[contentStart..<(recordEnd - 1)]
            guard let equalsIndex = content.firstIndex(of: ascii("=")), equalsIndex > content.startIndex else {
                throw Refusal.malformedPax(memberOffset: memberOffset)
            }
            let keyBytes = content[content.startIndex..<equalsIndex]
            guard let key = String(bytes: keyBytes, encoding: .utf8),
                  key.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "_" || $0 == "-") })
            else {
                throw Refusal.malformedPax(memberOffset: memberOffset)
            }
            let value = Array(content[(content.index(after: equalsIndex))..<content.endIndex])
            guard records.updateValue(value, forKey: key) == nil else {
                throw Refusal.duplicatePaxKey(memberOffset: memberOffset, key: key)
            }
            cursor = recordEnd
        }
        guard cursor == range.upperBound else {
            throw Refusal.malformedPax(memberOffset: memberOffset)
        }
        return records
    }

    // MARK: - Path validation

    /// Validates an effective extraction path under the same rules extraction
    /// will later rely on. Printable ASCII is intentional, not a temporary
    /// simplification: it removes encoding normalization from the comparison,
    /// and the measured OpenSSL archive namespace is ASCII. Directories are
    /// required to carry exactly one trailing slash because that is the shape
    /// upstream publishes and the shape the extraction allow-list quotes.
    private static func validatePath(
        _ bytes: [UInt8],
        isDirectory: Bool,
        memberOffset: Int,
        limits: Limits
    ) throws(Refusal) -> String {
        guard !bytes.isEmpty else {
            throw Refusal.unsafePath(memberOffset: memberOffset)
        }
        guard bytes.count <= limits.maximumPathBytes else {
            throw Refusal.pathTooLong(memberOffset: memberOffset)
        }
        guard bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7e }) else {
            throw Refusal.unsupportedPathEncoding(memberOffset: memberOffset)
        }
        guard let path = String(bytes: bytes, encoding: .utf8) else {
            throw Refusal.unsupportedPathEncoding(memberOffset: memberOffset)
        }
        guard !path.hasPrefix("/") else {
            throw Refusal.unsafePath(memberOffset: memberOffset)
        }
        // Backslashes and drive-letter prefixes are separators or roots on
        // other filesystems even though they are ordinary bytes on the two
        // POSIX hosts the procedure uses. Refusing them keeps the reviewed
        // namespace independent of the host's path interpretation.
        guard !path.contains("\\") else {
            throw Refusal.unsafePath(memberOffset: memberOffset)
        }
        if path.count >= 2 {
            let second = path.index(after: path.startIndex)
            if path.first?.isLetter == true, path[second] == ":" {
                throw Refusal.unsafePath(memberOffset: memberOffset)
            }
        }
        // A leading dash is ordinary in a POSIX filename but special to some
        // tar implementations reading a member list. No OpenSSL release path
        // has one, and the narrow shape refuses it rather than depending on
        // the list reader's option-verbatim behavior.
        guard !path.hasPrefix("-") else {
            throw Refusal.unsafePath(memberOffset: memberOffset)
        }
        guard !path.contains("*"), !path.contains("?"), !path.contains("["), !path.contains("]") else {
            throw Refusal.unsafePath(memberOffset: memberOffset)
        }

        var components = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        if isDirectory {
            guard components.last == "" else {
                throw Refusal.unsafePath(memberOffset: memberOffset)
            }
            components.removeLast()
            guard components.last != "" else {
                throw Refusal.unsafePath(memberOffset: memberOffset)
            }
        } else {
            guard components.last != "" else {
                throw Refusal.unsafePath(memberOffset: memberOffset)
            }
        }
        guard !components.isEmpty, components.count <= limits.maximumPathDepth else {
            throw Refusal.pathTooDeep(memberOffset: memberOffset)
        }
        for component in components {
            guard !component.isEmpty, component != ".", component != ".." else {
                throw Refusal.unsafePath(memberOffset: memberOffset)
            }
        }
        return path
    }

    /// Proper ancestor paths at component boundaries. Collision keys have no
    /// trailing slash, so each slash in the key closes exactly one ancestor.
    private static func ancestorPrefixes(of path: String) -> [String] {
        var prefixes: [String] = []
        var searchStart = path.startIndex
        while let slash = path[searchStart...].firstIndex(of: "/") {
            prefixes.append(String(path[..<slash]))
            searchStart = path.index(after: slash)
        }
        return prefixes
    }

    /// The collision identity under a case-insensitive extraction filesystem.
    /// Archive order must never decide which of `Foo` and `foo` survives.
    private static func collisionIdentity(for path: String, isDirectory: Bool) -> String {
        let withoutTrailingSlash = isDirectory ? String(path.dropLast()) : path
        return withoutTrailingSlash.lowercased()
    }

    private static func isZeroBlock(_ data: Data, at offset: Int) -> Bool {
        guard offset + 512 <= data.count else { return false }
        for index in offset..<(offset + 512) where data[index] != 0 {
            return false
        }
        return true
    }

    private static func ascii(_ character: Character) -> UInt8 {
        character.asciiValue!
    }
}
