//
//  TarInspectionTests.swift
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

@Test func acceptsTheMeasuredUpstreamArchiveShape() throws {
    let archive = TarFixture.archive([
        TarFixture.global(records: [("comment", "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39")]),
        TarFixture.directory("openssl-4.1.1/"),
        TarFixture.file("openssl-4.1.1/README.md", contents: "readme\n"),
        TarFixture.directory("openssl-4.1.1/crypto/"),
        TarFixture.file("openssl-4.1.1/crypto/aes.c", contents: "")
    ])

    let report = try TarInspection.inspect(data: archive)

    #expect(report.memberNames == [
        "openssl-4.1.1/",
        "openssl-4.1.1/README.md",
        "openssl-4.1.1/crypto/",
        "openssl-4.1.1/crypto/aes.c"
    ])
    #expect(report.regularFileCount == 2)
    #expect(report.directoryCount == 2)
    #expect(report.hasGlobalComment)
}

@Test func acceptsAnArchiveWithoutAGlobalPaxHeader() throws {
    let report = try TarInspection.inspect(data: TarFixture.archive([
        TarFixture.directory("root/"),
        TarFixture.file("root/file", contents: "x")
    ]))
    #expect(!report.hasGlobalComment)
    #expect(report.memberNames == ["root/", "root/file"])
}

@Test func acceptsABenignPerFilePathOverrideAsTheEffectiveName() throws {
    let archive = TarFixture.archive([
        TarFixture.directory("root/"),
        TarFixture.extended(records: [
            ("path", "root/renamed.txt"),
            ("mtime", "1796134114"),
            ("uid", "0"),
            ("gid", "0"),
            ("uname", "root"),
            ("gname", "wheel"),
            ("comment", "metadata only")
        ]),
        TarFixture.file("root/original.txt", contents: "x")
    ])

    let report = try TarInspection.inspect(data: archive)

    #expect(report.memberNames == ["root/", "root/renamed.txt"])
}

@Test func acceptsANonzeroBasedDataSlice() throws {
    let archive = TarFixture.archive([
        TarFixture.directory("root/"),
        TarFixture.file("root/file", contents: "x")
    ])
    let prefixed = Data([0xaa]) + archive
    let slice = prefixed[1...]

    let report = try TarInspection.inspect(data: slice)

    #expect(report.memberNames == ["root/", "root/file"])
}

@Test func acceptsADirectoryPathOverrideWithTheRequiredTrailingSlash() throws {
    let archive = TarFixture.archive([
        TarFixture.directory("root/"),
        TarFixture.extended(records: [("path", "root/renamed/")]),
        TarFixture.directory("root/original/")
    ])

    let report = try TarInspection.inspect(data: archive)

    #expect(report.memberNames == ["root/", "root/renamed/"])
}

@Test func acceptsAMemberHeavyArchiveWithinTheReviewedShape() throws {
    let files = (0..<12_002).map { index in
        TarFixture.file("root/file\(index)", contents: "")
    }
    let archive = TarFixture.archive([TarFixture.directory("root/")] + files)

    let report = try TarInspection.inspect(data: archive)

    #expect(report.regularFileCount == 12_002)
    #expect(report.memberNames.count == 12_003)
}

@Test func acceptsAUstarPrefixEncodedLongName() throws {
    let prefix = "root/" + String(repeating: "segment/", count: 12)
    let name = String(repeating: "leaf", count: 20) + ".c"
    let longPath = prefix + name
    let archive = TarFixture.archive([
        TarFixture.directory("root/"),
        TarFixture.file(longPath, contents: "x")
    ])

    let report = try TarInspection.inspect(data: archive)

    #expect(report.memberNames == ["root/", longPath])
}

@Test func acceptsALengthCorrectNewlineInsideACommentValue() throws {
    // Length-correct pax parsing is what makes this benign: line-oriented
    // readers have historically reinterpreted the interior newline as a
    // smuggled second record. The strict reader consumes the declared record
    // length exactly, so the bytes remain inert comment content.
    let archive = TarFixture.archive([
        TarFixture.global(records: [("comment", "first line\n24 size=1")]),
        TarFixture.file("root/file", contents: "x")
    ])
    let report = try TarInspection.inspect(data: archive)
    #expect(report.memberNames == ["root/file"])
}

@Test func nulSeparatedRenderingTerminatesEveryName() {
    #expect(TarInspection.nulSeparatedNames(["root/", "root/a"]) == "root/\0root/a\0")
}

// MARK: - Entry-type and link refusal

@Test func refusesEveryNonFileNonDirectoryPayloadType() {
    for type: UInt8 in [ascii("1"), ascii("2"), ascii("3"), ascii("4"), ascii("6"), ascii("7"), ascii("L"), ascii("K"), ascii("S")] {
        expectRefusal(
            TarFixture.archive([TarFixture.member(name: "root/entry", type: type, payload: [])]),
            .unsupportedEntryType(memberOffset: 0)
        )
    }
}

@Test func refusesARegularHeaderCarryingALinkName() {
    expectRefusal(
        TarFixture.archive([TarFixture.member(
            name: "root/file",
            type: ascii("0"),
            payload: [],
            linkName: "root/target"
        )]),
        .nonemptyLinkName(memberOffset: 0)
    )
}

@Test func refusesADirectoryWithPayloadBytes() {
    expectRefusal(
        TarFixture.archive([TarFixture.member(name: "root/", type: ascii("5"), payload: [UInt8]("x".utf8))]),
        .directoryWithPayload(memberOffset: 0)
    )
}

// MARK: - Path refusal

@Test func refusesAbsoluteParentEmptyDotAndGlobSignificantPaths() {
    let cases = [
        "/tmp/evil",
        "root/../evil",
        "root//evil",
        "root/./evil",
        "root/*.c",
        "root/evil?",
        "root/evil[0]",
        "root/evil]",
        "root/evil\\name",
        "C:/drive-letter",
        "C:drive-relative",
        "-leading-dash"
    ]
    for path in cases {
        expectRefusal(
            TarFixture.archive([TarFixture.file(path, contents: "x")]),
            .unsafePath(memberOffset: 0)
        )
    }
}

@Test func refusesControlAndNonASCIIPathBytes() {
    for path in ["root/evil\nname", "root/evil\u{7f}name", "root/café"] {
        expectRefusal(
            TarFixture.archive([TarFixture.file(path, contents: "x")]),
            .unsupportedPathEncoding(memberOffset: 0)
        )
    }
}

@Test func refusesFileAndDirectoryTrailingSlashConfusion() {
    expectRefusal(
        TarFixture.archive([TarFixture.file("root/file/", contents: "x")]),
        .unsafePath(memberOffset: 0)
    )
    expectRefusal(
        TarFixture.archive([TarFixture.directory("root")]),
        .unsafePath(memberOffset: 0)
    )
    expectRefusal(
        TarFixture.archive([TarFixture.directory("root//")]),
        .unsafePath(memberOffset: 0)
    )
}

@Test func refusesExactAndCaseFoldingPathCollisions() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/same", contents: "one"),
            TarFixture.file("root/same", contents: "two")
        ]),
        .duplicatePath("root/same")
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/SAME", contents: "one"),
            TarFixture.file("root/same", contents: "two")
        ]),
        .duplicatePath("root/same")
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/SAME", contents: "one"),
            TarFixture.directory("root/same/")
        ]),
        .duplicatePath("root/same/")
    )
}

@Test func refusesMembersNestedBeneathARegularFileInEitherArchiveOrder() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/file", contents: "x"),
            TarFixture.file("root/file/child", contents: "x")
        ]),
        .pathUnderFile("root/file")
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/file/child", contents: "x"),
            TarFixture.file("root/file", contents: "x")
        ]),
        .pathUnderFile("root/file")
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/file", contents: "x"),
            TarFixture.directory("root/file/child/")
        ]),
        .pathUnderFile("root/file")
    )
}

@Test func refusesAPathOverrideCollidingWithAnEarlierMember() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/existing", contents: "one"),
            TarFixture.extended(records: [("path", "root/existing")]),
            TarFixture.file("root/original", contents: "two")
        ]),
        .duplicatePath("root/existing")
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/EXISTING", contents: "one"),
            TarFixture.extended(records: [("path", "root/existing")]),
            TarFixture.file("root/original", contents: "two")
        ]),
        .duplicatePath("root/existing")
    )
}

@Test func refusesAPathOverrideNestedBeneathARegularFileInEitherArchiveOrder() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/file", contents: "x"),
            TarFixture.extended(records: [("path", "root/file/child")]),
            TarFixture.file("root/original", contents: "x")
        ]),
        .pathUnderFile("root/file")
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.extended(records: [("path", "root/file/child")]),
            TarFixture.file("root/original", contents: "x"),
            TarFixture.file("root/file", contents: "x")
        ]),
        .pathUnderFile("root/file")
    )
}

@Test func reportsTheRegularFilePathRatherThanItsCaseFoldedIdentity() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/FILE", contents: "x"),
            TarFixture.file("root/file/child", contents: "x")
        ]),
        .pathUnderFile("root/FILE")
    )
}

@Test func refusesAPaxHeaderWhoseOwnMetadataNameEscapes() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.member(
                name: "../escape",
                type: ascii("x"),
                payload: TarFixture.paxPayloadForTests([("path", "root/a")])
            ),
            TarFixture.file("root/file", contents: "x")
        ]),
        .unsafePath(memberOffset: 0)
    )
}

@Test func refusesAPathOverrideToEveryUnsafeShapeTheHeaderFormRefuses() {
    for path in ["/tmp/evil", "root/../evil", "root/*.c"] {
        expectRefusal(
            TarFixture.archive([
                TarFixture.extended(records: [("path", path)]),
                TarFixture.file("root/original", contents: "x")
            ]),
            .unsafePath(memberOffset: 1024)
        )
    }
}

@Test func refusesADirectoryPathOverrideWithoutTheRequiredTrailingSlash() {
    let override = TarFixture.extended(records: [("path", "root/renamed")])
    expectRefusal(
        TarFixture.archive([
            TarFixture.directory("root/"),
            override,
            TarFixture.directory("root/original/")
        ]),
        .unsafePath(memberOffset: override.count + 512)
    )
}

@Test func refusesAnEmptyPathOverrideAsUnsafeRatherThanOverlong() {
    let override = TarFixture.extended(records: [("path", "")])
    expectRefusal(
        TarFixture.archive([
            override,
            TarFixture.file("root/original", contents: "x")
        ]),
        .unsafePath(memberOffset: override.count)
    )
}

@Test func refusesAPathLongerThanTheReviewedCeiling() {
    let component = String(repeating: "a", count: 80)
    let longPath = "root/" + (0..<13).map { "\(component)\($0)" }.joined(separator: "/") + "/leaf"
    #expect(longPath.utf8.count > TarInspection.maximumPathBytes)
    let payload = TarFixture.paxPayloadForTests([("path", longPath)])
    let override = TarFixture.extended(rawPayload: payload)
    expectRefusal(
        TarFixture.archive([
            override,
            TarFixture.file("root/original", contents: "x")
        ]),
        .pathTooLong(memberOffset: override.count)
    )
}

@Test func refusesAPathDeeperThanTheReviewedCeiling() {
    let deep = (0...TarFixture.maximumTestDepth).map { "d\($0)" }.joined(separator: "/") + "/leaf"
    expectRefusal(
        TarFixture.archive([TarFixture.file(deep, contents: "x")]),
        .pathTooDeep(memberOffset: 0)
    )
}

// MARK: - pax framing and key refusal

@Test func refusesEveryUnmodeledPerFilePaxKey() {
    for key in ["linkpath", "size", "charset", "encoding", "devmajor", "GNU.sparse.size", "SCHILY.xattr.user.key", "unknown"] {
        expectRefusal(
            TarFixture.archive([
                TarFixture.extended(records: [(key, "1")]),
                TarFixture.file("root/file", contents: "x")
            ]),
            .unsupportedPaxKey(memberOffset: 0, key: key)
        )
    }
}

@Test func refusesEveryGlobalPaxKeyExceptComment() {
    for key in ["path", "mtime", "unknown"] {
        expectRefusal(
            TarFixture.archive([
                TarFixture.global(records: [(key, "1")]),
                TarFixture.file("root/file", contents: "x")
            ]),
            .unsupportedPaxKey(memberOffset: 0, key: key)
        )
    }
}

@Test func refusesMultipleMisplacedOrPayloadlessPaxHeaders() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.extended(records: [("path", "root/a")]),
            TarFixture.extended(records: [("path", "root/b")]),
            TarFixture.file("root/file", contents: "x")
        ]),
        .consecutivePaxHeaders(memberOffset: 1024)
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.extended(records: [("path", "root/a")])
        ]),
        .paxHeaderWithoutPayload(memberOffset: 0)
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.extended(records: [("path", "root/a")]),
            TarFixture.global(records: [("comment", "global")]),
            TarFixture.file("root/file", contents: "x")
        ]),
        .paxHeaderWithoutPayload(memberOffset: 0)
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.global(records: [("comment", "one")]),
            TarFixture.global(records: [("comment", "two")]),
            TarFixture.file("root/file", contents: "x")
        ]),
        .multipleGlobalHeaders(memberOffset: 1024)
    )
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/file", contents: "x"),
            TarFixture.global(records: [("comment", "late")])
        ]),
        .misplacedGlobalHeader(memberOffset: 1024)
    )
}

@Test func refusesMalformedPaxRecords() {
    for payload in [
        Array("0 comment=x\n".utf8),
        Array("03 comment=x\n".utf8),
        Array("10 comment=x\n".utf8),      // too short for the record text
        Array("999 comment=x\n".utf8),     // beyond the payload
        Array("12 comment=x".utf8),        // no newline at the declared end
        Array("11 comment=\n".utf8),       // length does not cover the record
        Array("x comment=x\n".utf8),
        Array(" comment=x\n".utf8)
    ] {
        expectRefusal(
            TarFixture.archive([
                TarFixture.extended(rawPayload: payload),
                TarFixture.file("root/file", contents: "x")
            ]),
            .malformedPax(memberOffset: 0)
        )
    }
}

@Test func refusesADuplicatePaxKeyEvenWhenBothValuesAgree() {
    expectRefusal(
        TarFixture.archive([
            TarFixture.extended(records: [("path", "root/a"), ("path", "root/a")]),
            TarFixture.file("root/file", contents: "x")
        ]),
        .duplicatePaxKey(memberOffset: 0, key: "path")
    )
}

// MARK: - Header and stream framing refusal

@Test func refusesABadChecksum() {
    var archive = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    archive[100] = ascii("7")
    expectRefusal(archive, .invalidChecksum(memberOffset: 0))
}

@Test func refusesNonOctalAndBase256NumericFields() {
    var badOctal = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    badOctal[124] = ascii("8")
    expectRefusal(badOctal, .invalidNumericField(memberOffset: 0))

    var base256 = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    base256[124] = 0x80
    expectRefusal(base256, .invalidNumericField(memberOffset: 0))
}

@Test func refusesANumericFieldWithNoTerminatorByte() {
    var archive = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    for (index, byte) in Array("000000000012".utf8).enumerated() {
        archive[124 + index] = byte
    }
    TarFixture.repairChecksum(in: &archive, at: 0)
    expectRefusal(archive, .invalidNumericField(memberOffset: 0))
}

@Test func refusesNonstandardFormatBytesAndNonzeroHeaderPadding() {
    var magic = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    magic[257] = ascii("x")
    TarFixture.repairChecksum(in: &magic, at: 0)
    expectRefusal(magic, .unsupportedFormat(memberOffset: 0))

    var padding = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    padding[500] = 1
    // The checksum covers the padding, so repair it to isolate the padding refusal.
    TarFixture.repairChecksum(in: &padding, at: 0)
    expectRefusal(padding, .nonzeroHeaderPadding(memberOffset: 0))
}

@Test func refusesTruncatedMissingEndAndTrailingNonzeroStreams() {
    let archive = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    expectRefusal(Data(archive.dropLast(1)), .truncatedArchive)
    expectRefusal(TarFixture.archive([TarFixture.file("root/file", contents: "x")], endBlocks: 1), .malformedEndMarker)
    expectRefusal(TarFixture.archive([TarFixture.file("root/file", contents: "x")], trailingNonzero: true), .trailingDataAfterEndMarker)
}

@Test func refusesAnArchiveWithoutPayloadMembers() {
    expectRefusal(TarFixture.archive([]), .emptyArchive)
    expectRefusal(Data(), .emptyArchive)
}

@Test func refusesAMemberWhoseDeclaredSizeExceedsTheReviewedCeiling() {
    let archive = TarFixture.archive([TarFixture.member(
        name: "root/huge",
        type: ascii("0"),
        payload: [],
        declaredSize: TarInspection.maximumMemberBytes + 1
    )])
    expectRefusal(archive, .memberTooLarge(memberOffset: 0))
}

@Test func refusesArchiveAndMemberCountsBeyondTheReviewedCeilings() {
    let archive = TarFixture.archive([TarFixture.file("root/file", contents: "x")])
    var archiveLimit = TarInspection.Limits.reviewed
    archiveLimit.maximumArchiveBytes = archive.count - 1
    expectRefusal(archive, .archiveTooLarge, limits: archiveLimit)

    var memberLimit = TarInspection.Limits.reviewed
    memberLimit.maximumMembers = 1
    expectRefusal(
        TarFixture.archive([
            TarFixture.file("root/one", contents: ""),
            TarFixture.file("root/two", contents: "")
        ]),
        .tooManyMembers,
        limits: memberLimit
    )
}

// MARK: - Command integration

@Test func archiveCommandReturnsOnlyTheNulSeparatedListOnStandardOut() {
    let archive = TarFixture.archive([
        TarFixture.directory("root/"),
        TarFixture.file("root/a", contents: "x")
    ])
    let result = Command.runArchiveInspection(arguments: [
        "inspect-archive", "--tar-file", "archive.tar"
    ]) { path in
        #expect(path == "archive.tar")
        return archive
    }
    #expect(result.exitCode == Command.exitAccepted)
    #expect(result.standardOut == "root/\0root/a\0")
    #expect(result.standardError.contains("accept: 1 regular file, 1 directory"))
}

@Test func archiveCommandPreflightsTheArchiveSizeCeilingBeforeReading() {
    let result = Command.runArchiveInspection(
        arguments: ["inspect-archive", "--tar-file", "archive.tar"],
        fileSize: { path in
            #expect(path == "archive.tar")
            return UInt64(TarInspection.maximumArchiveBytes) + 1
        },
        readDataFile: { _ in
            Issue.record("an archive over the size ceiling must never be read")
            return Data()
        }
    )

    #expect(result.exitCode == Command.exitRefused)
    #expect(result.standardOut.isEmpty)
    #expect(result.standardError == "refuse: the uncompressed archive exceeds the reviewed size ceiling\n")
}

@Test func archiveCommandRefusesUnreadableAndRejectedInputWithoutListBytes() {
    struct ReadFailure: Error {}
    let unreadable = Command.runArchiveInspection(arguments: [
        "inspect-archive", "--tar-file", "missing.tar"
    ]) { _ in throw ReadFailure() }
    #expect(unreadable.exitCode == Command.exitRefused)
    #expect(unreadable.standardOut.isEmpty)
    #expect(unreadable.standardError.contains("refuse"))

    let rejected = Command.runArchiveInspection(arguments: [
        "inspect-archive", "--tar-file", "archive.tar"
    ]) { _ in TarFixture.archive([TarFixture.file("/tmp/evil", contents: "x")]) }
    #expect(rejected.exitCode == Command.exitRefused)
    #expect(rejected.standardOut.isEmpty)
    #expect(rejected.standardError.contains("refuse"))
}

@Test func everyMalformedArchiveInvocationIsAUsageError() {
    let malformed: [[String]] = [
        [],
        ["inspect-archive"],
        ["inspect-archive", "--tar-file"],
        ["inspect-archive", "--tar-file", ""],
        ["inspect-archive", "--tarfile", "archive.tar"],
        ["inspect-archive", "--tar-file", "archive.tar", "--extra", "x"],
        ["evaluate-signature", "--tar-file", "archive.tar"]
    ]
    for arguments in malformed {
        let result = Command.runArchiveInspection(arguments: arguments) { _ in
            Issue.record("a malformed invocation must never read input")
            return Data()
        }
        #expect(result.exitCode == Command.exitUsageError)
        #expect(result.standardError.contains("usage"))
    }
}

// MARK: - Fixture construction

private func expectRefusal(
    _ archive: Data,
    _ expected: TarInspection.Refusal,
    _ comment: Comment? = nil,
    limits: TarInspection.Limits = .reviewed
) {
    do {
        _ = try TarInspection.inspect(data: archive, limits: limits)
        Issue.record(comment ?? Comment(rawValue: "archive inspection accepted a shape it must refuse"))
    } catch {
        #expect(error == expected, comment)
    }
}

private func ascii(_ character: Character) -> UInt8 {
    character.asciiValue!
}

private enum TarFixture {
    static let maximumTestDepth = 32

    struct MemberSpec {
        var name: String
        var type: UInt8
        var payload: [UInt8]
        var linkName: String
        var declaredSize: UInt64?
    }

    static func file(_ name: String, contents: String) -> [UInt8] {
        member(name: name, type: ascii("0"), payload: Array(contents.utf8))
    }

    static func directory(_ name: String) -> [UInt8] {
        member(name: name, type: ascii("5"), payload: [])
    }

    static func extended(records: [(String, String)]) -> [UInt8] {
        extended(rawPayload: paxPayload(records))
    }

    static func paxPayloadForTests(_ records: [(String, String)]) -> [UInt8] {
        paxPayload(records)
    }

    static func extended(rawPayload: [UInt8]) -> [UInt8] {
        member(name: "PaxHeaders/entry", type: ascii("x"), payload: rawPayload)
    }

    static func global(records: [(String, String)]) -> [UInt8] {
        member(name: "pax_global_header", type: ascii("g"), payload: paxPayload(records))
    }

    static func member(
        name: String,
        type: UInt8,
        payload: [UInt8],
        linkName: String = "",
        declaredSize: UInt64? = nil
    ) -> [UInt8] {
        var result = header(
            name: name,
            type: type,
            size: declaredSize ?? UInt64(payload.count),
            linkName: linkName
        )
        result.append(contentsOf: payload)
        while result.count % 512 != 0 {
            result.append(0)
        }
        return result
    }

    static func archive(
        _ members: [[UInt8]],
        endBlocks: Int = 2,
        trailingNonzero: Bool = false
    ) -> Data {
        var bytes: [UInt8] = members.flatMap { $0 }
        bytes.append(contentsOf: repeatElement(0, count: endBlocks * 512))
        if trailingNonzero {
            bytes.append(1)
            bytes.append(contentsOf: repeatElement(0, count: 511))
        }
        return Data(bytes)
    }

    static func repairChecksum(in archive: inout Data, at offset: Int) {
        for index in 148..<156 {
            archive[offset + index] = ascii(" ")
        }
        var sum = 0
        for index in 0..<512 {
            sum += Int(archive[offset + index])
        }
        writeOctal(UInt64(sum), into: &archive, at: offset + 148, width: 8)
    }

    private static func header(
        name: String,
        type: UInt8,
        size: UInt64,
        linkName: String
    ) -> [UInt8] {
        var header = [UInt8](repeating: 0, count: 512)
        let split = splitName(name)
        write(Array(split.name.utf8), into: &header, at: 0, width: 100)
        writeOctal(0o644, into: &header, at: 100, width: 8)
        writeOctal(0, into: &header, at: 108, width: 8)
        writeOctal(0, into: &header, at: 116, width: 8)
        writeOctal(size, into: &header, at: 124, width: 12)
        writeOctal(1_796_134_114, into: &header, at: 136, width: 12)
        for index in 148..<156 {
            header[index] = ascii(" ")
        }
        header[156] = type
        write(Array(linkName.utf8), into: &header, at: 157, width: 100)
        write(Array("ustar".utf8), into: &header, at: 257, width: 6)
        write(Array("00".utf8), into: &header, at: 263, width: 2)
        write(Array("root".utf8), into: &header, at: 265, width: 32)
        write(Array("root".utf8), into: &header, at: 297, width: 32)
        writeOctal(0, into: &header, at: 329, width: 8)
        writeOctal(0, into: &header, at: 337, width: 8)
        write(Array(split.prefix.utf8), into: &header, at: 345, width: 155)

        let checksum = header.reduce(0) { $0 + Int($1) }
        writeOctal(UInt64(checksum), into: &header, at: 148, width: 8)
        return header
    }

    private static func splitName(_ path: String) -> (name: String, prefix: String) {
        guard path.utf8.count > 100 else { return (path, "") }
        let components = path.split(separator: "/").map(String.init)
        var prefixComponents: [String] = []
        var index = 0
        while index < components.count - 1 {
            let candidate = (prefixComponents + [components[index]]).joined(separator: "/")
            if candidate.utf8.count <= 155 {
                prefixComponents.append(components[index])
                index += 1
            } else {
                break
            }
        }
        return (components[index...].joined(separator: "/"), prefixComponents.joined(separator: "/"))
    }

    private static func write(_ bytes: [UInt8], into header: inout [UInt8], at offset: Int, width: Int) {
        precondition(bytes.count <= width)
        for (index, byte) in bytes.enumerated() {
            header[offset + index] = byte
        }
    }

    private static func writeOctal(_ value: UInt64, into data: inout Data, at offset: Int, width: Int) {
        let bytes = octalBytes(value, width: width)
        for (index, byte) in bytes.enumerated() {
            data[offset + index] = byte
        }
    }

    private static func writeOctal(_ value: UInt64, into header: inout [UInt8], at offset: Int, width: Int) {
        let bytes = octalBytes(value, width: width)
        write(bytes, into: &header, at: offset, width: width)
    }

    private static func octalBytes(_ value: UInt64, width: Int) -> [UInt8] {
        let digits = String(value, radix: 8)
        precondition(digits.utf8.count < width)
        return Array(String(repeating: "0", count: width - 1 - digits.utf8.count).utf8)
            + Array(digits.utf8)
            + [0]
    }

    private static func paxPayload(_ records: [(String, String)]) -> [UInt8] {
        records.flatMap { key, value in
            let keyBytes = Array(key.utf8)
            let valueBytes = Array(value.utf8)
            var length = keyBytes.count + valueBytes.count + 3
            while true {
                let candidate = String(length).count + 1 + keyBytes.count + 1 + valueBytes.count + 1
                if candidate == length {
                    break
                }
                length = candidate
            }
            var record = Array("\(length) ".utf8)
            record.append(contentsOf: keyBytes)
            record.append(ascii("="))
            record.append(contentsOf: valueBytes)
            record.append(ascii("\n"))
            return record
        }
    }
}
