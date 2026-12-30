import Foundation
import Testing

@testable import VendirSyncLib

@Suite("CopyrightClamp.clampLine")
struct CopyrightClampLineTests {
    @Test("an end-year later than the pin year rewrites down to it")
    func endYearClamped() {
        let line = "Copyright 1995-2027 The OpenSSL Project Authors. All Rights Reserved."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == "Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.")
    }

    @Test("an end-year equal to the pin year passes byte-identical")
    func endYearUnchanged() {
        let line = "Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("an end-year below the pin year is never raised")
    func lowEndYearUntouched() {
        let line = "Copyright 1998-2019 The OpenSSL Project Authors. All Rights Reserved."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("lines without a copyright mention pass untouched even with year ranges")
    func nonCopyrightLine() {
        let line = "some generated constant 1995-2042 with no marker"
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("copyright lines without a year range pass untouched")
    func noYearRange() {
        let line = "Copyright The OpenSSL Project Authors. All Rights Reserved."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("a single future year clamps — the invariant is about years, not range shapes")
    func singleYear() {
        // A generator emitting `Copyright 2027` for a 2026 pin produces
        // the same defect as a range end-year: output carrying a year the
        // pinned release cannot legitimately hold. The clamp covers it.
        let line = "Copyright 2027 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == "Copyright 2026 The OpenSSL Project Authors.")
    }

    @Test("a single year at or below the pin passes byte-identical")
    func singleYearUnchanged() {
        let line = "Copyright 2026 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
        let older = "Copyright 2019 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(older, pinYear: 2026) == older)
    }

    @Test("a range whose start-year exceeds the pin clamps both ends rather than inverting")
    func invertedRangePrevented() {
        // Clamping only the end-year rewrote `2027-2028` into `2027-2026`
        // — inverted, and still carrying the future year the invariant
        // forbids. Both components are subject to the same soundness
        // argument, so both come down.
        let line = "Copyright 2027-2028 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == "Copyright 2026-2026 The OpenSSL Project Authors.")
    }

    @Test("a spaced hyphen range clamps as one range rather than only at its start year")
    func spacedHyphenRange() {
        let line = "Copyright 1995 - 2028 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == "Copyright 1995 - 2026 The OpenSSL Project Authors.")

        let futureStart = "Copyright 2027 - 2028 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(futureStart, pinYear: 2026)
            == "Copyright 2026 - 2026 The OpenSSL Project Authors.")
    }

    @Test("en-dash and em-dash ranges clamp both components")
    func typographicDashRanges() {
        #expect(CopyrightClamp.clampLine("Copyright 2016–2028 example", pinYear: 2026)
            == "Copyright 2016–2026 example")
        #expect(CopyrightClamp.clampLine("Copyright 2027 – 2028 example", pinYear: 2026)
            == "Copyright 2026 – 2026 example")
        #expect(CopyrightClamp.clampLine("Copyright 2027 — 2028 example", pinYear: 2026)
            == "Copyright 2026 — 2026 example")
    }

    @Test("a spaced date-like shape is not partially clamped")
    func spacedDateLikeUntouched() {
        let line = "Copyright 2027 - 01-15 build stamp."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("an all-caps COPYRIGHT marker gates identically")
    func allCapsMarker() {
        let line = " * COPYRIGHT 2016-2028 THE OPENSSL PROJECT AUTHORS."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == " * COPYRIGHT 2016-2026 THE OPENSSL PROJECT AUTHORS.")
    }

    @Test("hyphenated date-like shapes are not copyright years and pass untouched")
    func dateLikeUntouched() {
        // The lookarounds exist for this: a bare year adjacent to a dash
        // is part of some hyphenated shape, not a copyright year — even
        // on a copyright-gated line.
        let line = "Copyright line referencing build 2027-01-15 here."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("marker shapes without whitespace clamp identically — adjacency is the gate, not the spacing")
    func whitespacelessMarkerClamps() {
        #expect(CopyrightClamp.clampLine("Copyright(c)2027-2030 example", pinYear: 2026)
            == "Copyright(c)2026-2026 example")
        #expect(CopyrightClamp.clampLine("Copyright (c)2016-2028 example", pinYear: 2026)
            == "Copyright (c)2016-2026 example")
    }

    @Test("an RFC range on a copyright line passes untouched — the measured false rewrite")
    func rfcRangeUntouched() {
        // The exact shape the anchoring exists for: under the unanchored
        // pattern this line's `8446-8447` matched the range alternative
        // and rewrote to `2026-2026` — a false rewrite reproduction
        // would have committed consistently on both sides, undetectable.
        let line = "Copyright line citing RFC 8446-8447 for the exact shape."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("comment-prefix copyright lines clamp identically")
    func commentPrefix() {
        let line = " * Copyright 2016-2028 The OpenSSL Project Authors. All Rights Reserved."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == " * Copyright 2016-2026 The OpenSSL Project Authors. All Rights Reserved.")
    }

    @Test("lowercase copyright markers clamp too")
    func lowercaseMarker() {
        let line = "# copyright 2000-2030 example"
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == "# copyright 2000-2026 example")
    }

    @Test("an RFC number on a copyright line is not a year and passes untouched")
    func rfcNumberUntouched() {
        // The anchor exists for this: a standalone 4-digit token later
        // in the line is numeric content, not the copyright year — under
        // an unanchored bare-year pattern it would rewrite, and because
        // reproduction shares the clamp the false rewrite would be
        // committed consistently and never detected.
        let line = "Copyright lines cite RFC 8446 for the exact shape."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("a bare year not adjacent to the marker passes untouched")
    func nonAdjacentYearUntouched() {
        let line = "Copyright assigned in year 2027 by the authors."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026) == line)
    }

    @Test("a parenthesized-C marker shape clamps like the bare marker")
    func parenthesizedCopyright() {
        let line = "Copyright (C) 2027 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == "Copyright (C) 2026 The OpenSSL Project Authors.")
    }

    @Test("a bare year directly after the marker still clamps")
    func adjacentBareYearClamps() {
        let line = "Copyright 2031 The OpenSSL Project Authors."
        #expect(CopyrightClamp.clampLine(line, pinYear: 2026)
            == "Copyright 2026 The OpenSSL Project Authors.")
    }
}

@Suite("CopyrightClamp.clampedText")
struct CopyrightClampTextTests {
    @Test("multi-line text clamps per line and preserves structure")
    func multiLine() {
        let text = """
        /* header */
        Copyright 1995-2027 The OpenSSL Project Authors.
        int unchanged = 2027;
        Copyright 2001-2026 already fine.
        """
        let clamped = CopyrightClamp.clampedText(text, pinYear: 2026)
        #expect(clamped.contains("Copyright 1995-2026 The OpenSSL Project Authors."))
        #expect(clamped.contains("int unchanged = 2027;"))
        #expect(clamped.contains("Copyright 2001-2026 already fine."))
        #expect(!clamped.contains("1995-2027"))
    }

    @Test("a trailing newline survives the split-and-join exactly")
    func trailingNewline() {
        let text = "Copyright 1995-2027 x.\n"
        #expect(CopyrightClamp.clampedText(text, pinYear: 2026) == "Copyright 1995-2026 x.\n")
    }

    @Test("text with no copyright lines is byte-identical")
    func noCopyright() {
        let text = "#define SOMETHING 1\n#define RANGE 1995-2099\n"
        #expect(CopyrightClamp.clampedText(text, pinYear: 2026) == text)
    }
}

private func makeCopyrightClampTestDirectory() throws -> URL {
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("CopyrightClampTests-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    return directory
}

@Suite("CopyrightClamp.clampedCopyOfFile")
struct CopyrightClampFileTests {
    @Test("non-UTF-8 bytes pass through unmodified")
    func binaryPassthrough() throws {
        let directory = try makeCopyrightClampTestDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("blob")
        let bytes = Data([0xFF, 0xFE, 0x00, 0x01])
        try bytes.write(to: file)
        let result = try CopyrightClamp.clampedCopyOfFile(at: file, pinYear: 2026)
        #expect(result == bytes)
    }

    @Test("a UTF-8 file's future copyright year clamps through the Data round-trip")
    func utf8FileClamped() throws {
        let directory = try makeCopyrightClampTestDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("generated.h")
        let input = "/* before */\nCopyright 1995-2027 The OpenSSL Project Authors.\n/* after */\n"
        try Data(input.utf8).write(to: file)

        let result = try CopyrightClamp.clampedCopyOfFile(at: file, pinYear: 2026)

        let expected = "/* before */\nCopyright 1995-2026 The OpenSSL Project Authors.\n/* after */\n"
        #expect(result == Data(expected.utf8))
    }

    @Test("unchanged UTF-8 bytes round-trip byte-exactly")
    func utf8UnchangedByteExact() throws {
        let directory = try makeCopyrightClampTestDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("generated.h")
        let bytes = Data("plain text\r\nCopyright 1995-2026 already fine.\r\n".utf8)
        try bytes.write(to: file)

        let result = try CopyrightClamp.clampedCopyOfFile(at: file, pinYear: 2026)

        #expect(result == bytes)
    }

    @Test("a leading UTF-8 BOM survives both passthrough and clamping")
    func utf8BOMPreserved() throws {
        let directory = try makeCopyrightClampTestDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        let unchangedFile = directory.appendingPathComponent("unchanged.h")
        var unchanged = Data([0xEF, 0xBB, 0xBF])
        unchanged.append(Data("Copyright 1995-2026 already fine.\n".utf8))
        try unchanged.write(to: unchangedFile)
        #expect(try CopyrightClamp.clampedCopyOfFile(at: unchangedFile, pinYear: 2026) == unchanged)

        let clampedFile = directory.appendingPathComponent("clamped.h")
        var future = Data([0xEF, 0xBB, 0xBF])
        future.append(Data("Copyright 1995-2027 needs clamping.\n".utf8))
        try future.write(to: clampedFile)
        var expected = Data([0xEF, 0xBB, 0xBF])
        expected.append(Data("Copyright 1995-2026 needs clamping.\n".utf8))
        #expect(try CopyrightClamp.clampedCopyOfFile(at: clampedFile, pinYear: 2026) == expected)
    }
}

@Suite("CopyrightClamp.writeClampedCopyOfFile")
struct CopyrightClampWriteTests {
    @Test("atomic install rewrites content and preserves an unwritable source POSIX mode")
    func installPreservesPOSIXMode() throws {
        let directory = try makeCopyrightClampTestDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = directory.appendingPathComponent("source.h")
        let destination = directory.appendingPathComponent("destination.h")
        try Data("Copyright 1995-2027 The OpenSSL Project Authors.\n".utf8).write(to: source)
        try FileManager.default.setAttributes(
            [.posixPermissions: NSNumber(value: 0o540)],
            ofItemAtPath: source.path
        )
        try Data("old destination\n".utf8).write(to: destination)

        try CopyrightClamp.writeClampedCopyOfFile(at: source, to: destination, pinYear: 2026)

        #expect(try Data(contentsOf: destination)
            == Data("Copyright 1995-2026 The OpenSSL Project Authors.\n".utf8))
        let attributes = try FileManager.default.attributesOfItem(atPath: destination.path)
        #expect((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o540)
    }

    @Test("a directory source fails closed instead of deep-copying a tree")
    func directorySourceFailsClosed() throws {
        let directory = try makeCopyrightClampTestDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = directory.appendingPathComponent("artifact-directory", isDirectory: true)
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        let destination = directory.appendingPathComponent("destination.h")

        let error = try #require(throws: ArtifactCopyFailure.self) {
            try CopyrightClamp.writeClampedCopyOfFile(at: source, to: destination, pinYear: 2026)
        }

        #expect(error == .sourceNotRegularFile(source.path))
        #expect(!FileManager.default.fileExists(atPath: destination.path))
    }

    @Test("a symlinked source fails closed instead of writing through the link")
    func symlinkSourceFailsClosed() throws {
        let directory = try makeCopyrightClampTestDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("target.h")
        let source = directory.appendingPathComponent("source-link.h")
        let destination = directory.appendingPathComponent("destination.h")
        let targetBytes = Data("Copyright 1995-2027 target.\n".utf8)
        try targetBytes.write(to: target)
        try FileManager.default.createSymbolicLink(at: source, withDestinationURL: target)

        let error = try #require(throws: ArtifactCopyFailure.self) {
            try CopyrightClamp.writeClampedCopyOfFile(at: source, to: destination, pinYear: 2026)
        }

        #expect(error == .sourceNotRegularFile(source.path))
        #expect(try Data(contentsOf: target) == targetBytes)
        #expect(!FileManager.default.fileExists(atPath: destination.path))
    }
}

@Suite("CopyrightClamp.clampedText — CRLF handling")
struct CopyrightClampCRLFTests {
    @Test("CRLF text splits into real lines — only the copyright line's range rewrites")
    func crlfOnlyCopyrightLineClamps() {
        // The regression shape: a Character-view split treats "\r\n" as one
        // grapheme cluster, so CRLF input arrived as a single giant line —
        // and with any copyright mention in it, every year range in the
        // file rewrote. Here the second line carries no marker and must
        // keep its range exactly.
        let text = "Copyright 1995-2099 x.\r\nsee also 2001-2099 with no marker here\r\n"
        #expect(
            CopyrightClamp.clampedText(text, pinYear: 2026)
                == "Copyright 1995-2026 x.\r\nsee also 2001-2099 with no marker here\r\n"
        )
    }

    @Test("CRLF line endings survive byte-identically")
    func crlfBytesPreserved() {
        let text = "plain text\r\nCopyright 1995-2026 already fine.\r\n"
        #expect(CopyrightClamp.clampedText(text, pinYear: 2026) == text)
    }

    @Test("a lone carriage return is not a line break and not eaten")
    func loneCarriageReturn() {
        let text = "Copyright 1995-2099 x.\rfollowed by more"
        #expect(CopyrightClamp.clampedText(text, pinYear: 2026) == "Copyright 1995-2026 x.\rfollowed by more")
    }
}
