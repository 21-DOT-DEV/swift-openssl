// CopyrightClamp — the copy step's time-invariance repair.
//
// Upstream's 4.x error-table generator `util/mkerr.pl` writes the
// wall-clock year into generated files' copyright lines with no reference
// to SOURCE_DATE_EPOCH or OSSL_COPYRIGHT_YEAR, so unclamped reproduction of
// any pin fails the first January after its adoption year. The clamp
// rewrites any copyright end-year later than the pin year down to the pin
// year — sound because no generated output can legitimately carry an
// end-year later than the
// release that produced it, upstream being unable to ship static text from
// the future. It is the first deliberate transformation of generated
// content, and it converts the output into what upstream's generator would
// have emitted at the pin date rather than on the generation day.
//
// The clamp is deliberately narrow: only lines carrying a copyright
// mention are touched, only 4-digit years are rewritten, and a year
// already at or below the pin year is left byte-identical — the clamp
// cannot raise a year a generator derived too low. Generators that honor
// OSSL_COPYRIGHT_YEAR have that gap closed upstream of the clamp; for
// `mkerr.pl`, which ignores it, the generation environment pins TZ=UTC so
// its raw localtime() year is timezone-invariant.
// Both components of a range are subject to it, and bare single years
// too, because the soundness argument is about years rather than range
// shapes: no generated output can legitimately carry any copyright year
// later than the release that produced it, so a start-year beyond the
// pin clamps down like any other rather than surviving inverted.
// Because only copyright lines are repaired, a future generator writing
// a date in any other form would pass silently; the adoption-time
// shifted-clock regeneration is the standing control for that class.

import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

#if os(macOS) || os(Linux)

/// Failures specific to installing a clamped artifact. The install path is
/// deliberately regular-file-only: silently deep-copying a directory would
/// broaden the small generated-artifact manifest into an unreviewed tree.
public enum ArtifactCopyFailure: Error, Equatable, Sendable, CustomStringConvertible {
    case sourceNotRegularFile(String)
    case renameFailed(source: String, destination: String, code: Int32)

    public var description: String {
        switch self {
        case .sourceNotRegularFile(let path):
            "generated artifact is not a regular file: \(path)"
        case .renameFailed(let source, let destination, let code):
            "atomic rename failed (\(code)): \(source) → \(destination)"
        }
    }
}

public enum CopyrightClamp {
    /// Clamp copyright years in `text` down to `pinYear`. Returns the
    /// possibly-rewritten text. Lines without a copyright mention pass
    /// through untouched, byte for byte.
    public static func clampedText(_ text: String, pinYear: Int) -> String {
        // Copyright lines in generated OpenSSL artifacts carry shapes like
        //   Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
        // Only copyright-gated lines are candidates at all, and within one
        // only the year shapes the pattern carries: the components of a
        // year range, or a bare year anchored to the marker itself — so no
        // other numeric content is ever rewritten.
        // Splitting must not use Swift's Character-view split: "\r\n" is a
        // single grapheme cluster that never matches the "\n" separator, so
        // a CRLF file would arrive here as one giant "line" — and with any
        // Copyright mention in it, every year range in the file would be
        // subject to rewriting. It must not use `components(separatedBy:)`
        // either: the Linux Foundation does not split CRLF-bearing text on
        // "\n" at all (measured in the swift:6.1 container — LF-only text
        // splits, CRLF text comes back as one piece), the identical failure
        // shape from the other side. Splitting the UTF-8 view byte-wise is
        // exact on both platforms: 0x0A never appears inside a multi-byte
        // sequence, each line keeps its trailing carriage return, and the
        // rejoin is byte-identical.
        text.utf8
            .split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: false)
            .map { clampLine(String(decoding: $0, as: UTF8.self), pinYear: pinYear) }
            .joined(separator: "\n")
    }

    /// The year pattern, compiled once rather than per line — the copy
    /// path runs it over every line of every generated file, and
    /// compilation dominates match cost by orders of magnitude.
    /// NSRegularExpression is documented thread-safe for matching, so
    /// the shared instance needs no synchronization.
    ///
    /// Two alternatives, both anchored to the copyright marker itself:
    /// a year range (groups 1–2) or a bare year (group 3). The anchoring
    /// is the whole false-rewrite defense: a copyright line can carry
    /// any other numeric content - RFC numbers, port ranges, word sizes,
    /// hex constants — and an unanchored pattern would rewrite it, with
    /// reproduction committing the false rewrite consistently on both
    /// sides and never detecting it. The measured instances: `RFC
    /// 8446-8447` on a copyright line rewrote to `RFC 2026-2026` under
    /// the unanchored range alternative. Ranges accept an ASCII hyphen,
    /// en dash, or em dash with optional surrounding whitespace, so a
    /// spaced range cannot degenerate into the worse partial rewrite of
    /// clamping only its start year. The digit lookahead rejects a five-
    /// digit year, and the dash-bearing lookahead rejects a year followed
    /// by a dash plus digits: `1995-2026-01` date-like content never
    /// rewrites, the bare-year alternative cannot consume only the first
    /// half of a spaced range, and neither component of a matched range
    /// re-matches as a bare year. The anchor costs the exotic shapes —
    /// years appearing later in the line rather than adjacent to the
    /// marker, or comma-lists — which no generator in scope emits. The
    /// whitespace after the marker and after an `(c)` is optional rather
    /// than required, so `Copyright(c)2027-2030` clamps too — adjacency
    /// is the gate, not the spacing. Compiled once with `try!` rather
    /// than `try?`: the pattern is a constant, so a defect in it is a
    /// programming error the test suite pins — and `try?` would turn it
    /// into a clamp that silently passes every line unchanged, the one
    /// failure shape this module's fail-closed style exists to forbid.
    private static let yearRangeRegex = try! NSRegularExpression(
        pattern: #"(?i:copyright\s*(?:\(c\)\s*)?)(\d{4})\s*[-–—]\s*(\d{4})(?!\d)(?!\s*[-–—]\s*\d)|(?i:copyright\s*(?:\(c\)\s*)?)(\d{4})(?!\d)(?!\s*[-–—]\s*\d)"#
    )

    /// Clamp a single line. Exposed for the decision-table tests.
    public static func clampLine(_ line: String, pinYear: Int) -> String {
        guard line.range(of: "copyright", options: .caseInsensitive) != nil else { return line }
        var result = line
        // Every 4-digit year adjacent to the marker on a copyright-gated
        // line is subject to the clamp — both components of a range and
        // bare single years alike — because the soundness argument covers
        // each equally: upstream cannot ship static text from the future, so
        // no year a generated file carries may exceed the release that
        // produced it. A range
        // whose start-year exceeds the pin (`2027-2028`) clamps both ends
        // rather than inverting into `2027-2026` — an inverted range
        // would still carry the future year the invariant forbids. Work
        // from the end of the string backwards; the replacement is always
        // exactly four digits, so offsets never shift, but the backward
        // order keeps that true by construction rather than by accident
        // of the pin year's width.
        let regex = yearRangeRegex
        let nsLine = line as NSString
        let matches = regex.matches(in: line, range: NSRange(location: 0, length: nsLine.length))
        for match in matches.reversed() {
            // Within one range match the end year follows the start year,
            // so group 2 precedes group 1 in the backward walk; a bare
            // year carries only group 3.
            let yearRanges = [match.range(at: 2), match.range(at: 1), match.range(at: 3)]
                .filter { $0.location != NSNotFound }
                .sorted { $0.location > $1.location }
            for yearRange in yearRanges {
                let yearText = nsLine.substring(with: yearRange)
                guard let year = Int(yearText), year > pinYear else { continue }
                result = (result as NSString).replacingCharacters(in: yearRange, with: String(pinYear))
            }
        }
        return result
    }

    /// Apply the clamp to a file's bytes in the copy path. Files are
    /// generated text; a file that does not decode as UTF-8 is copied
    /// unmodified — generated binary shapes are not copyright-line
    /// carriers, and corrupting one is worse than missing a year. Strict
    /// validation stays separate from decoding: `String(decoding:as:)`
    /// preserves a leading BOM but never reports invalid UTF-8, while
    /// `String(data:encoding:)` validates strictly but consumes that BOM.
    /// Using each for the property it provides keeps valid input
    /// byte-exact outside the years the clamp intentionally rewrites.
    public static func clampedCopyOfFile(at source: URL, pinYear: Int) throws -> Data {
        let data = try Data(contentsOf: source)
        guard String(data: data, encoding: .utf8) != nil else { return data }
        let text = String(decoding: data, as: UTF8.self)
        return Data(clampedText(text, pinYear: pinYear).utf8)
    }

    /// Install one clamped artifact at `destination` without losing the
    /// metadata `copyItem` used to carry through the install path. The
    /// source is first copied to a sibling temporary file, so POSIX mode
    /// bits and extended attributes are preserved to the extent
    /// `FileManager.copyItem` carries them on the host. Rewriting that
    /// temporary file in place keeps its inode metadata; the sibling
    /// `rename` then atomically replaces any existing destination on the
    /// same filesystem. A non-regular-file source fails closed rather than
    /// deep-copying an unreviewed tree or writing through a symlink.
    public static func writeClampedCopyOfFile(at source: URL, to destination: URL, pinYear: Int) throws {
        let fileManager = FileManager.default
        let sourceAttributes = try? fileManager.attributesOfItem(atPath: source.path)
        let sourceType = sourceAttributes?[.type] as? FileAttributeType
        guard sourceType == .typeRegular else {
            throw ArtifactCopyFailure.sourceNotRegularFile(source.path)
        }
        let sourcePermissions = (sourceAttributes?[.posixPermissions] as? NSNumber)?.intValue

        let clamped = try clampedCopyOfFile(at: source, pinYear: pinYear)
        let destinationDirectory = destination.deletingLastPathComponent()
        try fileManager.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)
        let temporary = destinationDirectory.appendingPathComponent(
            ".\(destination.lastPathComponent).vendirsync-\(UUID().uuidString)"
        )
        defer { try? fileManager.removeItem(at: temporary) }

        try fileManager.copyItem(at: source, to: temporary)
        let addedOwnerWrite = sourcePermissions.map { ($0 & 0o200) == 0 } ?? false
        if addedOwnerWrite, let sourcePermissions {
            try fileManager.setAttributes(
                [.posixPermissions: NSNumber(value: sourcePermissions | 0o200)],
                ofItemAtPath: temporary.path
            )
        }
        try clamped.write(to: temporary)
        if addedOwnerWrite, let sourcePermissions {
            try fileManager.setAttributes(
                [.posixPermissions: NSNumber(value: sourcePermissions)],
                ofItemAtPath: temporary.path
            )
        }

        let status = temporary.path.withCString { temporaryPath in
            destination.path.withCString { destinationPath in
                rename(temporaryPath, destinationPath)
            }
        }
        guard status == 0 else {
            throw ArtifactCopyFailure.renameFailed(source: temporary.path, destination: destination.path, code: errno)
        }
    }
}

#endif
