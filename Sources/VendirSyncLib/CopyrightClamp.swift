// CopyrightClamp — the copy step's time-invariance repair.
//
// Upstream's 4.x error-table generator `util/mkerr.pl` writes the
// wall-clock year into generated files' copyright lines with no reference
// to SOURCE_DATE_EPOCH, so unclamped reproduction of any pin fails the
// first January after its adoption year. The clamp rewrites any copyright
// end-year later than the pin year down to the pin year — sound because no
// generated output can legitimately carry an end-year later than the
// release that produced it, upstream being unable to ship static text from
// the future. It is the first deliberate transformation of generated
// content, and it converts the output into what upstream's generator would
// have emitted at the pin date rather than on the generation day.
//
// The clamp is deliberately narrow: only lines carrying a copyright
// mention are touched, only 4-digit years are rewritten, and a year
// already at or below the pin year is left byte-identical — the clamp
// cannot raise a year a generator derived too low, which is what the
// constructed environment's OSSL_COPYRIGHT_YEAR closes upstream of it.
// Both components of a range are subject to it, and bare single years
// too, because the soundness argument is about years rather than range
// shapes: no generated output can legitimately carry any copyright year
// later than the release that produced it, so a start-year beyond the
// pin clamps down like any other rather than surviving inverted.
// Because only copyright lines are repaired, a future generator writing
// a date in any other form would pass silently; the adoption-time
// shifted-clock regeneration is the standing control for that class.

import Foundation

#if os(macOS) || os(Linux)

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
    /// any other numeric content — RFC numbers, port ranges, word sizes,
    /// hex constants — and an unanchored pattern would rewrite it, with
    /// reproduction committing the false rewrite consistently on both
    /// sides and never detecting it. The measured instances: `RFC
    /// 8446-8447` on a copyright line rewrote to `RFC 2026-2026` under
    /// the unanchored range alternative. The dash-bearing lookarounds
    /// keep partial shapes from matching — a year adjacent to a dash is
    /// part of some hyphenated shape rather than a copyright year, so
    /// `1995-2026-01` date-like content never rewrites, and inside a
    /// range neither component re-matches as a bare year. The anchor
    /// costs the exotic shapes — years appearing later in the line
    /// rather than adjacent to the marker, or comma-lists — which no
    /// generator in scope emits. The whitespace after the marker and
    /// after an `(c)` is optional rather than required, so
    /// `Copyright(c)2027-2030` clamps too — adjacency is the gate,
    /// not the spacing. Compiled once with `try!` rather than
    /// `try?`: the pattern is a constant, so a defect in it is a
    /// programming error the test suite pins — and `try?` would turn it
    /// into a clamp that silently passes every line unchanged, the one
    /// failure shape this module's fail-closed style exists to forbid.
    private static let yearRangeRegex = try! NSRegularExpression(
        pattern: #"(?i:copyright\s*(?:\(c\)\s*)?)(?<![\d-])(\d{4})-(\d{4})(?![-\d])|(?i:copyright\s*(?:\(c\)\s*)?)(\d{4})(?![-\d])"#
    )

    /// Clamp a single line. Exposed for the decision-table tests.
    public static func clampLine(_ line: String, pinYear: Int) -> String {
        guard line.range(of: "copyright", options: .caseInsensitive) != nil else { return line }
        var result = line
        // Every 4-digit year adjacent to the marker on a copyright-gated
        // line is subject to the clamp — both components of a range and
        // bare single years alike — because the soundness argument covers
        // each equally: upstream
        // cannot ship static text from the future, so no year a generated
        // file carries may exceed the release that produced it. A range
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
    /// carriers, and corrupting one is worse than missing a year.
    public static func clampedCopyOfFile(at source: URL, pinYear: Int) throws -> Data {
        let data = try Data(contentsOf: source)
        guard let text = String(data: data, encoding: .utf8) else { return data }
        return Data(clampedText(text, pinYear: pinYear).utf8)
    }
}

#endif
