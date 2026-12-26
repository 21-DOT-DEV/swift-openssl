// GenerationEnvironment — the constructed minimal environment every
// generation subprocess (Configure, make, the closure-scan extractor)
// receives, inheriting nothing.
//
// The policy is allowlist-by-construction rather than blocklist-by-filtering:
// upstream's Configure reads roughly twenty-five environment variables and
// can always grow a twenty-sixth, so the safe direction is to start from
// nothing and add exactly what generation is measured to need:
//
//   PATH              fixed to /usr/bin:/bin — measured sufficient for the
//                     complete generated set of both pins on macOS, and
//                     strict enough that runner-image PATH reordering cannot
//                     silently substitute a different perl or make.
//   LC_ALL, TZ        fixed — locale and timezone shape text output.
//   SOURCE_DATE_EPOCH the sidecar's recorded epoch, so buildinf.h is
//                     deterministic and no host clock is ever consulted.
//   OSSL_COPYRIGHT_YEAR
//                     that epoch's UTC year — upstream's own hook, binding
//                     the six generators that read OpenSSL::copyright
//                     against clone-depth and git-availability accidents;
//                     measured a zero-change no-op against both pins.
//
// HOME and TMPDIR are deliberately absent: no measured need exists on
// either version, and any future measured requirement is added as a
// controlled value rather than an inherited one. OPENSSL_LOCAL_CONFIG_DIR
// is never set — the project-owned target arrives through Configure's
// `--config=` argument, so no reader ever judges when the variable that
// loads additional Perl may be present.
//
// The boundary's one named exception is not here at all: the macOS
// compiler shim's selected developer directory remains a host input,
// measured not to affect output, and the policy names it outside the
// boundary rather than pretending the toolchain is pinned.

import Foundation

#if os(macOS) || os(Linux)

public enum GenerationEnvironment {
    /// The complete environment a generation subprocess receives, built
    /// from nothing plus the fixed values. `sourceDateEpoch` is the
    /// sidecar's recorded committer timestamp — never a host wall-clock
    /// reading.
    public static func environment(sourceDateEpoch: Int) -> [String: String] {
        [
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "TZ": "UTC0",
            "SOURCE_DATE_EPOCH": String(sourceDateEpoch),
            "OSSL_COPYRIGHT_YEAR": String(utcYear(ofEpoch: sourceDateEpoch)),
        ]
    }

    /// The scrub report for one child spawn: which inherited variables were
    /// dropped and which constructed values replace same-named inherited
    /// ones. Recognition-free by design — what is dropped is known by
    /// subtraction from what the child receives, never by a list of
    /// generation-affecting names, which would itself be the forbidden
    /// blocklist.
    public static func scrubReport(
        inherited: [String: String],
        constructed: [String: String]
    ) -> (dropped: [String], replaced: [String]) {
        let dropped = inherited.keys
            .filter { constructed[$0] == nil }
            .sorted()
        let replaced = inherited.keys
            .filter { constructed[$0] != nil && constructed[$0] != inherited[$0] }
            .sorted()
        return (dropped, replaced)
    }

    /// The UTC calendar year of an epoch-second timestamp. Computed
    /// civil-from-days arithmetic rather than a calendar/timezone consult,
    /// so the value is identical on every host and cannot be shifted by
    /// the very TZ variable this environment fixes. Closed form — Howard
    /// Hinnant's days-from-civil inverse — so the cost is constant for any
    /// epoch rather than proportional to the year count.
    public static func utcYear(ofEpoch epoch: Int) -> Int {
        let z = floorDivision(epoch, 86_400) + 719_468
        let era = floorDivision(z, 146_097)
        let dayOfEra = z - era * 146_097  // [0, 146096] — positive-only below
        let yearOfEra = (dayOfEra - dayOfEra / 1_460 + dayOfEra / 36_524 - dayOfEra / 146_096) / 365
        var year = yearOfEra + era * 400
        let dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100)
        let monthPrime = (5 * dayOfYear + 2) / 153
        let month = monthPrime + (monthPrime < 10 ? 3 : -9)  // March = 3 … December = 12, then January = 1, February = 2
        if month <= 2 { year += 1 }  // January and February belong to the next civil year
        return year
    }

    /// Integer division floored toward negative infinity — Swift's `/`
    /// truncates toward zero, which differs exactly on the negative
    /// dividends a pre-1970 epoch produces.
    private static func floorDivision(_ dividend: Int, _ divisor: Int) -> Int {
        let quotient = dividend / divisor
        let remainder = dividend % divisor
        return remainder != 0 && (remainder < 0) != (divisor < 0) ? quotient - 1 : quotient
    }
}

#endif
