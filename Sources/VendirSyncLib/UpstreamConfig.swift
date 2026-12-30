// Codable schema for `scripts/vendir-upstream.json` — the single source of
// truth for the upstream pin (`url`, `ref`), the reviewed upstream commit
// evidence (`sha`, commit timestamps), and regeneration bookkeeping
// (`lastRegenSha`).
//
// Lives in VendirSyncLib so VendirSync's executable shell, plus tests, can
// share the schema. Keep this struct in sync with manual edits to the JSON
// — adding/removing fields here without updating the JSON (or vice versa)
// will surface as a decode error.

import Foundation

public struct UpstreamConfig: Codable, Equatable, Sendable {
    public var url: String
    public var ref: String
    public var sha: String?
    public var fetchedAt: String?
    /// ISO 8601 timestamp of the upstream commit's committer date. This is
    /// the human-readable provenance representation; PreSync validates it
    /// semantically against the fetched commit epoch.
    public var committedAt: String?
    /// Same value as `committedAt`, but as Unix epoch seconds — the form
    /// `SOURCE_DATE_EPOCH` consumes directly.
    public var committedAtEpoch: Int?
    /// Upstream commit sha at the last successful `--regenerate`. Drift
    /// check compares this against `sha`; mismatch prompts the maintainer
    /// to run `--regenerate`. Leverages git's tree hashing — no parallel
    /// hash snapshot needed.
    public var lastRegenSha: String?

    public init(
        url: String,
        ref: String,
        sha: String? = nil,
        fetchedAt: String? = nil,
        committedAt: String? = nil,
        committedAtEpoch: Int? = nil,
        lastRegenSha: String? = nil
    ) {
        self.url = url
        self.ref = ref
        self.sha = sha
        self.fetchedAt = fetchedAt
        self.committedAt = committedAt
        self.committedAtEpoch = committedAtEpoch
        self.lastRegenSha = lastRegenSha
    }
}

/// One exact mismatch between the hand-reviewed upstream pin and the commit
/// the pinned ref resolved to. These values are value types rather than error
/// text fragments so the executable shell can format one diagnostic while the
/// tests pin every mismatch shape without invoking git or terminating a
/// process.
public enum UpstreamPinValidationFailure: Equatable, Sendable, CustomStringConvertible {
    case shaMismatch(pinned: String?, fetched: String)
    case committedAtEpochMismatch(pinned: Int?, fetched: Int)
    case committedAtMismatch(pinned: String?, expected: String)

    public var description: String {
        switch self {
        case .shaMismatch(let pinned, let fetched):
            "sha mismatch (pinned: \(pinned ?? "<missing>"), fetched: \(fetched))"
        case .committedAtEpochMismatch(let pinned, let fetched):
            "committedAtEpoch mismatch (pinned: \(pinned.map(String.init) ?? "<missing>"), fetched: \(fetched))"
        case .committedAtMismatch(let pinned, let expected):
            "committedAt mismatch (pinned: \(pinned ?? "<missing>"), expected: \(expected))"
        }
    }
}

extension UpstreamConfig {
    /// Canonical UTC ISO 8601 representation of a commit epoch. `committedAt`
    /// may use any semantically valid ISO 8601 offset form, but diagnostics
    /// print this canonical form so a maintainer can correct the pin directly.
    public static func canonicalCommittedAt(forEpoch epoch: Int) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(epoch)))
    }

    private static func parseCommittedAt(_ timestamp: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: timestamp)
    }

    /// Compare the reviewed pin with a fetched upstream commit. `committedAt`
    /// is validated semantically against the same fetched epoch: because the
    /// pin is now hand-edited and never rewritten, accepting a stale ISO
    /// timestamp here would leave the review evidence self-contradictory even
    /// though regeneration consumes only the epoch representation.
    public func pinValidationFailures(
        fetchedSHA: String,
        fetchedCommitEpoch: Int
    ) -> [UpstreamPinValidationFailure] {
        var failures: [UpstreamPinValidationFailure] = []
        if sha != fetchedSHA {
            failures.append(.shaMismatch(pinned: sha, fetched: fetchedSHA))
        }
        if committedAtEpoch != fetchedCommitEpoch {
            failures.append(.committedAtEpochMismatch(pinned: committedAtEpoch, fetched: fetchedCommitEpoch))
        }

        let fetchedDate = Date(timeIntervalSince1970: TimeInterval(fetchedCommitEpoch))
        let pinnedDate = committedAt.flatMap { Self.parseCommittedAt($0) }
        if pinnedDate != fetchedDate {
            failures.append(.committedAtMismatch(
                pinned: committedAt,
                expected: Self.canonicalCommittedAt(forEpoch: fetchedCommitEpoch)
            ))
        }
        return failures
    }

    /// Result of comparing `sha` against `lastRegenSha`. Drives the
    /// default-mode drift check in VendirSync.
    public enum DriftState: Equatable, Sendable {
        /// Either `sha` or `lastRegenSha` is nil — bootstrap state.
        /// Default mode skips the check; first `--regenerate` populates them.
        case noBaseline
        /// Current upstream sha matches the sha at last `--regenerate`.
        case match
        /// Upstream sha has advanced past the last regenerate.
        /// Maintainer should run `--regenerate`.
        case drifted(currentSha: String, lastRegenSha: String)
    }

    /// Compute drift state from the config's `sha` and `lastRegenSha`.
    /// See `DriftState` for the three cases.
    public var driftState: DriftState {
        guard let sha, let lastRegenSha else { return .noBaseline }
        if sha == lastRegenSha { return .match }
        return .drifted(currentSha: sha, lastRegenSha: lastRegenSha)
    }
}
