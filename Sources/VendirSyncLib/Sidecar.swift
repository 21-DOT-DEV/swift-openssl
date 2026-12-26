// Sidecar — Codable schema for `scripts/vendir-upstream.json`, the
// vendoring pipeline's operational pin record.
//
// The sidecar is inputs, never outputs: written complete by hand at
// adoption, and the verification pipeline writes none of it. The retired
// self-certifying shape — in which the prefetch rewrote `sha` and
// timestamps from whatever it fetched — is measured in the migration
// spec's research. Transitional note: the committed file still carries
// the legacy bookkeeping keys (`committedAt`, `fetchedAt`, `lastRegenSha`)
// because the executable's legacy flow — not yet wired through this
// library, see T031 — still writes them; the decoder tolerates and
// ignores them, and they leave the file when the wiring lands. What the
// schema carries is exactly the four hand-written values the pipeline
// verifies against the objects it fetches:
//
//   url              the upstream remote — a `file://` URL in fixture tests,
//                    so the control path is intact end to end with no
//                    skip-verification switch.
//   ref              the pinned tag name — a name binds nothing by itself;
//                    the pipeline's use of it is always verified against
//                    `sha` before any execution.
//   sha              the commit the tag must peel to.
//   committedAtEpoch that commit's committer timestamp — the value
//                    generation consumes as SOURCE_DATE_EPOCH, verified
//                    against the commit rather than trusted, because a
//                    mistyped epoch would otherwise reproduce green, wrong
//                    in the same way on every host.

import Foundation

public struct Sidecar: Codable, Equatable, Sendable {
    public var url: String
    public var ref: String
    public var sha: String
    public var committedAtEpoch: Int

    public init(url: String, ref: String, sha: String, committedAtEpoch: Int) {
        self.url = url
        self.ref = ref
        self.sha = sha
        self.committedAtEpoch = committedAtEpoch
    }
}

extension Sidecar {
    /// Load failures, typed so no caller meets a raw Foundation error
    /// across this boundary — the same contract the prefetch and scan
    /// families carry. Unreadable and malformed are different operator
    /// stories: the first is a checkout or permissions problem, the
    /// second is a drifted edit, and conflating them into whatever the
    /// decoding machinery happened to throw hides exactly that.
    public enum LoadFailure: Error, Equatable, Sendable {
        case unreadable(String)
        case malformed(String)
    }

    public static func load(fromRepoRoot repoRoot: URL) throws -> Sidecar {
        let configURL = repoRoot.appendingPathComponent("scripts/vendir-upstream.json")
        let data: Data
        do {
            data = try Data(contentsOf: configURL)
        } catch {
            throw LoadFailure.unreadable("\(configURL.path): \(error.localizedDescription)")
        }
        do {
            return try JSONDecoder().decode(Sidecar.self, from: data)
        } catch {
            throw LoadFailure.malformed("\(configURL.path): \(error.localizedDescription)")
        }
    }
}
