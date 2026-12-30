import Foundation
import Testing

@testable import VendirSyncLib

@Suite("UpstreamConfig")
struct UpstreamConfigTests {
    @Test("decodes the pinned upstream schema with legacy fetch metadata")
    func decodesPinnedSchemaWithLegacyFetchMetadata() throws {
        let json = """
            {
              "committedAt" : "2026-12-01T14:08:34Z",
              "committedAtEpoch" : 1796134114,
              "fetchedAt" : "2026-12-26T11:11:41Z",
              "lastRegenSha" : "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39",
              "ref" : "openssl-4.1.1",
              "sha" : "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39",
              "url" : "https://github.com/openssl/openssl"
            }
            """
        let config = try JSONDecoder().decode(UpstreamConfig.self, from: Data(json.utf8))

        #expect(config.url == "https://github.com/openssl/openssl")
        #expect(config.ref == "openssl-4.1.1")
        #expect(config.sha == "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39")
        #expect(config.fetchedAt == "2026-12-26T11:11:41Z")
        #expect(config.committedAt == "2026-12-01T14:08:34Z")
        #expect(config.committedAtEpoch == 1796134114)
        #expect(config.lastRegenSha == "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39")
    }

    @Test("decodes a minimal config with only required fields")
    func decodesMinimal() throws {
        let json = """
            { "url": "https://example.com/repo", "ref": "v1.0" }
            """
        let config = try JSONDecoder().decode(UpstreamConfig.self, from: Data(json.utf8))

        #expect(config.url == "https://example.com/repo")
        #expect(config.ref == "v1.0")
        #expect(config.sha == nil)
        #expect(config.fetchedAt == nil)
        #expect(config.committedAt == nil)
        #expect(config.committedAtEpoch == nil)
        #expect(config.lastRegenSha == nil)
    }

    @Test("encode/decode round-trip preserves all fields")
    func roundTripsAllFields() throws {
        let original = UpstreamConfig(
            url: "https://github.com/openssl/openssl",
            ref: "openssl-4.1.1",
            sha: "abc123",
            fetchedAt: "2026-12-26T11:11:41Z",
            committedAt: "2026-09-29T13:57:30Z",
            committedAtEpoch: 1790690250,
            lastRegenSha: "abc123"
        )
        let encoded = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(UpstreamConfig.self, from: encoded)
        #expect(decoded == original)
    }

    @Test("driftState is .noBaseline when sha is missing")
    func driftStateNoBaselineWhenShaMissing() {
        let config = UpstreamConfig(
            url: "u", ref: "r", sha: nil,
            lastRegenSha: "deadbeef"
        )
        #expect(config.driftState == .noBaseline)
    }

    @Test("driftState is .noBaseline when lastRegenSha is missing")
    func driftStateNoBaselineWhenLastRegenMissing() {
        let config = UpstreamConfig(
            url: "u", ref: "r", sha: "deadbeef",
            lastRegenSha: nil
        )
        #expect(config.driftState == .noBaseline)
    }

    @Test("driftState is .match when both shas are equal")
    func driftStateMatch() {
        let config = UpstreamConfig(
            url: "u", ref: "r", sha: "abc123",
            lastRegenSha: "abc123"
        )
        #expect(config.driftState == .match)
    }

    @Test("driftState is .drifted when shas differ")
    func driftStateDrifted() {
        let config = UpstreamConfig(
            url: "u", ref: "r", sha: "newsha",
            lastRegenSha: "oldsha"
        )
        #expect(config.driftState == .drifted(currentSha: "newsha", lastRegenSha: "oldsha"))
    }
}

@Suite("UpstreamConfig.pinValidationFailures")
struct UpstreamPinValidationTests {
    static let epoch = 1_796_134_114
    static let committedAt = "2026-12-01T14:08:34Z"
    static let sha = "e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39"

    static func pinnedConfig() -> UpstreamConfig {
        pinnedConfig(committedAt: committedAt)
    }

    static func pinnedConfig(committedAt: String?) -> UpstreamConfig {
        UpstreamConfig(
            url: "https://github.com/openssl/openssl",
            ref: "openssl-4.1.1",
            sha: sha,
            committedAt: committedAt,
            committedAtEpoch: epoch
        )
    }

    @Test("canonicalCommittedAt formats epoch seconds as UTC ISO 8601")
    func canonicalCommittedAt() {
        #expect(UpstreamConfig.canonicalCommittedAt(forEpoch: Self.epoch) == Self.committedAt)
    }

    @Test("exactly matching sha and both commit timestamp forms produce no failures")
    func exactMatch() {
        #expect(Self.pinnedConfig().pinValidationFailures(fetchedSHA: Self.sha, fetchedCommitEpoch: Self.epoch) == [])
    }

    @Test("an ISO timestamp with an equivalent numeric offset is semantically valid")
    func equivalentOffsetTimestamp() {
        let config = Self.pinnedConfig(committedAt: "2026-12-01T15:08:34+01:00")
        #expect(config.pinValidationFailures(fetchedSHA: Self.sha, fetchedCommitEpoch: Self.epoch) == [])
    }

    @Test("a sha mismatch is reported without conflating the timestamp fields")
    func shaMismatch() {
        #expect(Self.pinnedConfig().pinValidationFailures(fetchedSHA: "fetched-sha", fetchedCommitEpoch: Self.epoch) == [
            .shaMismatch(pinned: Self.sha, fetched: "fetched-sha")
        ])
    }

    @Test("a stale ISO timestamp is reported against the canonical fetched epoch")
    func staleCommittedAt() {
        let stale = "2025-12-01T14:08:34Z"
        let config = Self.pinnedConfig(committedAt: stale)
        #expect(config.pinValidationFailures(fetchedSHA: Self.sha, fetchedCommitEpoch: Self.epoch) == [
            .committedAtMismatch(pinned: stale, expected: Self.committedAt)
        ])
    }

    @Test("a malformed ISO timestamp fails closed against the canonical fetched epoch")
    func malformedCommittedAt() {
        let malformed = "not an ISO timestamp"
        let config = Self.pinnedConfig(committedAt: malformed)
        #expect(config.pinValidationFailures(fetchedSHA: Self.sha, fetchedCommitEpoch: Self.epoch) == [
            .committedAtMismatch(pinned: malformed, expected: Self.committedAt)
        ])
    }

    @Test("missing reviewed evidence fails every exact pin component")
    func missingEvidence() {
        let config = UpstreamConfig(url: "u", ref: "r")
        #expect(config.pinValidationFailures(fetchedSHA: Self.sha, fetchedCommitEpoch: Self.epoch) == [
            .shaMismatch(pinned: nil, fetched: Self.sha),
            .committedAtEpochMismatch(pinned: nil, fetched: Self.epoch),
            .committedAtMismatch(pinned: nil, expected: Self.committedAt)
        ])
    }

    @Test("epoch mismatch diagnostics also expose the now-contradictory ISO field")
    func epochMismatch() {
        let fetchedEpoch = 1_767_225_600
        #expect(Self.pinnedConfig().pinValidationFailures(fetchedSHA: Self.sha, fetchedCommitEpoch: fetchedEpoch) == [
            .committedAtEpochMismatch(pinned: Self.epoch, fetched: fetchedEpoch),
            .committedAtMismatch(pinned: Self.committedAt, expected: "2026-01-01T00:00:00Z")
        ])
    }

    @Test("failure descriptions carry the pinned and replacement values used in PreSync diagnostics")
    func failureDescriptions() {
        #expect(UpstreamPinValidationFailure.shaMismatch(pinned: nil, fetched: "abc").description
            == "sha mismatch (pinned: <missing>, fetched: abc)")
        #expect(UpstreamPinValidationFailure.committedAtMismatch(pinned: "stale", expected: Self.committedAt).description
            == "committedAt mismatch (pinned: stale, expected: 2026-12-01T14:08:34Z)")
    }
}
