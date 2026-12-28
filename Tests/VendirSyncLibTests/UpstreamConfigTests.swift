import Foundation
import Testing

@testable import VendirSyncLib

@Suite("UpstreamConfig")
struct UpstreamConfigTests {
    @Test("decodes the schema written by PreSync")
    func decodesPreSyncOutput() throws {
        let json = """
            {
              "committedAt" : "2026-09-29T13:57:30Z",
              "committedAtEpoch" : 1790690250,
              "fetchedAt" : "2026-12-26T11:11:41Z",
              "lastRegenSha" : "c8bd5a57108599ac650bbae77fcabe3109dab2e8",
              "ref" : "openssl-3.6.5",
              "sha" : "c8bd5a57108599ac650bbae77fcabe3109dab2e8",
              "url" : "https://github.com/openssl/openssl"
            }
            """
        let config = try JSONDecoder().decode(UpstreamConfig.self, from: Data(json.utf8))

        #expect(config.url == "https://github.com/openssl/openssl")
        #expect(config.ref == "openssl-3.6.5")
        #expect(config.sha == "c8bd5a57108599ac650bbae77fcabe3109dab2e8")
        #expect(config.fetchedAt == "2026-12-26T11:11:41Z")
        #expect(config.committedAt == "2026-09-29T13:57:30Z")
        #expect(config.committedAtEpoch == 1790690250)
        #expect(config.lastRegenSha == "c8bd5a57108599ac650bbae77fcabe3109dab2e8")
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
            ref: "openssl-3.6.5",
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
