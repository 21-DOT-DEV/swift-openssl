import Foundation
import Testing

@testable import VendirSyncLib

@Suite("GenerationEnvironment.environment")
struct GenerationEnvironmentConstructionTests {
    @Test("constructed from nothing plus the fixed values, epoch-derived")
    func constructedShape() {
        let environment = GenerationEnvironment.environment(sourceDateEpoch: 1_775_564_277)
        #expect(environment["PATH"] == "/usr/bin:/bin")
        #expect(environment["LC_ALL"] == "C")
        #expect(environment["TZ"] == "UTC0")
        #expect(environment["SOURCE_DATE_EPOCH"] == "1775564277")
        #expect(environment["OSSL_COPYRIGHT_YEAR"] == "2026")
        #expect(environment.count == 5)
    }

    @Test("carries no inherited names — HOME and TMPDIR absent")
    func noInheritedNames() {
        let environment = GenerationEnvironment.environment(sourceDateEpoch: 1_775_564_277)
        #expect(environment["HOME"] == nil)
        #expect(environment["TMPDIR"] == nil)
        #expect(environment["OPENSSL_LOCAL_CONFIG_DIR"] == nil)
        #expect(environment["PERL5LIB"] == nil)
        #expect(environment["CFLAGS"] == nil)
    }

    @Test("the 4.1.1 pin epoch is also a 2026 year — hook is a no-op at both pins")
    func secondPinEpoch() {
        let environment = GenerationEnvironment.environment(sourceDateEpoch: 1_796_134_114)
        #expect(environment["OSSL_COPYRIGHT_YEAR"] == "2026")
    }
}

@Suite("GenerationEnvironment.utcYear")
struct UtcYearTests {
    @Test("epoch zero is 1970")
    func epochZero() {
        #expect(GenerationEnvironment.utcYear(ofEpoch: 0) == 1970)
    }

    @Test("last second of 2026 stays 2026")
    func yearBoundaryLow() {
        // 2026-12-31T23:59:59Z
        #expect(GenerationEnvironment.utcYear(ofEpoch: 1_798_761_599) == 2026)
    }

    @Test("first second of 2027 rolls over")
    func yearBoundaryHigh() {
        // 2027-01-01T00:00:00Z
        #expect(GenerationEnvironment.utcYear(ofEpoch: 1_798_761_600) == 2027)
    }

    @Test("leap years count correctly across the 2000 leap")
    func leapYearTwoThousand() {
        // 2000-03-01T00:00:00Z — past the February that only exists because
        // 2000 is divisible by 400.
        #expect(GenerationEnvironment.utcYear(ofEpoch: 951_868_800) == 2000)
    }

    @Test("2100 is not a leap year")
    func nonLeapCentury() {
        // 2100-03-01T00:00:00Z
        #expect(GenerationEnvironment.utcYear(ofEpoch: 4_107_542_400) == 2100)
    }

    @Test("the pin epochs land in 2026 as measured")
    func pinEpochs() {
        #expect(GenerationEnvironment.utcYear(ofEpoch: 1_775_564_277) == 2026)
        #expect(GenerationEnvironment.utcYear(ofEpoch: 1_796_134_114) == 2026)
    }

    @Test("pre-1970 epochs floor correctly — negative dividends are where floored and truncating division differ")
    func preEpochNegativeDividends() {
        // The last second of 1969, a pre-1970 leap-year March (1960), and
        // a century year that was not leap (1900) — the floorDivision
        // contract exists for exactly these negative dividends, so they
        // are pinned even though the shape contract keeps them out of
        // production inputs.
        #expect(GenerationEnvironment.utcYear(ofEpoch: -1) == 1969)
        #expect(GenerationEnvironment.utcYear(ofEpoch: -310_435_200) == 1960)
        #expect(GenerationEnvironment.utcYear(ofEpoch: -2_203_891_200) == 1900)
    }
}

@Suite("GenerationEnvironment.scrubReport")
struct ScrubReportTests {
    private let constructed = GenerationEnvironment.environment(sourceDateEpoch: 1_775_564_277)

    @Test("inherited names absent from the child are reported dropped, sorted")
    func droppedNames() {
        let inherited = ["CFLAGS": "-O2", "HOME": "/home/x", "PERL5LIB": "/lib"]
        let report = GenerationEnvironment.scrubReport(
            inherited: inherited,
            constructed: constructed
        )
        #expect(report.dropped == ["CFLAGS", "HOME", "PERL5LIB"])
    }

    @Test("same-named different-valued inherited names are reported replaced")
    func replacedNames() {
        let inherited = ["PATH": "/opt/homebrew/bin:/usr/bin", "TZ": "America/New_York"]
        let report = GenerationEnvironment.scrubReport(
            inherited: inherited,
            constructed: constructed
        )
        #expect(report.replaced == ["PATH", "TZ"])
        #expect(report.dropped.isEmpty)
    }

    @Test("identical values are neither dropped nor replaced")
    func identicalValues() {
        let inherited = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        let report = GenerationEnvironment.scrubReport(
            inherited: inherited,
            constructed: constructed
        )
        #expect(report.dropped.isEmpty)
        #expect(report.replaced.isEmpty)
    }

    @Test("an empty inherited environment drops nothing")
    func emptyInherited() {
        let report = GenerationEnvironment.scrubReport(
            inherited: [:],
            constructed: constructed
        )
        #expect(report.dropped.isEmpty)
        #expect(report.replaced.isEmpty)
    }
}
