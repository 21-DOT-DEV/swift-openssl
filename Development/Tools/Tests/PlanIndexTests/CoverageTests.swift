//
//  CoverageTests.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

import Foundation
@testable import PlanIndex
import Testing

// Coverage-machine tests ported from swift-bitcoinkernel's suite: the sibling
// contract (no frontmatter outside plan.md), FR/SC citation checks, dangling
// cites, verification-path errors and warnings, and the printed coverage map.

@Test func aCitedRequirementTheSpecDoesNotDefineIsRejected() throws {
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec,
                                       "tasks.md": "- [ ] T001 (FR-001, FR-099)\n- [ ] T002 (FR-002)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-099 is cited but spec.md defines no such requirement") })
}

@Test func aPlainTextCrossReferenceIsNotTreatedAsADefinition() throws {
    // The spec mentions FR-002 of another feature in prose; only the bold
    // **FR-NNN** form defines one, so tasks.md owes no citation for it.
    let spec = "# Spec\n\n- **FR-001** The only requirement.\n\nSee also 003's FR-002.\n- **SC-001** An outcome.\n"
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": spec,
                                       "tasks.md": "- [ ] T001 (verifies FR-001)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
}

@Test func aQualifiedCiteToAnotherFeatureIsNotDangling() throws {
    // `003/FR-004` and `003's FR-004` point at the other feature's spec; a bare
    // FR-004 in the same file would still be dangling — only qualified forms
    // are exempt.
    let root = try makeTree(planExtra: "SC-001 and 003/FR-004",
                            siblings: ["spec.md": siblingSpec,
                                       "tasks.md": siblingTasks
                                        + "- [ ] T003 See 003's FR-009 (FR-001)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
}

@Test func aRequirementNoTaskCitesIsRejected() throws {
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec,
                                       "tasks.md": "- [ ] T001 Only the first (FR-001)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-002 is defined in spec.md but never cited") })
}

@Test func aRequirementVerifiedOnlyByAScenarioWarns() throws {
    // A scenario is a verification path — demonstrated on-device — so this is a
    // warning, not an error; but the gap in automated coverage is still said
    // plainly rather than folded into a citation count.
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec,
                                       "tasks.md": "- [ ] T001 (FR-001)\n- [ ] T002 (FR-002)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.warnings.contains { $0.contains("FR-001") && $0.contains("no `verifies` cite") })
    #expect(report.warnings.contains { $0.contains("FR-002") && $0.contains("no `verifies` cite") })
    #expect(report.errors.isEmpty)
}

@Test func aRequirementWithNoVerificationPathIsAnError() throws {
    // Neither a `verifies` cite nor an acceptance scenario — the requirement is
    // named but nothing anywhere checks it, which is a failure, not a warning.
    let spec = "# Spec\n\n- **FR-001** Cited but unverifiable.\n- **SC-001** An outcome.\n"
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": spec,
                                       "tasks.md": "- [ ] T001 Do it (FR-001)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-001") && $0.contains("no verification path") })
}

@Test func aSiblingWithFrontmatterIsRejected() throws {
    let root = try makeTree(siblings: ["spec.md": "---\nstatus: Planned\n---\n# Spec\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("sibling files carry no frontmatter") })
}

@Test func aSpecWithoutTasksChecksRequirementsAgainstThePlan() throws {
    let root = try makeTree(planExtra: "FR-001, FR-002, SC-001",
                            siblings: ["spec.md": siblingSpec])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
}

@Test func aSpecWithoutTasksStillRequiresCoverageInThePlan() throws {
    let root = try makeTree(planExtra: "SC-001", siblings: ["spec.md": siblingSpec])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-002 is defined in spec.md but never cited") })
}

@Test func aTemplateMarkerInANumberedFolderIsRejected() throws {
    let root = try makeTree(siblings: ["research.md": "<!--\nDelete this comment before committing.\n-->\n# R\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("\"Delete this comment\" marker was not removed") })
}

@Test func anAdrThePlanListsButDoesNotExistIsRejected() throws {
    let root = try makeTree(planExtra: "")
    defer { try? FileManager.default.removeItem(at: root) }
    // The fixture writes no adrs: field; add one naming a record that is not there.
    let plan = root.appendingPathComponent("Specs/002-thing/plan.md")
    let text = try String(contentsOf: plan, encoding: .utf8)
    try text.replacingOccurrences(of: "updated: 2026-08-31", with: "updated: 2026-08-31\nadrs: [0001, 0007]")
        .write(to: plan, atomically: true, encoding: .utf8)
    let report = Indexer(development: root).run(check: false)
    // Message wording follows the secp256k1-hardened indexer this port merges
    // into ("adrs: N names no decision record"), not bitcoinkernel's older phrasing.
    #expect(report.errors.contains { $0.contains("adrs: 7 names no decision record") })
    #expect(!report.errors.contains { $0.contains("adrs: 1 names no decision record") })
}

@Test func anOutcomeThePlanCitesButTheSpecDoesNotDefineIsRejected() throws {
    let root = try makeTree(planExtra: "SC-001 and SC-099",
                            siblings: ["spec.md": siblingSpec, "tasks.md": siblingTasks])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("SC-099 is cited but spec.md defines no such outcome") })
}

@Test func anOutcomeThePlanNeverVerifiesIsRejected() throws {
    let root = try makeTree(siblings: ["spec.md": siblingSpec, "tasks.md": siblingTasks])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("SC-001 is defined in spec.md but never cited") })
}

@Test func anUnreadableSiblingReportsTheSystemsReason() throws {
    try #require(getuid() != 0, "chmod 000 is still readable for root")
    let root = try makeTree(siblings: ["research.md": "# R\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let file = root.appendingPathComponent("Specs/002-thing/research.md")
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.path)
    defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("research.md") })
}

@Test func anUnreadableTasksFileDoesNotCascadeIntoCoverageErrors() throws {
    try #require(getuid() != 0, "chmod 000 is still readable for root")
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec, "tasks.md": siblingTasks])
    defer { try? FileManager.default.removeItem(at: root) }
    let file = root.appendingPathComponent("Specs/002-thing/tasks.md")
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.path)
    defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("tasks.md") && !$0.contains("never cited") })
    #expect(!report.errors.contains { $0.contains("never cited") })
}

@Test func coverageMapsRequirementsToTasksTestsAndScenarios() throws {
    let spec = """
    # Spec

    ### Acceptance scenarios

    1. **Given** x, **when** y, **then** z — covers FR-001

    - **FR-001** First.
    - **FR-002** Second.
    - **SC-001** An outcome.
    """
    let tasks = """
    - [ ] T001 Build it (FR-001)
      continuation line
    - [ ] T002 [P] Tests for it — `Sources/XTests/FooTests.swift` (verifies FR-001, FR-002)
    """
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": spec, "tasks.md": tasks])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    let text = report.coverage.joined(separator: "\n")
    #expect(text.contains("2/2 requirements cited, 2/2 test-verified, 1/1 outcomes verified"))
    #expect(text.contains("FR-001 → T001, T002 · tests: T002 · scenario: 1"))
    #expect(text.contains("FR-002 → T002 · tests: T002 · scenario: —"))
    #expect(text.contains("SC-001 → plan.md ✓"))
}

@Test func frontmatterAfterALeadingBlankLineIsStillFrontmatter() throws {
    let root = try makeTree(siblings: ["research.md": "\n---\nstatus: Planned\n---\n# R\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("sibling files carry no frontmatter") })
}

@Test func frontmatterAfterCRLFIsStillFrontmatter() throws {
    let root = try makeTree(siblings: ["research.md": "\r\n---\nstatus: Planned\n---\n# R\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("sibling files carry no frontmatter") })
}

@Test func researchCitingAnUndefinedRequirementIsRejected() throws {
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec, "tasks.md": siblingTasks,
                                       "research.md": "# R\n\nEvidence for FR-042.\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-042 is cited but spec.md defines no such requirement") })
}

@Test func siblingsWithoutFrontmatterAndFullCoveragePass() throws {
    let root = try makeTree(planExtra: "Verifies SC-001.",
                            siblings: ["spec.md": siblingSpec, "tasks.md": siblingTasks])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
}

@Test func tasksCitingARequirementWithNoSpecToDefineItIsRejected() throws {
    let root = try makeTree(siblings: ["tasks.md": "- [ ] T001 (FR-001)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-001 is cited but spec.md defines no such requirement") })
}

@Test func aBoldedIDOutsideTheDefinitionSectionsIsNotADefinition() throws {
    // **FR-009** is bolded for emphasis inside a scenario; it is not a
    // definition, so nothing owes it a cite. Before the scan was scoped to the
    // defining sections, that tag minted a phantom requirement whose "never
    // cited" error then blamed tasks.md. Since spec.md joined the dangling-cite
    // scan the emphasis is instead reported as a cite of an undefined
    // requirement — and that error is itself the proof no phantom was minted:
    // had FR-009 become a definition, there would be nothing dangling.
    let spec = """
    # Spec

    ### Functional requirements

    - **FR-001** The only one.

    ### Measurable outcomes

    - **SC-001** An outcome.

    ### Acceptance scenarios

    1. **Given** x, **when** y, **then** **FR-009** elsewhere — covers FR-001.
    """
    let root = try makeCoverageTree(spec: spec, tasks: "- [ ] T001 Do it (verifies FR-001)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors == [report.errors.first(where: { $0.contains("FR-009 is cited but spec.md defines no such requirement") })].compactMap { $0 })
    #expect(report.errors.count == 1)
    #expect(!report.coverage.joined(separator: "\n").contains("FR-009"))
}

@Test func crlfEndingsDoNotCorruptLineBasedParsing() throws {
    // \r\n is one Swift Character, so splitting on "\n" never fires on a
    // Windows-endings file — before the parsers routed through logicalLines,
    // a CRLF spec collapsed into one phantom line: its definitions vanished,
    // every cite reported dangling, and tasks merged into T001.
    let spec = "# Spec\r\n\r\n### Functional requirements\r\n\r\n- **FR-001** The only one.\r\n\r\n### Measurable outcomes\r\n\r\n- **SC-001** An outcome.\r\n\r\n### Acceptance scenarios\r\n\r\n1. **Given** x, **when** y, **then** z — covers FR-001.\r\n"
    // The tasks fixture carries a heading line on purpose: a single-line blob
    // parses degenerately even under the raw-split mutation because the
    // anchored task regex still matches at its start — the CRLF collapse only
    // becomes observable when the first line is not a task, minting zero blocks.
    let root = try makeCoverageTree(spec: spec, tasks: "# Tasks\r\n\r\n- [ ] T001 Do it (verifies FR-001)\r\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
    #expect(report.coverage.joined(separator: "\n").contains("FR-001"))
    // The decisive assertion for the tasks collapse: with correct parsing the
    // coverage map records T001 as the verifying task; under the raw-split
    // mutation zero task blocks form, verification scrutiny silently skips,
    // and errors stay empty either way — only this line can tell them apart.
    #expect(report.coverage.joined(separator: "\n").contains("tests: T001"))
}

@Test func aFencedCommentInsideTheRequirementsSectionDoesNotEndIt() throws {
    // A `#` line inside a fenced code block is content, not a heading — before
    // the scanners tracked fence state, it ended the requirements section
    // early: definitions after the fence were dropped and their cites in
    // plan/tasks/research falsely reported dangling.
    let spec = """
    # Spec

    ### Functional requirements

    - **FR-001** The first.

    ```text
    # a comment inside a fence, not a heading
    ```

    - **FR-002** Defined after the fence.

    ### Measurable outcomes

    - **SC-001** An outcome.

    ### Acceptance scenarios

    1. **Given** x, **when** y, **then** z — covers FR-001.
    """
    let root = try makeCoverageTree(spec: spec, tasks: "- [ ] T001 Do it (verifies FR-001)\n- [ ] T002 More (verifies FR-002)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
    #expect(report.coverage.joined(separator: "\n").contains("FR-002"))
}

@Test func aTaskMarkerInsideAFenceDoesNotMintATaskBlock() throws {
    // `- [ ] T999` inside a fenced example is illustration, not a task — before
    // taskBlocks tracked fences it minted a phantom block whose verification
    // claims leaked into the coverage map.
    let spec = """
    # Spec

    ### Functional requirements

    - **FR-001** The only one.

    ### Measurable outcomes

    - **SC-001** An outcome.

    ### Acceptance scenarios

    1. **Given** x, **when** y, **then** z — covers FR-001.
    """
    let tasks = "- [ ] T001 Do it (verifies FR-001)\n\n```text\n- [ ] T999 illustration (verifies FR-001)\n```\n"
    let root = try makeCoverageTree(spec: spec, tasks: tasks)
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
    #expect(!report.coverage.joined(separator: "\n").contains("T999"))
}

@Test func aDecisionRecordCitedButNotListedWarns() throws {
    // The adrs: field checks listed→exists; this is the other direction. A
    // mention is not proof the record belongs to the feature — but a record the
    // plan relies on without listing is exactly the omission the field is for,
    // so it warns for a human to resolve.
    let root = try makeCoverageTree(spec: coveredSpec, tasks: "- [ ] T001 Do it (verifies FR-001)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let plan = root.appendingPathComponent("Specs/002-thing/plan.md")
    let text = try String(contentsOf: plan, encoding: .utf8)
    try text.replacingOccurrences(of: "updated: 2026-08-31", with: "updated: 2026-08-31\nadrs: [0001]")
        .appending("\nThe run never bypasses Tor — ADR 0002's rule.\n")
        .write(to: plan, atomically: true, encoding: .utf8)
    let report = Indexer(development: root).run(check: false)
    #expect(report.warnings.contains { $0.contains("ADR 0002") && $0.contains("absent from plan.md's adrs:") })
    #expect(!report.warnings.contains { $0.contains("ADR 0001") })
}

@Test func aFlushLeftCoversLineStillAttributesToItsScenario() throws {
    // A wrapped "covers" line that loses its indent used to end the scenario,
    // silently unmapping its requirements.
    let spec = """
    # Spec

    ### Acceptance scenarios

    1. **Given** x, **when** y, **then** z —
    covers FR-001

    - **FR-001** First.
    - **SC-001** An outcome.
    """
    let root = try makeCoverageTree(spec: spec, tasks: "- [ ] T001 Do it (verifies FR-001)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.coverage.joined(separator: "\n").contains("FR-001 → T001 · tests: T001 · scenario: 1"))
}

@Test func aPlanOnlyFeatureStillGetsVerificationScrutiny() throws {
    // With no tasks.md nothing can carry a `verifies` cite — but a plan-cited
    // requirement with no scenario still has no verification path (the error
    // tier), and scenario-only still warns. Gating both on `tasks != nil`
    // made plan-only features invisible to the check.
    let root = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("planonly-\(UUID().uuidString)")
    let fm = FileManager.default
    try fm.createDirectory(at: root.appendingPathComponent("Specs/002-thing"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("ADRs"), withIntermediateDirectories: true)
    try """
    ---
    feature: 002
    title: A thing
    phase: null
    status: Planned
    updated: 2026-08-31
    ---
    # A thing
    FR-001 FR-002 SC-001
    """.write(to: root.appendingPathComponent("Specs/002-thing/plan.md"), atomically: true, encoding: .utf8)
    try """
    # Spec

    ### Acceptance scenarios

    1. **Given** x, **when** y, **then** z — covers FR-002.

    - **FR-001** First.
    - **FR-002** Second.
    - **SC-001** An outcome.
    """.write(to: root.appendingPathComponent("Specs/002-thing/spec.md"), atomically: true, encoding: .utf8)
    for p in ["Specs/README.md", "ADRs/README.md"] {
        try "\(beginMarker)\n\(endMarker)\n".write(to: root.appendingPathComponent(p), atomically: true, encoding: .utf8)
    }
    defer { try? fm.removeItem(at: root) }

    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-001") && $0.contains("no verification path") })
    #expect(report.warnings.contains { $0.contains("FR-002") && $0.contains("scenario") })
}

@Test func aSpecWithoutDefinitionSectionsIsStillScannedWhole() throws {
    // A minimal spec with no requirement headings keeps the old behaviour:
    // bolded IDs anywhere in it are definitions.
    let spec = "# Spec\n\n- **FR-001** The only one.\n- **SC-001** An outcome.\n"
    let root = try makeCoverageTree(spec: spec, tasks: "- [ ] T001 Do it (verifies FR-001)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.isEmpty)
    #expect(report.coverage.joined(separator: "\n").contains("FR-001 → T001"))
}

@Test func aTickedTaskStillAttributesItsCitations() throws {
    // `- [x]` marked the slice landed — but the cite still counts, since a
    // finished task does not stop serving its requirement. Recognising only
    // `- [ ]` made the first merge misread completion as a coverage gap.
    let tasks = "- [x] T001 Build it (FR-001)\n- [ ] T002 Tests (verifies FR-001)\n- [ ] T003 Rest (FR-002)\n"
    let root = try makeCoverageTree(spec: coveredSpec, tasks: tasks)
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    let text = report.coverage.joined(separator: "\n")
    #expect(text.contains("FR-001 → T001, T002 · tests: T002 · scenario: 1"))
}

@Test func anADRListTailCitesEveryNumberInIt() throws {
    // "ADRs 0001 and 0002" names two records; a pattern that stops at the
    // first digit group silently drops the tail.
    let root = try makeCoverageTree(spec: coveredSpec, tasks: "- [ ] T001 Do it (verifies FR-001)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let plan = root.appendingPathComponent("Specs/002-thing/plan.md")
    let text = try String(contentsOf: plan, encoding: .utf8)
    try text.replacingOccurrences(of: "updated: 2026-08-31", with: "updated: 2026-08-31\nadrs: [0001]")
        .appending("\nTiming per ADRs 0001 and 0002.\n")
        .write(to: plan, atomically: true, encoding: .utf8)
    let report = Indexer(development: root).run(check: false)
    #expect(report.warnings.contains { $0.contains("ADR 0002") && $0.contains("absent from plan.md's adrs:") })
    #expect(!report.warnings.contains { $0.contains("ADR 0001") })
}

@Test func onlyAVerifiesCiteClaimsTestCoverage() throws {
    // Naming a test file is a cite about where tests live, not a claim that
    // this task's tests exercise the requirement. Before the marker existed the
    // map credited any task whose prose said "test".
    let tasks = """
    - [ ] T001 Build it (FR-001)
    - [ ] T002 Update `Sources/XTests/FooTests.swift` (FR-002)
    - [ ] T003 Test it (verifies FR-001)
    """
    let root = try makeCoverageTree(spec: coveredSpec, tasks: tasks)
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    let text = report.coverage.joined(separator: "\n")
    #expect(text.contains("FR-001 → T001, T003 · tests: T003 · scenario: 1"))
    #expect(text.contains("FR-002 → T002 · tests: — · scenario: 1"))
}

@Test func theTemplateFolderPrintsNoCoverageMap() throws {
    // _template satisfies the sibling checks it demonstrates, but it is not a
    // feature — a coverage line for it is permanent noise on every run.
    let root = try makeCoverageTree(spec: coveredSpec, tasks: "- [ ] T001 Do it (verifies FR-001)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let template = root.appendingPathComponent("Specs/_template")
    try FileManager.default.createDirectory(at: template, withIntermediateDirectories: true)
    try "---\nfeature: NNN\ntitle: skeleton\nphase: null\nstatus: Planned\nupdated: YYYY-MM-DD\n---\n"
        .write(to: template.appendingPathComponent("plan.md"), atomically: true, encoding: .utf8)
    try coveredSpec.write(to: template.appendingPathComponent("spec.md"), atomically: true, encoding: .utf8)
    try "- [ ] T001 Do it (verifies FR-001)\n"
        .write(to: template.appendingPathComponent("tasks.md"), atomically: true, encoding: .utf8)
    let report = Indexer(development: root).run(check: false)
    #expect(report.coverage.allSatisfy { !$0.contains("_template") })
}

@Test func warningsDoNotFailTheCheck() throws {
    // Scenario-only verification warns without erroring — device-verified is an
    // honest state, and `warning:` exists so it is not lost among the notes.
    let root = try makeCoverageTree(spec: coveredSpec, tasks: "- [ ] T001 Do it (FR-001, FR-002)\n")
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(!report.warnings.isEmpty)
    #expect(!report.isFailure)
}

private func makeCoverageTree(spec: String, tasks: String, planExtra: String = "SC-001") throws -> URL {
    let root = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("coverage-\(UUID().uuidString)")
    let fm = FileManager.default
    try fm.createDirectory(at: root.appendingPathComponent("Specs/002-thing"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("ADRs"), withIntermediateDirectories: true)
    try """
    ---
    feature: 002
    title: A thing
    phase: null
    status: Planned
    updated: 2026-08-31
    ---
    # A thing
    \(planExtra)
    """.write(to: root.appendingPathComponent("Specs/002-thing/plan.md"), atomically: true, encoding: .utf8)
    try spec.write(to: root.appendingPathComponent("Specs/002-thing/spec.md"), atomically: true, encoding: .utf8)
    try tasks.write(to: root.appendingPathComponent("Specs/002-thing/tasks.md"), atomically: true, encoding: .utf8)
    try "---\nadr: 1\ntitle: A choice\nstatus: Accepted\ndate: 2026-05-07\n---\n"
        .write(to: root.appendingPathComponent("ADRs/0001-a-choice.md"), atomically: true, encoding: .utf8)
    for p in ["Specs/README.md", "ADRs/README.md"] {
        try "# Index\n\n\(beginMarker)\n\(endMarker)\n".write(to: root.appendingPathComponent(p), atomically: true, encoding: .utf8)
    }
    return root
}

// MARK: - Fixture helpers (ported with the coverage tests)

@Test func aQualifiedForeignCiteDoesNotCountAsLocalCitation() throws {
    // `003/FR-001` points at feature 003's requirement, never the local one.
    // Before the strip moved into specIDs, the bare `FR-001` inside it
    // satisfied the local citation contract with no local cite at all.
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec,
                                       "tasks.md": "- [ ] T001 Mirror 003/FR-001 and 003/FR-002 here\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-001 is defined in spec.md but never cited") })
    #expect(report.errors.contains { $0.contains("FR-002 is defined in spec.md but never cited") })
}

@Test func aProseOnlyCiteStillOwesAVerificationPath() throws {
    // FR-002 is cited only in tasks.md prose — no task block names it. The
    // never-cited check counts the whole file, so the requirement is cited;
    // the verification-path gate once counted only task blocks, and the cite
    // slipped past both. The spec gives FR-002 no acceptance scenario, so the
    // error rather than the scenario warning is due.
    let spec = "# Spec\n\n### Acceptance scenarios\n\n1. **Given** x, **when** y, **then** z — covers FR-001.\n\n- **FR-001** First.\n- **FR-002** Second.\n- **SC-001** Outcome.\n"
    let tasks = "- [ ] T001 Do the first thing (verifies FR-001)\n\nFR-002 is accounted for in this prose note.\n"
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": spec, "tasks.md": tasks])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("FR-002 is cited but has no verification path") })
}

@Test func anUnreadableSpecDoesNotCascadeDanglingErrors() throws {
    try #require(getuid() != 0, "chmod 000 is still readable for root")
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec, "tasks.md": siblingTasks])
    defer { try? FileManager.default.removeItem(at: root) }
    let file = root.appendingPathComponent("Specs/002-thing/spec.md")
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: file.path)
    defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path) }
    let report = Indexer(development: root).run(check: false)
    #expect(report.errors.contains { $0.contains("spec.md") })
    #expect(!report.errors.contains { $0.contains("defines no such") })
}

@Test func aSlashJoinedListShorthandKeepsBothLocalCites() throws {
    // `FR-001/FR-002` means both local requirements. Without the boundary
    // guard the strip read `001/FR-002` as a qualified foreign cite and ate
    // it — both requirements then reported never cited.
    let root = try makeTree(planExtra: "SC-001",
                            siblings: ["spec.md": siblingSpec,
                                       "tasks.md": "- [ ] T001 Do both things (FR-001/FR-002)\n"])
    defer { try? FileManager.default.removeItem(at: root) }
    let report = Indexer(development: root).run(check: false)
    #expect(!report.errors.contains { $0.contains("never cited") })
}

@Test func aRowWithoutATrailingPipeCountsItsColumns() throws {
    // GFM makes the trailing pipe optional: `| one | two` is two columns just
    // as `| one | two |` is. The count once assumed the trailing edge and read
    // the valid row as one column.
    #expect(Tables.columnCount("| one | two") == 2)
    #expect(Tables.columnCount("| one | two |") == 2)
    #expect(Tables.columnCount("| one") == 1)
}

private func makeTree(status: String = "Implemented", feature: String = "002",
                      adrStatus: String = "Accepted", adrNumber: String = "1",
                      omitADRDate: Bool = false, planExtra: String = "",
                      siblings: [String: String] = [:]) throws -> URL {
    let root = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("plan-index-\(UUID().uuidString)")
    let fm = FileManager.default
    try fm.createDirectory(at: root.appendingPathComponent("Specs/002-thing"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("Specs/_template"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("ADRs"), withIntermediateDirectories: true)
    try """
    ---
    feature: \(feature)
    title: A thing
    phase: null
    status: \(status)
    updated: 2026-08-31
    ---
    # A thing
    \(planExtra)
    """.write(to: root.appendingPathComponent("Specs/002-thing/plan.md"), atomically: true, encoding: .utf8)
    for (name, text) in siblings {
        try text.write(to: root.appendingPathComponent("Specs/002-thing/\(name)"),
                       atomically: true, encoding: .utf8)
    }
    try "---\nfeature: NNN\ntitle: skeleton\nphase: null\nstatus: Planned\nupdated: YYYY-MM-DD\n---\n"
        .write(to: root.appendingPathComponent("Specs/_template/plan.md"), atomically: true, encoding: .utf8)
    let dateLine = omitADRDate ? "" : "date: 2026-05-07\n"
    try "---\nadr: \(adrNumber)\ntitle: A choice\nstatus: \(adrStatus)\n\(dateLine)---\n"
        .write(to: root.appendingPathComponent("ADRs/0001-a-choice.md"), atomically: true, encoding: .utf8)
    // Neither of these is a decision record and neither must be indexed.
    try "# not a record\n".write(to: root.appendingPathComponent("ADRs/NOTES.md"), atomically: true, encoding: .utf8)
    for p in ["Specs/README.md", "ADRs/README.md"] {
        try "# Index\n\n\(beginMarker)\n\(endMarker)\n".write(to: root.appendingPathComponent(p), atomically: true, encoding: .utf8)
    }
    return root
}

private let siblingSpec = """
# Spec — a thing

### Acceptance scenarios

1. **Given** x, **when** y, **then** z — covers FR-001, FR-002.

- **FR-001** First requirement.
- **FR-002** Second requirement.
- **SC-001** A measurable outcome.
"""


private let siblingTasks = """
# Tasks

- [ ] T001 Do the first thing (FR-001)
- [ ] T002 Do the second thing (FR-002)
"""


private let coveredSpec = """
# Spec

### Acceptance scenarios

1. **Given** x, **when** y, **then** z — covers FR-001, FR-002.

- **FR-001** First.
- **FR-002** Second.
- **SC-001** An outcome.
"""


private func makeUnreadableTree(plan: Bool) throws -> URL {
    let root = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("unreadable-\(UUID().uuidString)")
    let fm = FileManager.default
    try fm.createDirectory(at: root.appendingPathComponent("Specs/001-x"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("ADRs"), withIntermediateDirectories: true)
    for p in ["Specs/README.md", "ADRs/README.md"] {
        try "\(beginMarker)\n\(endMarker)\n".write(to: root.appendingPathComponent(p), atomically: true, encoding: .utf8)
    }
    // Bytes that are not valid text: present, but unreadable. Portable, unlike chmod games.
    let bad = Data([0xFF, 0xFE, 0x00, 0x01])
    if plan {
        try bad.write(to: root.appendingPathComponent("Specs/001-x/plan.md"))
    } else {
        try "---\nfeature: 001\ntitle: t\nphase: null\nstatus: Planned\nupdated: x\n---\n"
            .write(to: root.appendingPathComponent("Specs/001-x/plan.md"), atomically: true, encoding: .utf8)
        try bad.write(to: root.appendingPathComponent("ADRs/0001-broken.md"))
    }
    return root
}

private func makeNumberedTree(folder: String, feature: String,
                              adrFile: String = "0001-a.md", adrNumber: String = "0001") throws -> URL {
    let root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("num-\(UUID().uuidString)")
    let fm = FileManager.default
    try fm.createDirectory(at: root.appendingPathComponent("Specs/\(folder)"), withIntermediateDirectories: true)
    try fm.createDirectory(at: root.appendingPathComponent("ADRs"), withIntermediateDirectories: true)
    try "---\nfeature: \(feature)\ntitle: t\nphase: null\nstatus: Planned\nupdated: 2026-01-01\n---\n"
        .write(to: root.appendingPathComponent("Specs/\(folder)/plan.md"), atomically: true, encoding: .utf8)
    try "---\nadr: \(adrNumber)\ntitle: t\nstatus: Accepted\ndate: 2026-01-01\n---\n"
        .write(to: root.appendingPathComponent("ADRs/\(adrFile)"), atomically: true, encoding: .utf8)
    for p in ["Specs/README.md", "ADRs/README.md"] {
        try "\(beginMarker)\n\(endMarker)\n".write(to: root.appendingPathComponent(p), atomically: true, encoding: .utf8)
    }
    return root
}
