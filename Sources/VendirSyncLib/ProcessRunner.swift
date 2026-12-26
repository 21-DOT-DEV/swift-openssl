// ProcessRunner — the library's single subprocess boundary.
//
// Every external invocation the pipeline makes routes through here so that
// environment control is a decision made in exactly one place: callers pass
// the environment the child receives, constructed or inherited-overlayed,
// and the runner never consults the process-global environment itself.
// Generation subprocesses receive the constructed minimal environment from
// `GenerationEnvironment`; pipeline git invocations receive the
// `GitIsolation` environment — built from nothing plus fixed values and a
// redirected empty home, the load-bearing isolation — and other pipeline
// tools receive whatever deliberate construction their caller owns.
//
// Errors are thrown, never exited — the executable shell maps them to exit
// codes at the boundary so tests can exercise every failure path.
//
// One honest boundary, because the review panel asked it be written
// down: there is no timeout anywhere in this runner. Null stdin and
// `GIT_TERMINAL_PROMPT=0` close the prompt-hang shapes, but a stalled
// child — a network-clone stall, a hung upstream recipe — blocks its
// caller indefinitely. The bound is deliberately the invoking job's,
// not the library's: the CI gate carries an outer job timeout, while a
// maintainer's local run has none beyond their own patience. A library
// watchdog is not a small feature done honestly — per-step budgets,
// termination semantics, grandchildren the direct kill cannot reach —
// and it is recorded here as a considered absence rather than an
// oversight, so the next reviewer does not have to rediscover the
// tradeoff.

import Foundation

#if os(macOS) || os(Linux)

public struct ProcessResult: Equatable, Sendable {
    public var status: Int32
    public var stdout: String
    public var stderr: String

    public init(status: Int32, stdout: String, stderr: String) {
        self.status = status
        self.stdout = stdout
        self.stderr = stderr
    }
}

public struct ProcessFailure: Error, Equatable, Sendable {
    public var invocation: String
    public var result: ProcessResult

    public init(invocation: String, result: ProcessResult) {
        self.invocation = invocation
        self.result = result
    }
}

/// A defect in the capture itself, distinct from `ProcessFailure`
/// deliberately: callers catching that type map it onto lookup- or
/// clone-failure verdicts, and a capture defect is neither — it is the
/// pipeline's own machinery breaking, so it must surface as itself.
public enum CaptureFailure: Error, Equatable, Sendable {
    /// The child's standard output is not valid UTF-8. Refusing rather
    /// than collapsing to an empty string, because the collapse is
    /// indistinguishable from a child that genuinely printed nothing —
    /// and empty output is a passing answer for cleanliness-shaped
    /// consumers. Standard error is exempt: it is diagnostic text a
    /// stray byte must never destroy, so it decodes leniently.
    case nonUTF8StandardOutput
}

public enum ProcessRunner {
    /// Run `executable` with `args`, waiting for exit and capturing stdout
    /// and stderr separately. `environment` is the complete environment the
    /// child receives — callers construct or overlay it; this function
    /// never reads the inherited one. A non-zero exit status is not an
    /// error here: it is data the caller interprets, because several
    /// pipeline steps treat exit status as evidence (gpg most importantly).
    ///
    /// Capture runs through files, never pipes. The pipe shape deadlocks
    /// the moment a child writes more than the pipe buffer holds: the
    /// child blocks on write while `waitUntilExit` blocks on the child,
    /// and neither side ever wakes. Output here is bounded but real — the
    /// closure extraction's JSON dump approaches a megabyte — and this
    /// runner also carries gpg's verdict-bearing transcripts, so the
    /// capture directory is private to the run and deleted on every exit
    /// path, error included. The readback is asymmetric on purpose: an
    /// unreadable capture or non-UTF-8 standard output throws rather
    /// than collapsing to an empty string — empty reads as a passing
    /// answer for cleanliness-shaped consumers — while standard error
    /// decodes leniently, because it is diagnostic text a stray byte
    /// must never destroy.
    public static func run(
        executable: URL,
        args: [String],
        cwd: URL? = nil,
        environment: [String: String]
    ) throws -> ProcessResult {
        let process = Process()
        process.executableURL = executable
        process.arguments = args
        process.environment = environment
        if let cwd { process.currentDirectoryURL = cwd }

        let fileManager = FileManager.default
        let captureDirectory = fileManager.temporaryDirectory
            .appendingPathComponent("vendirsync-capture-\(UUID().uuidString)")
        try fileManager.createDirectory(
            at: captureDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? fileManager.removeItem(at: captureDirectory) }

        let stdoutURL = captureDirectory.appendingPathComponent("stdout")
        let stderrURL = captureDirectory.appendingPathComponent("stderr")
        fileManager.createFile(atPath: stdoutURL.path, contents: nil)
        fileManager.createFile(atPath: stderrURL.path, contents: nil)
        let stdoutHandle = try FileHandle(forWritingTo: stdoutURL)
        let stderrHandle = try FileHandle(forWritingTo: stderrURL)
        // The handles close on every exit path, not just the happy one:
        // a throw out of `process.run()` — the spawn itself failing —
        // would otherwise leak both descriptors for the lifetime of the
        // runner, and a long-lived verification process repeating the
        // shape walks toward descriptor exhaustion one failure at a
        // time. The close can itself fail only on a defect the write
        // path would already have surfaced, so it is deliberately
        // discardable here.
        defer { try? stdoutHandle.close() }
        defer { try? stderrHandle.close() }
        process.standardOutput = stdoutHandle
        process.standardError = stderrHandle
        // Children never inherit the parent's stdin: an interactive child —
        // a git credential prompt being the standing example — would
        // otherwise block the run on terminal input forever. The null
        // device answers every read with an immediate end-of-file.
        process.standardInput = FileHandle.nullDevice

        try process.run()
        process.waitUntilExit()

        let stdoutData = try Data(contentsOf: stdoutURL)
        let stderrData = try Data(contentsOf: stderrURL)
        guard let stdout = String(data: stdoutData, encoding: .utf8) else {
            throw CaptureFailure.nonUTF8StandardOutput
        }
        return ProcessResult(
            status: process.terminationStatus,
            stdout: stdout,
            stderr: String(decoding: stderrData, as: UTF8.self)
        )
    }

    /// Run a tool resolved through the given environment's `PATH` by
    /// `/usr/bin/env`. Used for tools (`git`, `vendir`, `make`) whose
    /// location is deliberately a function of the constructed or inherited
    /// PATH rather than a hard-coded absolute path — the resolution being
    /// part of what the environment policy controls.
    public static func runOnPath(
        _ tool: String,
        args: [String],
        cwd: URL? = nil,
        environment: [String: String]
    ) throws -> ProcessResult {
        try run(
            executable: URL(fileURLWithPath: "/usr/bin/env"),
            args: [tool] + args,
            cwd: cwd,
            environment: environment
        )
    }

    /// Run and require exit status zero, throwing `ProcessFailure` with the
    /// captured output otherwise. For steps whose non-zero exit is never
    /// evidence — a failed clone, a failed vendir sync — as opposed to
    /// verdict-bearing invocations the caller reads itself.
    @discardableResult
    public static func require(
        executable: URL,
        args: [String],
        cwd: URL? = nil,
        environment: [String: String]
    ) throws -> ProcessResult {
        let result = try run(executable: executable, args: args, cwd: cwd, environment: environment)
        if result.status != 0 {
            throw ProcessFailure(
                invocation: ([executable.path] + args).joined(separator: " "),
                result: result
            )
        }
        return result
    }

    /// `require` variant of `runOnPath`.
    @discardableResult
    public static func requireOnPath(
        _ tool: String,
        args: [String],
        cwd: URL? = nil,
        environment: [String: String]
    ) throws -> ProcessResult {
        let result = try runOnPath(tool, args: args, cwd: cwd, environment: environment)
        if result.status != 0 {
            throw ProcessFailure(
                invocation: ([tool] + args).joined(separator: " "),
                result: result
            )
        }
        return result
    }
}

#endif
