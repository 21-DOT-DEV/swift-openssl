// ProcessCapture — small process runner for development-tool call sites that
// need combined stdout/stderr after exit.
//
// The read happens before `waitUntilExit()` on purpose: reading drains the
// pipe while the child is still running, so a noisy child cannot deadlock
// against a parent that is waiting for exit before consuming its output.

import Foundation

#if os(macOS) || os(Linux)

public struct CapturedProcessResult: Equatable, Sendable {
    public var status: Int32
    public var output: String

    public init(status: Int32, output: String) {
        self.status = status
        self.output = output
    }
}

public enum ProcessCapture {
    public static func run(
        executableURL: URL,
        arguments: [String],
        currentDirectoryURL: URL? = nil,
        environment: [String: String]? = nil
    ) throws -> CapturedProcessResult {
        let process = Process()
        process.executableURL = executableURL
        process.arguments = arguments
        if let currentDirectoryURL {
            process.currentDirectoryURL = currentDirectoryURL
        }
        if let environment {
            process.environment = environment
        }

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let data = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
        process.waitUntilExit()
        return CapturedProcessResult(
            status: process.terminationStatus,
            output: String(data: data, encoding: .utf8) ?? ""
        )
    }

    public static func run(
        tool: String,
        arguments: [String],
        currentDirectoryURL: URL? = nil,
        environment: [String: String]? = nil
    ) throws -> CapturedProcessResult {
        try run(
            executableURL: URL(fileURLWithPath: "/usr/bin/env"),
            arguments: [tool] + arguments,
            currentDirectoryURL: currentDirectoryURL,
            environment: environment
        )
    }
}

#endif
