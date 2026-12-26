// ProcessRunnerTests — the capture contract of the library's single
// subprocess boundary. The load-bearing case is the pipe-buffer
// regression: a child whose output exceeds the roughly 64 KB pipe
// buffer must not deadlock the capture, because capture runs through
// files rather than pipes.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("ProcessRunner capture")
struct ProcessRunnerTests {
    static let pathOnly = ["PATH": "/usr/bin:/bin"]

    @Test(
        "output beyond the pipe buffer captures completely without deadlock",
        .timeLimit(.minutes(1))
    )
    func largeOutput() throws {
        // 100 KiB of 'x' on stdout — half again beyond the 64 KB pipe
        // buffer that deadlocked the pipe-based capture shape. The time
        // limit is the regression backstop: if capture ever regresses to
        // pipes the test fails in a minute instead of hanging the suite.
        let result = try ProcessRunner.runOnPath(
            "sh",
            args: ["-c", "dd if=/dev/zero bs=1024 count=100 2>/dev/null | tr '\\000' x"],
            environment: Self.pathOnly
        )
        #expect(result.status == 0)
        #expect(result.stdout.count == 102_400)
        #expect(result.stdout.allSatisfy { $0 == "x" })
    }

    @Test("large stderr captures separately from stdout", .timeLimit(.minutes(1)))
    func largeStderr() throws {
        let result = try ProcessRunner.runOnPath(
            "sh",
            args: ["-c", "echo out; dd if=/dev/zero bs=1024 count=100 2>/dev/null | tr '\\000' e 1>&2"],
            environment: Self.pathOnly
        )
        #expect(result.status == 0)
        #expect(result.stdout == "out\n")
        #expect(result.stderr.count == 102_400)
    }

    @Test("exit status is evidence, not error")
    func exitStatusIsData() throws {
        let result = try ProcessRunner.runOnPath(
            "sh",
            args: ["-c", "exit 3"],
            environment: Self.pathOnly
        )
        #expect(result.status == 3)
    }

    @Test("requireOnPath throws on non-zero exit with captured output")
    func requireThrows() throws {
        do {
            _ = try ProcessRunner.requireOnPath(
                "sh",
                args: ["-c", "echo complaint 1>&2; exit 1"],
                environment: Self.pathOnly
            )
            Issue.record("expected ProcessFailure")
        } catch let failure as ProcessFailure {
            #expect(failure.result.status == 1)
            #expect(failure.result.stderr == "complaint\n")
        }
    }

    @Test("the working directory and environment reach the child")
    func cwdAndEnvironment() throws {
        // A unique scratch directory rather than /tmp: the exact-match
        // comparison can never pass because some inherited working
        // directory happened to contain the probe string, and the
        // realpath spelling is what `pwd` reports.
        let scratch = try GitTestFixtures.makeScratch()
        defer { try? FileManager.default.removeItem(at: scratch) }
        var canonical = scratch.path
        if let resolved = realpath(scratch.path, nil) {
            canonical = String(cString: resolved)
            free(resolved)
        }
        let result = try ProcessRunner.runOnPath(
            "sh",
            args: ["-c", "pwd; echo \"$MARKER\""],
            cwd: scratch,
            environment: ["PATH": "/usr/bin:/bin", "MARKER": "evidence"]
        )
        #expect(result.stdout.hasSuffix("evidence\n"))
        #expect(result.stdout.hasPrefix(canonical + "\n"))
    }

    @Test(
        "child stdin is the null device itself — direct evidence, not behavioral inference",
        .timeLimit(.minutes(1))
    )
    func stdinIsNullDevice() throws {
        // Compare the device and inode of the child's fd 0 against
        // /dev/null itself. A `cat`-style probe cannot distinguish
        // "wired to the null device" from "inherited a stdin that
        // happened to be at EOF already" — which is exactly the CI
        // case, where the blindness would hide a regression. The
        // comparison cannot be fooled by the harness's stdin state.
        // Perl is the probe because the pipeline already depends on it
        // on both platforms. The time limit is the backstop: if the
        // wiring ever regresses to inheritance on a terminal, the test
        // fails in a minute rather than hanging the suite forever.
        let probe = """
        open my $n, '<', '/dev/null' or exit 2;
        my @a = stat(STDIN); my @b = stat($n);
        exit(($a[0] == $b[0] && $a[1] == $b[1]) ? 0 : 1)
        """
        let result = try ProcessRunner.runOnPath(
            "perl",
            args: ["-e", probe],
            environment: Self.pathOnly
        )
        #expect(result.status == 0, "child stdin is not /dev/null — the null-device wiring regressed")
    }

    @Test("non-UTF-8 standard output throws rather than collapsing to an empty string")
    func nonUTF8StdoutThrows() throws {
        // printf '\377' emits a single byte that is never valid UTF-8.
        // Empty collapse would make the capture indistinguishable from a
        // silent child — a passing answer for cleanliness-shaped reads.
        let failure = try #require(throws: CaptureFailure.self) {
            try ProcessRunner.runOnPath(
                "sh",
                args: ["-c", "printf '\\377'"],
                environment: Self.pathOnly
            )
        }
        #expect(failure == .nonUTF8StandardOutput)
    }

    @Test("non-UTF-8 standard error decodes leniently rather than throwing")
    func nonUTF8StderrIsLenient() throws {
        // The asymmetry is deliberate: stderr is diagnostic text, and a
        // stray byte in a failing build log must never cost the log.
        let result = try ProcessRunner.runOnPath(
            "sh",
            args: ["-c", "echo before; printf '\\377' 1>&2"],
            environment: Self.pathOnly
        )
        #expect(result.status == 0)
        #expect(result.stdout == "before\n")
        #expect(result.stderr == "\u{FFFD}")
    }
}
