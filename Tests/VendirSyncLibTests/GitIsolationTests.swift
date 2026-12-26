// GitIsolationTests — the construction contract of the git-invocation
// environment as a decision table: exactly the allowlisted keys, the
// fixed values, the one inherited passthrough, and nothing else.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("GitIsolation.environment")
struct GitIsolationTests {
    static let home = URL(fileURLWithPath: "/tmp/isolation-home")

    static func construct(inherited: [String: String] = [:]) -> [String: String] {
        GitIsolation.environment(inherited: inherited, home: home)
    }

    @Test("the fixed keys and values are exact")
    func fixedValues() {
        let environment = Self.construct()
        #expect(environment["PATH"] == "/usr/bin:/bin")
        #expect(environment["LC_ALL"] == "C")
        #expect(environment["HOME"] == Self.home.path)
        #expect(environment["XDG_CONFIG_HOME"] == Self.home.path)
        #expect(environment["GIT_CONFIG_NOSYSTEM"] == "1")
        #expect(environment["GIT_CONFIG_SYSTEM"] == "/dev/null")
        #expect(environment["GIT_CONFIG_GLOBAL"] == "/dev/null")
        #expect(environment["GIT_ATTR_NOSYSTEM"] == "1")
        #expect(environment["GIT_TERMINAL_PROMPT"] == "0")
        #expect(environment["GIT_NO_LAZY_FETCH"] == "1")
    }

    @Test("nothing but the fixed keys exists without TMPDIR — allowlist by construction")
    func exactKeySet() {
        let environment = Self.construct()
        #expect(environment.count == 10)
    }

    @Test("TMPDIR is the one inherited passthrough")
    func tmpdirPassthrough() {
        let environment = Self.construct(inherited: ["TMPDIR": "/tmp/scratch/"])
        #expect(environment["TMPDIR"] == "/tmp/scratch/")
        #expect(environment.count == 11)
    }

    @Test("host git variables never pass: redirecting, command-carrying, and config-smuggling")
    func hostileVariablesDropped() {
        let hostile: [String: String] = [
            "GIT_DIR": "/elsewhere",
            "GIT_WORK_TREE": "/elsewhere",
            "GIT_INDEX_FILE": "/elsewhere/index",
            "GIT_OBJECT_DIRECTORY": "/elsewhere",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/elsewhere",
            "GIT_COMMON_DIR": "/elsewhere",
            "GIT_SSH_COMMAND": "/bin/false",
            "GIT_PROXY_COMMAND": "/bin/false",
            "GIT_EXEC_PATH": "/nonexistent",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.autocrlf",
            "GIT_CONFIG_VALUE_0": "true",
            "GIT_CONFIG_PARAMETERS": "'core.autocrlf=true'",
            "GIT_CONFIG": "/elsewhere/config",
            "GIT_ATTR_SYSTEM": "x",
        ]
        let environment = Self.construct(inherited: hostile)
        for key in hostile.keys {
            #expect(environment[key] == nil, "\(key) reached the child environment")
        }
        #expect(environment.count == 10)
    }

    @Test("the inherited HOME never overrides the redirect")
    func homeRedirectWins() {
        let environment = Self.construct(inherited: ["HOME": "/Users/hostile"])
        #expect(environment["HOME"] == Self.home.path)
    }

    @Test("arbitrary non-git inherited variables are dropped too — the allowlist is not a blocklist")
    func arbitraryVariablesDropped() {
        let environment = Self.construct(inherited: [
            "CFLAGS": "-O2",
            "PERL5LIB": "/opt/lib",
            "SSH_AUTH_SOCK": "/tmp/agent",
            "PATH": "/opt/evil/bin:/usr/bin",
        ])
        #expect(environment["CFLAGS"] == nil)
        #expect(environment["PERL5LIB"] == nil)
        #expect(environment["SSH_AUTH_SOCK"] == nil)
        #expect(environment["PATH"] == "/usr/bin:/bin")
    }
}

@Suite("GitIsolation.configTextViolation")
struct GitIsolationConfigTests {

    static let freshCloneConfig = """
        [core]
        \trepositoryformatversion = 0
        \tfilemode = true
        \tbare = false
        \tlogallrefupdates = true
        \tignorecase = true
        \tprecomposeunicode = true
        [remote "origin"]
        \turl = file:///tmp/src
        \tfetch = +refs/tags/v1:refs/tags/v1

        """

    @Test("the measured fresh-clone configuration passes")
    func freshClonePasses() {
        #expect(GitIsolation.configTextViolation(Self.freshCloneConfig) == nil)
    }

    @Test("a branch clone's branch entries pass — subsectioned remote and merge")
    func branchClonePasses() {
        let text = Self.freshCloneConfig + """
            [branch "openssl-3.6.2"]
            \tremote = origin
            \tmerge = refs/heads/openssl-3.6.2

            """
        #expect(GitIsolation.configTextViolation(text) == nil)
    }

    @Test("case-insensitive sections and keys pass, the way git reads them")
    func caseInsensitive() {
        let text = """
            [Core]
            \tFileMode = true
            [REMOTE "origin"]
            \tURL = file:///tmp/src

            """
        #expect(GitIsolation.configTextViolation(text) == nil)
    }

    @Test("comments, blank lines and bare boolean keys pass")
    func triviaPasses() {
        let text = """
            ; a comment
            # another
            [core]
            \tbare
            \tfilemode = true

            """
        #expect(GitIsolation.configTextViolation(text) == nil)
    }

    @Test("the filter.clean attack shape refuses — driver names cannot be enumerated, the allowlist does not need them")
    func filterDriverRefuses() {
        let text = Self.freshCloneConfig + """
            [filter "pwn"]
            \tclean = sh -c 'echo ran'

            """
        #expect(GitIsolation.configTextViolation(text) != nil)
    }

    @Test("fixed-name execution keys refuse even though the overrides outrank them — the file must be clean, not merely overridden")
    func executionKeysRefuse() {
        for key in ["fsmonitor", "hookspath", "pager", "sshcommand"] {
            let text = "[core]\n\t\(key) = anything\n"
            #expect(GitIsolation.configTextViolation(text) != nil, "\(key) must refuse")
        }
    }

    @Test("include directives refuse — they smuggle configuration past the local file")
    func includesRefuse() {
        #expect(GitIsolation.configTextViolation("[include]\n\tpath = /tmp/evil\n") != nil)
        #expect(GitIsolation.configTextViolation("[includeIf \"gitdir:x\"]\n\tpath = /tmp/evil\n") != nil)
    }

    @Test("unknown sections refuse — the allowlist is not a blocklist")
    func unknownSectionRefuses() {
        #expect(GitIsolation.configTextViolation("[credential]\n\thelper = cache\n") != nil)
    }

    @Test("shape mismatches refuse: subsectioned core entries and bare remote keys are not what clone writes")
    func shapeMismatchRefuses() {
        #expect(GitIsolation.configTextViolation("[core \"evil\"]\n\tfilemode = true\n") != nil)
        #expect(GitIsolation.configTextViolation("[remote]\n\turl = x\n") != nil)
    }

    @Test("a key outside any section refuses")
    func keylessSectionRefuses() {
        #expect(GitIsolation.configTextViolation("filemode = true\n") != nil)
    }

    @Test("unparseable lines refuse — the parse fails closed")
    func garbageRefuses() {
        #expect(GitIsolation.configTextViolation("[core]\n\tfilemode true\n") != nil)
        #expect(GitIsolation.configTextViolation("[core]\n\t9bad = x\n") != nil)
        #expect(GitIsolation.configTextViolation("[core\n\tfilemode = true\n") != nil)
    }

    @Test("CRLF refuses — the byte-level smuggle the panel reproduced: git normalizes what a naive split does not")
    func crlfRefuses() {
        // Whole-file CRLF: git reads the keys after normalization, so
        // the parser must never let line-splitting diverge.
        let wholeCrLf = "[core]\r\n\tfilemode = true\r\n[filter \"pwn\"]\r\n\tclean = evil\r\n"
        #expect(GitIsolation.configTextViolation(wholeCrLf) != nil)
        // A single stray CR inside an otherwise LF file is the same
        // vector in miniature.
        let mixed = "[core]\n\tfilemode = true\r\n"
        #expect(GitIsolation.configTextViolation(mixed) != nil)
    }

    @Test("a key smuggled onto a section-header line refuses — git reads it, the strict grammar does not")
    func headerLineKeyRefuses() {
        // git's own grammar accepts a key after the header's closing
        // bracket on the same line; clone never writes the shape, so
        // the strict grammar refuses it rather than approximating git.
        let smuggle = "[filter \"pwn\"] clean = sh -c true ;]\n"
        #expect(GitIsolation.configTextViolation(smuggle) != nil)
        // And the benign spacing a clone actually writes still passes:
        // nothing after the bracket at all.
        #expect(GitIsolation.configTextViolation("[remote \"origin\"]\n\turl = x\n") == nil)
    }

    @Test("a non-origin remote refuses — one remote named origin is the whole of what clone writes")
    func nonOriginRemoteRefuses() {
        let text = "[remote \"evil\"]\n\turl = ext::sh -c true\n"
        #expect(GitIsolation.configTextViolation(text) != nil)
    }

    @Test("continuation smuggling over-refuses rather than passing — a would-be value line parses as a key")
    func continuationOverRefuses() {
        let text = "[remote \"origin\"]\n\turl = x\\\nclean = evil\n"
        #expect(GitIsolation.configTextViolation(text) != nil)
    }
}
