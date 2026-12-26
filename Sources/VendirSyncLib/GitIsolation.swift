// GitIsolation — the environment every pipeline git invocation runs
// under, constructed inside the modules that spawn git so that no caller
// can forget to apply it: the isolation is not opt-in.
//
// The policy is allowlist-by-construction, the same direction the
// generation environment takes and for the same reason: git's
// environment surface is large and growing — GIT_DIR, GIT_WORK_TREE,
// GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY and friends redirect which
// repository a command inspects (an inherited GIT_DIR pointed at a
// second clone of the same pin makes every verification answer correct
// about the wrong repository), GIT_SSH_COMMAND / GIT_PROXY_COMMAND /
// GIT_EXEC_PATH carry command execution, and the GIT_CONFIG_* family
// smuggles configuration past file isolation — so the construction
// starts from nothing and adds exactly what a clone and a rev-parse
// are measured to need:
//
//   PATH                  fixed to /usr/bin:/bin — the same fixed value
//                         generation uses, so a host PATH cannot
//                         substitute a different git for the
//                         verification half than the generation half.
//   LC_ALL                fixed — invocation output is parsed.
//   HOME, XDG_CONFIG_HOME redirected at a private empty directory —
//                         the load-bearing half of attributes isolation:
//                         git reads per-user attributes from
//                         $XDG_CONFIG_HOME/git/attributes or
//                         ~/.config/git/attributes independently of
//                         every GIT_CONFIG_* knob, and a host
//                         `* text eol=crlf` rule rewrites checkout bytes
//                         while the commit, the signature, the epoch and
//                         the clean status all still match (measured on
//                         the real upstream).
//   TMPDIR                the one inherited value — scratch-file
//                         placement is a host fact, never a git input.
//
// plus the fixed git variables:
//
//   GIT_CONFIG_NOSYSTEM=1     no system-wide configuration
//   GIT_CONFIG_SYSTEM=/dev/null   belt-and-braces with the above
//   GIT_CONFIG_GLOBAL=/dev/null   no ~/.gitconfig, no XDG configuration
//   GIT_ATTR_NOSYSTEM=1       no system-wide attributes file — the half
//                             of attributes isolation the home redirect
//                             does not cover
//   GIT_TERMINAL_PROMPT=0     a credential prompt can never block the
//                             run on terminal input
//   GIT_NO_LAZY_FETCH=1       a missing object is a lookup failure,
//                             never a network operation — in a clone
//                             carrying promisor configuration the
//                             implicit fetch is the path transport
//                             helpers execute on, and the verification
//                             legs have no legitimate fetch at all
//
// `git clone` additionally runs with `--template=` so no host template
// directory installs hooks into the fresh clone.
//
// Two considered absences, written down because the panel asked. The
// first is the proxy family: `http_proxy`/`https_proxy`/`all_proxy` —
// and their curl-precedence sibling `http_proxy`'s CGI-safe uppercase
// exclusion — are deliberately *not* part of the construction. A host
// behind a corporate proxy cannot clone without them, so inheritance
// here would have to be allowlisted exactly where the allowlist-by-
// construction thesis says nothing inbound survives; and the pin-bound
// verification legs never touch the network, so they need no proxy at
// all. The fetch's transport is a documented operational prerequisite —
// the maintainer's network must reach github.com directly — recorded
// here rather than smuggled through the one environment the pipeline
// treats as load-bearing. The second is CA configuration:
// `GIT_SSL_CAINFO`/`GIT_SSL_CAPATH` and the `http.sslCA*` config family
// are likewise excluded. A host TLS-interception CA would be silently
// load-bearing for the fetch's authenticity if inherited — and the
// fetch is *not* the authenticity anchor in this design: the pinned
// tag object, its signature, and the exact SHA-1s are verified after
// the clone, so a wrong-bits delivery fails loudly there rather than
// passing silently at transport time. Both absences are fail-loud
// shapes — the clone simply fails on a network that requires them —
// which is exactly the direction the isolation prefers.

import Foundation

#if os(macOS) || os(Linux)

enum GitIsolation {
    /// Command-scope configuration overrides every cache-directed git
    /// invocation carries, because the isolation environment cannot
    /// reach this surface: repository-local configuration is content
    /// the cache itself controls, and it is outside the trust boundary
    /// exactly the way the cache's bytes are. The overrides cover the
    /// two execution surfaces whose configuration keys are fixed names
    /// — `core.fsmonitor`, a command `git status` executes, and
    /// `core.hooksPath`, the hook lookup root — because command-line
    /// `-c` outranks repository config the way the nulled global and
    /// system files outrank user configuration. What `-c` cannot cover
    /// is the filter surface: `filter.<driver>.clean` keys are indexed
    /// by attacker-chosen driver names no fixed list can enumerate,
    /// and a clean filter both executes inside `git status` and
    /// decides what the comparison sees — a crafted cache could run
    /// code in the very leg that exists to convict it and make a
    /// tampered tracked file compare clean. That surface is closed
    /// ahead of the legs instead of inside them: verification parses
    /// the repository-local configuration as bytes and refuses
    /// anything a fresh clone never writes, before any invocation that
    /// could consult it (see `localConfigurationViolation`). The clone
    /// itself needs no override: it writes the repository it then
    /// inspects, and its `--template=` suppression means no local
    /// config exists until git itself has written it.
    static let inspectionConfigOverrides = [
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
    ]

    /// The benign key shapes a fresh `git clone --depth 1 --branch <tag>
    /// --template=` writes into the clone's own `.git/config`, measured
    /// on the fixture shape the pipeline produces: the `core` entries
    /// are subsectionless, the `remote` entries are pinned to the one
    /// subsection clone ever writes, and `branch` entries carry the
    /// cloned branch's name when the clone is of a branch rather than
    /// a tag. `ignorecase`/`precomposeunicode` appear by platform
    /// rather than universally, so the allowlist is the union of what
    /// any supported host writes — anything outside it is content git
    /// did not write, and on a cache that claims to be a fresh clone,
    /// content git did not write is the finding. The `origin` pin is
    /// not decorative: remote keys are where a crafted cache would
    /// name a helper or a promisor, and no second remote ever exists
    /// on a fresh clone.
    private static let benignLocalConfiguration: [(section: String, key: String, subsection: String?)] = [
        ("core", "repositoryformatversion", nil),
        ("core", "filemode", nil),
        ("core", "bare", nil),
        ("core", "logallrefupdates", nil),
        ("core", "ignorecase", nil),
        ("core", "precomposeunicode", nil),
        ("remote", "url", "origin"),
        ("remote", "fetch", "origin"),
    ]

    /// The top-level entries a fresh `git clone --depth 1 --template=`
    /// writes inside `.git`, measured on the pipeline's own clone
    /// shape: exactly these, no `hooks` or `info` directory (template
    /// suppression leaves nothing to copy), no `commondir`/`gitdir`
    /// indirection, no `config.worktree`. The check is may-exist, not
    /// must-exist — an absent entry is never a finding — but anything
    /// present outside this list, or with the wrong type, is content
    /// git did not write. `commondir` is the load-bearing refusal:
    /// git resolves `config` and `info/` through it, so its presence
    /// relocates the very files this leg vets to content the leg never
    /// opens.
    private static let benignGitEntries: [String: Bool] = [
        "HEAD": false,
        "config": false,
        "index": false,
        "logs": true,
        "objects": true,
        "packed-refs": false,
        "refs": true,
        "shallow": false,
    ]

    /// Inspect the repository-local execution surface of a cache that
    /// claims to be a fresh clone, without asking git: the answer comes
    /// from the bytes alone, so this leg itself can never execute what
    /// it inspects. Returns nil when the surface is exactly what a fresh
    /// clone writes, or a short evidence string for the refusal.
    ///
    /// Three checks, each against a shape clone never produces, all
    /// with lstat semantics because a symlink is never the shape clone
    /// writes either:
    ///
    /// - `.git` must be a real directory. A `.git` *file* is the gitdir
    ///   pointer of a linked worktree or submodule, and a symlink is
    ///   the same relocation by another mechanism — both move every
    ///   configuration answer to content outside the cache.
    /// - Every top-level entry inside `.git` must be one clone is
    ///   measured to write, with the same type. This is the check that
    ///   convicts `commondir`, `config.worktree`, an `info` directory
    ///   arming attributes, and anything a future git feature might
    ///   make meaningful — the entries allowlist cannot be enumerated
    ///   around because it is positive, not negative.
    /// - Every key in `.git/config` must match the benign shapes
    ///   above. Driver-indexed `filter` keys cannot be enumerated for
    ///   a `-c` override, but they cannot hide either: an allowlist
    ///   refuses them whatever their names, along with `include`
    ///   directives, hook paths, and anything a future git might make
    ///   executable.
    ///
    /// The answers are the state at the time of the parse. Nothing at
    /// this layer can close the race between inspection and use, and
    /// the design does not ask it to: production verifies the clone it
    /// itself just wrote, so the window the legs tripwire is the one
    /// the pipeline controls.
    static func localConfigurationViolation(cachePath: String) -> String? {
        let fileManager = FileManager.default
        let gitEntry = cachePath + "/.git"
        let gitURL = URL(fileURLWithPath: gitEntry)
        guard let gitValues = try? gitURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey]),
              gitValues.isSymbolicLink == false, gitValues.isDirectory == true else {
            return ".git is missing, a symlink, or not a directory — a fresh clone always writes a real directory"
        }
        let entries: [String]
        do {
            entries = try fileManager.contentsOfDirectory(atPath: gitEntry)
        } catch {
            return ".git unreadable — cannot exclude cache-controlled configuration"
        }
        for entry in entries {
            guard let expectsDirectory = benignGitEntries[entry] else {
                return ".git/\(entry) — an entry clone never writes"
            }
            let entryURL = gitURL.appendingPathComponent(entry)
            guard let values = try? entryURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey]) else {
                return ".git/\(entry) unreadable — cannot exclude cache-controlled configuration"
            }
            guard values.isSymbolicLink == false else {
                return ".git/\(entry) is a symlink — clone writes real files and directories"
            }
            guard (values.isDirectory == true) == expectsDirectory else {
                return ".git/\(entry) has the wrong type for the shape clone writes"
            }
        }
        let configPath = gitEntry + "/config"
        guard let data = fileManager.contents(atPath: configPath),
              let text = String(data: data, encoding: .utf8) else {
            return ".git/config missing or unreadable — cannot exclude cache-controlled configuration"
        }
        return configTextViolation(text)
    }

    /// The pure half of the configuration refusal, decision-table
    /// testable: nil when every key matches a benign shape, else the
    /// evidence. The parse is deliberately stricter than git's own
    /// grammar rather than an approximation of it, because an
    /// approximation is a second interpretation and every divergence
    /// is a smuggling lane — git's tolerance for a key on a header
    /// line, or for CRLF line endings, is exactly the gap an attacker
    /// needs. Clone writes none of those shapes, so the strictness
    /// costs nothing legitimate:
    ///
    /// - a carriage return anywhere refuses the whole file up front —
    ///   clone writes LF-only, and the CRLF shape is how a line-split
    ///   divergence smuggles keys past a naive parser;
    /// - a section header must be the whole line — nothing after the
    ///   closing bracket but whitespace, though git reads a key there;
    /// - keys are case-insensitive the way git reads them, `core`
    ///   entries must be subsectionless, `remote` entries must be on
    ///   the `origin` subsection clone writes, and `branch` entries —
    ///   the only subsectioned shape whose name legitimately varies —
    ///   carry the clone's branch name;
    /// - any line that is not unmistakably one of those shapes is a
    ///   violation, so quoting or continuation tricks can only
    ///   over-refuse, never smuggle a key past.
    static func configTextViolation(_ text: String) -> String? {
        // The check must live at the scalar level: `\r\n` is a single
        // Character grapheme, so a Character-level `contains("\r")`
        // never matches inside the very sequence the check exists for.
        if text.unicodeScalars.contains("\r") {
            return "carriage return in config — clone writes LF-only, and CR is the line-split smuggle vector"
        }
        var section: String?
        var subsection: String?
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if line.hasPrefix("[") {
                var rest = line.dropFirst()
                let name = rest.prefix(while: { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "." }).lowercased()
                rest = rest.dropFirst(name.count)
                guard !name.isEmpty, name.first?.isLetter == true else {
                    return "unparseable config section: \(line)"
                }
                subsection = nil
                if rest.hasPrefix("]") {
                    rest = rest.dropFirst()
                } else {
                    // The subsectioned shape: whitespace, a quoted
                    // subsection with backslash escapes scanned exactly,
                    // then the closing bracket. Anything else is not the
                    // shape clone writes.
                    guard rest.first?.isWhitespace == true else {
                        return "unparseable config section: \(line)"
                    }
                    rest = rest.drop(while: \.isWhitespace)
                    guard rest.hasPrefix("\"") else {
                        return "unparseable config section: \(line)"
                    }
                    rest = rest.dropFirst()
                    var name2 = ""
                    var closed = false
                    while let ch = rest.first {
                        rest = rest.dropFirst()
                        if ch == "\\" {
                            guard let escaped = rest.first else { break }
                            name2.append(escaped)
                            rest = rest.dropFirst()
                        } else if ch == "\"" {
                            closed = true
                            break
                        } else {
                            name2.append(ch)
                        }
                    }
                    guard closed, rest.hasPrefix("]") else {
                        return "unparseable config section: \(line)"
                    }
                    subsection = name2.lowercased()
                    rest = rest.dropFirst()
                }
                guard rest.trimmingCharacters(in: .whitespaces).isEmpty else {
                    return "content after a section header — git reads keys there, clone never writes them: \(line)"
                }
                section = name
                continue
            }
            guard let currentSection = section else {
                return "config key outside any section: \(line)"
            }
            let keyToken = line.prefix(while: { $0.isLetter || $0.isNumber || $0 == "-" }).lowercased()
            let remainder = line.dropFirst(keyToken.count).drop(while: \.isWhitespace)
            guard !keyToken.isEmpty, keyToken.first?.isLetter == true,
                  remainder.isEmpty || remainder.hasPrefix("=") else {
                return "unparseable config line: \(line)"
            }
            let benign = benignLocalConfiguration.contains {
                $0.section == currentSection && $0.key == keyToken && $0.subsection == subsection
            } || (currentSection == "branch" && subsection != nil
                && (keyToken == "remote" || keyToken == "merge"))
            guard benign else {
                return "repository-local key clone never writes: \(currentSection).\(keyToken)"
            }
        }
        return nil
    }

    /// The git-invocation environment, constructed from nothing plus the
    /// fixed values, with `home` as the empty private directory HOME and
    /// XDG_CONFIG_HOME redirect to.
    static func environment(inherited: [String: String], home: URL) -> [String: String] {
        var environment: [String: String] = [
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "HOME": home.path,
            "XDG_CONFIG_HOME": home.path,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1",
        ]
        if let tmpdir = inherited["TMPDIR"] {
            environment["TMPDIR"] = tmpdir
        }
        return environment
    }

    /// Run `body` with a freshly constructed isolation: the empty
    /// redirect home is created private to the process, exists only for
    /// the scope of the invocation(s) inside `body`, and is deleted on
    /// every exit path. Freshness per scope rather than a shared
    /// directory means no run can ever leave content behind that a
    /// later invocation would read.
    static func withEnvironment<R>(
        inherited: [String: String],
        body: ([String: String]) throws -> R
    ) throws -> R {
        let fileManager = FileManager.default
        let home = fileManager.temporaryDirectory
            .appendingPathComponent("vendirsync-git-home-\(UUID().uuidString)")
        try fileManager.createDirectory(
            at: home,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? fileManager.removeItem(at: home) }
        return try body(environment(inherited: inherited, home: home))
    }
}

#endif
