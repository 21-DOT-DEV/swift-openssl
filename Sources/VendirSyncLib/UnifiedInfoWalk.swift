// UnifiedInfoWalk — the recursive source-closure walk over OpenSSL's
// `%unified_info` build graph, in pure Swift over the decoded dump.
//
// Ported rule-for-rule from the closure extractor the pipeline once
// carried as a Perl script. The walk is a custom recursion rather than
// upstream's OpenSSL::Config::Query::get_sources, because that walker
// serves source distribution — it substitutes each generated file with
// the template that generates it, naming pbkdf1.c.in where the vendored
// tree carries the generated pbkdf1.c. This walk keeps every leaf at the
// path the build consumes: end products recurse through their source
// entries — objects to their sources, intermediate archives to their
// objects — and through static libraries named in DEPEND, and a node
// with no further source entries is a leaf at its own path, generated
// .c files included under their generated paths. Generator templates
// never enter the walk at all. What the scan consumes is the .c subset
// of the leaf set.
//
// The two roots are load-bearing: upstream builds the legacy provider as
// a loadable module, and rooting there would pull module-only sources
// into a closure they must stay outside.
//
// Cycles terminate by memoization — the closure is a least-fixpoint
// computation, so a revisited node contributing nothing further is the
// correct semantics, matching the extractor's `%seen` guard exactly.

import Foundation

public enum UnifiedInfoWalk {
    /// The recursive .c closure rooted at `libcrypto` and `libssl`.
    /// `sources` and `depends` are the decoded `%unified_info` maps;
    /// nodes absent from either contribute no entries of that kind.
    public static func productionClosure(
        sources: [String: [String]],
        depends: [String: [String]]
    ) -> Set<String> {
        var seen = Set<String>()
        var leaves = Set<String>()

        func walk(_ node: String) {
            guard seen.insert(node).inserted else { return }

            // Static libraries named in DEPEND are part of the end
            // product even though they are not SOURCE entries — upstream
            // attaches libcommon.a to libdefault.a exactly this way.
            for dependency in depends[node] ?? [] where dependency.hasSuffix(".a") {
                walk(dependency)
            }

            guard let nodeSources = sources[node], !nodeSources.isEmpty else {
                leaves.insert(node)
                return
            }
            for child in nodeSources {
                walk(child)
            }
        }

        walk("libcrypto")
        walk("libssl")

        return Set(leaves.filter { $0.hasSuffix(".c") })
    }
}
