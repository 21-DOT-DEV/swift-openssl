// snippet.hide
import OpenSSL
// snippet.end

// Report the OpenSSL build linked at runtime.
// The string begins with "OpenSSL 4." followed by the minor/patch version
// and the build date — e.g. "OpenSSL 4.1.1 1 Dec 2026".
//
// Cross-reference the minor/patch number against
// https://www.openssl.org/news/vulnerabilities.html before shipping
// a release build.
print(SSL.versionString)
