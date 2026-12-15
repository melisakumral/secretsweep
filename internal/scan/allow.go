package scan

import (
	"regexp"
	"strings"
)

// AllowMarker on a line suppresses every finding on that line.
const AllowMarker = "secretsweep:allow"

// Words that mark a documentation or test value rather than a credential.
// AWS publishes AKIAIOSFODNN7EXAMPLE as its sample key ID, for instance.
var exampleWords = []string{
	"example", "sample", "dummy", "fake", "placeholder", "changeme", "change_me",
	"your_", "your-", "yourkey", "redacted", "xxxx", "test", "mock", "insert",
	"replace", "notreal", "not_real", "not-real", "lorem", "foobar",
}

var (
	varRef     = regexp.MustCompile(`^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|<[^<>]+>|\{\{.*\}\}|\$\(.*\))$`)
	dottedName = regexp.MustCompile(`^[A-Za-z_][A-Za-z_]*(?:\.[A-Za-z_][A-Za-z_]*)+$`)
	uuid       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Placeholder explains why secret looks like an example or a reference
// rather than a real credential, or returns "" when it looks real.
// generic is true for assignment-style rules, whose values are often
// variable references.
func Placeholder(secret string, generic bool) string {
	low := strings.ToLower(secret)
	for _, w := range exampleWords {
		if strings.Contains(low, w) {
			return "example value"
		}
	}
	if distinct(secret) < 5 {
		return "repeated characters"
	}
	for _, seq := range []string{"abcdefgh", "12345678", "87654321", "qwertyui"} {
		if strings.Contains(low, seq) {
			return "sequential characters"
		}
	}
	if uuid.MatchString(secret) {
		return "uuid"
	}
	if generic {
		if varRef.MatchString(secret) {
			return "variable reference"
		}
		if strings.ContainsAny(secret, "`") || strings.Contains(secret, "\"+") || strings.Contains(secret, "+\"") || strings.Contains(secret, "'+") || strings.Contains(secret, "+'") {
			return "code expression"
		}
		if dottedName.MatchString(secret) || strings.Contains(low, "getenv") || strings.Contains(low, "process.env") {
			return "variable reference"
		}
	}
	return ""
}

func distinct(s string) int {
	var seen [256]bool
	n := 0
	for i := 0; i < len(s); i++ {
		if !seen[s[i]] {
			seen[s[i]] = true
			n++
		}
	}
	return n
}

// InlineAllowed reports whether the line carries the allow marker.
func InlineAllowed(line string) bool {
	return strings.Contains(line, AllowMarker)
}

// Digest reports whether the line names a checksum, hash or integrity
// value, which are random by design but not secret.
func Digest(lowerLine string) bool {
	for _, w := range []string{"sha1", "sha256", "sha512", "md5", "checksum", "integrity", "digest", "hash"} {
		if strings.Contains(lowerLine, w) {
			return true
		}
	}
	return false
}

// TestPath reports whether a slash-separated path belongs to tests or
// fixtures. Findings there are kept but ranked one level lower.
func TestPath(p string) bool {
	low := "/" + strings.ToLower(p)
	for _, dir := range []string{"/testdata/", "/test/", "/tests/", "/fixtures/", "/__tests__/", "/mocks/", "/spec/"} {
		if strings.Contains(low, dir) {
			return true
		}
	}
	base := low[strings.LastIndex(low, "/")+1:]
	return strings.Contains(base, "_test.") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.")
}
