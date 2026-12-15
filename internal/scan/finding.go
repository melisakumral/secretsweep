// Package scan walks files line by line and reports values that match a
// credential rule or look random enough to be one.
package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/melisakumral/secretsweep/internal/rules"
)

// Finding is one suspected secret.
type Finding struct {
	RuleID      string         `json:"rule"`
	Description string         `json:"description"`
	Severity    rules.Severity `json:"severity"`
	File        string         `json:"file"`
	Line        int            `json:"line"`
	Column      int            `json:"column"`
	Redacted    string         `json:"value"`
	Entropy     float64        `json:"entropy"`
	Fingerprint string         `json:"fingerprint"`
	// Suppressed holds the reason the value was judged an example or a
	// reference; suppressed findings never fail a scan.
	Suppressed string `json:"suppressed,omitempty"`
	Note       string `json:"note,omitempty"`
	// Baselined is set when the fingerprint is in the baseline file.
	Baselined bool `json:"baselined,omitempty"`
	// Secret is the raw value. It never leaves the process.
	Secret string `json:"-"`
}

// Open reports whether the finding needs attention: it is neither a
// suppressed example nor already accepted in the baseline.
func (f Finding) Open() bool { return f.Suppressed == "" && !f.Baselined }

// Fingerprint identifies a secret in a file independently of its line, so
// that a baseline survives edits elsewhere in the file. Only a hash of the
// value is kept.
func Fingerprint(rule, file, secret string) string {
	h := sha256.New()
	h.Write([]byte(rule))
	h.Write([]byte{0})
	h.Write([]byte(file))
	h.Write([]byte{0})
	h.Write([]byte(secret))
	return hex.EncodeToString(h.Sum(nil))[:20]
}

// Redact keeps the first four bytes of a value, enough to recognise the
// provider prefix, and masks the rest.
func Redact(s string) string {
	if strings.HasPrefix(s, "-----BEGIN") {
		return s
	}
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	n := len(s) - 4
	if n > 16 {
		n = 16
	}
	return s[:4] + strings.Repeat("*", n)
}

// Sort orders findings: open before suppressed or baselined, then by
// severity (most urgent first), file, line and column.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Open() != b.Open() {
			return a.Open()
		}
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Column < b.Column
	})
}
