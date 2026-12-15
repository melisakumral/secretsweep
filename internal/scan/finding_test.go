package scan

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/melisakumral/secretsweep/internal/rules"
)

// noise returns n deterministic base62 characters; test credentials are
// built from a prefix plus noise at run time so the repository holds no
// complete provider-shaped value.
func noise(seed string, n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	sum := sha256.Sum256([]byte(seed))
	for b.Len() < n {
		for _, c := range sum {
			if b.Len() == n {
				break
			}
			b.WriteByte(alphabet[int(c)%len(alphabet)])
		}
		sum = sha256.Sum256(sum[:])
	}
	return b.String()
}

func TestFingerprint(t *testing.T) {
	a := Fingerprint("r", "a.go", "s1")
	if len(a) != 20 {
		t.Errorf("length %d", len(a))
	}
	if a != Fingerprint("r", "a.go", "s1") {
		t.Error("not stable")
	}
	for _, other := range []string{Fingerprint("q", "a.go", "s1"), Fingerprint("r", "b.go", "s1"), Fingerprint("r", "a.go", "s2"), Fingerprint("ra", ".go", "s1")} {
		if other == a {
			t.Error("collision between distinct inputs")
		}
	}
	if strings.Contains(a, "s1") {
		t.Error("fingerprint leaks the value")
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"short":                          "*****",
		"abcdefghij":                     "abcd******",
		"ghp_" + strings.Repeat("Z", 36): "ghp_" + strings.Repeat("*", 16),
		"-----BEGIN PRIVATE KEY-----":    "-----BEGIN PRIVATE KEY-----",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSortAndOpen(t *testing.T) {
	fs := []Finding{
		{Severity: rules.Low, File: "a", Line: 1},
		{Severity: rules.Critical, File: "b", Line: 9},
		{Severity: rules.Critical, File: "a", Line: 5, Column: 3},
		{Severity: rules.Critical, File: "a", Line: 5, Column: 1},
	}
	Sort(fs)
	order := []string{}
	for _, f := range fs {
		order = append(order, f.Severity.String()+":"+f.File)
	}
	if strings.Join(order, ",") != "critical:a,critical:a,critical:b,low:a" || fs[0].Column != 1 {
		t.Errorf("order %v", order)
	}
	if !(Finding{}).Open() || (Finding{Suppressed: "x"}).Open() || (Finding{Baselined: true}).Open() {
		t.Error("Open")
	}
}

func TestSortOpenFirst(t *testing.T) {
	fs := []Finding{
		{Severity: rules.Critical, File: "a", Suppressed: "example value"},
		{Severity: rules.Low, File: "b"},
	}
	Sort(fs)
	if fs[0].File != "b" {
		t.Errorf("suppressed critical ranked above open low: %+v", fs)
	}
}
