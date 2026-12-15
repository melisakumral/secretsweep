package entropy

import (
	"math"
	"strings"
	"testing"
)

func TestShannon(t *testing.T) {
	cases := []struct {
		in   string
		want float64
	}{
		{"", 0},
		{"aaaa", 0},
		{"ab", 1},
		{"abcd", 2},
		{"0123456789abcdef", 4},
	}
	for _, c := range cases {
		if got := Shannon(c.in); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("Shannon(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Charset{
		"":                  Other,
		"deadBEEF0123":      Hex,
		"Zm9vYmFy+/==":      Base64,
		"under_score-dash":  Base64,
		"has space":         Other,
		"dot.separated.jwt": Other,
	}
	for in, want := range cases {
		if got := Classify(in); got != want {
			t.Errorf("Classify(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsRandom(t *testing.T) {
	random := []string{
		"q8Zr2LmX0vTn5WcB7yPa3KdE9sHf",                                     // 28 mixed base64
		"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", // sha256 hex
	}
	for _, s := range random {
		if ok, h := IsRandom(s); !ok {
			t.Errorf("IsRandom(%q) = false (entropy %.2f)", s, h)
		}
	}
	plain := []string{
		"short1A",
		"thisisaverylongidentifiername",        // one case, no digits
		"ThisIsAVeryLongIdentifierName",        // two cases, no digits, low variety
		strings.Repeat("ab12", 10),             // repetitive
		"0000000000000000000000000000000000ff", // hex, low entropy
		"/usr/local/share/applications/foo.desktop",
	}
	for _, s := range plain {
		if ok, h := IsRandom(s); ok {
			t.Errorf("IsRandom(%q) = true (entropy %.2f)", s, h)
		}
	}
}

func TestThresholdOrder(t *testing.T) {
	if Threshold(Hex) >= Threshold(Base64) {
		t.Error("hex threshold must be below base64")
	}
	if !math.IsInf(Threshold(Other), 1) {
		t.Error("other alphabet must never be random")
	}
	if Hex.String() != "hex" || Base64.String() != "base64" || Other.String() != "other" {
		t.Error("charset names")
	}
}
