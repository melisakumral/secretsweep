package scan

import "testing"

func TestPlaceholder(t *testing.T) {
	cases := []struct {
		secret  string
		generic bool
		want    string
	}{
		{"AKIAIOSFODNN7EXAMPLE", false, "example value"},
		{"sk_test_abc", false, "example value"},
		{"your_api_key_here", true, "example value"},
		{"xxxxxxxxxxxxxxxx", false, "example value"},
		{"aaaaaaaaaaaaaaaaaaaa", false, "repeated characters"},
		{"ab12ab12ab12ab12", false, "repeated characters"},
		{"Qabcdefghij9Zk", false, "sequential characters"},
		{"123e4567-e89b-12d3-a456-426614174000", false, "uuid"},
		{"${DB_PASSWORD}", true, "variable reference"},
		{"$TOKEN", true, "variable reference"},
		{"%API_KEY%", true, "variable reference"},
		{"<api-key>", true, "variable reference"},
		{"{{ .Values.secret }}", true, "variable reference"},
		{"settings.stripe_secret_key", true, "variable reference"},
		{"process.env.STRIPE_KEY", true, "variable reference"},
		{"`+dbPass+`", true, "code expression"},
		{"'+password+'", true, "code expression"},
		{"${DB_PASSWORD}", false, ""},
		{"q8Zr2LmX0vTn5WcB7yPa", false, ""},
		{"Tr0ub4dor&3", true, ""},
	}
	for _, c := range cases {
		if got := Placeholder(c.secret, c.generic); got != c.want {
			t.Errorf("Placeholder(%q, %v) = %q, want %q", c.secret, c.generic, got, c.want)
		}
	}
}

func TestInlineAndDigest(t *testing.T) {
	if !InlineAllowed(`key = "abc" // secretsweep:allow`) || InlineAllowed("key = 1") {
		t.Error("InlineAllowed")
	}
	if !Digest(`"integrity": "sha512-abc"`) || Digest("token = abc") {
		t.Error("Digest")
	}
}

func TestTestPath(t *testing.T) {
	yes := []string{"testdata/a.env", "pkg/x_test.go", "web/app.spec.ts", "src/__tests__/a.js", "a/fixtures/b.json", "lib/util.test.js"}
	no := []string{"cmd/main.go", "latest/config.yaml", "contest.go", "attestation/key.pem"}
	for _, p := range yes {
		if !TestPath(p) {
			t.Errorf("TestPath(%q) = false", p)
		}
	}
	for _, p := range no {
		if TestPath(p) {
			t.Errorf("TestPath(%q) = true", p)
		}
	}
}
