package rules

import (
	"crypto/sha256"
	"strings"
	"testing"
)

// noise returns n deterministic base62 characters. Test credentials are
// assembled from a prefix and noise at run time so that no complete,
// provider-shaped value is stored in the repository.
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

func upper(seed string, n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	s := noise(seed, n)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(alphabet[int(s[i])%len(alphabet)])
	}
	return b.String()
}

func byID(t *testing.T, id string) *Rule {
	t.Helper()
	for _, r := range Builtin() {
		if r.ID == id {
			return &r
		}
	}
	t.Fatalf("no rule %q", id)
	return nil
}

func TestBuiltinMatches(t *testing.T) {
	cases := []struct {
		rule, line, secret string
	}{
		{"aws-access-key-id", `aws_access_key_id = ` + "AK" + "IA" + upper("a", 16), "AK" + "IA" + upper("a", 16)},
		{"aws-secret-access-key", `AWS_SECRET_ACCESS_KEY="` + noise("b", 40) + `"`, noise("b", 40)},
		{"github-token", `token: ` + "gh" + "p_" + noise("c", 36), "gh" + "p_" + noise("c", 36)},
		{"github-fine-grained-token", "github" + "_pat_" + noise("d", 82), "github" + "_pat_" + noise("d", 82)},
		{"gitlab-token", "gl" + "pat-" + noise("e", 20), "gl" + "pat-" + noise("e", 20)},
		{"stripe-secret-key", `stripe.key = "` + "sk" + "_live_" + noise("f", 24) + `"`, "sk" + "_live_" + noise("f", 24)},
		{"slack-token", "xo" + "xb-" + "1234567890-" + noise("g", 24), "xo" + "xb-" + "1234567890-" + noise("g", 24)},
		{"slack-webhook", "https://hooks.slack.com/services/T" + upper("h", 8) + "/B" + upper("i", 8) + "/" + noise("j", 24), "T" + upper("h", 8) + "/B" + upper("i", 8) + "/" + noise("j", 24)},
		{"google-api-key", `key=` + "A" + "Iza" + noise("k", 35), "A" + "Iza" + noise("k", 35)},
		{"sendgrid-api-key", "S" + "G." + noise("l", 22) + "." + noise("m", 43), "S" + "G." + noise("l", 22) + "." + noise("m", 43)},
		{"npm-token", "//registry/:_authToken=" + "np" + "m_" + noise("n", 36), "np" + "m_" + noise("n", 36)},
		{"url-credentials", "postgres://app:s3cr3tPw@db.example.com:5432/app", "s3cr3tPw"},
		{"jwt", "Authorization: Bearer eyJ" + noise("o", 20) + ".eyJ" + noise("p", 30) + "." + noise("q", 30), "eyJ" + noise("o", 20) + ".eyJ" + noise("p", 30) + "." + noise("q", 30)},
		{"password-assignment", `db_password = "Tr0ub4dor&3"`, "Tr0ub4dor&3"},
		{"secret-assignment", `CLIENT_SECRET=` + noise("r", 32), noise("r", 32)},
		{"private-key", "-----BEGIN RSA " + "PRIVATE KEY-----", "-----BEGIN RSA " + "PRIVATE KEY-----"},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		r := byID(t, c.rule)
		seen[c.rule] = true
		ms := r.Find(c.line, strings.ToLower(c.line))
		if len(ms) != 1 {
			t.Errorf("%s: %d matches in %q", c.rule, len(ms), c.line)
			continue
		}
		if ms[0].Secret != c.secret {
			t.Errorf("%s: secret %q, want %q", c.rule, ms[0].Secret, c.secret)
		}
		if c.line[ms[0].Start:ms[0].End] != ms[0].Secret {
			t.Errorf("%s: offsets do not cover the secret", c.rule)
		}
	}
	for _, r := range Builtin() {
		if !seen[r.ID] {
			t.Errorf("rule %s has no test case", r.ID)
		}
	}
}

func TestBuiltinRejects(t *testing.T) {
	cases := []struct{ rule, line string }{
		{"aws-access-key-id", "AKIA" + "AAAAAAAAAAAAAAAA"}, // too regular
		{"github-token", "ghp_short"},
		{"secret-assignment", `token = "aaaaaaaaaaaaaaaaaaaa"`},
		{"password-assignment", `password = os.Getenv("DB_PASSWORD")`},
		{"url-credentials", "https://example.com/path"},
	}
	for _, c := range cases {
		r := byID(t, c.rule)
		if ms := r.Find(c.line, strings.ToLower(c.line)); len(ms) != 0 {
			t.Errorf("%s matched %q: %+v", c.rule, c.line, ms)
		}
	}
}

func TestBuiltinUnique(t *testing.T) {
	ids := map[string]bool{}
	for _, r := range Builtin() {
		if ids[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		ids[r.ID] = true
		if r.Severity < Low || r.Severity > Critical {
			t.Errorf("%s: bad severity", r.ID)
		}
		for _, k := range r.Keywords {
			if k != strings.ToLower(k) {
				t.Errorf("%s: keyword %q must be lower case", r.ID, k)
			}
		}
	}
}

func TestSeverity(t *testing.T) {
	for _, s := range []Severity{Low, Medium, High, Critical} {
		p, err := ParseSeverity(strings.ToUpper(s.String()))
		if err != nil || p != s {
			t.Errorf("round trip %v: %v %v", s, p, err)
		}
		b, _ := s.MarshalJSON()
		var back Severity
		if err := back.UnmarshalJSON(b); err != nil || back != s {
			t.Errorf("json round trip %v: %v %v", s, back, err)
		}
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Error("unknown severity accepted")
	}
	if Low.Lower() != Low || Critical.Lower() != High {
		t.Error("Lower")
	}
	if Severity(9).String() != "unknown" {
		t.Error("unknown name")
	}
}
