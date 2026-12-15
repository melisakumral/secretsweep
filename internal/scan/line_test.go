package scan

import (
	"testing"

	"github.com/melisakumral/secretsweep/internal/rules"
)

func detect(path, line string) []Finding {
	return NewDetector(rules.Builtin(), true).Line(path, 7, line)
}

func TestLineRule(t *testing.T) {
	key := "AK" + "IA" + "Q7RZ2M4XW9TB6PLN"
	fs := detect("config/app.py", `AWS_ACCESS_KEY_ID = "`+key+`"`)
	if len(fs) != 1 {
		t.Fatalf("got %+v", fs)
	}
	f := fs[0]
	if f.RuleID != "aws-access-key-id" || f.Severity != rules.Critical || f.Line != 7 || f.Column != 22 {
		t.Errorf("finding %+v", f)
	}
	if f.Secret != key || f.Redacted != key[:4]+"****************" || f.Suppressed != "" || !f.Open() {
		t.Errorf("value handling %+v", f)
	}
	if f.Fingerprint != Fingerprint("aws-access-key-id", "config/app.py", key) {
		t.Error("fingerprint")
	}
}

func TestLineDocumentationExample(t *testing.T) {
	fs := detect("README.md", "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
	if len(fs) != 1 || fs[0].Suppressed != "example value" || fs[0].Open() {
		t.Errorf("documentation key not suppressed: %+v", fs)
	}
}

func TestLineInlineAllowAndTestPath(t *testing.T) {
	tok := "gh" + "p_" + noise("allow", 36)
	fs := detect("ci/deploy.sh", "TOKEN="+tok+" # secretsweep:allow")
	if len(fs) != 1 || fs[0].Suppressed != "inline allow comment" {
		t.Errorf("inline allow: %+v", fs)
	}
	fs = detect("pkg/api_test.go", `tok := "`+tok+`"`)
	if len(fs) != 1 || fs[0].Severity != rules.High || fs[0].Note != "test path" {
		t.Errorf("test path: %+v", fs)
	}
}

func TestLineEntropy(t *testing.T) {
	val := noise("entropy", 32)
	fs := detect("conf.json", `"signing": "`+val+`",`)
	if len(fs) != 1 || fs[0].RuleID != EntropyRule || fs[0].Severity != rules.Low {
		t.Fatalf("entropy finding: %+v", fs)
	}
	fs = detect("conf.json", `"signing_secret_ref": "`+val+`",`)
	if len(fs) != 1 || fs[0].Severity != rules.Medium {
		t.Errorf("keyword should raise severity: %+v", fs)
	}
	fs = detect("deps.lock", `sha256 = "`+val+`"`)
	if len(fs) != 1 || fs[0].Suppressed != "checksum or digest" {
		t.Errorf("digest: %+v", fs)
	}
	if fs := detect("main.go", "call("+val+")"); len(fs) != 0 {
		t.Errorf("unassigned token reported: %+v", fs)
	}
	if fs := NewDetector(rules.Builtin(), false).Line("conf.json", 1, `"signing": "`+val+`"`); len(fs) != 0 {
		t.Errorf("entropy disabled but reported: %+v", fs)
	}
}

func TestLineNoDoubleReport(t *testing.T) {
	// The value matches both secret-assignment and the entropy check; it
	// must be reported once, by the more specific rule.
	val := noise("dup", 40)
	fs := detect("settings.py", `CLIENT_SECRET = "`+val+`"`)
	if len(fs) != 1 || fs[0].RuleID != "secret-assignment" {
		t.Errorf("got %+v", fs)
	}
	if fs := detect("main.go", "func main() {}"); len(fs) != 0 {
		t.Errorf("clean line reported: %+v", fs)
	}
}
