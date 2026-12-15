package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melisakumral/secretsweep/internal/scan"
)

// noise returns n deterministic base62 characters; credentials in tests
// are assembled at run time so none is stored whole in the repository.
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

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func project(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"app/settings.py": "DEBUG = False\nGITHUB_TOKEN = \"" + "gh" + "p_" + noise("cli", 36) + "\"\n",
		"README.md":       "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
		"web/app.js":      "const dbUrl = 'postgres://shop:" + noise("pw", 12) + "@db.example.com/shop';\n",
	}
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestUsageAndVersion(t *testing.T) {
	code, out, _ := runCLI()
	if code != 0 || !strings.Contains(out, "secretsweep scan") || !strings.Contains(out, "Exit status") {
		t.Errorf("usage: %d %s", code, out)
	}
	code, out, _ = runCLI("version")
	if code != 0 || !strings.HasPrefix(out, "secretsweep ") {
		t.Errorf("version: %d %s", code, out)
	}
	code, _, errOut := runCLI("frobnicate")
	if code != exitUsage || !strings.Contains(errOut, "unknown command") {
		t.Errorf("unknown: %d %s", code, errOut)
	}
	if code, _, _ := runCLI("scan", "-h"); code != 0 {
		t.Errorf("scan -h exit %d", code)
	}
}

func TestScanExitCodes(t *testing.T) {
	dir := project(t)
	code, out, _ := runCLI("scan", dir)
	if code != exitFindings {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if !strings.Contains(out, "github-token") || !strings.Contains(out, "url-credentials") || strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("output:\n%s", out)
	}
	if strings.Contains(out, noise("cli", 36)) {
		t.Fatal("raw token printed")
	}
	if code, _, _ := runCLI("scan", "-fail-on", "critical", "-disable", "github-token", dir); code != 0 {
		t.Errorf("fail-on critical without the token: exit %d", code)
	}
	if code, _, _ := runCLI("scan", "-fail-on", "none", dir); code != 0 {
		t.Errorf("fail-on none: exit %d", code)
	}
	if code, _, _ := runCLI("scan", "-fail-on", "dire", dir); code != exitUsage {
		t.Errorf("bad fail-on: exit %d", code)
	}
	if code, _, _ := runCLI("scan", filepath.Join(dir, "missing")); code != exitUsage {
		t.Errorf("missing path: exit %d", code)
	}
}

func TestScanJSONShowSuppressed(t *testing.T) {
	dir := project(t)
	_, out, _ := runCLI("scan", "-format", "json", "-show-suppressed", dir)
	var rep struct {
		Findings []scan.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var suppressed int
	for _, f := range rep.Findings {
		if f.Suppressed != "" {
			suppressed++
		}
	}
	if len(rep.Findings) != 3 || suppressed != 1 {
		t.Errorf("findings %+v", rep.Findings)
	}
}

func TestBaselineFlow(t *testing.T) {
	dir := project(t)
	code, out, _ := runCLI("baseline", dir)
	if code != 0 || !strings.Contains(out, "wrote 2 fingerprints") {
		t.Fatalf("baseline: %d %s", code, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, scan.BaselineName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), noise("cli", 36)) {
		t.Fatal("baseline holds a raw secret")
	}
	// Everything is known now: the scan passes and reports nothing open.
	code, out, errOut := runCLI("scan", dir)
	if code != 0 || !strings.Contains(out, "no open findings") || !strings.Contains(errOut, "2 known") {
		t.Fatalf("after baseline: %d\n%s\n%s", code, out, errOut)
	}
	// A new secret fails the scan again, and only it is listed.
	extra := filepath.Join(dir, "deploy.sh")
	if err := os.WriteFile(extra, []byte("NPM_TOKEN="+"np"+"m_"+noise("new", 36)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI("scan", dir)
	if code != exitFindings || !strings.Contains(out, "npm-token") || strings.Contains(out, "github-token") {
		t.Errorf("new finding: %d\n%s", code, out)
	}
	if code, _, _ := runCLI("scan", "-no-baseline", dir); code != exitFindings {
		t.Error("-no-baseline still applied the baseline")
	}
	if code, _, _ := runCLI("scan", "-baseline", filepath.Join(dir, "nope.json"), dir); code != exitUsage {
		t.Error("missing explicit baseline accepted")
	}
}

func TestRulesCommand(t *testing.T) {
	code, out, _ := runCLI("rules")
	if code != 0 || !strings.Contains(out, "aws-access-key-id") || !strings.Contains(out, scan.EntropyRule) {
		t.Errorf("rules: %d %s", code, out)
	}
	_, out, _ = runCLI("rules", "-format", "json")
	var views []map[string]any
	if err := json.Unmarshal([]byte(out), &views); err != nil || len(views) < 10 {
		t.Errorf("rules json: %v %d", err, len(views))
	}
	_, out, _ = runCLI("rules", "-format", "markdown")
	if !strings.Contains(out, "| `jwt` | medium |") {
		t.Errorf("rules markdown:\n%s", out)
	}
	_, out, _ = runCLI("rules", "-check", "key = AKIAIOSFODNN7EXAMPLE")
	if !strings.Contains(out, "aws-access-key-id") || !strings.Contains(out, "suppressed: example value") {
		t.Errorf("check: %s", out)
	}
	_, out, _ = runCLI("rules", "-check", "nothing here")
	if !strings.Contains(out, "no rule matched") {
		t.Errorf("check clean: %s", out)
	}
	if code, _, _ := runCLI("rules", "-format", "xml"); code != exitUsage {
		t.Error("bad format accepted")
	}
	custom := filepath.Join(t.TempDir(), "r.json")
	_ = os.WriteFile(custom, []byte(`[{"id":"acme","pattern":"ACME-[0-9]{6}","severity":"high"}]`), 0o600)
	_, out, _ = runCLI("rules", "-rules", custom, "-check", "id ACME-123456")
	if !strings.Contains(out, "high  acme") {
		t.Errorf("custom check: %s", out)
	}
}

func TestParseArgsInterleaved(t *testing.T) {
	fs := newFlagSet("x", &bytes.Buffer{})
	v := fs.Bool("v", false, "")
	pos, err := parseArgs(fs, []string{"a", "-v", "b"})
	if err != nil || !*v || strings.Join(pos, ",") != "a,b" {
		t.Errorf("pos=%v v=%v err=%v", pos, *v, err)
	}
	var l listFlag
	_ = l.Set("a, b,,c")
	if l.String() != "a,b,c" {
		t.Errorf("listFlag %q", l.String())
	}
}
