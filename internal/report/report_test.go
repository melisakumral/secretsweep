package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/secretsweep/internal/rules"
	"github.com/melisakumral/secretsweep/internal/scan"
)

func result() *scan.Result {
	return &scan.Result{
		Root:     "repo",
		Duration: 12 * time.Millisecond,
		Files:    []scan.File{{Path: "a.sh", Lines: 3}, {Path: "b|c.md", Lines: 2}},
		Lines:    5,
		Skipped:  map[string]int{"lock file": 1},
		Findings: []scan.Finding{
			{RuleID: "github-token", Severity: rules.Critical, File: "a.sh", Line: 2, Column: 7, Redacted: "ghp_****", Entropy: 4.81, Fingerprint: "fp1", Secret: "RAWVALUE1"},
			{RuleID: "jwt", Severity: rules.Medium, File: "a.sh", Line: 3, Column: 1, Redacted: "eyJh****", Entropy: 5.1, Fingerprint: "fp2", Baselined: true},
			{RuleID: "aws-access-key-id", Severity: rules.Critical, File: "b|c.md", Line: 1, Column: 1, Redacted: "AKIA****", Fingerprint: "fp3", Suppressed: "example value", Secret: "RAWVALUE3"},
		},
	}
}

func TestSummarize(t *testing.T) {
	s := Summarize(result())
	if s.Open != 1 || s.Suppressed != 1 || s.Baselined != 1 || s.BySeverity["critical"] != 1 || s.BySeverity["medium"] != 0 {
		t.Errorf("summary %+v", s)
	}
	if !strings.HasPrefix(s.Line(), "1 open finding (1 critical) in 2 files") {
		t.Errorf("line %q", s.Line())
	}
	if !strings.HasPrefix((Summary{Files: 3}).Line(), "no open findings in 3 files") {
		t.Error("clean summary line")
	}
}

func TestTable(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "table", result(), Options{}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "a.sh:2:7") || strings.Contains(out, "jwt") || strings.Contains(out, "STATUS") {
		t.Errorf("table:\n%s", out)
	}
	b.Reset()
	_ = Write(&b, "table", result(), Options{ShowSuppressed: true})
	if !strings.Contains(b.String(), "suppressed: example value") || !strings.Contains(b.String(), "baselined") {
		t.Errorf("table with suppressed:\n%s", b.String())
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "json", result(), Options{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "RAWVALUE") {
		t.Fatal("raw secret in JSON output")
	}
	var got struct {
		Summary  Summary `json:"summary"`
		Findings []struct {
			Rule     string `json:"rule"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].Severity != "critical" || got.Summary.Open != 1 {
		t.Errorf("json %+v", got)
	}
}

func TestMarkdown(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "md", result(), Options{ShowSuppressed: true}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"# secretsweep report", "| 1 | 1 | 0 | 0 | 0 | 1 | 1 |", "`b\\|c.md:1`", "suppressed: example value"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q:\n%s", want, out)
		}
	}
	b.Reset()
	empty := &scan.Result{Root: "x"}
	_ = Write(&b, "markdown", empty, Options{})
	if !strings.Contains(b.String(), "No open findings.") {
		t.Error("empty markdown")
	}
	if err := Write(&b, "xml", empty, Options{}); err == nil {
		t.Error("unknown format accepted")
	}
}
