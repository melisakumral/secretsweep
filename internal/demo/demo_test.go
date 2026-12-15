package demo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melisakumral/secretsweep/internal/scan"
)

func scanStage(t *testing.T, dir string, stage int) *scan.Result {
	t.Helper()
	if err := Write(dir, stage); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Scan([]string{dir}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func open(res *scan.Result) map[string]bool {
	m := map[string]bool{}
	for _, f := range res.Findings {
		if f.Open() {
			m[f.Fingerprint] = true
		}
	}
	return m
}

func TestStagesGrowThenFix(t *testing.T) {
	dir := t.TempDir()
	first := scanStage(t, dir, 0)
	if n := len(open(first)); n != 0 {
		t.Errorf("stage 0 should only hold examples, got %d open: %+v", n, first.Findings)
	}
	suppressed := 0
	for _, f := range first.Findings {
		if f.Suppressed != "" {
			suppressed++
		}
	}
	if suppressed < 3 {
		t.Errorf("stage 0 suppressed %d examples, want at least 3", suppressed)
	}
	prev := open(first)
	var counts []int
	for s := 1; s < len(Stages); s++ {
		cur := open(scanStage(t, dir, s))
		counts = append(counts, len(cur))
		fixed := 0
		for fp := range prev {
			if !cur[fp] {
				fixed++
			}
		}
		if s == len(Stages)-1 && fixed != 1 {
			t.Errorf("last stage should fix exactly one finding, fixed %d", fixed)
		}
		prev = cur
	}
	if counts[0] >= counts[1] || counts[1] >= counts[2] {
		t.Errorf("open findings should grow over the first stages: %v", counts)
	}
}

func TestEveryRuleKindAppears(t *testing.T) {
	res := scanStage(t, t.TempDir(), len(Stages)-1)
	rulesSeen := map[string]bool{}
	for _, f := range res.Findings {
		rulesSeen[f.RuleID] = true
	}
	for _, id := range []string{"aws-access-key-id", "aws-secret-access-key", "github-token", "slack-webhook",
		"google-api-key", "npm-token", "sendgrid-api-key", "url-credentials", "jwt", "private-key", scan.EntropyRule} {
		if !rulesSeen[id] {
			t.Errorf("demo has no %s finding", id)
		}
	}
}

func TestDocumentationHostsOnly(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, len(Stages)-1); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, field := range strings.FieldsFunc(string(b), func(r rune) bool {
			return (r < '0' || r > '9') && r != '.'
		}) {
			parts := strings.Split(field, ".")
			if len(parts) != 4 {
				continue
			}
			ip := strings.Join(parts[:3], ".")
			if ip != "192.0.2" && ip != "198.51.100" && ip != "203.0.113" && ip != "127.0.0" {
				t.Errorf("%s: address %s outside the documentation ranges", p, field)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWriteRange(t *testing.T) {
	if err := Write(t.TempDir(), len(Stages)); err == nil {
		t.Error("stage out of range accepted")
	}
	if err := Write(t.TempDir(), -1); err == nil {
		t.Error("negative stage accepted")
	}
}
