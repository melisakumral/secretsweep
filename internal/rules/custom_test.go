package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := `[
	  {"id": "acme-key", "description": "ACME internal key", "severity": "high",
	   "pattern": "acme_([a-z0-9]{12})", "keywords": [" ACME_ "]},
	  {"id": "plain", "pattern": "PLAIN-[0-9]+"}
	]`
	rs, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 {
		t.Fatalf("got %d rules", len(rs))
	}
	if rs[0].Severity != High || rs[0].Keywords[0] != "acme_" {
		t.Errorf("first rule: %+v", rs[0])
	}
	if rs[1].Severity != Medium {
		t.Errorf("default severity: %v", rs[1].Severity)
	}
	line := "x = acme_abc123def456"
	ms := rs[0].Find(line, strings.ToLower(line))
	if len(ms) != 1 || ms[0].Secret != "abc123def456" {
		t.Errorf("custom match: %+v", ms)
	}
}

func TestParseErrors(t *testing.T) {
	bad := map[string]string{
		"syntax":    `[{`,
		"bad id":    `[{"id": "Bad ID", "pattern": "x"}]`,
		"duplicate": `[{"id": "aa", "pattern": "x"}, {"id": "aa", "pattern": "y"}]`,
		"empty":     `[{"id": "aa"}]`,
		"regexp":    `[{"id": "aa", "pattern": "("}]`,
		"severity":  `[{"id": "aa", "pattern": "x", "severity": "dire"}]`,
		"unknown":   `[{"id": "aa", "pattern": "x", "colour": "red"}]`,
	}
	for name, in := range bad {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted %s", name, in)
		}
	}
}

func TestLoadFileMergeDisable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(`[{"id":"jwt","pattern":"JWT","severity":"critical"},{"id":"extra","pattern":"E"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	custom, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	base := Builtin()
	all := Merge(base, custom)
	if len(all) != len(base)+1 {
		t.Fatalf("merge: %d rules", len(all))
	}
	for _, r := range all {
		if r.ID == "jwt" && r.Severity != Critical {
			t.Error("custom rule did not replace the built-in one")
		}
	}
	if len(base) != len(Builtin()) || base[len(base)-1].ID == "extra" {
		t.Error("merge modified its input")
	}
	less, err := Disable(all, []string{"extra", "jwt"})
	if err != nil || len(less) != len(base)-1 {
		t.Errorf("disable: %d %v", len(less), err)
	}
	if _, err := Disable(all, []string{"nope"}); err == nil {
		t.Error("unknown id accepted")
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}
