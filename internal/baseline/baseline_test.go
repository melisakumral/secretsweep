package baseline

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/secretsweep/internal/scan"
)

func findings() []scan.Finding {
	return []scan.Finding{
		{RuleID: "github-token", File: "b.sh", Line: 4, Fingerprint: scan.Fingerprint("github-token", "b.sh", "one")},
		{RuleID: "jwt", File: "a.js", Line: 9, Fingerprint: scan.Fingerprint("jwt", "a.js", "two")},
		{RuleID: "jwt", File: "a.js", Line: 12, Fingerprint: scan.Fingerprint("jwt", "a.js", "two")}, // same value again
		{RuleID: "aws-access-key-id", File: "README.md", Line: 1, Fingerprint: "ffffffffffffffffffff", Suppressed: "example value"},
	}
}

func TestFromFindings(t *testing.T) {
	now := time.Date(2026, 3, 1, 10, 0, 0, 500, time.FixedZone("x", 3600))
	b := FromFindings(findings(), now)
	if len(b.Entries) != 2 {
		t.Fatalf("entries %+v", b.Entries)
	}
	if b.Entries[0].File != "a.js" || b.Entries[1].File != "b.sh" {
		t.Errorf("not sorted: %+v", b.Entries)
	}
	if !b.Generated.Equal(now.UTC().Truncate(time.Second)) || b.Version != Version {
		t.Errorf("header %+v", b)
	}
}

func TestRoundTripAndApply(t *testing.T) {
	b := FromFindings(findings()[:1], time.Now())
	var buf bytes.Buffer
	if err := b.Write(&buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "one") {
		t.Error("baseline leaks a secret value")
	}
	back, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	fs := findings()
	known, stale := back.Apply(fs)
	if known != 1 || len(stale) != 0 {
		t.Errorf("known=%d stale=%v", known, stale)
	}
	if !fs[0].Baselined || fs[1].Baselined || fs[3].Baselined {
		t.Errorf("marks %+v", fs)
	}
	open := 0
	for _, f := range fs {
		if f.Open() {
			open++
		}
	}
	if open != 2 {
		t.Errorf("open after baseline = %d, want 2", open)
	}
	// A fixed secret leaves its entry stale.
	_, stale = back.Apply(fs[1:])
	if len(stale) != 1 || stale[0].Rule != "github-token" {
		t.Errorf("stale %+v", stale)
	}
}

func TestReadErrors(t *testing.T) {
	for _, in := range []string{`{`, `{"version": 7}`, `{"version": 1, "entries": [{"fingerprint": "abc"}]}`} {
		if _, err := Read(strings.NewReader(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, scan.BaselineName)
	b, err := LoadOptional(p)
	if err != nil || len(b.Entries) != 0 {
		t.Fatalf("missing file: %+v %v", b, err)
	}
	if err := FromFindings(findings(), time.Now()).Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || len(got.Entries) != 2 {
		t.Fatalf("load: %+v %v", got, err)
	}
	if !got.Contains(findings()[1].Fingerprint) || got.Contains("nope") {
		t.Error("Contains")
	}
	if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOptional(p); err == nil {
		t.Error("corrupt file accepted")
	}
}
