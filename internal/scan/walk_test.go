package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tree(t *testing.T) string {
	root := t.TempDir()
	tok := "gh" + "p_" + noise("walk", 36)
	write(t, root, "main.go", "package main\n\nfunc main() {}\n")
	write(t, root, "deploy/ci.sh", "#!/bin/sh\r\nexport GITHUB_TOKEN="+tok+"\r\n")
	write(t, root, "README.md", "Use AKIAIOSFODNN7EXAMPLE in examples.\n")
	write(t, root, "node_modules/lib/index.js", "const t = '"+tok+"'\n")
	write(t, root, "go.sum", "example.com/x v1.0.0 h1:"+noise("sum", 43)+"=\n")
	write(t, root, "logo.png", "\x89PNG"+tok)
	write(t, root, "data.bin", "abc\x00"+tok)
	write(t, root, "big.txt", strings.Repeat("a", 300)+"\n")
	write(t, root, "generated/out.txt", tok+"\n")
	write(t, root, BaselineName, `{"entries":[]}`)
	return root
}

func TestScanTree(t *testing.T) {
	root := tree(t)
	res, err := Scan([]string{root}, Options{MaxSize: 200, Exclude: []string{"generated/"}})
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]File{}
	for _, f := range res.Files {
		paths[f.Path] = f
	}
	for _, want := range []string{"main.go", "deploy/ci.sh", "README.md"} {
		if _, ok := paths[want]; !ok {
			t.Errorf("%s not scanned (files %v)", want, res.Files)
		}
	}
	if len(paths) != 3 {
		t.Errorf("scanned %d files: %v", len(paths), res.Files)
	}
	wantSkips := map[string]int{"lock file": 2, "binary or generated": 2, "too large": 1}
	for k, v := range wantSkips {
		if res.Skipped[k] != v {
			t.Errorf("skipped[%q] = %d, want %d (%v)", k, res.Skipped[k], v, res.Skipped)
		}
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if f := res.Findings[0]; f.RuleID != "github-token" || f.File != "deploy/ci.sh" || f.Line != 2 {
		t.Errorf("first finding %+v", f)
	}
	if f := res.Findings[1]; f.Suppressed == "" {
		t.Errorf("example key not suppressed: %+v", f)
	}
	if paths["deploy/ci.sh"].Findings != 1 || paths["README.md"].Findings != 0 {
		t.Error("per-file open counts")
	}
	if ci := paths["deploy/ci.sh"]; ci.Lines != 2 || len(ci.Heat) != 2 || ci.Heat[1] < 4 {
		t.Errorf("heat %+v", ci)
	}
	if res.Lines != 2+3+1 || res.Bytes == 0 {
		t.Errorf("totals lines=%d bytes=%d", res.Lines, res.Bytes)
	}
}

func TestScanSingleFileAndMissing(t *testing.T) {
	root := tree(t)
	p := filepath.Join(root, "deploy", "ci.sh")
	res, err := Scan([]string{p}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || res.Files[0].Path != filepath.ToSlash(filepath.Clean(p)) {
		t.Errorf("files %+v", res.Files)
	}
	if _, err := Scan([]string{filepath.Join(root, "nope")}, Options{}); err == nil {
		t.Error("missing path accepted")
	}
}

func TestExcluded(t *testing.T) {
	cases := []struct {
		rel  string
		glob string
		want bool
	}{
		{"a/b/c.env", "*.env", true},
		{"a/b/c.env", "a/*/c.env", true},
		{"docs/x.md", "docs/", true},
		{"src/docs/x.md", "docs/", true},
		{"docsite/x.md", "docs/", false},
		{"main.go", "*.py", false},
	}
	for _, c := range cases {
		if got := excluded(c.rel, []string{c.glob}); got != c.want {
			t.Errorf("excluded(%q, %q) = %v", c.rel, c.glob, got)
		}
	}
}

func TestStampChanges(t *testing.T) {
	root := tree(t)
	a := Stamp([]string{root})
	if a != Stamp([]string{root}) {
		t.Error("stamp not stable")
	}
	write(t, root, "new.txt", "hello\n")
	if a == Stamp([]string{root}) {
		t.Error("stamp did not change after adding a file")
	}
}

func TestReaderLongLine(t *testing.T) {
	line := strings.Repeat("x", 10000) + "\n"
	f, _, err := Reader("long.txt", strings.NewReader(line), NewDetector(nil, true), 100)
	if err != nil || f.Lines != 1 {
		t.Errorf("long line: %+v %v", f, err)
	}
}
