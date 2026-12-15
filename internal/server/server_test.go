package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/secretsweep/internal/baseline"
	"github.com/melisakumral/secretsweep/internal/demo"
	"github.com/melisakumral/secretsweep/internal/scan"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newServer(t *testing.T, stage int) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	if err := demo.Write(dir, stage); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Paths: []string{dir}, Addr: "127.0.0.1:0", Token: "tok", Poll: -1, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rescan("test", time.Now()); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func get(t *testing.T, h http.Handler, target string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestCheckBind(t *testing.T) {
	ok := []string{"127.0.0.1:7979", "[::1]:7979", "localhost:7979"}
	for _, a := range ok {
		if err := CheckBind(a, false); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"0.0.0.0:7979", ":7979", "203.0.113.5:7979", "example.com:80"} {
		if err := CheckBind(a, false); err == nil {
			t.Errorf("%s accepted without -allow-remote", a)
		}
		if err := CheckBind(a, true); err != nil {
			t.Errorf("%s with allow-remote: %v", a, err)
		}
	}
	if err := CheckBind("nonsense", true); err == nil {
		t.Error("bad address accepted")
	}
	if _, err := New(Config{Paths: []string{"."}, Addr: "0.0.0.0:1"}); err == nil {
		t.Error("New accepted a remote address")
	}
	if _, err := New(Config{Addr: "127.0.0.1:1"}); err == nil {
		t.Error("New accepted no paths")
	}
}

func TestTokenGuardAndHeaders(t *testing.T) {
	s, _ := newServer(t, 1)
	h := s.Handler()
	if rec := get(t, h, "/api/state", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d", rec.Code)
	}
	if rec := get(t, h, "/api/state?token=nope", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", rec.Code)
	}
	for _, hdr := range []map[string]string{{TokenHeader: "tok"}, {"Authorization": "Bearer tok"}} {
		if rec := get(t, h, "/api/state", hdr); rec.Code != http.StatusOK {
			t.Errorf("%v: %d", hdr, rec.Code)
		}
	}
	rec := get(t, h, "/api/state?token=tok", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-cache" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("headers %v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Error("no CSP")
	}
	if rec := get(t, h, "/", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Errorf("index: %d", rec.Code)
	}
	if tk, err := NewToken(); err != nil || len(tk) != 32 {
		t.Errorf("NewToken %q %v", tk, err)
	}
}

func TestStateHasNoRawSecrets(t *testing.T) {
	s, _ := newServer(t, len(demo.Stages)-1)
	rec := get(t, s.Handler(), "/api/state?token=tok", nil)
	var st State
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Summary.Open == 0 || len(st.Files) == 0 || len(st.Rules) < 10 || len(st.History) != 1 {
		t.Errorf("state: open=%d files=%d rules=%d history=%d", st.Summary.Open, len(st.Files), len(st.Rules), len(st.History))
	}
	for _, f := range s.State().Findings {
		if f.Secret != "" && !strings.HasPrefix(f.Secret, "-----BEGIN") && strings.Contains(rec.Body.String(), f.Secret) {
			t.Fatalf("raw secret of %s in state JSON", f.RuleID)
		}
	}
	var hot *FileView
	for i := range st.Files {
		if st.Files[i].Path == "config/settings.py" {
			hot = &st.Files[i]
		}
	}
	if hot == nil || hot.Max != "critical" || hot.Open < 2 || len(hot.Spark) == 0 {
		t.Errorf("settings.py view %+v", hot)
	}
}

func TestFileView(t *testing.T) {
	s, _ := newServer(t, len(demo.Stages)-1)
	h := s.Handler()
	rec := get(t, h, "/api/file?token=tok&path="+url.QueryEscape("config/settings.py"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("file: %d %s", rec.Code, rec.Body)
	}
	var d FileDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Lines) != len(d.Heat) || len(d.Lines) < 10 || len(d.Findings) < 2 {
		t.Errorf("detail lines=%d heat=%d findings=%d", len(d.Lines), len(d.Heat), len(d.Findings))
	}
	for _, f := range s.State().Findings {
		if f.File == "config/settings.py" && strings.Contains(rec.Body.String(), f.Secret) {
			t.Fatalf("raw %s value in file view", f.RuleID)
		}
	}
	key := get(t, h, "/api/file?token=tok&path="+url.QueryEscape("deploy/keys/deploy_ed25519"), nil)
	if strings.Count(key.Body.String(), "**********") < 6 {
		t.Errorf("private key body not hidden: %s", key.Body)
	}
	for _, p := range []string{"../../etc/passwd", "missing.txt", ""} {
		rec := get(t, h, "/api/file?token=tok&path="+url.QueryEscape(p), nil)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
			t.Errorf("path %q: %d", p, rec.Code)
		}
	}
}

func TestRescanHistoryAndBaseline(t *testing.T) {
	dir := t.TempDir()
	if err := demo.Write(dir, 1); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Scan([]string{dir}, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	bpath := filepath.Join(t.TempDir(), "base.json")
	if err := baseline.FromFindings(res.Findings, time.Now()).Save(bpath); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Paths: []string{dir}, Baseline: bpath, Addr: "127.0.0.1:0", Token: "tok", Poll: -1, Logger: quiet(), Project: "shop", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Rescan("one", time.Now())
	if st := s.State(); st.Summary.Open != 0 || st.Summary.Baselined == 0 || st.Project != "shop" || !st.Demo {
		t.Errorf("baselined state %+v", st.Summary)
	}
	if err := demo.Write(dir, 2); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/rescan?token=tok", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rescan %d", rec.Code)
	}
	st := s.State()
	if len(st.History) != 2 || st.History[1].New != 3 || st.History[1].Label != "manual rescan" || st.Version != 2 {
		t.Errorf("history %+v", st.History)
	}
}

func TestHistoryCounts(t *testing.T) {
	h := NewHistory(2)
	mk := func(fps ...string) *scan.Result {
		r := &scan.Result{}
		for _, fp := range fps {
			r.Findings = append(r.Findings, scan.Finding{Fingerprint: fp})
		}
		return r
	}
	now := time.Now()
	if r := h.Add(mk("a", "b"), "1", now); r.New != 2 || r.Fixed != 0 {
		t.Errorf("first %+v", r)
	}
	if r := h.Add(mk("b", "c"), "2", now); r.New != 1 || r.Fixed != 1 {
		t.Errorf("second %+v", r)
	}
	h.Add(mk(), "3", now)
	runs := h.Runs()
	if len(runs) != 2 || runs[0].Label != "2" || runs[1].Fixed != 2 || runs[1].ID != 3 {
		t.Errorf("runs %+v", runs)
	}
}

func TestSpark(t *testing.T) {
	if got := Spark([]float64{1, 2}, 4); len(got) != 2 {
		t.Errorf("short %v", got)
	}
	heat := make([]float64, 100)
	heat[73] = 5
	got := Spark(heat, 10)
	if len(got) != 10 || got[7] != 5 {
		t.Errorf("spark %v", got)
	}
}

func TestEventsAndWatch(t *testing.T) {
	dir := t.TempDir()
	if err := demo.Write(dir, 0); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Paths: []string{dir}, Addr: "127.0.0.1:0", Token: "tok", Poll: 20 * time.Millisecond, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Rescan("start", time.Now())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	resp, err := http.Get("http://" + ln.Addr().String() + "/api/events?token=tok")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("content type %q", ct)
	}
	lines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	waitFor := func(want string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					t.Fatalf("stream closed waiting for %q", want)
				}
				if strings.Contains(l, want) {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %q", want)
			}
		}
	}
	waitFor(`"version":1`)
	// Adding a file triggers a rescan through the watcher.
	if err := os.WriteFile(filepath.Join(dir, "new.env"), []byte("TOKEN=abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(`"version":2`)
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
}
