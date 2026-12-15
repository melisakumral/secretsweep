package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// startServe runs the serve command in the background and returns the
// dashboard URL and a function that stops it.
func startServe(t *testing.T, args ...string) (string, func() int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	oldCtx, oldListen := serveCtx, serveListening
	urls := make(chan string, 1)
	serveCtx = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	serveListening = func(u string) { urls <- u }
	t.Cleanup(func() { serveCtx, serveListening = oldCtx, oldListen })
	codes := make(chan int, 1)
	go func() {
		code, _, _ := runCLI(append([]string{"serve", "-addr", "127.0.0.1:0", "-log-level", "error"}, args...)...)
		codes <- code
	}()
	select {
	case u := <-urls:
		return u, func() int { cancel(); return <-codes }
	case code := <-codes:
		t.Fatalf("serve exited early with %d", code)
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not start")
	}
	return "", nil
}

func TestServeDemo(t *testing.T) {
	dash, stop := startServe(t, "-demo", "-token", "demo")
	u, err := url.Parse(dash)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("token") != "demo" || u.Fragment != "/overview" || !strings.HasPrefix(u.Host, "127.0.0.1:") {
		t.Errorf("url %s", dash)
	}
	resp, err := http.Get("http://" + u.Host + "/api/state?token=demo")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Project string `json:"project"`
		Demo    bool   `json:"demo"`
		History []struct {
			Label string `json:"label"`
		} `json:"history"`
		Summary struct {
			Open int `json:"open"`
		} `json:"summary"`
	}
	err = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Demo || st.Project != "storefront" || len(st.History) != 5 || st.Summary.Open == 0 {
		t.Errorf("demo state %+v", st)
	}
	if code := stop(); code != 0 {
		t.Errorf("exit %d", code)
	}
}

func TestServeProject(t *testing.T) {
	dir := project(t)
	dash, stop := startServe(t, "-poll", "0", dir)
	u, _ := url.Parse(dash)
	if len(u.Query().Get("token")) != 32 {
		t.Errorf("random token missing: %s", dash)
	}
	if code := stop(); code != 0 {
		t.Errorf("exit %d", code)
	}
}

func TestServeRefusesRemote(t *testing.T) {
	code, _, errOut := runCLI("serve", "-addr", "0.0.0.0:7979", "-demo")
	if code != exitUsage || !strings.Contains(errOut, "-allow-remote") {
		t.Errorf("remote bind: %d %s", code, errOut)
	}
	if code, _, _ := runCLI("serve", "-demo", "somewhere"); code != exitUsage {
		t.Errorf("-demo with a path: %d", code)
	}
}
