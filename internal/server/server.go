// Package server hosts the secretsweep dashboard: the embedded UI, a JSON
// API and a server-sent event stream, behind a token guard. It listens on
// loopback only unless remote access is explicitly allowed, and makes no
// outbound connections.
package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/melisakumral/secretsweep/internal/baseline"
	"github.com/melisakumral/secretsweep/internal/rules"
	"github.com/melisakumral/secretsweep/internal/scan"
)

// TokenHeader carries the access token on API requests.
const TokenHeader = "X-Secretsweep-Token" // #nosec G101 -- a header name, not a credential

// Limits of the file view.
const (
	maxViewLines = 5000
	maxViewWidth = 400
)

// Config configures a Server.
type Config struct {
	Paths       []string
	Options     scan.Options
	Baseline    string // optional baseline file, re-read on every scan
	Project     string // display name
	Demo        bool
	Addr        string
	Token       string // random when empty
	AllowRemote bool
	Poll        time.Duration // tree poll interval (default 2s); negative disables
	Logger      *slog.Logger
}

// Server is the dashboard server.
type Server struct {
	cfg Config
	det *scan.Detector

	mu      sync.RWMutex
	res     *scan.Result
	scanErr string
	version int
	history *History
	subs    map[chan string]struct{}
}

// New validates the configuration. Call Rescan before serving to load the
// first result.
func New(cfg Config) (*Server, error) {
	if len(cfg.Paths) == 0 {
		return nil, errors.New("server: nothing to scan")
	}
	if err := CheckBind(cfg.Addr, cfg.AllowRemote); err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		t, err := NewToken()
		if err != nil {
			return nil, err
		}
		cfg.Token = t
	}
	if cfg.Options.Rules == nil {
		cfg.Options.Rules = rules.Builtin()
	}
	if cfg.Poll == 0 {
		cfg.Poll = 2 * time.Second
	}
	if cfg.Project == "" {
		cfg.Project = cfg.Paths[0]
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return &Server{
		cfg:     cfg,
		det:     scan.NewDetector(cfg.Options.Rules, true),
		history: NewHistory(50),
		subs:    map[chan string]struct{}{},
	}, nil
}

// Token returns the access token.
func (s *Server) Token() string { return s.cfg.Token }

// NewToken returns a random 128-bit hex token.
func NewToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CheckBind refuses non-loopback listen addresses unless allowRemote is set.
func CheckBind(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote || host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: the dashboard binds to loopback only; pass -allow-remote to expose it", addr)
	}
	return nil
}

// Rescan scans the configured paths, records the run under label at the
// given time and notifies connected dashboards.
func (s *Server) Rescan(label string, at time.Time) error {
	res, err := scan.Scan(s.cfg.Paths, s.cfg.Options)
	if err == nil && s.cfg.Baseline != "" {
		var b *baseline.File
		if b, err = baseline.LoadOptional(s.cfg.Baseline); err == nil {
			b.Apply(res.Findings)
			scan.Sort(res.Findings)
		}
	}
	s.mu.Lock()
	s.version++
	v := s.version
	if err != nil {
		s.scanErr = err.Error()
	} else {
		res.Started = at
		s.res, s.scanErr = res, ""
		s.history.Add(res, label, at)
	}
	s.mu.Unlock()
	if err != nil {
		s.cfg.Logger.Warn("scan failed", "err", err)
	} else {
		s.cfg.Logger.Info("scanned", "label", label, "files", len(res.Files), "findings", len(res.Findings), "version", v)
	}
	s.broadcast(fmt.Sprintf("event: scan\ndata: {\"version\":%d}\n\n", v))
	return err
}

func (s *Server) broadcast(msg string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- msg:
		default: // a slow client misses an event and catches up on the next
		}
	}
}

// State builds the current dashboard state.
func (s *Server) State() State {
	s.mu.RLock()
	res, errText, v := s.res, s.scanErr, s.version
	hist := s.history.Runs()
	s.mu.RUnlock()
	st := BuildState(res, s.cfg.Options.Rules)
	st.Version, st.Error, st.History = v, errText, hist
	st.Project, st.Demo = s.cfg.Project, s.cfg.Demo
	return st
}

// FileDetail is a scanned file with secrets masked, for the file view.
type FileDetail struct {
	Path      string         `json:"path"`
	Lines     []string       `json:"lines"`
	Heat      []float64      `json:"heat"`
	Findings  []scan.Finding `json:"findings"`
	Truncated bool           `json:"truncated"`
}

// File returns the masked contents of a file from the latest scan. Only
// files that were part of the scan can be read.
func (s *Server) File(rel string) (*FileDetail, error) {
	s.mu.RLock()
	res := s.res
	s.mu.RUnlock()
	if res == nil {
		return nil, os.ErrNotExist
	}
	var file *scan.File
	for i := range res.Files {
		if res.Files[i].Path == rel {
			file = &res.Files[i]
			break
		}
	}
	if file == nil {
		return nil, os.ErrNotExist
	}
	d := &FileDetail{Path: rel, Heat: file.Heat, Findings: []scan.Finding{}}
	var secrets []scan.Finding
	for _, f := range res.Findings {
		if f.File == rel {
			d.Findings = append(d.Findings, f)
			secrets = append(secrets, f)
		}
	}
	fh, err := os.Open(file.Abs) // #nosec G304 -- only paths recorded by the scan are opened
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	n := 0
	inKey := false
	for sc.Scan() {
		n++
		if n > maxViewLines {
			d.Truncated = true
			break
		}
		line := sc.Text()
		switch {
		case strings.Contains(line, "-----BEGIN") && strings.Contains(line, "PRIVATE KEY"):
			inKey = true
		case strings.Contains(line, "-----END"):
			inKey = false
		case inKey:
			// Key material between the armour lines is never shown.
			d.Lines = append(d.Lines, strings.Repeat("*", min(len(line), 64)))
			continue
		}
		d.Lines = append(d.Lines, s.mask(rel, n, line, secrets))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(d.Heat) > len(d.Lines) {
		d.Heat = d.Heat[:len(d.Lines)]
	}
	return d, nil
}

// mask replaces every known or freshly detected secret on the line with
// its redacted form, then shortens the line for display.
func (s *Server) mask(rel string, n int, line string, known []scan.Finding) string {
	line = strings.TrimRight(line, "\r")
	for _, f := range known {
		if f.Secret != "" {
			line = strings.ReplaceAll(line, f.Secret, f.Redacted)
		}
	}
	for _, f := range s.det.Line(rel, n, line) {
		line = strings.ReplaceAll(line, f.Secret, f.Redacted)
	}
	if len(line) > maxViewWidth {
		line = line[:maxViewWidth] + "..."
	}
	return line
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		panic(err) // the embedded tree is fixed at build time
	}
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	mux.Handle("GET /api/state", s.guard(http.HandlerFunc(s.handleState)))
	mux.Handle("GET /api/file", s.guard(http.HandlerFunc(s.handleFile)))
	mux.Handle("POST /api/rescan", s.guard(http.HandlerFunc(s.handleRescan)))
	mux.Handle("GET /api/events", s.guard(http.HandlerFunc(s.handleEvents)))
	return headers(mux)
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		next.ServeHTTP(w, r)
	})
}

// guard accepts the token from the header, a bearer token or, for
// EventSource which cannot set headers, the token query parameter.
func (s *Server) guard(next http.Handler) http.Handler {
	want := []byte(s.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(TokenHeader)
		if got == "" {
			got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.State())
}

func (s *Server) handleFile(w http.ResponseWriter, r *http.Request) {
	rel := r.URL.Query().Get("path")
	if rel == "" || len(rel) > 1024 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path is required"})
		return
	}
	d, err := s.File(rel)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not a scanned file"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read file"})
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleRescan(w http.ResponseWriter, _ *http.Request) {
	if err := s.Rescan("manual rescan", time.Now()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"version": s.State().Version})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	ch := make(chan string, 4)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	v := s.version
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()
	_, _ = fmt.Fprintf(w, "retry: 3000\nevent: scan\ndata: {\"version\":%d}\n\n", v)
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = fmt.Fprint(w, msg)
		case t := <-ping.C:
			_, _ = fmt.Fprintf(w, "event: ping\ndata: {\"now\":%q}\n\n", t.UTC().Format(time.RFC3339))
		}
		fl.Flush()
	}
}

// Watch polls the scanned tree and rescans when a file is added, removed
// or modified. It returns when ctx is done.
func (s *Server) Watch(ctx context.Context) {
	if s.cfg.Poll < 0 {
		return
	}
	last := scan.Stamp(s.cfg.Paths)
	t := time.NewTicker(s.cfg.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if cur := scan.Stamp(s.cfg.Paths); cur != last {
				last = cur
				_ = s.Rescan("files changed", time.Now())
			}
		}
	}
}

// Serve serves on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go s.Watch(ctx)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	}
}
