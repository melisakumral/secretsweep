package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/melisakumral/secretsweep/internal/demo"
	"github.com/melisakumral/secretsweep/internal/logging"
	"github.com/melisakumral/secretsweep/internal/scan"
	"github.com/melisakumral/secretsweep/internal/server"
)

func init() {
	register(command{
		name:    "serve",
		usage:   "serve [flags] [path ...]",
		summary: "open the dashboard on 127.0.0.1 with live rescans",
		run:     runServe,
	})
}

// serveCtx lets tests stop the server; it is a signal context otherwise.
var serveCtx = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// serveListening is called with the dashboard URL once serving starts.
var serveListening = func(string) {}

func runServe(args []string, stdout, stderr io.Writer) error {
	var sf scanFlags
	fs := newFlagSet("serve", stderr)
	sf.bind(fs)
	addr := fs.String("addr", "127.0.0.1:7979", "listen address")
	token := fs.String("token", os.Getenv("SECRETSWEEP_TOKEN"), "access token (default: $SECRETSWEEP_TOKEN, else random and printed at start)")
	allowRemote := fs.Bool("allow-remote", false, "allow listening on a non-loopback address")
	demoMode := fs.Bool("demo", false, "serve a generated demo project from a temporary directory")
	basePath := fs.String("baseline", "", "baseline file of accepted findings (default <path>/"+scan.BaselineName+" when present)")
	poll := fs.Duration("poll", 2*time.Second, "how often to check the tree for changes (0 disables)")
	level := fs.String("log-level", "info", "log level: debug, info, warn, error")
	asJSON := fs.Bool("log-json", false, "write logs as JSON")
	paths, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	log, err := logging.New(stderr, *level, *asJSON)
	if err != nil {
		return err
	}
	// Refuse a remote bind before touching the disk.
	if err := server.CheckBind(*addr, *allowRemote); err != nil {
		return err
	}
	opts, err := sf.options()
	if err != nil {
		return err
	}
	project := ""
	if *demoMode {
		if len(paths) > 0 {
			return fmt.Errorf("-demo takes no paths")
		}
		dir, err := os.MkdirTemp("", "secretsweep-demo-")
		if err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(dir) }()
		paths, project = []string{dir}, demo.Project
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	if project == "" {
		if abs, err := filepath.Abs(paths[0]); err == nil {
			project = filepath.Base(abs)
		}
	}
	if *basePath == "" && !*demoMode {
		*basePath = defaultBaseline(paths)
	}
	interval := *poll
	if interval <= 0 {
		interval = -1
	}
	srv, err := server.New(server.Config{
		Paths: paths, Options: opts, Baseline: *basePath, Project: project, Demo: *demoMode,
		Addr: *addr, Token: *token, AllowRemote: *allowRemote, Poll: interval, Logger: log,
	})
	if err != nil {
		return err
	}
	if *demoMode {
		if err := seedDemo(srv, paths[0], time.Now()); err != nil {
			return err
		}
	} else if err := srv.Rescan("startup", time.Now()); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s/?token=%s#/overview", ln.Addr(), srv.Token())
	_, _ = fmt.Fprintf(stdout, "secretsweep dashboard: %s\n", url)
	log.Info("serving", "addr", ln.Addr().String(), "paths", paths, "demo", *demoMode)
	serveListening(url)
	ctx, stop := serveCtx()
	defer stop()
	return srv.Serve(ctx, ln)
}

// seedDemo replays the demo project's history: each stage is written and
// scanned, dated a day or so apart and ending now.
func seedDemo(srv *server.Server, dir string, now time.Time) error {
	n := len(demo.Stages)
	for i, label := range demo.Stages {
		if err := demo.Write(dir, i); err != nil {
			return err
		}
		at := now.Add(-time.Duration(n-1-i) * 26 * time.Hour).Add(-time.Duration((n-1-i)*37) * time.Minute)
		if err := srv.Rescan(label, at); err != nil {
			return err
		}
	}
	return nil
}
