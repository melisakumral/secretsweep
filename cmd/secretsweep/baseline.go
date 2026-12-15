package main

import (
	"fmt"
	"io"
	"time"

	"github.com/melisakumral/secretsweep/internal/baseline"
	"github.com/melisakumral/secretsweep/internal/scan"
)

func init() {
	register(command{
		name:    "baseline",
		usage:   "baseline [flags] [path ...]",
		summary: "accept the current findings so that scans report only new ones",
		run:     runBaseline,
	})
}

func runBaseline(args []string, stdout, stderr io.Writer) error {
	var sf scanFlags
	fs := newFlagSet("baseline", stderr)
	sf.bind(fs)
	out := fs.String("o", "", "baseline file to write (default <path>/"+scan.BaselineName+")")
	paths, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	opts, err := sf.options()
	if err != nil {
		return err
	}
	res, err := scan.Scan(paths, opts)
	if err != nil {
		return err
	}
	if *out == "" {
		*out = defaultBaseline(paths)
	}
	b := baseline.FromFindings(res.Findings, time.Now())
	if err := b.Save(*out); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "wrote %d fingerprints to %s (hashes only, no secret values)\n", len(b.Entries), *out)
	return nil
}
