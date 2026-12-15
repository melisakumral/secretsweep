package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/melisakumral/secretsweep/internal/baseline"
	"github.com/melisakumral/secretsweep/internal/report"
	"github.com/melisakumral/secretsweep/internal/rules"
	"github.com/melisakumral/secretsweep/internal/scan"
)

func init() {
	register(command{
		name:    "scan",
		usage:   "scan [flags] [path ...]",
		summary: "scan files and directories for secrets (default .)",
		run:     runScan,
	})
}

func runScan(args []string, stdout, stderr io.Writer) error {
	var sf scanFlags
	fs := newFlagSet("scan", stderr)
	sf.bind(fs)
	format := fs.String("format", "table", "output format: "+strings.Join(report.Formats, ", "))
	basePath := fs.String("baseline", "", "baseline file of accepted findings (default <path>/"+scan.BaselineName+" when present)")
	noBase := fs.Bool("no-baseline", false, "ignore any baseline file")
	failOn := fs.String("fail-on", "low", "lowest severity that makes the exit status 1, or 'none'")
	showAll := fs.Bool("show-suppressed", false, "also list examples, placeholders and baselined findings")
	paths, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	threshold := rules.Severity(0)
	if *failOn != "none" {
		if threshold, err = rules.ParseSeverity(*failOn); err != nil {
			return err
		}
	}
	opts, err := sf.options()
	if err != nil {
		return err
	}
	res, err := scan.Scan(paths, opts)
	if err != nil {
		return err
	}
	if !*noBase {
		p, explicit := *basePath, *basePath != ""
		if !explicit {
			p = defaultBaseline(paths)
		}
		var b *baseline.File
		if explicit {
			b, err = baseline.Load(p)
		} else {
			b, err = baseline.LoadOptional(p)
		}
		if err != nil {
			return err
		}
		known, stale := b.Apply(res.Findings)
		scan.Sort(res.Findings)
		if known > 0 || len(stale) > 0 {
			_, _ = fmt.Fprintf(stderr, "baseline %s: %d known, %d no longer present\n", p, known, len(stale))
		}
	}
	if err := report.Write(stdout, *format, res, report.Options{ShowSuppressed: *showAll}); err != nil {
		return err
	}
	if threshold == 0 {
		return nil
	}
	for _, f := range res.Findings {
		if f.Open() && f.Severity >= threshold {
			return exitError{code: exitFindings}
		}
	}
	return nil
}
