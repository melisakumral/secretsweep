package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/melisakumral/secretsweep/internal/rules"
	"github.com/melisakumral/secretsweep/internal/scan"
)

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("secretsweep "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseArgs parses flags that may appear before or after positional
// arguments, and returns the positional ones.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// listFlag collects a repeatable or comma-separated string flag.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// ruleFlags selects the rule set.
type ruleFlags struct {
	file    string
	disable listFlag
}

func (r *ruleFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&r.file, "rules", "", "JSON file with extra rules (same id replaces a built-in rule)")
	fs.Var(&r.disable, "disable", "rule ids to turn off (repeatable or comma-separated)")
}

func (r *ruleFlags) load() ([]rules.Rule, error) {
	set := rules.Builtin()
	if r.file != "" {
		custom, err := rules.LoadFile(r.file)
		if err != nil {
			return nil, err
		}
		set = rules.Merge(set, custom)
	}
	return rules.Disable(set, r.disable)
}

// scanFlags configures a scan.
type scanFlags struct {
	ruleFlags
	exclude   listFlag
	noEntropy bool
	maxSize   int64
}

func (s *scanFlags) bind(fs *flag.FlagSet) {
	s.ruleFlags.bind(fs)
	fs.Var(&s.exclude, "exclude", "glob of paths to skip, e.g. '*.pem' or 'docs/' (repeatable)")
	fs.BoolVar(&s.noEntropy, "no-entropy", false, "report only rule matches, not random-looking values")
	fs.Int64Var(&s.maxSize, "max-size", 2<<20, "skip files larger than this many bytes")
}

func (s *scanFlags) options() (scan.Options, error) {
	rs, err := s.load()
	if err != nil {
		return scan.Options{}, err
	}
	return scan.Options{Rules: rs, NoEntropy: s.noEntropy, Exclude: s.exclude, MaxSize: s.maxSize}, nil
}

// defaultBaseline is the baseline path next to the scanned tree: inside
// the first path when it is a directory, else in the working directory.
func defaultBaseline(paths []string) string {
	if len(paths) > 0 {
		if fi, err := os.Stat(paths[0]); err == nil && fi.IsDir() { // #nosec G703 -- a path the user asked to scan
			return filepath.Join(paths[0], scan.BaselineName)
		}
	}
	return scan.BaselineName
}
