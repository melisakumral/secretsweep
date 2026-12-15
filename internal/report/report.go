// Package report renders scan results as a table, JSON or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/melisakumral/secretsweep/internal/rules"
	"github.com/melisakumral/secretsweep/internal/scan"
)

// Formats lists the supported output formats.
var Formats = []string{"table", "json", "markdown"}

// Options controls which findings are shown.
type Options struct {
	// ShowSuppressed also lists examples, placeholders and baselined
	// findings, each with the reason it does not count.
	ShowSuppressed bool
}

// Summary counts the findings of a scan.
type Summary struct {
	Files      int            `json:"files"`
	Lines      int            `json:"lines"`
	Open       int            `json:"open"`
	BySeverity map[string]int `json:"by_severity"`
	Suppressed int            `json:"suppressed"`
	Baselined  int            `json:"baselined"`
	DurationMS int64          `json:"duration_ms"`
}

// Summarize counts the findings in res.
func Summarize(res *scan.Result) Summary {
	s := Summary{
		Files: len(res.Files), Lines: res.Lines, DurationMS: res.Duration.Milliseconds(),
		BySeverity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0},
	}
	for _, f := range res.Findings {
		switch {
		case f.Suppressed != "":
			s.Suppressed++
		case f.Baselined:
			s.Baselined++
		default:
			s.Open++
			s.BySeverity[f.Severity.String()]++
		}
	}
	return s
}

func shown(res *scan.Result, o Options) []scan.Finding {
	out := make([]scan.Finding, 0, len(res.Findings))
	for _, f := range res.Findings {
		if f.Open() || o.ShowSuppressed {
			out = append(out, f)
		}
	}
	return out
}

func status(f scan.Finding) string {
	switch {
	case f.Suppressed != "":
		return "suppressed: " + f.Suppressed
	case f.Baselined:
		return "baselined"
	}
	return "open"
}

// Write renders res in the given format.
func Write(w io.Writer, format string, res *scan.Result, o Options) error {
	switch strings.ToLower(format) {
	case "table", "":
		return writeTable(w, res, o)
	case "json":
		return writeJSON(w, res, o)
	case "markdown", "md":
		return writeMarkdown(w, res, o)
	}
	return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
}

// Line is the one-line summary printed under a table.
func (s Summary) Line() string {
	if s.Open == 0 {
		return fmt.Sprintf("no open findings in %d files (%d lines); %d suppressed, %d baselined, %dms",
			s.Files, s.Lines, s.Suppressed, s.Baselined, s.DurationMS)
	}
	var parts []string
	for _, sev := range []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low} {
		if n := s.BySeverity[sev.String()]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	noun := "findings"
	if s.Open == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d open %s (%s) in %d files (%d lines); %d suppressed, %d baselined, %dms",
		s.Open, noun, strings.Join(parts, ", "), s.Files, s.Lines, s.Suppressed, s.Baselined, s.DurationMS)
}

func writeTable(w io.Writer, res *scan.Result, o Options) error {
	fs := shown(res, o)
	if len(fs) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		header := "SEVERITY\tRULE\tLOCATION\tVALUE\tENTROPY\tFINGERPRINT"
		if o.ShowSuppressed {
			header += "\tSTATUS"
		}
		_, _ = fmt.Fprintln(tw, header)
		for _, f := range fs {
			row := fmt.Sprintf("%s\t%s\t%s:%d:%d\t%s\t%.2f\t%s", f.Severity, f.RuleID, f.File, f.Line, f.Column, f.Redacted, f.Entropy, f.Fingerprint)
			if o.ShowSuppressed {
				row += "\t" + status(f)
			}
			_, _ = fmt.Fprintln(tw, row)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(w)
	}
	_, err := fmt.Fprintln(w, Summarize(res).Line())
	return err
}

type jsonReport struct {
	Root     string         `json:"root"`
	Summary  Summary        `json:"summary"`
	Skipped  map[string]int `json:"skipped"`
	Findings []scan.Finding `json:"findings"`
}

func writeJSON(w io.Writer, res *scan.Result, o Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{Root: res.Root, Summary: Summarize(res), Skipped: res.Skipped, Findings: shown(res, o)})
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "`", "'", "\n", " ").Replace(s)
}

func writeMarkdown(w io.Writer, res *scan.Result, o Options) error {
	s := Summarize(res)
	var b strings.Builder
	b.WriteString("# secretsweep report\n\n")
	fmt.Fprintf(&b, "Scanned `%s`: %d files, %d lines in %dms.\n\n", mdEscape(res.Root), s.Files, s.Lines, s.DurationMS)
	b.WriteString("| Open | Critical | High | Medium | Low | Suppressed | Baselined |\n")
	b.WriteString("|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d |\n\n", s.Open,
		s.BySeverity["critical"], s.BySeverity["high"], s.BySeverity["medium"], s.BySeverity["low"], s.Suppressed, s.Baselined)
	fs := shown(res, o)
	if len(fs) == 0 {
		b.WriteString("No open findings.\n")
	} else {
		b.WriteString("| Severity | Rule | Location | Value | Entropy | Status |\n")
		b.WriteString("|---|---|---|---|---:|---|\n")
		for _, f := range fs {
			fmt.Fprintf(&b, "| %s | %s | `%s:%d` | `%s` | %.2f | %s |\n",
				f.Severity, f.RuleID, mdEscape(f.File), f.Line, mdEscape(f.Redacted), f.Entropy, status(f))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
