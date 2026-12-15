package server

import (
	"time"

	"github.com/melisakumral/secretsweep/internal/report"
	"github.com/melisakumral/secretsweep/internal/rules"
	"github.com/melisakumral/secretsweep/internal/scan"
)

// State is what the dashboard renders.
type State struct {
	Version   int            `json:"version"`
	Project   string         `json:"project"`
	Demo      bool           `json:"demo"`
	ScannedAt time.Time      `json:"scanned_at"`
	Summary   report.Summary `json:"summary"`
	Skipped   map[string]int `json:"skipped"`
	Findings  []scan.Finding `json:"findings"`
	Files     []FileView     `json:"files"`
	Rules     []RuleView     `json:"rules"`
	History   []Run          `json:"history"`
	Error     string         `json:"error,omitempty"`
}

// FileView is a scanned file with a compressed heat profile.
type FileView struct {
	Path       string    `json:"path"`
	Lines      int       `json:"lines"`
	Open       int       `json:"open"`
	Suppressed int       `json:"suppressed"`
	Max        string    `json:"max,omitempty"` // highest open severity
	Spark      []float64 `json:"spark"`
}

// RuleView is a rule with its hit counts in the latest scan.
type RuleView struct {
	ID          string         `json:"id"`
	Description string         `json:"description"`
	Severity    rules.Severity `json:"severity"`
	Pattern     string         `json:"pattern"`
	Hits        int            `json:"hits"`
	Suppressed  int            `json:"suppressed"`
}

// SparkBuckets is the number of cells in a file's heat profile.
const SparkBuckets = 48

// Spark compresses a per-line heat series to at most n buckets, keeping
// the maximum of each bucket so that a single hot line stays visible.
func Spark(heat []float64, n int) []float64 {
	if len(heat) <= n {
		return append([]float64{}, heat...)
	}
	out := make([]float64, n)
	for i, h := range heat {
		b := i * n / len(heat)
		if h > out[b] {
			out[b] = h
		}
	}
	return out
}

// BuildState assembles the dashboard state from a scan.
func BuildState(res *scan.Result, rs []rules.Rule) State {
	st := State{Findings: []scan.Finding{}, Files: []FileView{}, Skipped: map[string]int{}}
	if res == nil {
		return st
	}
	st.ScannedAt = res.Started
	st.Summary = report.Summarize(res)
	st.Skipped = res.Skipped
	st.Findings = res.Findings
	type counts struct{ open, supp int }
	perFile := map[string]*FileView{}
	perRule := map[string]*counts{}
	for _, f := range res.Files {
		perFile[f.Path] = &FileView{Path: f.Path, Lines: f.Lines, Spark: Spark(f.Heat, SparkBuckets)}
	}
	for _, f := range res.Findings {
		c := perRule[f.RuleID]
		if c == nil {
			c = &counts{}
			perRule[f.RuleID] = c
		}
		fv := perFile[f.File]
		if f.Suppressed != "" || f.Baselined {
			c.supp++
			if fv != nil {
				fv.Suppressed++
			}
			continue
		}
		c.open++
		if fv != nil {
			fv.Open++
			if s, _ := rules.ParseSeverity(fv.Max); f.Severity > s {
				fv.Max = f.Severity.String()
			}
		}
	}
	for _, f := range res.Files {
		st.Files = append(st.Files, *perFile[f.Path])
	}
	add := func(id, desc string, sev rules.Severity, pattern string) {
		v := RuleView{ID: id, Description: desc, Severity: sev, Pattern: pattern}
		if c := perRule[id]; c != nil {
			v.Hits, v.Suppressed = c.open, c.supp
		}
		st.Rules = append(st.Rules, v)
	}
	for _, r := range rs {
		add(r.ID, r.Description, r.Severity, r.Pattern.String())
	}
	add(scan.EntropyRule, "Random-looking assigned value; medium when the line names a secret", rules.Low, "entropy analysis")
	return st
}
