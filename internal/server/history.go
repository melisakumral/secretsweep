package server

import (
	"time"

	"github.com/melisakumral/secretsweep/internal/report"
	"github.com/melisakumral/secretsweep/internal/scan"
)

// Run summarises one scan for the history view.
type Run struct {
	ID         int            `json:"id"`
	At         time.Time      `json:"at"`
	Label      string         `json:"label"`
	Files      int            `json:"files"`
	Lines      int            `json:"lines"`
	Open       int            `json:"open"`
	BySeverity map[string]int `json:"by_severity"`
	Suppressed int            `json:"suppressed"`
	New        int            `json:"new"`
	Fixed      int            `json:"fixed"`
	DurationMS int64          `json:"duration_ms"`
}

// History keeps the most recent runs and the open fingerprints of the
// last one, to count new and fixed findings.
type History struct {
	max    int
	next   int
	runs   []Run
	last   map[string]bool
	primed bool
}

// NewHistory keeps up to max runs (default 50).
func NewHistory(max int) *History {
	if max <= 0 {
		max = 50
	}
	return &History{max: max, next: 1}
}

// Add records a scan result and returns the run.
func (h *History) Add(res *scan.Result, label string, at time.Time) Run {
	s := report.Summarize(res)
	cur := map[string]bool{}
	for _, f := range res.Findings {
		if f.Open() {
			cur[f.Fingerprint] = true
		}
	}
	r := Run{
		ID: h.next, At: at, Label: label, Files: s.Files, Lines: s.Lines, Open: s.Open,
		BySeverity: s.BySeverity, Suppressed: s.Suppressed, DurationMS: s.DurationMS,
	}
	h.next++
	for fp := range cur {
		if !h.last[fp] {
			r.New++
		}
	}
	if h.primed {
		for fp := range h.last {
			if !cur[fp] {
				r.Fixed++
			}
		}
	}
	h.last, h.primed = cur, true
	h.runs = append(h.runs, r)
	if len(h.runs) > h.max {
		h.runs = append([]Run(nil), h.runs[len(h.runs)-h.max:]...)
	}
	return r
}

// Runs returns a copy of the recorded runs, oldest first.
func (h *History) Runs() []Run { return append([]Run(nil), h.runs...) }
