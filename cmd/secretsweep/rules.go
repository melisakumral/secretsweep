package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/melisakumral/secretsweep/internal/rules"
	"github.com/melisakumral/secretsweep/internal/scan"
)

func init() {
	register(command{
		name:    "rules",
		usage:   "rules [flags]",
		summary: "list the detection rules or test a value against them",
		run:     runRules,
	})
}

type ruleView struct {
	ID          string         `json:"id"`
	Severity    rules.Severity `json:"severity"`
	Description string         `json:"description"`
	Keywords    []string       `json:"keywords,omitempty"`
	MinEntropy  float64        `json:"min_entropy,omitempty"`
	Pattern     string         `json:"pattern"`
}

func runRules(args []string, stdout, stderr io.Writer) error {
	var rf ruleFlags
	fs := newFlagSet("rules", stderr)
	rf.bind(fs)
	format := fs.String("format", "table", "output format: table, json, markdown")
	check := fs.String("check", "", "a line of text to test against the rules instead of listing them")
	if _, err := parseArgs(fs, args); err != nil {
		return err
	}
	set, err := rf.load()
	if err != nil {
		return err
	}
	if *check != "" {
		return checkLine(stdout, set, *check)
	}
	views := make([]ruleView, 0, len(set)+1)
	for _, r := range set {
		views = append(views, ruleView{r.ID, r.Severity, r.Description, r.Keywords, r.MinEntropy, r.Pattern.String()})
	}
	views = append(views, ruleView{ID: scan.EntropyRule, Severity: rules.Low,
		Description: "Random-looking assigned value; medium when the line names a secret", Pattern: "(entropy analysis)"})
	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(views)
	case "markdown", "md":
		_, _ = fmt.Fprintln(stdout, "| Rule | Severity | Description |")
		_, _ = fmt.Fprintln(stdout, "|---|---|---|")
		for _, v := range views {
			_, _ = fmt.Fprintf(stdout, "| `%s` | %s | %s |\n", v.ID, v.Severity, v.Description)
		}
		return nil
	case "table":
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "RULE\tSEVERITY\tDESCRIPTION")
		for _, v := range views {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", v.ID, v.Severity, v.Description)
		}
		return tw.Flush()
	}
	return fmt.Errorf("unknown format %q (want table, json or markdown)", *format)
}

func checkLine(w io.Writer, set []rules.Rule, line string) error {
	found := scan.NewDetector(set, true).Line("input", 1, line)
	if len(found) == 0 {
		_, _ = fmt.Fprintln(w, "no rule matched")
		return nil
	}
	for _, f := range found {
		state := "open"
		if f.Suppressed != "" {
			state = "suppressed: " + f.Suppressed
		}
		_, _ = fmt.Fprintf(w, "%s  %s  col %d  %s  entropy %.2f  %s\n", f.Severity, f.RuleID, f.Column, f.Redacted, f.Entropy, state)
	}
	return nil
}
