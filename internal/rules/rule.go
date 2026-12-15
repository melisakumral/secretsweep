// Package rules holds the detection rules: a regular expression for a known
// credential format plus cheap keyword prefilters and an optional entropy
// floor for the captured value.
package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/melisakumral/secretsweep/internal/entropy"
)

// Severity ranks how damaging a leaked value is likely to be.
type Severity int

// Severities from least to most urgent.
const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

var severityNames = map[Severity]string{Low: "low", Medium: "medium", High: "high", Critical: "critical"}

func (s Severity) String() string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return "unknown"
}

// ParseSeverity accepts low, medium, high or critical (any case).
func ParseSeverity(s string) (Severity, error) {
	for sev, n := range severityNames {
		if strings.EqualFold(s, n) {
			return sev, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want low, medium, high or critical)", s)
}

// Lower returns the next lower severity, never below Low.
func (s Severity) Lower() Severity {
	if s > Low {
		return s - 1
	}
	return Low
}

// MarshalJSON writes the severity name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON reads a severity name.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err != nil {
		return err
	}
	v, err := ParseSeverity(name)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Rule detects one kind of credential.
type Rule struct {
	ID          string
	Description string
	Severity    Severity
	// Pattern must match the credential. If it has a group named "secret",
	// or else at least one group, that group is the secret value;
	// otherwise the whole match is.
	Pattern *regexp.Regexp
	// Keywords are lower-case substrings; when set, at least one must occur
	// in the lower-cased line before the pattern is tried.
	Keywords []string
	// MinEntropy rejects captured values that look too regular.
	MinEntropy float64
	// Generic marks assignment-style rules whose values are more often
	// placeholders, such as password = "...".
	Generic bool
}

// Match is one occurrence of a rule in a line.
type Match struct {
	Secret     string
	Start, End int // byte offsets of the secret in the line
	Entropy    float64
}

// Find returns the rule's matches in line. lower is the lower-cased line,
// passed in so that callers can share it across rules.
func (r *Rule) Find(line, lower string) []Match {
	if len(r.Keywords) > 0 {
		hit := false
		for _, k := range r.Keywords {
			if strings.Contains(lower, k) {
				hit = true
				break
			}
		}
		if !hit {
			return nil
		}
	}
	group := 0
	if r.Pattern.NumSubexp() > 0 {
		group = 1
		if i := r.Pattern.SubexpIndex("secret"); i > 0 {
			group = i
		}
	}
	var out []Match
	for _, loc := range r.Pattern.FindAllStringSubmatchIndex(line, -1) {
		s, e := loc[2*group], loc[2*group+1]
		if s < 0 {
			continue
		}
		secret := line[s:e]
		h := entropy.Shannon(secret)
		if h < r.MinEntropy {
			continue
		}
		out = append(out, Match{Secret: secret, Start: s, End: e, Entropy: h})
	}
	return out
}
