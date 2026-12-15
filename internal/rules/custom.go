package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// spec is the JSON form of a custom rule.
type spec struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Severity    Severity `json:"severity"`
	Pattern     string   `json:"pattern"`
	Keywords    []string `json:"keywords"`
	MinEntropy  float64  `json:"min_entropy"`
	Generic     bool     `json:"generic"`
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{1,63}$`)

// Parse reads a JSON array of custom rules.
func Parse(r io.Reader) ([]Rule, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var specs []spec
	if err := dec.Decode(&specs); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	out := make([]Rule, 0, len(specs))
	seen := map[string]bool{}
	for i, s := range specs {
		if !idPattern.MatchString(s.ID) {
			return nil, fmt.Errorf("rules: entry %d: id %q must be 2-64 lower-case letters, digits or dashes", i, s.ID)
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("rules: duplicate id %q", s.ID)
		}
		seen[s.ID] = true
		if s.Pattern == "" {
			return nil, fmt.Errorf("rules: %s: empty pattern", s.ID)
		}
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rules: %s: %w", s.ID, err)
		}
		if s.Severity == 0 {
			s.Severity = Medium
		}
		kw := make([]string, 0, len(s.Keywords))
		for _, k := range s.Keywords {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				kw = append(kw, k)
			}
		}
		out = append(out, Rule{
			ID: s.ID, Description: s.Description, Severity: s.Severity,
			Pattern: re, Keywords: kw, MinEntropy: s.MinEntropy, Generic: s.Generic,
		})
	}
	return out, nil
}

// LoadFile reads custom rules from a JSON file.
func LoadFile(path string) ([]Rule, error) {
	f, err := os.Open(path) // #nosec G304 -- the path is given by the user on the command line
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return Parse(f)
}

// Merge appends custom rules to base. A custom rule with the id of a
// built-in one replaces it.
func Merge(base, custom []Rule) []Rule {
	if len(custom) == 0 {
		return base
	}
	byID := map[string]int{}
	out := append([]Rule(nil), base...)
	for i, r := range out {
		byID[r.ID] = i
	}
	for _, r := range custom {
		if i, ok := byID[r.ID]; ok {
			out[i] = r
			continue
		}
		byID[r.ID] = len(out)
		out = append(out, r)
	}
	return out
}

// Disable removes the rules with the given ids. Unknown ids are an error,
// so that a typo does not silently keep a rule running.
func Disable(set []Rule, ids []string) ([]Rule, error) {
	if len(ids) == 0 {
		return set, nil
	}
	drop := map[string]bool{}
	for _, id := range ids {
		drop[id] = true
	}
	out := set[:0:0]
	for _, r := range set {
		if drop[r.ID] {
			delete(drop, r.ID)
			continue
		}
		out = append(out, r)
	}
	if len(drop) > 0 {
		var missing []string
		for id := range drop {
			missing = append(missing, id)
		}
		return nil, errors.New("rules: unknown rule id(s): " + strings.Join(missing, ", "))
	}
	return out, nil
}
