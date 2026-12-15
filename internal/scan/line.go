package scan

import (
	"math"
	"strings"

	"github.com/melisakumral/secretsweep/internal/entropy"
	"github.com/melisakumral/secretsweep/internal/rules"
)

// EntropyRule is the rule id of findings made by entropy analysis alone.
const EntropyRule = "high-entropy-string"

// Words that raise an entropy-only finding from low to medium.
var secretWords = []string{"secret", "token", "key", "pass", "auth", "credential", "bearer", "private"}

// Detector applies rules and entropy analysis to single lines.
type Detector struct {
	rules   []rules.Rule
	entropy bool
}

// NewDetector returns a detector for the given rules. With useEntropy set,
// random-looking assigned values are reported even when no rule matches.
func NewDetector(rs []rules.Rule, useEntropy bool) *Detector {
	return &Detector{rules: rs, entropy: useEntropy}
}

type span struct{ s, e int }

func overlaps(spans []span, s, e int) bool {
	for _, sp := range spans {
		if s < sp.e && sp.s < e {
			return true
		}
	}
	return false
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

// Line returns the findings in one line of the file at path (slash
// separated, relative). n is the 1-based line number.
func (d *Detector) Line(path string, n int, line string) []Finding {
	lower := strings.ToLower(line)
	allowed := InlineAllowed(line)
	testPath := TestPath(path)
	var out []Finding
	var spans []span
	add := func(f Finding, generic bool) {
		f.File, f.Line = path, n
		f.Redacted = Redact(f.Secret)
		f.Fingerprint = Fingerprint(f.RuleID, path, f.Secret)
		f.Entropy = round2(f.Entropy)
		if f.Suppressed == "" {
			f.Suppressed = Placeholder(f.Secret, generic)
		}
		if allowed {
			f.Suppressed = "inline allow comment"
		}
		if testPath {
			f.Severity = f.Severity.Lower()
			f.Note = "test path"
		}
		out = append(out, f)
	}
	for i := range d.rules {
		r := &d.rules[i]
		for _, m := range r.Find(line, lower) {
			if overlaps(spans, m.Start, m.End) {
				continue
			}
			spans = append(spans, span{m.Start, m.End})
			add(Finding{
				RuleID: r.ID, Description: r.Description, Severity: r.Severity,
				Column: m.Start + 1, Entropy: m.Entropy, Secret: m.Secret,
			}, r.Generic)
		}
	}
	if !d.entropy {
		return out
	}
	for _, t := range entropy.Tokens(line, 20) {
		if overlaps(spans, t.Start, t.End) || !entropy.Assigned(line, t.Start) {
			continue
		}
		ok, h := entropy.IsRandom(t.Value)
		if !ok {
			continue
		}
		spans = append(spans, span{t.Start, t.End})
		sev := rules.Low
		for _, w := range secretWords {
			if strings.Contains(lower, w) {
				sev = rules.Medium
				break
			}
		}
		f := Finding{
			RuleID: EntropyRule, Description: "Random-looking assigned value (" + entropy.Classify(t.Value).String() + ")",
			Severity: sev, Column: t.Start + 1, Entropy: h, Secret: t.Value,
		}
		if Digest(lower) {
			f.Suppressed = "checksum or digest"
		}
		add(f, true)
	}
	return out
}
