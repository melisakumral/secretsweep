// Package baseline records accepted findings by fingerprint so that later
// scans report only new ones. The file holds hashes, never secret values.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/melisakumral/secretsweep/internal/scan"
)

// Version is the file format version.
const Version = 1

// Entry is one accepted finding.
type Entry struct {
	Fingerprint string `json:"fingerprint"`
	Rule        string `json:"rule"`
	File        string `json:"file"`
	Line        int    `json:"line"` // informational; matching ignores it
}

// File is a baseline.
type File struct {
	Version   int       `json:"version"`
	Generated time.Time `json:"generated"`
	Entries   []Entry   `json:"entries"`

	index map[string]bool
}

// FromFindings builds a baseline from the open findings of a scan.
// Suppressed examples are left out: they never fail a scan anyway.
func FromFindings(fs []scan.Finding, now time.Time) *File {
	b := &File{Version: Version, Generated: now.UTC().Truncate(time.Second)}
	seen := map[string]bool{}
	for _, f := range fs {
		if f.Suppressed != "" || seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		b.Entries = append(b.Entries, Entry{Fingerprint: f.Fingerprint, Rule: f.RuleID, File: f.File, Line: f.Line})
	}
	sort.Slice(b.Entries, func(i, j int) bool {
		x, y := b.Entries[i], b.Entries[j]
		if x.File != y.File {
			return x.File < y.File
		}
		if x.Line != y.Line {
			return x.Line < y.Line
		}
		return x.Fingerprint < y.Fingerprint
	})
	return b
}

// Read parses a baseline.
func Read(r io.Reader) (*File, error) {
	var b File
	if err := json.NewDecoder(r).Decode(&b); err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if b.Version != Version {
		return nil, fmt.Errorf("baseline: unsupported version %d", b.Version)
	}
	for i, e := range b.Entries {
		if len(e.Fingerprint) < 16 {
			return nil, fmt.Errorf("baseline: entry %d: bad fingerprint %q", i, e.Fingerprint)
		}
	}
	return &b, nil
}

// Load reads a baseline file.
func Load(path string) (*File, error) {
	f, err := os.Open(path) // #nosec G304 -- the path is given by the user
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return Read(f)
}

// LoadOptional reads a baseline file, returning an empty baseline when the
// file does not exist.
func LoadOptional(path string) (*File, error) {
	b, err := Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return &File{Version: Version}, nil
	}
	return b, err
}

// Write encodes the baseline as indented JSON.
func (b *File) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

// Save writes the baseline to path.
func (b *File) Save(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- user-chosen output path
	if err != nil {
		return err
	}
	if err := b.Write(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Contains reports whether fp is in the baseline.
func (b *File) Contains(fp string) bool {
	if b.index == nil {
		b.index = make(map[string]bool, len(b.Entries))
		for _, e := range b.Entries {
			b.index[e.Fingerprint] = true
		}
	}
	return b.index[fp]
}

// Apply marks findings whose fingerprints are in the baseline and returns
// how many were marked. It also returns the baseline entries that no
// longer match anything, which have been fixed or moved.
func (b *File) Apply(fs []scan.Finding) (known int, stale []Entry) {
	hit := map[string]bool{}
	for i := range fs {
		if fs[i].Suppressed == "" && b.Contains(fs[i].Fingerprint) {
			fs[i].Baselined = true
			hit[fs[i].Fingerprint] = true
			known++
		}
	}
	for _, e := range b.Entries {
		if !hit[e.Fingerprint] {
			stale = append(stale, e)
		}
	}
	return known, stale
}
