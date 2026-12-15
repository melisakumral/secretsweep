package scan

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/melisakumral/secretsweep/internal/entropy"
	"github.com/melisakumral/secretsweep/internal/rules"
)

// BaselineName is the default baseline file name; it holds only hashes and
// is never scanned.
const BaselineName = ".secretsweep-baseline.json"

// Options configures a scan.
type Options struct {
	Rules     []rules.Rule // nil means the built-in set
	NoEntropy bool         // disable entropy-only findings
	Exclude   []string     // globs on the relative path or base name; "dir/" excludes a directory
	MaxSize   int64        // files larger than this are skipped (default 2 MiB)
	MaxLine   int          // bytes of a line that are examined (default 4096)
}

func (o Options) withDefaults() Options {
	if o.Rules == nil {
		o.Rules = rules.Builtin()
	}
	if o.MaxSize <= 0 {
		o.MaxSize = 2 << 20
	}
	if o.MaxLine <= 0 {
		o.MaxLine = 4096
	}
	return o
}

// File describes one scanned file.
type File struct {
	Path     string    `json:"path"`
	Lines    int       `json:"lines"`
	Findings int       `json:"findings"`
	Heat     []float64 `json:"-"` // per-line entropy of the most random token
	Abs      string    `json:"-"` // path on disk, for reading the file back
}

// Result is the outcome of a scan.
type Result struct {
	Root     string         `json:"root"`
	Started  time.Time      `json:"started"`
	Duration time.Duration  `json:"duration"`
	Files    []File         `json:"files"`
	Lines    int            `json:"lines"`
	Bytes    int64          `json:"bytes"`
	Skipped  map[string]int `json:"skipped"`
	Findings []Finding      `json:"findings"`
}

// Directories that hold third-party or generated content.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true,
	".venv": true, "venv": true, "__pycache__": true, ".idea": true, ".vscode": true,
	".terraform": true, ".gradle": true, ".next": true,
}

// Lock files and other machine-written files full of hashes.
var skipFiles = map[string]bool{
	"go.sum": true, "package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"cargo.lock": true, "poetry.lock": true, "composer.lock": true, "gemfile.lock": true,
	BaselineName: true,
}

var skipExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".ico": true, ".webp": true,
	".pdf": true, ".zip": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".7z": true,
	".jar": true, ".class": true, ".exe": true, ".dll": true, ".so": true, ".dylib": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".mp3": true,
	".mp4": true, ".mov": true, ".wasm": true, ".map": true,
}

// skipReason reports why a file is not scanned, or "".
func skipReason(rel string, size int64, o Options) string {
	base := strings.ToLower(path.Base(rel))
	switch {
	case excluded(rel, o.Exclude):
		return "excluded"
	case skipFiles[base]:
		return "lock file"
	case skipExt[path.Ext(base)] || strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css"):
		return "binary or generated"
	case size > o.MaxSize:
		return "too large"
	}
	return ""
}

func excluded(rel string, globs []string) bool {
	for _, g := range globs {
		if strings.HasSuffix(g, "/") {
			dir := strings.TrimSuffix(g, "/")
			if rel == dir || strings.HasPrefix(rel, dir+"/") || strings.Contains("/"+rel, "/"+dir+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(g, rel); ok {
			return true
		}
		if ok, _ := path.Match(g, path.Base(rel)); ok {
			return true
		}
	}
	return false
}

// Scan scans files and directories. Paths inside a directory are reported
// relative to it with forward slashes; a file argument keeps its own path.
func Scan(paths []string, opts Options) (*Result, error) {
	o := opts.withDefaults()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	res := &Result{Root: paths[0], Started: time.Now(), Skipped: map[string]int{}}
	det := NewDetector(o.Rules, !o.NoEntropy)
	for _, p := range paths {
		if err := scanPath(p, o, det, res); err != nil {
			return nil, err
		}
	}
	Sort(res.Findings)
	res.Duration = time.Since(res.Started)
	return res, nil
}

func scanPath(root string, o Options, det *Detector, res *Result) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return scanFile(root, filepath.ToSlash(filepath.Clean(root)), info.Size(), o, det, res)
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			res.Skipped["unreadable"]++
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || excluded(rel, o.Exclude)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			res.Skipped["unreadable"]++
			return nil
		}
		return scanFile(p, rel, fi.Size(), o, det, res)
	})
}

func scanFile(p, rel string, size int64, o Options, det *Detector, res *Result) error {
	if why := skipReason(rel, size, o); why != "" {
		res.Skipped[why]++
		return nil
	}
	f, err := os.Open(p) // #nosec G304 -- walking the tree the user asked to scan
	if err != nil {
		res.Skipped["unreadable"]++
		return nil
	}
	defer func() { _ = f.Close() }()
	file, found, err := Reader(rel, f, det, o.MaxLine)
	if errors.Is(err, errBinary) {
		res.Skipped["binary or generated"]++
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	file.Abs = p
	res.Files = append(res.Files, file)
	res.Lines += file.Lines
	res.Bytes += size
	res.Findings = append(res.Findings, found...)
	return nil
}

var errBinary = errors.New("binary file")

// Reader scans r line by line as the file rel. Content with a NUL byte
// in its first 8 KiB is treated as binary and rejected.
func Reader(rel string, r io.Reader, det *Detector, maxLine int) (File, []Finding, error) {
	if maxLine <= 0 {
		maxLine = 4096
	}
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(8 << 10)
	if bytes.IndexByte(head, 0) >= 0 {
		return File{}, nil, errBinary
	}
	file := File{Path: rel}
	var found []Finding
	n := 0
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			n++
			line = strings.TrimRight(line, "\r\n")
			if len(line) > maxLine {
				line = line[:maxLine]
			}
			hits := det.Line(rel, n, line)
			found = append(found, hits...)
			file.Heat = append(file.Heat, round2(entropy.LineHeat(line)))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return File{}, nil, err
		}
	}
	file.Lines = n
	for _, f := range found {
		if f.Open() {
			file.Findings++
		}
	}
	return file, found, nil
}

// Stamp returns a cheap fingerprint of the tree (names, sizes and
// modification times) so that a watcher can tell when to rescan.
func Stamp(paths []string) string {
	h := sha256.New()
	for _, root := range paths {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if fi, err := d.Info(); err == nil {
				_, _ = fmt.Fprintf(h, "%s|%d|%d\n", p, fi.Size(), fi.ModTime().UnixNano())
			}
			return nil
		})
	}
	return hex.EncodeToString(h.Sum(nil))
}
