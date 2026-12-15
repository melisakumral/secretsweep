// Package entropy measures how random a string looks. Secrets such as API
// keys and passwords are drawn from large alphabets with little repetition,
// so their Shannon entropy per character is high compared with words,
// identifiers and paths.
package entropy

import "math"

// Charset is the alphabet a candidate string is drawn from.
type Charset int

// Alphabets recognised by Classify.
const (
	Other  Charset = iota // anything outside the two alphabets below
	Hex                   // 0-9 a-f (either case)
	Base64                // A-Z a-z 0-9 + / = _ -
)

func (c Charset) String() string {
	switch c {
	case Hex:
		return "hex"
	case Base64:
		return "base64"
	}
	return "other"
}

// Shannon returns the Shannon entropy of s in bits per byte.
func Shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// Classify reports the smallest alphabet that contains every byte of s.
func Classify(s string) Charset {
	if s == "" {
		return Other
	}
	hex := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		case c >= 'g' && c <= 'z', c >= 'G' && c <= 'Z', c == '+', c == '/', c == '=', c == '_', c == '-':
			hex = false
		default:
			return Other
		}
	}
	if hex {
		return Hex
	}
	return Base64
}

// Threshold is the entropy above which a string of the given alphabet is
// considered random. Hex has at most 4 bits per character, base64 at most 6.
func Threshold(c Charset) float64 {
	switch c {
	case Hex:
		return 3.0
	case Base64:
		return 4.3
	}
	return math.Inf(1)
}

// MinLength is the shortest candidate that IsRandom will consider, per
// alphabet. Short strings cannot reach a meaningful entropy.
func MinLength(c Charset) int {
	switch c {
	case Hex:
		return 32
	case Base64:
		return 20
	}
	return math.MaxInt
}

// IsRandom reports whether s is long enough and random enough to be a
// generated credential. It returns the measured entropy as well.
func IsRandom(s string) (bool, float64) {
	c := Classify(s)
	h := Shannon(s)
	if len(s) < MinLength(c) {
		return false, h
	}
	if !mixed(s, c) {
		return false, h
	}
	return h >= Threshold(c), h
}

// mixed rejects base64-alphabet strings that are plainly words or
// identifiers: a generated value mixes letters with digits or with both
// cases.
func mixed(s string, c Charset) bool {
	if c != Base64 {
		return true
	}
	var lower, upper, digit bool
	for i := 0; i < len(s); i++ {
		switch b := s[i]; {
		case b >= 'a' && b <= 'z':
			lower = true
		case b >= 'A' && b <= 'Z':
			upper = true
		case b >= '0' && b <= '9':
			digit = true
		}
	}
	kinds := 0
	for _, k := range []bool{lower, upper, digit} {
		if k {
			kinds++
		}
	}
	return kinds >= 2 && digit || kinds == 3
}
