package entropy

// Token is a run of base64-alphabet bytes inside a line.
type Token struct {
	Value      string
	Start, End int // byte offsets, End exclusive
}

func tokenByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c == '+' || c == '/' || c == '=' || c == '_' || c == '-'
}

// Tokens splits line into maximal runs of base64-alphabet bytes that are at
// least minLen long.
func Tokens(line string, minLen int) []Token {
	var out []Token
	start := -1
	for i := 0; i <= len(line); i++ {
		if i < len(line) && tokenByte(line[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minLen {
			out = append(out, Token{Value: line[start:i], Start: start, End: i})
		}
		start = -1
	}
	return out
}

// Assigned reports whether the token at start is the value of an
// assignment or a quoted literal: the nearest non-space byte before it is a
// quote, '=', ':' or '>' (as in "=>").
func Assigned(line string, start int) bool {
	for i := start - 1; i >= 0; i-- {
		switch line[i] {
		case ' ', '\t':
			continue
		case '"', '\'', '`', '=', ':', '>':
			return true
		}
		return false
	}
	return false
}

// LineHeat is the entropy of the most random token on the line, used to
// draw the heat strip. Tokens shorter than 12 bytes are ignored because
// their entropy is bounded by their length.
func LineHeat(line string) float64 {
	best := 0.0
	for _, t := range Tokens(line, 12) {
		if h := Shannon(t.Value); h > best {
			best = h
		}
	}
	return best
}
