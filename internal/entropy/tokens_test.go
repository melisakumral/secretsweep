package entropy

import (
	"reflect"
	"testing"
)

func TestTokens(t *testing.T) {
	got := Tokens(`key = "abc123XYZ" # ok, x`, 4)
	want := []Token{
		{Value: "key", Start: 0, End: 3},
		{Value: "abc123XYZ", Start: 7, End: 16},
	}
	// "key" is shorter than 4 and must be dropped.
	want = want[1:]
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Tokens = %+v, want %+v", got, want)
	}
	if n := len(Tokens("", 1)); n != 0 {
		t.Errorf("empty line gave %d tokens", n)
	}
	end := Tokens("tail_token", 3)
	if len(end) != 1 || end[0].End != 10 {
		t.Errorf("token at end of line: %+v", end)
	}
}

func TestAssigned(t *testing.T) {
	cases := []struct {
		line string
		tok  string
		want bool
	}{
		{`token = abcdef`, "abcdef", true},
		{`token: "abcdef"`, "abcdef", true},
		{`'key' => 'abcdef'`, "abcdef", true},
		{`call(abcdef)`, "abcdef", false},
		{`abcdef`, "abcdef", false},
		{`path (abcdef)`, "abcdef", false},
	}
	for _, c := range cases {
		toks := Tokens(c.line, len(c.tok))
		var start = -1
		for _, tk := range toks {
			if tk.Value == c.tok {
				start = tk.Start
			}
		}
		if start < 0 {
			t.Fatalf("%q: token %q not found in %+v", c.line, c.tok, toks)
		}
		if got := Assigned(c.line, start); got != c.want {
			t.Errorf("Assigned(%q, %q) = %v, want %v", c.line, c.tok, got, c.want)
		}
	}
}

func TestLineHeat(t *testing.T) {
	if h := LineHeat("func main() {"); h != 0 {
		t.Errorf("code line heat = %v, want 0", h)
	}
	low := LineHeat(`name = "aaaaaaaaaaaaaaaa"`)
	high := LineHeat(`name = "q8Zr2LmX0vTn5WcB7yPa"`)
	if !(high > low) || high < 4 {
		t.Errorf("heat low=%v high=%v", low, high)
	}
}
