//go:build e2e || load

package ways

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// traces are the ways one text may have been written down: as it is, escaped for an address, in base64 or in hex. The
// case of its letters does not count.
type traces struct {
	text string
	// whole is set for a short number, such as a code. Six digits stand somewhere in many a digest or time, so they count
	// only where no letter and no digit is beside them.
	whole bool
	coded []string
}

const (
	// leastSought is how long a text must be to be looked for: a shorter one is found by chance.
	leastSought = 6
	// longNumber is how long a number must be that nothing else holds by chance.
	longNumber = 12
)

// tracesOf returns what to look for. A text that is too short fails the test.
func tracesOf(t testing.TB, text string) traces {
	t.Helper()
	length := utf8.RuneCountInString(text)
	if length < leastSought {
		t.Fatalf("a text of %d characters is found by chance: look for one of %d or more", length, leastSought)
	}
	written := []byte(text)
	s := traces{
		text:  strings.ToLower(text),
		whole: length < longNumber && strings.Trim(text, "0123456789") == "",
		coded: []string{
			strings.ToLower(base64.RawStdEncoding.EncodeToString(written)),
			strings.ToLower(base64.RawURLEncoding.EncodeToString(written)),
			hex.EncodeToString(written),
		},
	}
	if escaped := strings.ToLower(url.QueryEscape(text)); escaped != s.text {
		s.coded = append(s.coded, escaped)
	}
	return s
}

// in says whether something that was written, in lower case, holds the text.
func (s traces) in(written string) bool { return len(searchFor(s).in(written)) > 0 }

// search looks for many texts at once. It goes over what was written once, however many there are.
type search struct {
	// byEnd are the ways the texts may have been written, by the last letters of each: tokens of one kind begin alike.
	byEnd map[uint64][]spelling
}

// spelling is one way in which one of the texts may have been written.
type spelling struct {
	written string
	of      int // Which of the texts it is.
	whole   bool
}

func searchFor(sought ...traces) search {
	s := search{byEnd: map[uint64][]spelling{}}
	add := func(f spelling) {
		var end uint64
		for _, letter := range []byte(f.written[len(f.written)-leastSought:]) {
			end = end<<8 | uint64(letter)
		}
		s.byEnd[end] = append(s.byEnd[end], f)
	}
	for i, one := range sought {
		add(spelling{written: one.text, of: i, whole: one.whole})
		for _, coded := range one.coded {
			add(spelling{written: coded, of: i})
		}
	}
	return s
}

// in returns which of the texts something that was written, in lower case, holds.
func (s search) in(written string) []int {
	const letters = 1<<(8*leastSought) - 1
	var found []int
	var end uint64
	for at := range len(written) {
		end = (end<<8 | uint64(written[at])) & letters
		for _, f := range s.byEnd[end] {
			before, holds := strings.CutSuffix(written[:at+1], f.written)
			if holds && (!f.whole || standsAlone(before, written[at+1:])) && !slices.Contains(found, f.of) {
				found = append(found, f.of)
			}
		}
	}
	slices.Sort(found)
	return found
}

// standsAlone says whether neither a letter nor a digit is beside what stands between two texts.
func standsAlone(before, after string) bool {
	last, _ := utf8.DecodeLastRuneInString(before)
	first, _ := utf8.DecodeRuneInString(after)
	return !ofAWord(last) && !ofAWord(first)
}

func ofAWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
