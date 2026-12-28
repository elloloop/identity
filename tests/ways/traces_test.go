//go:build e2e || load

package ways

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTracesFindATextHoweverItWasWritten(t *testing.T) {
	t.Parallel()
	const link = "Token+Of/A Link"
	tests := map[string]struct {
		text, written string
		found         bool
	}{
		"as it is":                         {link, `{"to":"token+of/a link"}`, true},
		"escaped in an address":            {link, "?t=token%2bof%2fa+link&x=1", true},
		"in base64":                        {link, "vg9rzw4rt2yvqsbmaw5r", true},
		"in hex":                           {link, "546f6b656e2b4f662f41204c696e6b", true},
		"nowhere":                          {link, "token of a link", false},
		"a code by itself":                 {"123456", `{"code":"123456"}`, true},
		"a code at the end":                {"123456", "your code is 123456", true},
		"a code in base64":                 {"123456", "mtizndu2", true},
		"a code inside a longer number":    {"123456", "at 1123456 ms", false},
		"a code inside a digest":           {"123456", "ab123456cd", false},
		"a code in a digest and by itself": {"123456", "ab123456cd 123456", true},
		"a long number inside another":     {"155501234567", "+4155501234567", true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.found, tracesOf(t, test.text).in(test.written))
		})
	}
}

func TestASearchFindsEachOfManyTexts(t *testing.T) {
	t.Parallel()
	texts := []string{"the-first-token", "123456", "first-token", "Another/Token", "654321"}
	var sought []traces
	for _, text := range texts {
		sought = append(sought, tracesOf(t, text))
	}
	many := searchFor(sought...)
	for written, want := range map[string][]int{
		"nothing of it is here": nil,
		"":                      nil,
		"token":                 nil,
		"a first-token":         {2},
		"the-first-token":       {0, 2}, // One holds the other, and both are there.
		"another%2ftoken, 123456 and the-first-token": {0, 1, 2, 3},
		"123456654321 and then 654321, and 654321":    {4},
	} {
		assert.Equal(t, want, many.in(written), written)
	}
	assert.Empty(t, searchFor().in("anything"), "nothing is looked for")
}

func TestTracesOfAShortTextFail(t *testing.T) {
	t.Parallel()
	own := failing(t, func(own *worldT) { tracesOf(own, "12345") })
	assert.Contains(t, own.told(), "a text of 5 characters is found by chance")
}

// TestWithoutTimes takes the logger's own numbers from a line, and nothing that a call may have put there.
func TestWithoutTimes(t *testing.T) {
	t.Parallel()
	assert.NotContains(t, withoutTimes(`{"level":"info","ts":1798391602.123456,"duration":0.123456,"msg":"request"}`), "123456")
	for _, line := range []string{`{"code":"123456"}`, `{"code":123456}`, `{"ts":"123456"}`, `{"msg":"ts 123456"}`} {
		assert.Contains(t, withoutTimes(line), "123456")
	}
}
