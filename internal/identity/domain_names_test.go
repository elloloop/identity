package identity

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSpeaksForDomain(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		local string
		want  bool
	}{
		"a help desk":            {"support", true},
		"in capitals":            {"Support", true},
		"with a ticket's number": {"support+4711", true},
		"written with a dash":    {"no-reply", true},
		"with a dot":             {"no.reply", true},
		"with an underscore":     {"ssl_admin", true},
		"a person":               {"alice", false},
		"a person with a tag":    {"alice+support", false},
		"a longer word":          {"supporter", false},
		"nothing":                {"", false},
		"only a tag":             {"+support", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, SpeaksForDomain(c.local))
		})
	}
}

func TestDomainNamesAreWrittenAsTheyAreCompared(t *testing.T) {
	t.Parallel()
	assert.True(t, slices.IsSorted(domainNames))
	assert.Equal(t, slices.Compact(slices.Clone(domainNames)), domainNames)
	for _, name := range domainNames {
		assert.True(t, SpeaksForDomain(name), name)
		assert.False(t, strings.ContainsAny(name, "+.-_@ "), name)
	}
}
