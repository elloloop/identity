package family

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestNoticeShown(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"2026-01":                        "2026-01",
		" 2026-01\n":                     "2026-01", //nolint:gocritic // The blanks are what is tested.
		"https://example.com/notice?v=2": "https://example.com/notice?v=2",
		strings.Repeat("é", noticeMost):  strings.Repeat("é", noticeMost),
	} {
		version, err := noticeShown(typed)
		require.NoError(t, err)
		assert.Equal(t, want, version)
	}
	for name, typed := range map[string]string{
		"none": "", "spaces": " \t", "too long": strings.Repeat("a", noticeMost+1), "two lines": "2026\n01",
		"a NUL": "2026\x00", "no text": "2026\xff", "turned round": "2026\u202e01",
	} {
		version, err := noticeShown(typed)
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		assert.Empty(t, version, name)
	}
}

func TestReasonGiven(t *testing.T) {
	t.Parallel()
	for _, typed := range []string{"", "too late at night", "a \U0001F468\u200d\U0001F469", strings.Repeat("é", identity.MostReason)} {
		reason, err := reasonGiven(typed)
		require.NoError(t, err)
		assert.Equal(t, typed, reason)
	}
	for name, typed := range map[string]string{
		"too long": strings.Repeat("a", identity.MostReason+1), "two lines": "too\nlate", "two lines by a sign of its own": "too\u2028late",
		"a NUL": "too\x00late", "no text": "too\xfflate", "turned round": "too \u202elate",
	} {
		reason, err := reasonGiven(typed)
		guardRefused(t, err, connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
		assert.Empty(t, reason, name)
	}
}
