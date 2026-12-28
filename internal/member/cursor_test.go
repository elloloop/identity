package member

import (
	"encoding/base64"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestCursorIsReadAsItWasWritten(t *testing.T) {
	t.Parallel()
	cursor := writeCursor(1_800_000_000_000, "user.1")
	atMs, id, err := readCursor(cursor)
	require.NoError(t, err)
	assert.Equal(t, int64(1_800_000_000_000), atMs)
	assert.Equal(t, "user.1", id)

	for name, other := range map[string]string{
		"not base64":      "!" + cursor,
		"no id":           base64.RawURLEncoding.EncodeToString([]byte("5")),
		"another writing": base64.RawURLEncoding.EncodeToString([]byte("+5.user")),
		"before time":     writeCursor(-1, "user"),
		"a NUL":           writeCursor(5, "us\x00er"),
	} {
		_, _, err := readCursor(other)
		var no *identity.Refusal
		require.ErrorAs(t, err, &no, name)
		assert.Equal(t, connect.CodeInvalidArgument, no.Code, name)
		assert.Equal(t, refusal.TenantCursorInvalid, no.Reason, name)
	}
}
