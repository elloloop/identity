package identity

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChangesBetween(t *testing.T) {
	t.Parallel()
	was := map[string]any{
		"stays": "a", "stays.list": []string{"x"}, "turned": true, "gone": int64(3600), "client_secret": "old", "unshown.stays": "same",
		"list": []string{"x"},
	}
	now := map[string]any{
		"stays": "a", "stays.list": []string{"x"}, "turned": false, "begun": "b", "client_secret": "new", "unshown.stays": "same",
		"list": []string(nil), "address": "alice@acme.example",
	}
	changes, err := ChangesBetween(was, now, "client_secret", "address", "unshown.stays")
	require.NoError(t, err)
	assert.Equal(t, []AuditChange{
		{Field: "address"},
		{Field: "begun", Now: json.RawMessage(`"b"`)},
		{Field: "client_secret"},
		{Field: "gone", Was: json.RawMessage(`3600`)},
		{Field: "list", Was: json.RawMessage(`["x"]`), Now: json.RawMessage(`[]`)},
		{Field: "turned", Was: json.RawMessage(`true`), Now: json.RawMessage(`false`)},
	}, changes)

	none, err := ChangesBetween(was, was)
	require.NoError(t, err)
	assert.Nil(t, none, "what changed nothing has no list")

	begun, err := ChangesBetween(nil, map[string]any{"name": ""})
	require.NoError(t, err)
	assert.Equal(t, []AuditChange{{Field: "name", Now: json.RawMessage(`""`)}}, begun, "an empty value is one")

	for _, one := range []map[string]any{{"name": make(chan int)}} {
		_, err = ChangesBetween(one, nil)
		require.ErrorContains(t, err, "what name was")
		_, err = ChangesBetween(nil, one)
		require.ErrorContains(t, err, "what name is")
		_, err = ChangesBetween(one, nil, "name")
		require.NoError(t, err, "a value that is not shown is not written either")
	}
}
