package directory

import (
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestATokenIsTurnedWithoutAGap(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	acme := w.company(ctx, t, "Acme")
	bob := tokenBy(ctx, identity.Caller{UserID: "bob"})
	state, err := w.Set(ctx, acme, Change{HoldAbove: new(int32(25))})
	require.NoError(t, err)
	path := strings.TrimPrefix(state.URL, tokenOrigin)

	var tokens []string
	rotate := func() {
		t.Helper()
		token, state, err := w.Rotate(bob, acme)
		require.NoError(t, err)
		assert.Equal(t, int32(25), state.HoldAbove)
		tokens = append(tokens, token)
	}
	// taken checks which of the tokens made so far the directory may speak with now, by their numbers from 0.
	taken := func(want ...int) {
		t.Helper()
		got := []int{}
		for i, token := range tokens {
			status := w.calls(ctx, t, path, token)
			if status == http.StatusOK {
				got = append(got, i)
				continue
			}
			assert.Equal(t, http.StatusUnauthorized, status)
		}
		assert.ElementsMatch(t, want, got)
	}

	rotate()
	assert.Zero(t, w.row(ctx, t, acme).LastHeardAtMs)
	taken(0)
	assert.Equal(t, tokenNow, w.row(ctx, t, acme).LastHeardAtMs, "it was heard")

	rotate()
	taken(0, 1)
	w.clock.Add(tokenBeforeMs - 1)
	taken(0, 1)
	w.clock.Add(1)
	taken(1)

	rotate()
	rotate()
	taken(2, 3)

	require.NoError(t, w.Revoke(ctx, acme))
	taken()
	row := w.row(ctx, t, acme)
	require.NotNil(t, row)
	assert.Empty(t, row.TokenSHA256)
	assert.Empty(t, row.BeforeSHA256)
	assert.Equal(t, int32(25), row.HoldAbove)
	saidRefused(t, w.Revoke(ctx, acme), connect.CodeNotFound, refusal.DirectoryNoToken)

	rotate()
	taken(4)

	line := func(actor string, details map[string]any) tokenLine {
		return tokenLine{Type: "directory_changed", Actor: actor, TenantID: acme, Target: acme, Details: details}
	}
	rotated := line("bob", map[string]any{"what": "token_rotated", "changes": tokenIsAnother})
	assert.Equal(t, []tokenLine{
		line("alice", map[string]any{"what": "hold_above", "from": float64(0), "to": float64(25), "changes": holdBecame(0, 25)}),
		rotated, rotated, rotated, rotated,
		line("alice", map[string]any{"what": "token_revoked", "changes": tokenIsAnother}),
		rotated,
	}, w.lines(ctx, t))
	w.silent(ctx, t, tokens...)

	var kept string
	require.NoError(t, w.db.QueryRow(ctx, `SELECT to_jsonb(d)::text FROM directory_tokens AS d WHERE project_id = $1 AND tenant_id = $2`,
		w.project, acme).Scan(&kept))
	assert.Contains(t, kept, hex.EncodeToString(digestOf(tokens[4])))
	for _, token := range tokens {
		assert.NotContains(t, kept, token)
		assert.NotContains(t, kept, hex.EncodeToString([]byte(token)))
	}
}
