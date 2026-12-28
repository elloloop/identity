package store_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestOIDCAuthorizationsOfAppSession(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere := storetest.Project(t, db)
	requests, clientID := store.NewOIDCAuthorizations(db), requestApp(ctx, t, db)
	requestAdd(ctx, t, db, clientID)
	want := requestAdd(ctx, t, db, clientID, requestApproved("a code"), func(row *store.OIDCRequest) {
		row.AppSessionID, row.AMR, row.AuthTimeSec = "a session", []string{"pwd"}, sessionNow/1000
	})

	got, err := requests.OfAppSession(ctx, "a session")
	require.NoError(t, err)
	assert.Equal(t, &want, got)

	for _, none := range []string{"another session", ""} {
		got, err = requests.OfAppSession(ctx, none)
		require.NoError(t, err)
		assert.Nil(t, got, "a request that made no session is nobody's: %q", none)
	}
	got, err = requests.OfAppSession(elsewhere, "a session")
	require.NoError(t, err)
	assert.Nil(t, got, "another project's")
}
