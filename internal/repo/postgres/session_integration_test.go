package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

const sessionInsert = `INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms, second_factor)
	VALUES ($1, $2, $3, $4, $5, $6, $7)`

func TestGetSessionBySid(t *testing.T) {
	ctx, f := assuranceRepos(t)
	seedAccount(ctx, t, f.other, grantOtherProject, "ann")
	_, err := f.other.pool.Exec(ctx, sessionInsert, "row-1", grantOtherProject, "sid-1", "ann", 100, 200, true)
	require.NoError(t, err)
	want := &service.SessionRecord{
		NodeID: "row-1", SID: "sid-1", UserID: "ann", CreatedAtMs: 100, RevokedAtMs: 200, SecondFactor: true,
	}

	got, err := f.other.GetSessionBySid(ctx, "sid-1")
	require.NoError(t, err)
	assert.Equal(t, want, got, "a session that was ended is still read, with when it ended")

	scoped, err := f.staff.WithProject(grantOtherProject).GetSessionBySid(ctx, "sid-1")
	require.NoError(t, err)
	assert.Equal(t, want, scoped, "a repository of another project reads that project's")

	for name, ask := range map[string]func() (*service.SessionRecord, error){
		"no sid":            func() (*service.SessionRecord, error) { return f.other.GetSessionBySid(ctx, "") },
		"a sid nobody has":  func() (*service.SessionRecord, error) { return f.other.GetSessionBySid(ctx, "sid-2") },
		"another project's": func() (*service.SessionRecord, error) { return f.staff.GetSessionBySid(ctx, "sid-1") },
		"the same store rebound": func() (*service.SessionRecord, error) {
			return f.other.WithProject(grantStaffProject).GetSessionBySid(ctx, "sid-1")
		},
	} {
		got, err := ask()
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}
}

// What the new stores write in a transaction, the repository reads in it, and neither keeps any of it when it fails.
func TestStoreSharesTheTransaction(t *testing.T) {
	ctx, f := assuranceRepos(t)
	seedAccount(ctx, t, f.other, grantOtherProject, "ann")
	db := f.other.Store()
	undone := errors.New("undone")

	err := db.InTx(identity.WithProject(ctx, identity.Project{ID: grantOtherProject}), func(ctx context.Context) error {
		_, err := db.Exec(ctx, sessionInsert, "row-1", grantOtherProject, "sid-1", "ann", 100, 0, false)
		require.NoError(t, err)
		got, err := f.other.GetSessionBySid(ctx, "sid-1")
		require.NoError(t, err)
		assert.NotNil(t, got)
		return undone
	})
	require.ErrorIs(t, err, undone)

	got, err := f.other.GetSessionBySid(ctx, "sid-1")
	require.NoError(t, err)
	assert.Nil(t, got)
}
