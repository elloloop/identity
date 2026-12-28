package store_test

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// programService is a service of a project that a program can be let read in.
func programService(ctx context.Context, id string, change ...func(*identity.ResourceServer)) identity.ResourceServer {
	row := identity.ResourceServer{
		ProjectID: identity.ProjectOf(ctx).ID, ID: id, Resource: "https://" + id + ".example.com", SecretSHA256: programDigest(ctx, id),
		CreatedAtMs: programNow, SecretSetAtMs: programNow, Name: "The " + id,
		Scopes: json.RawMessage(`[{"scope": "read", "labels": {"en": "Read it"}}]`), Places: identity.PlacesBoth, Revision: 1,
		UpdatedBy: "alice", UpdatedAtMs: programNow,
	}
	for _, change := range change {
		change(&row)
	}
	return row
}

func programServicesAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.ResourceServer) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "project_resource_servers", rows...))
}

func programServiceRead(ctx context.Context, t *testing.T, db *store.DB, id string) *identity.ResourceServer {
	t.Helper()
	row, err := store.NewResourceServers(db).Get(ctx, id)
	require.NoError(t, err)
	return row
}

func TestResourceServersGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	mail := programService(ctx, "mail", func(r *identity.ResourceServer) {
		r.Places, r.NonHuman, r.Revision = identity.PlacesTenants, true, 4
		r.SecretSetAtMs, r.UpdatedAtMs = programNow+1, programNow+2
	})
	programServicesAdd(ctx, t, db, mail)
	adminExec(ctx, t, db, `
		INSERT INTO project_resource_servers (project_id, id, resource, secret_sha256, created_at_ms, secret_set_at_ms)
		VALUES ($1, 'old', 'https://old.example.com', $2, 1, 2)`, programDigest(ctx, "old"))

	assert.Equal(t, &mail, programServiceRead(ctx, t, db, "mail"), "every column is read back")
	assert.Nil(t, programServiceRead(ctx, t, db, "Mail"), "one that is not there")
	assert.Nil(t, programServiceRead(other, t, db, "mail"), "another project's")
	assert.Equal(t, &identity.ResourceServer{
		ProjectID: identity.ProjectOf(ctx).ID, ID: "old", Resource: "https://old.example.com", SecretSHA256: programDigest(ctx, "old"),
		CreatedAtMs: 1, SecretSetAtMs: 2, Scopes: json.RawMessage(`[]`), Places: identity.PlacesBoth, Revision: 1,
	}, programServiceRead(ctx, t, db, "old"), "one written before a service had scopes has none")
}

func TestResourceServersAt(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	services := store.NewResourceServers(db)
	mail := programService(ctx, "mail")
	programServicesAdd(ctx, t, db, mail, programService(ctx, "files"))

	row, err := services.At(ctx, mail.Resource)
	require.NoError(t, err)
	assert.Equal(t, &mail, row)
	for _, resource := range []string{mail.Resource + "/", "https://Mail.example.com", "https://mail.example.co", "mail", ""} {
		row, err := services.At(ctx, resource)
		require.NoError(t, err, resource)
		assert.Nil(t, row, resource)
	}
	row, err = services.At(other, mail.Resource)
	require.NoError(t, err)
	assert.Nil(t, row, "another project's")
}

func TestResourceServersHold(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	services := store.NewResourceServers(db)
	mail := programService(ctx, "mail")
	programServicesAdd(ctx, t, db, mail)
	hold := func(ctx context.Context) error {
		row, err := services.Hold(ctx, mail.Resource)
		assert.Equal(t, &mail, row)
		return err
	}

	programKnownTogether(ctx, t, db, hold)
	require.NoError(t, db.InTx(other, func(ctx context.Context) error {
		row, err := services.Hold(ctx, mail.Resource)
		assert.Nil(t, row, "another project's")
		return err
	}))
	_, err := services.Hold(ctx, mail.Resource)
	require.ErrorIs(t, err, store.ErrNoTransaction)

	sessionTurns(ctx, t, db, hold, func(ctx context.Context) error {
		changed, err := services.Settings(ctx, mail, 1)
		assert.True(t, changed)
		return err
	})
	mail.Revision = 2
	sessionTurns(ctx, t, db, hold, func(ctx context.Context) error {
		gone, err := services.Delete(ctx, "mail")
		assert.Equal(t, &mail, gone)
		return err
	})
}

func TestResourceServersAll(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	services := store.NewResourceServers(db)
	programServicesAdd(other, t, db, programService(other, "theirs"))

	rows, err := services.All(ctx)
	require.NoError(t, err)
	assert.Empty(t, rows, "none, whatever another project has")

	mail, files := programService(ctx, "mail"), programService(ctx, "files")
	programServicesAdd(ctx, t, db, mail, files)
	rows, err = services.All(ctx)
	require.NoError(t, err)
	mail.SecretSHA256, files.SecretSHA256 = nil, nil
	assert.Equal(t, []identity.ResourceServer{files, mail}, rows, "in the order of their ids, without the digests of their secrets")
}

func TestResourceServersInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	services := store.NewResourceServers(db)
	const most = 3
	mail := programService(ctx, "mail")
	bare := programService(ctx, "bare", func(r *identity.ResourceServer) { r.Scopes = nil })

	for _, tc := range []struct {
		name           string
		ctx            context.Context
		row            identity.ResourceServer
		written, taken bool
	}{
		{"the first", ctx, mail, true, false},
		{"the same resource", ctx, programService(ctx, "again", func(r *identity.ResourceServer) { r.Resource = mail.Resource }), false, true},
		{"the same one in another project", other, programService(other, "mail"), true, false},
		{"one with no scopes", ctx, bare, true, false},
		{"the last", ctx, programService(ctx, "files"), true, false},
		{"one too many", ctx, programService(ctx, "notes"), false, false},
		{"one too many, whose resource is there", ctx, programService(ctx, "more", func(r *identity.ResourceServer) { r.Resource = mail.Resource }), false, false},
	} {
		written, taken, err := services.Insert(tc.ctx, tc.row, most)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.written, written, tc.name)
		assert.Equal(t, tc.taken, taken, tc.name)
		if !tc.written {
			assert.Nil(t, programServiceRead(tc.ctx, t, db, tc.row.ID), tc.name)
		}
	}
	assert.Equal(t, &mail, programServiceRead(ctx, t, db, "mail"), "what was there first stays")
	bare.Scopes = json.RawMessage(`[]`)
	assert.Equal(t, &bare, programServiceRead(ctx, t, db, "bare"))

	written, taken, err := services.Insert(other, programService(other, "mail", func(r *identity.ResourceServer) { r.Resource = programFiles }), most)
	usersRefused(t, err, "project_resource_servers_pkey")
	assert.False(t, written)
	assert.False(t, taken, "an id that is there is a mistake and no answer")

	require.NoError(t, db.InTx(other, func(ctx context.Context) error {
		_, taken, err := services.Insert(ctx, programService(ctx, "again", func(r *identity.ResourceServer) { r.Resource = mail.Resource }), most)
		require.NoError(t, err)
		assert.True(t, taken)
		written, _, err := services.Insert(ctx, programService(ctx, "files"), most)
		assert.True(t, written)
		return err
	}), "one that is taken undoes nothing else")
	assert.NotNil(t, programServiceRead(other, t, db, "files"))

	at := storetest.Project(t, db)
	programServicesAdd(at, t, db, programService(at, "mail"), programService(at, "files"))
	last, refused := make([]bool, 20), make([]bool, 20)
	calls := make([]func(ctx context.Context) error, len(last))
	for i := range calls {
		calls[i] = func(ctx context.Context) (err error) {
			last[i], refused[i], err = services.Insert(ctx, programService(ctx, "new-"+strconv.Itoa(i)), most)
			return err
		}
	}
	sessionAtOnce(at, t, db, calls...)
	assert.Equal(t, 1, programTrue(last), "of twenty at the same moment one has the last place")
	assert.Zero(t, programTrue(refused))
	assert.Len(t, programRows(at, t, db, "project_resource_servers"), most)
}

func TestResourceServersSettings(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	services := store.NewResourceServers(db)
	mail, files := programService(ctx, "mail"), programService(ctx, "files")
	programServicesAdd(ctx, t, db, mail, files)

	set := programService(ctx, "mail", func(r *identity.ResourceServer) {
		r.Name, r.Places, r.NonHuman = "Letters", identity.PlacesOwnSpace, true
		r.Scopes = json.RawMessage(`[{"scope": "write", "labels": {"en": "Write"}, "changes": true}]`)
		r.UpdatedBy, r.UpdatedAtMs = "bob", programNow+9
		r.Resource, r.SecretSHA256, r.CreatedAtMs, r.SecretSetAtMs, r.Revision = programFiles, programDigest(ctx, "new"), 1, 1, 9
	})
	want := set
	want.Resource, want.SecretSHA256, want.CreatedAtMs, want.SecretSetAtMs = mail.Resource, mail.SecretSHA256, programNow, programNow
	want.Revision = 2
	for _, tc := range []struct {
		name string
		ctx  context.Context
		row  identity.ResourceServer
		was  int64
		want bool
	}{
		{"another project's", other, set, 1, false},
		{"once", ctx, set, 1, true},
		{"an old revision", ctx, mail, 1, false},
		{"not there", ctx, programService(ctx, "nothing"), 1, false},
	} {
		changed, err := services.Settings(tc.ctx, tc.row, tc.was)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, changed, tc.name)
	}
	assert.Equal(t, &want, programServiceRead(ctx, t, db, "mail"), "its resource and its secret stay")
	assert.Equal(t, &files, programServiceRead(ctx, t, db, "files"), "and so does another one")

	set.Scopes = nil
	changed, err := services.Settings(ctx, set, 2)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.JSONEq(t, `[]`, string(programServiceRead(ctx, t, db, "mail").Scopes), "one that takes programs no more")

	both := make([]bool, 2)
	change := func(i int) func(ctx context.Context) error {
		return func(ctx context.Context) (err error) {
			both[i], err = services.Settings(ctx, set, 3)
			return err
		}
	}
	sessionAtOnce(ctx, t, db, change(0), change(1))
	assert.Equal(t, 1, programTrue(both), "of two at the same moment one is written")
}

func TestResourceServersSecret(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	services := store.NewResourceServers(db)
	mail, files := programService(ctx, "mail"), programService(ctx, "files")
	programServicesAdd(ctx, t, db, mail, files)

	digest := programDigest(ctx, "new")
	for _, tc := range []struct {
		name string
		ctx  context.Context
		id   string
		want bool
	}{
		{"there", ctx, "mail", true}, {"not there", ctx, "nothing", false}, {"another project's", other, "files", false},
	} {
		there, err := services.Secret(tc.ctx, tc.id, digest, programNow+5)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, there, tc.name)
	}
	mail.SecretSHA256, mail.SecretSetAtMs = digest, programNow+5
	assert.Equal(t, &mail, programServiceRead(ctx, t, db, "mail"), "the settings and their revision stay")
	assert.Equal(t, &files, programServiceRead(ctx, t, db, "files"))
}

func TestResourceServersDelete(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	other := storetest.Project(t, db)
	services := store.NewResourceServers(db)
	mail, files := programService(ctx, "mail"), programService(ctx, "files")
	programServicesAdd(ctx, t, db, mail, files)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		id   string
		want *identity.ResourceServer
	}{
		{"not there", ctx, "nothing", nil}, {"another project's", other, "mail", nil}, {"there", ctx, "mail", &mail}, {"twice", ctx, "mail", nil},
	} {
		gone, err := services.Delete(tc.ctx, tc.id)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, gone, tc.name)
	}

	sessionTurns(ctx, t, db, func(ctx context.Context) error {
		_, err := services.Hold(ctx, files.Resource)
		return err
	}, func(ctx context.Context) error {
		gone, err := services.Delete(ctx, "files")
		assert.Equal(t, &files, gone, "it waits for whoever holds it")
		return err
	})

	programServicesAdd(ctx, t, db, mail)
	gone := make([]bool, 2)
	remove := func(i int) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			row, err := services.Delete(ctx, "mail")
			gone[i] = row != nil
			return err
		}
	}
	sessionAtOnce(ctx, t, db, remove(0), remove(1))
	assert.Equal(t, 1, programTrue(gone), "of two at the same moment one deletes it")
}
