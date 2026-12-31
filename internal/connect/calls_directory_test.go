package connect

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/directory"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const directoryCallsOrigin = "https://identity.example.com"

// directoryCallsProjects knows one project.
type directoryCallsProjects struct {
	identity.Projects
	there string
}

func (p directoryCallsProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if projectID != p.there {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
	}
	return identity.WithProject(ctx, identity.Project{ID: projectID}), nil
}

type directoryCallsOrigins struct{}

func (directoryCallsOrigins) Origin(context.Context) (origin string, own bool, err error) {
	return directoryCallsOrigin, true, nil
}

// directoryCallsOwners is what the console lets the owners of projects change.
type directoryCallsOwners struct{ mayNot bool }

func (o *directoryCallsOwners) MayChange(context.Context, string) error {
	if o.mayNot {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot, "Owners may not change this.")
	}
	return nil
}

type directoryCallsEvents struct{ identity.Events }

func (directoryCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

// directoryCallsWorld is the calls about directories on the real tables, in a project of their own, with what was
// logged meanwhile.
type directoryCallsWorld struct {
	directoryCalls
	db      *store.DB
	owners  *directoryCallsOwners
	logs    *observer.ObservedLogs
	project string
}

// newDirectoryCalls returns them with the context of a call that alice makes.
func newDirectoryCalls(t *testing.T, served bool) (directoryCallsWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	project := identity.ProjectOf(ctx).ID
	core, logs := observer.New(zap.DebugLevel)
	owners := &directoryCallsOwners{}
	service := directory.New(directory.Deps{
		DB:            db,
		Tokens:        store.NewDirectoryTokens(db),
		People:        store.NewDirectoryPeople(db),
		ProjectTokens: store.NewProjectSCIMTokens(db),
		Steps:         store.NewUpgradeSteps(db),
		Origins:       directoryCallsOrigins{},
		Owners:        owners,
		Projects:      directoryCallsProjects{there: project},
		Events:        directoryCallsEvents{},
		Logger:        zap.New(core),
		Served:        served,
		MainProject:   project,
	})
	ctx = identity.WithCaller(ctx, identity.Caller{UserID: "alice", SID: "sid-of-alice"})
	return directoryCallsWorld{directoryCalls{directories: service}, db, owners, logs, project}, ctx
}

// company adds a company and returns its id.
func (w directoryCallsWorld) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := w.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, w.project, name)
	require.NoError(t, err)
	return id
}

// silentOf checks that no log line has a token in it.
func (w directoryCallsWorld) silentOf(t *testing.T, token string) {
	t.Helper()
	require.NotEmpty(t, token)
	for _, line := range w.logs.All() {
		assert.NotContains(t, fmt.Sprint(line.Message, line.ContextMap()), token)
	}
}

// directoryCallsRefused checks that an error is this refusal once a client gets it.
func directoryCallsRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason, say string) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
	answer, _ := edgeAnswer(t, NewEdge(EdgeDeps{}).Answer(t.Context(), err))
	assert.Equal(t, code, answer.Code())
	assert.Equal(t, say, answer.Message())
}

func directoryCallsNotServed(t *testing.T, err error) {
	t.Helper()
	directoryCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryNotServed, "This server does not connect to directories.")
}

func directoryCallsNoProject(t *testing.T, err error) {
	t.Helper()
	directoryCallsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
}

func TestGetDirectoryCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	acme, beta := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta")
	tokens := store.NewDirectoryTokens(w.db)
	require.NoError(t, tokens.Rotate(ctx, acme, directoryDigest("dir_of"+acme), "alice", 1000, 0))
	require.NoError(t, tokens.Heard(ctx, acme, 120_000, 60_000))

	for name, test := range map[string]struct {
		tenantID string
		want     *identitypb.Directory
	}{
		"heard from": {acme, &identitypb.Directory{
			Set: true, SetAt: msToTimestamp(1000), LastHeardAt: msToTimestamp(120_000), ScimUrl: directoryCallsOrigin + "/scim/v2/tenants/" + acme,
		}},
		"never had a token": {beta, &identitypb.Directory{ScimUrl: directoryCallsOrigin + "/scim/v2/tenants/" + beta}},
	} {
		answer, err := w.GetDirectory(ctx, connect.NewRequest(&identitypb.GetDirectoryRequest{TenantId: test.tenantID}))
		require.NoError(t, err, name)
		callsSame(t, &identitypb.GetDirectoryResponse{Directory: test.want}, answer.Msg)
	}

	closed, ctx := newDirectoryCalls(t, false)
	answer, err := closed.GetDirectory(ctx, connect.NewRequest(&identitypb.GetDirectoryRequest{TenantId: acme}))
	assert.Nil(t, answer)
	directoryCallsNotServed(t, err)
}

func directoryDigest(token string) []byte {
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

// directoryCallsDeciding keeps what Set is asked for.
type directoryCallsDeciding struct {
	Directories
	tenantID string
	change   directory.Change
}

func (d *directoryCallsDeciding) Set(_ context.Context, tenantID string, c directory.Change) (directory.State, error) {
	d.tenantID, d.change = tenantID, c
	return directory.State{Waiting: 2}, nil
}

func TestSetDirectoryCall(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		sent *identitypb.SetDirectoryRequest
		want directory.Change
	}{
		"nothing":        {&identitypb.SetDirectoryRequest{}, directory.Change{}},
		"a number":       {&identitypb.SetDirectoryRequest{HoldAbove: new(int32(25))}, directory.Change{HoldAbove: new(int32(25))}},
		"a zero":         {&identitypb.SetDirectoryRequest{HoldAbove: new(int32(0))}, directory.Change{HoldAbove: new(int32(0))}},
		"to let them go": {&identitypb.SetDirectoryRequest{LetWaitingGo: true}, directory.Change{LetGo: true}},
		"to keep them":   {&identitypb.SetDirectoryRequest{DropWaiting: true}, directory.Change{Drop: true}},
		"all of it at once": {
			&identitypb.SetDirectoryRequest{HoldAbove: new(int32(1)), LetWaitingGo: true, DropWaiting: true},
			directory.Change{HoldAbove: new(int32(1)), LetGo: true, Drop: true},
		},
	} {
		asked := &directoryCallsDeciding{}
		test.sent.TenantId = "acme"
		answer, err := directoryCalls{directories: asked}.SetDirectory(t.Context(), connect.NewRequest(test.sent))
		require.NoError(t, err, name)
		assert.Equal(t, "acme", asked.tenantID, name)
		assert.Equal(t, test.want, asked.change, name)
		callsSame(t, &identitypb.SetDirectoryResponse{Directory: &identitypb.Directory{Waiting: 2}}, answer.Msg)
	}

	w, ctx := newDirectoryCalls(t, true)
	acme := w.company(ctx, t, "Acme")
	set := func(req *identitypb.SetDirectoryRequest) (int32, error) {
		req.TenantId = acme
		answer, err := w.SetDirectory(ctx, connect.NewRequest(req))
		if err != nil {
			assert.Nil(t, answer)
			return 0, err
		}
		return answer.Msg.GetDirectory().GetHoldAbove(), nil
	}
	for _, step := range []struct {
		sent *int32
		want int32
	}{{new(int32(25)), 25}, {nil, 25}, {new(int32(0)), 0}} {
		above, err := set(&identitypb.SetDirectoryRequest{HoldAbove: step.sent})
		require.NoError(t, err)
		assert.Equal(t, step.want, above, "a number that was not sent stays, and a zero that was sent is kept")
	}
	_, err := set(&identitypb.SetDirectoryRequest{LetWaitingGo: true, DropWaiting: true})
	directoryCallsRefused(t, err, connect.CodeInvalidArgument, refusal.DirectoryLetGoAndDrop, "Choose either to let them go or to keep them.")
}

func TestRotateDirectoryTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	acme := w.company(ctx, t, "Acme")
	answer, err := w.RotateDirectoryToken(ctx, connect.NewRequest(&identitypb.RotateDirectoryTokenRequest{TenantId: acme}))
	require.NoError(t, err)
	assert.Equal(t, "no-store", answer.Header().Get("Cache-Control"))

	row, err := store.NewDirectoryTokens(w.db).ByTenant(ctx, acme)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Equal(t, directoryDigest(answer.Msg.GetToken()), row.TokenSHA256, "the token shown is the one that is kept")
	assert.Equal(t, "alice", row.SetBy)
	callsSame(t, &identitypb.Directory{
		Set: true, SetAt: msToTimestamp(row.SetAtMs), ScimUrl: directoryCallsOrigin + "/scim/v2/tenants/" + acme,
	}, answer.Msg.GetDirectory())
	w.silentOf(t, answer.Msg.GetToken())

	closed, ctx := newDirectoryCalls(t, false)
	answer, err = closed.RotateDirectoryToken(ctx, connect.NewRequest(&identitypb.RotateDirectoryTokenRequest{TenantId: acme}))
	assert.Nil(t, answer)
	directoryCallsNotServed(t, err)
}

func TestRevokeDirectoryTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	acme := w.company(ctx, t, "Acme")
	require.NoError(t, store.NewDirectoryTokens(w.db).Rotate(ctx, acme, directoryDigest("dir_of"+acme), "alice", 1000, 0))
	revoke := func() (*connect.Response[identitypb.RevokeDirectoryTokenResponse], error) {
		return w.RevokeDirectoryToken(ctx, connect.NewRequest(&identitypb.RevokeDirectoryTokenRequest{TenantId: acme}))
	}
	answer, err := revoke()
	require.NoError(t, err)
	callsSame(t, &identitypb.RevokeDirectoryTokenResponse{}, answer.Msg)
	row, err := store.NewDirectoryTokens(w.db).ByTenant(ctx, acme)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Empty(t, row.TokenSHA256)

	answer, err = revoke()
	assert.Nil(t, answer)
	directoryCallsRefused(t, err, connect.CodeNotFound, refusal.DirectoryNoToken, "Your directory is not connected.")
}

// directoryCallsStatus is a call that says how the token of a project's own directory stands.
type directoryCallsStatus func(ctx context.Context, projectID string) (*identitypb.SCIMTokenStatus, error)

// directoryCallsReads checks such a call: a token that is there, none, and a project that is not there. An owner who
// may not change it may see it.
func directoryCallsReads(ctx context.Context, t *testing.T, w directoryCallsWorld, status directoryCallsStatus) {
	t.Helper()
	w.owners.mayNot = true
	got, err := status(ctx, w.project)
	require.NoError(t, err)
	callsSame(t, &identitypb.SCIMTokenStatus{}, got)

	require.NoError(t, store.NewProjectSCIMTokens(w.db).Set(ctx, directoryDigest("scim_of"+w.project), 1000))
	got, err = status(ctx, w.project)
	require.NoError(t, err)
	callsSame(t, &identitypb.SCIMTokenStatus{Set: true, SetAtMs: 1000}, got)

	_, err = status(ctx, "another")
	directoryCallsNoProject(t, err)
}

func TestGetProjectSCIMTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	directoryCallsReads(ctx, t, w, func(ctx context.Context, projectID string) (*identitypb.SCIMTokenStatus, error) {
		answer, err := w.GetProjectSCIMToken(ctx, connect.NewRequest(&identitypb.GetProjectSCIMTokenRequest{ProjectId: projectID}))
		if err != nil {
			assert.Nil(t, answer)
			return nil, err
		}
		return answer.Msg.GetStatus(), nil
	})
}

func TestAdminGetProjectSCIMTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	directoryCallsReads(ctx, t, w, func(ctx context.Context, projectID string) (*identitypb.SCIMTokenStatus, error) {
		answer, err := w.AdminGetProjectSCIMToken(ctx, connect.NewRequest(&identitypb.AdminGetProjectSCIMTokenRequest{ProjectId: projectID}))
		if err != nil {
			assert.Nil(t, answer)
			return nil, err
		}
		return answer.Msg.GetStatus(), nil
	})
}

// shows checks an answer with a new token of the project: it is the one that is kept, nothing between here and the
// console may keep it, and no log line has it.
func (w directoryCallsWorld) shows(ctx context.Context, t *testing.T, token string, status *identitypb.SCIMTokenStatus, cacheControl string) {
	t.Helper()
	row, err := store.NewProjectSCIMTokens(w.db).ByProject(ctx)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Equal(t, directoryDigest(token), row.TokenSHA256)
	callsSame(t, &identitypb.SCIMTokenStatus{Set: true, SetAtMs: row.SetAtMs}, status)
	assert.Equal(t, "no-store", cacheControl)
	w.silentOf(t, token)
}

func TestRotateProjectSCIMTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	rotate := func(projectID string) (*connect.Response[identitypb.RotateProjectSCIMTokenResponse], error) {
		return w.RotateProjectSCIMToken(ctx, connect.NewRequest(&identitypb.RotateProjectSCIMTokenRequest{ProjectId: projectID}))
	}
	answer, err := rotate(w.project)
	require.NoError(t, err)
	w.shows(ctx, t, answer.Msg.GetToken(), answer.Msg.GetStatus(), answer.Header().Get("Cache-Control"))

	answer, err = rotate("another")
	assert.Nil(t, answer)
	directoryCallsNoProject(t, err)

	w.owners.mayNot = true
	answer, err = rotate(w.project)
	assert.Nil(t, answer)
	directoryCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot, "Owners may not change this.")
}

func TestAdminRotateProjectSCIMTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	w.owners.mayNot = true
	rotate := func(projectID string) (*connect.Response[identitypb.AdminRotateProjectSCIMTokenResponse], error) {
		return w.AdminRotateProjectSCIMToken(ctx, connect.NewRequest(&identitypb.AdminRotateProjectSCIMTokenRequest{ProjectId: projectID}))
	}
	answer, err := rotate(w.project)
	require.NoError(t, err, "what the console lets owners do does not bind the host's staff")
	w.shows(ctx, t, answer.Msg.GetToken(), answer.Msg.GetStatus(), answer.Header().Get("Cache-Control"))

	answer, err = rotate("another")
	assert.Nil(t, answer)
	directoryCallsNoProject(t, err)
}

// directoryCallsRevokes checks a call that ends the token of a project's own directory: it goes, and then there is none.
func directoryCallsRevokes(ctx context.Context, t *testing.T, w directoryCallsWorld, revoke func(projectID string) error) {
	t.Helper()
	tokens := store.NewProjectSCIMTokens(w.db)
	require.NoError(t, tokens.Set(ctx, directoryDigest("scim_of"+w.project), 1000))
	directoryCallsNoProject(t, revoke("another"))
	require.NoError(t, revoke(w.project))
	row, err := tokens.ByProject(ctx)
	require.NoError(t, err)
	assert.Nil(t, row)
	directoryCallsRefused(t, revoke(w.project), connect.CodeNotFound, refusal.DirectoryNoToken, "This project's directory is not connected.")
}

func TestRevokeProjectSCIMTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	revoke := func(projectID string) error {
		answer, err := w.RevokeProjectSCIMToken(ctx, connect.NewRequest(&identitypb.RevokeProjectSCIMTokenRequest{ProjectId: projectID}))
		if err != nil {
			assert.Nil(t, answer)
			return err
		}
		callsSame(t, &identitypb.RevokeProjectSCIMTokenResponse{}, answer.Msg)
		return nil
	}
	directoryCallsRevokes(ctx, t, w, revoke)

	w.owners.mayNot = true
	directoryCallsRefused(t, revoke(w.project), connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot, "Owners may not change this.")
}

func TestAdminRevokeProjectSCIMTokenCall(t *testing.T) {
	t.Parallel()
	w, ctx := newDirectoryCalls(t, true)
	w.owners.mayNot = true
	directoryCallsRevokes(ctx, t, w, func(projectID string) error {
		answer, err := w.AdminRevokeProjectSCIMToken(ctx, connect.NewRequest(&identitypb.AdminRevokeProjectSCIMTokenRequest{ProjectId: projectID}))
		if err != nil {
			assert.Nil(t, answer)
			return err
		}
		callsSame(t, &identitypb.AdminRevokeProjectSCIMTokenResponse{}, answer.Msg)
		return nil
	})
}
