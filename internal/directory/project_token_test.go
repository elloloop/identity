package directory

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// tokenOfSettings is a token as somebody wrote it into the settings of a server, of the fewest characters taken.
const tokenOfSettings = "a-token-of-thirty-two-characters"

// projectRow returns what is kept of the token of the project of ctx, or nil.
func (w tokenWorld) projectRow(ctx context.Context, t *testing.T) *store.ProjectSCIMToken {
	t.Helper()
	row, err := w.projectTokens.ByProject(ctx)
	require.NoError(t, err)
	return row
}

// opensProject says whether a token is the one the project's own directory speaks with.
func (w tokenWorld) opensProject(ctx context.Context, t *testing.T, token string) bool {
	t.Helper()
	row := w.projectRow(ctx, t)
	return row != nil && matches(token, row.TokenSHA256, nil, 0, w.now())
}

// projectLine is the line a change to the project's own directory writes.
func (w tokenWorld) projectLine(kind, actor string) tokenLine {
	return tokenLine{Type: kind, Actor: actor, Target: w.project, Details: map[string]any{"project_id": w.project}}
}

// tokenNoProject checks the answer about a project that is not there, or is suspended.
func tokenNoProject(t *testing.T, err error) {
	t.Helper()
	saidRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
}

func TestProjectToken(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	// The console asks from its own project about others.
	other := w.goLive(storetest.Project(t, w.db))
	require.NoError(t, w.projectTokens.Set(other, digestOf("theirs"), 5))
	asks := func(ctx context.Context, projectID string) ProjectToken {
		t.Helper()
		token, err := w.ProjectToken(ctx, projectID)
		require.NoError(t, err)
		return token
	}

	assert.Zero(t, asks(ctx, w.project), "none, and nothing of another project's")
	assert.Equal(t, ProjectToken{Set: true, SetAtMs: 5}, asks(ctx, identity.ProjectOf(other).ID))
	require.NoError(t, w.projectTokens.Set(ctx, digestOf("ours"), 6))
	assert.Equal(t, ProjectToken{Set: true, SetAtMs: 6}, asks(ctx, w.project))
	ended, err := w.projectTokens.End(ctx)
	require.NoError(t, err)
	require.True(t, ended)
	assert.Zero(t, asks(ctx, w.project), "revoked")

	w.console.mayNot = true
	assert.Zero(t, asks(ctx, w.project))
	assert.Empty(t, w.console.asked, "an owner may see what they may not change")

	token, err := w.ProjectToken(ctx, "unknown")
	tokenNoProject(t, err)
	assert.Zero(t, token)

	closed, ctx := newTokens(t, tokenNotServed)
	token, err = closed.ProjectToken(ctx, closed.project)
	saidRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryNotServed)
	assert.Zero(t, token)
}

func TestRotateProject(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	first, state, err := w.RotateProject(ctx, w.project, true)
	require.NoError(t, err)
	assert.Regexp(t, `^scim_[A-Za-z0-9]{52,}$`, first)
	assert.Equal(t, ProjectToken{Set: true, SetAtMs: tokenNow}, state)
	assert.True(t, w.opensProject(ctx, t, first))

	w.clock.Add(1000)
	w.console.mayNot = true
	second, state, err := w.RotateProject(tokenByStaff(ctx), w.project, false)
	require.NoError(t, err, "the host's staff are not asked about")
	assert.Equal(t, ProjectToken{Set: true, SetAtMs: tokenNow + 1000}, state)
	assert.True(t, w.opensProject(ctx, t, second))
	assert.False(t, w.opensProject(ctx, t, first), "the one before ends at once")

	want := []tokenLine{w.projectLine("scim_token_rotated", "alice"), w.projectLine("scim_token_rotated", "sam")}
	assert.Equal(t, want, w.lines(ctx, t))
	w.silent(ctx, t, first, second)

	kept := w.projectRow(ctx, t)
	none, state, err := w.RotateProject(ctx, w.project, true)
	saidRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot)
	assert.Empty(t, none)
	assert.Zero(t, state)
	assert.Equal(t, []string{"scim", "scim"}, w.console.asked)
	suspended := w.goLive(storetest.Project(t, w.db))
	delete(w.live, identity.ProjectOf(suspended).ID)
	for _, projectID := range []string{"unknown", identity.ProjectOf(suspended).ID} {
		_, _, err = w.RotateProject(ctx, projectID, false)
		tokenNoProject(t, err)
	}
	assert.Nil(t, w.projectRow(suspended, t))
	w.recorder.err = errTokenTest
	none, _, err = w.RotateProject(ctx, w.project, false)
	require.ErrorIs(t, err, errTokenTest)
	assert.Empty(t, none)
	assert.Equal(t, kept, w.projectRow(ctx, t), "a change that is not written down is not made")
	assert.Equal(t, want, w.lines(ctx, t))
}

func TestRotateProjectAtOnce(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	for _, name := range []string{"the first ones", "beside one"} {
		tokens := make([]string, 2)
		tokenAtOnce(t, len(tokens), func(i int) (err error) {
			tokens[i], _, err = w.RotateProject(ctx, w.project, false)
			return err
		})
		good := 0
		for _, token := range tokens {
			if w.opensProject(ctx, t, token) {
				good++
			}
		}
		assert.Equal(t, 1, good, name)
	}
	assert.Len(t, w.lines(ctx, t), 4)
}

func TestRevokeProject(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	storetest.Accounts(ctx, t, w.db, 1)
	person := w.person(ctx, t, "", 1, "")
	token, _, err := w.RotateProject(ctx, w.project, true)
	require.NoError(t, err)

	w.console.mayNot = true
	saidRefused(t, w.RevokeProject(ctx, w.project, true), connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot)
	assert.True(t, w.opensProject(ctx, t, token))
	tokenNoProject(t, w.RevokeProject(ctx, "unknown", false))

	require.NoError(t, w.RevokeProject(tokenByStaff(ctx), w.project, false))
	assert.False(t, w.opensProject(ctx, t, token))
	w.console.mayNot = false
	require.NoError(t, w.projectTokens.Set(ctx, digestOf("another"), tokenNow))
	require.NoError(t, w.RevokeProject(ctx, w.project, true))
	want := []tokenLine{
		w.projectLine("scim_token_rotated", "alice"), w.projectLine("scim_token_revoked", "sam"), w.projectLine("scim_token_revoked", "alice"),
	}
	assert.Equal(t, want, w.lines(ctx, t))

	never := w.goLive(storetest.Project(t, w.db))
	for name, projectID := range map[string]string{"the second time": w.project, "never had one": identity.ProjectOf(never).ID} {
		assert.Equal(t, "This project's directory is not connected.",
			saidRefused(t, w.RevokeProject(ctx, projectID, true), connect.CodeNotFound, refusal.DirectoryNoToken), name)
	}
	assert.Equal(t, want, w.lines(ctx, t), "where nothing changed there is no line")
	assert.Empty(t, w.lines(never, t))
	w.silent(ctx, t, token)

	row, err := w.people.ByID(ctx, "", person)
	require.NoError(t, err)
	assert.NotNil(t, row, "whom it sent stays")
	account, err := w.users.Get(ctx, storetest.AccountID(ctx, 1))
	require.NoError(t, err)
	assert.NotNil(t, account, "and so does the account it made")
}

func TestMayTouch(t *testing.T) {
	t.Parallel()
	const unknown = "unknown"
	for _, c := range []struct {
		name              string
		projectID         string // empty is one that is there
		byOwner, changes  bool
		mayNot, notServed bool
		want              refusal.Reason // empty is let through
	}{
		{name: "an owner who may change it", byOwner: true, changes: true},
		{name: "an owner who may not", byOwner: true, changes: true, mayNot: true, want: refusal.DirectoryOwnersMayNot},
		{name: "an owner who may not change it reads it", byOwner: true, mayNot: true},
		{name: "staff where owners may not", changes: true, mayNot: true},
		{name: "an unknown project comes first", projectID: unknown, byOwner: true, changes: true, mayNot: true, notServed: true, want: refusal.ProjectUnknown},
		{name: "the console comes before the server", byOwner: true, changes: true, mayNot: true, notServed: true, want: refusal.DirectoryOwnersMayNot},
		{name: "not served comes last", byOwner: true, changes: true, notServed: true, want: refusal.DirectoryNotServed},
		{name: "not served to staff either", notServed: true, want: refusal.DirectoryNotServed},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			named := identity.Project{ID: "the one named"}
			owners := &tokenOwners{mayNot: c.mayNot}
			s := &Service{
				projects: tokenProjects{live: map[string]identity.Project{named.ID: named}}, owners: owners, served: !c.notServed,
			}
			caller := identity.Caller{UserID: "alice", SID: "sid-of-alice", Reason: "a new machine"}
			ctx := identity.WithProject(identity.WithCaller(t.Context(), caller), identity.Project{ID: "the console"})
			projectID := named.ID
			if c.projectID != "" {
				projectID = c.projectID
			}

			got, err := s.mayTouch(ctx, projectID, c.byOwner, c.changes)
			if c.want != "" {
				var refused *identity.Refusal
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, c.want, refused.Reason)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, named, identity.ProjectOf(got))
			assert.Equal(t, caller, identity.CallerOf(got), "who asked is still known")
		})
	}
}

func TestImportProjectToken(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	// A server that starts is in no project and has no caller.
	start := t.Context()
	imported, err := w.ImportProjectToken(start, w.project, tokenOfSettings)
	require.NoError(t, err)
	assert.True(t, imported)
	assert.True(t, w.opensProject(ctx, t, tokenOfSettings))
	line := w.projectLine("scim_token_imported", "system:upgrade")
	line.Details["source"] = "GATEWAY_SCIM_BEARER_TOKEN"
	assert.Equal(t, []tokenLine{line}, w.lines(ctx, t))
	said := w.logs.TakeAll()
	require.Len(t, said, 1)
	assert.Equal(t, "scim_token_imported", said[0].Message)
	assert.Equal(t, map[string]any{"project_id": w.project, "source": "GATEWAY_SCIM_BEARER_TOKEN"}, said[0].ContextMap())

	for name, settings := range map[string][2]string{
		"both are still set": {w.project, tokenOfSettings}, "one is": {w.project, ""}, "another token": {w.project, tokenOfSettings + "-2"},
	} {
		imported, err = w.ImportProjectToken(start, settings[0], settings[1])
		require.NoError(t, err, name)
		assert.False(t, imported, name)
		said = w.logs.TakeAll()
		require.Len(t, said, 1, name)
		assert.Equal(t, zap.WarnLevel, said[0].Level, name)
		assert.Equal(t, "scim_token_environment_ignored", said[0].Message, name)
		assert.Equal(t, []any{"GATEWAY_SCIM_BEARER_TOKEN", "GATEWAY_SCIM_PROJECT_ID"}, said[0].ContextMap()["settings"], name)
		assert.NotContains(t, said[0].ContextMap()["hint"], tokenOfSettings, name)
	}
	imported, err = w.ImportProjectToken(start, "", "")
	require.NoError(t, err)
	assert.False(t, imported)
	assert.Empty(t, w.logs.TakeAll(), "taken out of the settings, there is nothing to say")
	assert.True(t, w.opensProject(ctx, t, tokenOfSettings), "what was imported stays")
	assert.Len(t, w.lines(ctx, t), 1)
}

func TestImportProjectTokenOfNothing(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	imported, err := w.ImportProjectToken(t.Context(), "", "")
	require.NoError(t, err)
	assert.False(t, imported)
	assert.Empty(t, w.logs.All())

	imported, err = w.ImportProjectToken(t.Context(), w.project, tokenOfSettings)
	require.NoError(t, err)
	assert.False(t, imported, "the step is for the first start of the new version alone")
	assert.Equal(t, 1, w.logs.FilterMessage("scim_token_environment_ignored").Len())
	assert.Nil(t, w.projectRow(ctx, t))
}

func TestImportProjectTokenBesideOne(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	token, _, err := w.RotateProject(ctx, w.project, true)
	require.NoError(t, err)
	imported, err := w.ImportProjectToken(t.Context(), w.project, tokenOfSettings)
	require.NoError(t, err)
	assert.False(t, imported)
	assert.True(t, w.opensProject(ctx, t, token), "a project that has a token keeps it")
	assert.Len(t, w.lines(ctx, t), 1)
	assert.Empty(t, w.logs.All())
}

func TestImportProjectTokenThatStopsTheStart(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	for name, c := range map[string]struct{ projectID, token, says string }{
		"no project":              {"", tokenOfSettings, "GATEWAY_SCIM_BEARER_TOKEN is set and GATEWAY_SCIM_PROJECT_ID is not"},
		"no token":                {w.project, "", "GATEWAY_SCIM_PROJECT_ID is set and GATEWAY_SCIM_BEARER_TOKEN is not"},
		"a token of 31":           {w.project, tokenOfSettings[1:], "GATEWAY_SCIM_BEARER_TOKEN has fewer than 32 characters"},
		"a project not there yet": {"unknown", tokenOfSettings, `the project "unknown" that GATEWAY_SCIM_PROJECT_ID names`},
	} {
		imported, err := w.ImportProjectToken(t.Context(), c.projectID, c.token)
		require.ErrorContains(t, err, c.says, name)
		assert.False(t, imported, name)
		assert.NotContains(t, err.Error(), tokenOfSettings[1:], name)
	}
	w.recorder.err = errTokenTest
	_, err := w.ImportProjectToken(t.Context(), w.project, tokenOfSettings)
	require.ErrorIs(t, err, errTokenTest)
	w.recorder.err = nil
	assert.Nil(t, w.projectRow(ctx, t))
	assert.Empty(t, w.logs.All())

	imported, err := w.ImportProjectToken(t.Context(), w.project, tokenOfSettings)
	require.NoError(t, err)
	assert.True(t, imported, "a start that was stopped records nothing, so the next one tries again")
	w.silent(ctx, t, tokenOfSettings)
}
