package directory

import (
	"context"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// tokenProjectPath is where a project's own directory is served, on the project's address.
const tokenProjectPath = "/scim/v2"

func TestAProjectsTokenIsItsOwn(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	other := w.goLive(storetest.Project(t, w.db))
	otherID := identity.ProjectOf(other).ID
	acme := w.company(ctx, t, "Acme")

	first, _, err := w.RotateProject(ctx, w.project, true)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, w.calls(ctx, t, tokenProjectPath, first))
	w.clock.Add(1000)
	ours, _, err := w.RotateProject(tokenByStaff(ctx), w.project, false)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, w.calls(ctx, t, tokenProjectPath, ours))
	assert.Equal(t, http.StatusUnauthorized, w.calls(ctx, t, tokenProjectPath, first), "the one before ends at once")
	theirs, _, err := w.RotateProject(ctx, otherID, true)
	require.NoError(t, err)
	acmes, _, err := w.Rotate(ctx, acme)
	require.NoError(t, err)

	for _, c := range []struct {
		name        string
		at          context.Context // the project whose address is called
		path, token string
		want        int
	}{
		{"ours at our address", ctx, tokenProjectPath, ours, http.StatusOK},
		{"theirs at theirs", other, tokenProjectPath, theirs, http.StatusOK},
		{"theirs at the server's own address, by name", ctx, tokenProjectPath + "/projects/" + otherID, theirs, http.StatusOK},
		{"a company's at its own path", ctx, tokenProjectPath + "/tenants/" + acme, acmes, http.StatusOK},
		{"ours at their address", other, tokenProjectPath, ours, http.StatusUnauthorized},
		{"theirs at ours", ctx, tokenProjectPath, theirs, http.StatusUnauthorized},
		{"ours for them, by name", ctx, tokenProjectPath + "/projects/" + otherID, ours, http.StatusUnauthorized},
		{"ours at a company's path", ctx, tokenProjectPath + "/tenants/" + acme, ours, http.StatusUnauthorized},
		{"a company's at our path", ctx, tokenProjectPath, acmes, http.StatusUnauthorized},
		{"ours for us at their address", other, tokenProjectPath + "/projects/" + w.project, ours, http.StatusNotFound},
	} {
		assert.Equal(t, c.want, w.calls(c.at, t, c.path, c.token), c.name)
	}

	w.console.mayNot = true
	_, _, err = w.RotateProject(ctx, w.project, true)
	saidRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot)
	saidRefused(t, w.RevokeProject(ctx, w.project, true), connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot)
	state, err := w.ProjectToken(ctx, w.project)
	require.NoError(t, err, "an owner may see what they may not change")
	assert.Equal(t, ProjectToken{Set: true, SetAtMs: tokenNow + 1000}, state)
	assert.Equal(t, http.StatusOK, w.calls(ctx, t, tokenProjectPath, ours))

	require.NoError(t, w.RevokeProject(tokenByStaff(ctx), w.project, false))
	assert.Equal(t, http.StatusUnauthorized, w.calls(ctx, t, tokenProjectPath, ours))
	state, err = w.ProjectToken(tokenByStaff(ctx), w.project)
	require.NoError(t, err)
	assert.Zero(t, state)
	saidRefused(t, w.RevokeProject(tokenByStaff(ctx), w.project, false), connect.CodeNotFound, refusal.DirectoryNoToken)
	assert.Equal(t, http.StatusOK, w.calls(other, t, tokenProjectPath, theirs), "the other project's stays")
	w.silent(ctx, t, first, ours, acmes)
	w.silent(other, t, theirs)
}

func TestATokenFromTheSettingsIsImportedOnce(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	// The server starts, and another one beside it.
	beside, _ := newTokensOn(ctx, t, w.db)
	servers, imported := []tokenWorld{w, beside}, make([]bool, 2)

	fails := func(name, projectID, token string) {
		t.Helper()
		did, err := w.ImportProjectToken(t.Context(), projectID, token)
		require.Error(t, err, name)
		assert.False(t, did, name)
		assert.NotContains(t, err.Error(), tokenOfSettings[1:], name)
		assert.Nil(t, w.projectRow(ctx, t), name)
	}
	fails("half of the settings", w.project, "")
	fails("the other half", "", tokenOfSettings)
	fails("a token of 31 characters", w.project, tokenOfSettings[1:])
	project := w.live[w.project]
	delete(w.live, w.project)
	fails("a project that is not there", w.project, tokenOfSettings)
	w.live[w.project] = project

	// Now the project is there, and the two start again together.
	tokenAtOnce(t, len(servers), func(i int) (err error) {
		imported[i], err = servers[i].ImportProjectToken(t.Context(), w.project, tokenOfSettings)
		return err
	})
	assert.ElementsMatch(t, []bool{true, false}, imported)
	assert.Equal(t, http.StatusOK, w.calls(ctx, t, tokenProjectPath, tokenOfSettings))
	importedLine := w.projectLine("scim_token_imported", "system:upgrade")
	importedLine.Details["source"] = "GATEWAY_SCIM_BEARER_TOKEN"
	assert.Equal(t, []tokenLine{importedLine}, w.lines(ctx, t))

	require.NoError(t, w.RevokeProject(ctx, w.project, true))
	again, _ := newTokensOn(ctx, t, w.db)
	did, err := again.ImportProjectToken(t.Context(), w.project, tokenOfSettings)
	require.NoError(t, err)
	assert.False(t, did)
	assert.Equal(t, http.StatusUnauthorized, again.calls(ctx, t, tokenProjectPath, tokenOfSettings), "what was revoked stays revoked")
	warned := again.logs.FilterMessage("scim_token_environment_ignored").All()
	require.Len(t, warned, 1)
	assert.Equal(t, []any{"GATEWAY_SCIM_BEARER_TOKEN", "GATEWAY_SCIM_PROJECT_ID"}, warned[0].ContextMap()["settings"])
	for _, server := range []tokenWorld{w, beside, again} {
		server.silent(ctx, t, tokenOfSettings)
	}

	kept, ctx := newTokens(t)
	token, _, err := kept.RotateProject(ctx, kept.project, true)
	require.NoError(t, err)
	did, err = kept.ImportProjectToken(t.Context(), kept.project, tokenOfSettings)
	require.NoError(t, err)
	assert.False(t, did)
	assert.Equal(t, http.StatusOK, kept.calls(ctx, t, tokenProjectPath, token), "a project that has a token already keeps it")
	assert.Equal(t, http.StatusUnauthorized, kept.calls(ctx, t, tokenProjectPath, tokenOfSettings))
}
