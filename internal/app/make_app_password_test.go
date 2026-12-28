package app

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apppassword"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeAppPassword(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "appPassword", makeAppPassword)
	})

	t.Run("a password is for a service that the project registered", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		a := peopleAreas(t, h)
		const mail, files = "https://mail.acme.example", "https://files.acme.example"
		h.kept.servers = serversKept{rows: []identity.ResourceServer{
			{ProjectID: "acme-project", ID: "its-server", Resource: mail},
			{ProjectID: "beta-project", ID: "its-server", Resource: files},
		}}
		ctx := identity.WithProject(t.Context(), identity.Project{
			ID: "acme-project", Ways: identity.ProjectWays{AppPasswords: true},
		})

		resources := peopleNeeds[apppassword.Deps](t, a.appPassword.Service).Resources
		known, err := resources.Registered(ctx, mail)
		require.NoError(t, err)
		assert.True(t, known)

		for name, resource := range map[string]string{
			"nobody registered it": "https://calendar.acme.example", "another project did": files,
		} {
			_, secret, err := a.appPassword.Create(ctx, apppassword.Wanted{Name: "Mail on my laptop", Resource: resource})
			peopleRefused(t, err, connect.CodeInvalidArgument, refusal.AppPasswordResourceUnknown)
			assert.Empty(t, secret, name)
		}
	})
}
