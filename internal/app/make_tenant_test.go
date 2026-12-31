package app

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

func TestMakeTenant(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		h, _ := areasMade(t)
		areasMakes(t, h, &areas{}, "tenant", makeTenant)
	})

	t.Run("a public mail domain is nobody's to claim", func(t *testing.T) {
		t.Parallel()
		_, a := areasMade(t, func(deps *Deps) { deps.Config.PublicEmailDomains = "mail.example" })
		claims := func(domain, method string) error {
			_, err := a.tenant.AddDomain(servedIn(t, "acme"), "acme-company", domain, method)
			return err
		}
		for what, domain := range map[string]string{"by the host's list": "gmail.com", "by the one it added": "mail.example"} {
			err := claims(domain, "dns_txt")
			refused := hostedRefused(t, err)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code, what)
			assert.Equal(t, refusal.DomainPublicMail, refused.Reason, what)
		}
		// Any other gets past the list, to where the way to verify it is refused.
		peopleRefused(t, claims("acme.example", "email"), connect.CodeUnimplemented, refusal.DomainMethodNotOffered)
	})
}

func TestAdminRoles(t *testing.T) {
	t.Parallel()
	w := newAreasWorld(t, map[string]string{
		"acme": `{"non_human_identities":{"allow_admin_roles":true},"ways":{},"look":{}}`,
		"beta": `{}`,
	})
	roles := adminRoles{nonHumanPolicies{w.h, w.areas}}
	for project, want := range map[string]bool{"acme": true, "beta": false} {
		allowed, err := roles.NonHumans(w.in(t, project))
		require.NoError(t, err)
		assert.Equal(t, want, allowed, project)
	}
	allowed, err := roles.NonHumans(t.Context())
	require.EqualError(t, err, "the context has no sections of a project")
	assert.False(t, allowed)
}
