package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/session"
)

var (
	_ session.Gate = projectOpen{}
	_ session.Gate = namelessAllowed{}
)

func TestProjectOpenEnter(t *testing.T) {
	t.Parallel()
	alice := &identity.User{ID: "alice"}
	for name, tc := range map[string]struct {
		suspended bool
		caller    identity.Caller
	}{
		"live":                    {},
		"live, for an operator":   {caller: identity.Caller{Operator: true}},
		"suspended, for a person": {suspended: true},
		"suspended, also while an operator looks": {suspended: true, caller: identity.Caller{Operator: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := identity.WithCaller(asksIn(t, asksConfig(), service.ProjectScope{Suspended: tc.suspended}), tc.caller)
			err := projectOpen{}.Enter(ctx, alice, identity.NewSession{})
			if !tc.suspended {
				require.NoError(t, err)
				return
			}
			requireAsksRefusal(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
		})
	}
	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		requireAsksFault(t, projectOpen{}.Enter(t.Context(), alice, identity.NewSession{}))
	})
}

func TestNamelessAllowedEnter(t *testing.T) {
	t.Parallel()
	named, nameless := &identity.User{ID: "alice"}, &identity.User{ID: "somebody", IsAnonymous: true}
	on := service.ProjectScope{Anonymous: service.ProjectAnonymousConfig{Enabled: true}}
	for name, tc := range map[string]struct {
		scope   service.ProjectScope
		user    *identity.User
		refused bool
	}{
		"a name, where it is off":  {service.ProjectScope{}, named, false},
		"a name, where it is on":   {on, named, false},
		"no name, where it is on":  {on, nameless, false},
		"no name, where it is off": {service.ProjectScope{}, nameless, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := namelessAllowed{}.Enter(asksIn(t, asksConfig(), tc.scope), tc.user, identity.NewSession{})
			if !tc.refused {
				require.NoError(t, err)
				return
			}
			requireAsksRefusal(t, err, connect.CodePermissionDenied, refusal.AnonymousDisabled)
		})
	}
	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		requireAsksFault(t, namelessAllowed{}.Enter(t.Context(), nameless, identity.NewSession{}))
		require.NoError(t, namelessAllowed{}.Enter(t.Context(), named, identity.NewSession{}), "nothing is read for an account with a name")
	})
}

func TestProjectSettingsKeeps(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	cfg.JWTExpirySeconds, cfg.RefreshExpirySeconds, cfg.QRLoginExpirySeconds = 1_200, 86_400, 240
	cfg.JWTAudience, cfg.JWTProjectAudience = "https://api.example.com", true
	cfg.TenantSelectionEnabled, cfg.AuthRequireVerifiedEmail = true, false
	server := session.Settings{
		Issuer: asksIssuer, Audience: "https://api.example.com", ProjectAudience: true,
		DefaultTenantID: cfg.DefaultTenantID, TenantTokens: true,
	}
	with := func(own, renew, qr int64, proved bool) session.Settings {
		s := server
		s.OwnTokenSeconds, s.RenewSeconds, s.QRSeconds, s.ProvedAddress = own, renew, qr, proved
		return s
	}
	shared := service.ProjectScope{
		LoginDefaults: service.ProjectLoginConfig{Source: service.IntegrationSourceHostDefault},
		Sessions:      service.ProjectSessionsConfig{Source: service.IntegrationSourceHostDefault},
		Lifetimes:     service.ProjectLifetimesConfig{Source: service.IntegrationSourceHostDefault},
	}
	asked := service.ProjectScope{
		LoginDefaults: service.ProjectLoginConfig{RequireVerifiedEmail: service.PolicySwitchOn},
		Sessions:      service.ProjectSessionsConfig{AccessTokenSeconds: 300, RefreshTokenSeconds: 7_200},
		Lifetimes:     service.ProjectLifetimesConfig{QRLoginSeconds: 60},
	}
	theirs := service.ProjectScope{
		LoginDefaults: service.ProjectLoginConfig{RequireVerifiedEmail: service.PolicySwitchOff},
		Sessions:      service.ProjectSessionsConfig{AccessTokenSeconds: 600, RefreshTokenSeconds: 3_600},
		Lifetimes:     service.ProjectLifetimesConfig{QRLoginSeconds: 90},
	}
	for name, tc := range map[string]struct {
		scope service.ProjectScope
		want  session.Settings
	}{
		"the project's own times": {asked, with(300, 7_200, 60, true)},
		"the server's times":      {shared, with(1_200, 86_400, 240, false)},
		"neither":                 {service.ProjectScope{}, with(config.DefaultJWTExpirySeconds, config.DefaultRefreshExpirySeconds, config.DefaultQRLoginExpirySeconds, true)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := projectSettings{cfg: cfg}.Keeps(asksIn(t, cfg, tc.scope))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("two projects in turn", func(t *testing.T) {
		t.Parallel()
		p := projectSettings{cfg: cfg}
		first, second := asksIn(t, cfg, asked), asksIn(t, cfg, theirs)
		for range 2 {
			got, err := p.Keeps(first)
			require.NoError(t, err)
			assert.Equal(t, with(300, 7_200, 60, true), got)
			got, err = p.Keeps(second)
			require.NoError(t, err)
			assert.Equal(t, with(600, 3_600, 90, false), got)
		}
	})
	t.Run("a link base", func(t *testing.T) {
		t.Parallel()
		const app = "https://app.acme.example"
		ctx := identity.WithProject(asksIn(t, cfg, service.ProjectScope{}), identity.Project{ID: asksProject, Look: identity.ProjectLook{LinkBase: app}})
		got, err := projectSettings{cfg: cfg}.Keeps(ctx)
		require.NoError(t, err)
		assert.Equal(t, app, got.AppBase)
	})
	t.Run("no link base", func(t *testing.T) {
		t.Parallel()
		got, err := projectSettings{cfg: cfg}.Keeps(asksIn(t, cfg, service.ProjectScope{}))
		require.NoError(t, err)
		assert.Empty(t, got.AppBase, "not the server's page: the project has none")
	})
	t.Run("no project", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: cfg}.Keeps(t.Context())
		requireAsksFault(t, err)
	})
}
