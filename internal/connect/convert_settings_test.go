package connect

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

const (
	asksProject = "project-asks"
	asksMain    = "project-main"
	asksConsole = "project-console"
	asksIssuer  = "https://id.example.com"
)

// asksConfig is a server whose own project is asksMain.
func asksConfig() *config.Config {
	cfg := testConfig()
	cfg.DefaultProjectID, cfg.JWTIssuer = asksMain, asksIssuer
	cfg.PasskeyRPID, cfg.PasskeyRPName, cfg.PasskeyOrigin = "example.com", "Example", asksIssuer
	return cfg
}

// asksTable is a server with one relying party for each host.
func asksTable(t *testing.T, entries string) *config.Config {
	t.Helper()
	cfg := asksConfig()
	cfg.PasskeyRelyingPartiesJSON = entries
	require.NoError(t, cfg.ValidatePasskeyRelyingParties())
	return cfg
}

// asksIn is the context of a request to a project with these sections, which lets people in by the ways given.
func asksIn(t *testing.T, cfg *config.Config, scope service.ProjectScope, allowed ...string) context.Context {
	t.Helper()
	scope.ProjectID = cmp.Or(scope.ProjectID, asksProject)
	scope.TakeHostDefaults(cfg)
	ctx := identity.WithProject(t.Context(), identity.Project{ID: scope.ProjectID, Ways: identity.ProjectWays{Allowed: allowed}})
	return service.WithProjectScope(ctx, &scope)
}

// asksAuth is the service that keeps the older sections, with the providers of the server in registry.
func asksAuth(t *testing.T, repo service.Repository, cfg *config.Config, registry *oauth.Registry) *service.AuthService {
	t.Helper()
	host, err := service.ParseReturnAllowlist(cfg.OAuthAllowedReturnURLs)
	require.NoError(t, err)
	return service.NewAuthServiceWithOAuth(repo, cfg, testKeyRing(t), audit.NewLogger(nil, "test", zap.NewNop()), nil, zap.NewNop(), registry).
		WithHostReturnAllowlist(host).
		WithProjectOAuthSecrets(handlerSecretsKey(), nil)
}

func requireAsksRefusal(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// requireAsksFault is an error of ours, which no caller is told as a refusal.
func requireAsksFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var refused *identity.Refusal
	require.NotErrorAs(t, err, &refused)
}

func asksEmail(address, domain string) identity.Name {
	return identity.Name{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}
}

type asksResolver struct {
	service.ProjectResolver
	projects map[string]*service.ResolvedProject
	err      error
	asked    int
}

func (r *asksResolver) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	r.asked++
	return r.projects[projectID], r.err
}

func TestProjectScopesInto(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	allowed, err := service.ParseProjectReturnAllowlist([]string{"https://app.acme.example/back"})
	require.NoError(t, err)
	acme := &service.ResolvedProject{
		ID: asksProject, StorageScopeID: "scope-asks",
		PrimaryAuthDomain: "login.acme.example", AuthDomains: []string{"login.acme.example"}, PasskeyRPIDShared: true,
		ReturnURLs:    service.ProjectReturnURLs{Source: service.IntegrationSourceProject, Allowed: allowed},
		Passkey:       service.ProjectPasskeyConfig{RPID: "acme.example", RPName: "Acme", Origin: "https://login.acme.example"},
		OAuth:         service.ProjectOAuthConfig{Google: &service.ProjectOAuthGoogle{Source: service.IntegrationSourceHostDefault}},
		Access:        service.ProjectAccessConfig{Mode: service.AccessModeInvite, AdmitTenantInvitations: true},
		Accounts:      service.ProjectAccountsConfig{EmailSignup: service.SignupAdmin, UsernameSignup: service.SignupSelf},
		EmailDelivery: service.ProjectEmailDeliveryConfig{Source: service.IntegrationSourceHostDefault},
		LoginDefaults: service.ProjectLoginConfig{PasswordMinLength: 14},
		Sessions:      service.ProjectSessionsConfig{AccessTokenSeconds: 300},
		Lifetimes:     service.ProjectLifetimesConfig{PasswordResetSeconds: 120},
		Cooldowns:     service.ProjectCooldownsConfig{EmailSendSeconds: 30},
	}
	main := &service.ResolvedProject{ID: asksMain, StorageScopeID: "scope-main"}
	closed := &service.ResolvedProject{ID: "project-closed", Suspended: true}
	resolver := func() *asksResolver {
		return &asksResolver{projects: map[string]*service.ResolvedProject{asksProject: acme, asksMain: main, "project-closed": closed}}
	}
	// atTheEdge is what a request to the project gets in its context.
	atTheEdge := func(p *service.ResolvedProject) *service.ProjectScope {
		scope := p.Scope()
		scope.TakeHostDefaults(cfg)
		return scope
	}
	of := func(projectID string) context.Context {
		return service.WithProjectScope(t.Context(), &service.ProjectScope{
			ProjectID: projectID, StorageScopeID: "scope-other", PrimaryAuthDomain: "login.beta.example", ResolvedByCredential: true,
			Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}, CORSSource: service.IntegrationSourceHostDefault,
		})
	}

	t.Run("the same project keeps its scope", func(t *testing.T) {
		t.Parallel()
		r, before := resolver(), of(asksProject)
		got, err := projectScopes{cfg, r}.Into(before, asksProject)
		require.NoError(t, err)
		assert.Same(t, service.ProjectScopeFromContext(before), service.ProjectScopeFromContext(got))
		assert.Zero(t, r.asked)
	})
	t.Run("one that nobody named has the stored rules, and lets in whom the environment says", func(t *testing.T) {
		t.Parallel()
		pinned := &service.ProjectScope{
			Pinned: true, ProjectID: asksProject, StorageScopeID: "scope-env", PrimaryAuthDomain: "login.env.example",
			Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}, Anonymous: service.ProjectAnonymousConfig{Enabled: true},
			Accounts: service.ProjectAccountsConfig{EmailSignup: service.SignupSelf}, Tenants: service.ProjectTenantsConfig{},
		}
		want := atTheEdge(acme)
		want.StorageScopeID, want.PrimaryAuthDomain = pinned.StorageScopeID, pinned.PrimaryAuthDomain
		want.Access, want.Anonymous, want.Accounts, want.Tenants = pinned.Access, pinned.Anonymous, pinned.Accounts, pinned.Tenants
		r := resolver()
		got, err := projectScopes{cfg, r}.Into(service.WithProjectScope(t.Context(), pinned), asksProject)
		require.NoError(t, err)
		assert.Equal(t, want, service.ProjectScopeFromContext(got))
		assert.False(t, service.ProjectScopeFromContext(got).Pinned)

		again, err := projectScopes{cfg, r}.Into(got, asksProject)
		require.NoError(t, err)
		assert.Same(t, service.ProjectScopeFromContext(got), service.ProjectScopeFromContext(again))
		assert.Equal(t, 1, r.asked, "read once for a request")

		other, err := projectScopes{cfg, resolver()}.Into(service.WithProjectScope(t.Context(), pinned), asksMain)
		require.NoError(t, err)
		assert.Equal(t, atTheEdge(main), service.ProjectScopeFromContext(other), "nothing of it goes to another project")
	})
	t.Run("another one replaces all of it", func(t *testing.T) {
		t.Parallel()
		for _, p := range []*service.ResolvedProject{acme, main} {
			got, err := projectScopes{cfg, resolver()}.Into(of("project-other"), p.ID)
			require.NoError(t, err)
			assert.Equal(t, atTheEdge(p), service.ProjectScopeFromContext(got), p.ID)
		}
	})
	t.Run("work by the clock with no scope", func(t *testing.T) {
		t.Parallel()
		got, err := projectScopes{cfg, resolver()}.Into(t.Context(), asksProject)
		require.NoError(t, err)
		assert.Equal(t, atTheEdge(acme), service.ProjectScopeFromContext(got))
	})
	t.Run("the host's own project has the server's defaults", func(t *testing.T) {
		t.Parallel()
		got, err := projectScopes{cfg, resolver()}.Into(t.Context(), asksMain)
		require.NoError(t, err)
		assert.Equal(t, service.IntegrationSourceHostDefault, service.ProjectScopeFromContext(got).Passkey.Source)
	})
	t.Run("suspended", func(t *testing.T) {
		t.Parallel()
		got, err := projectScopes{cfg, resolver()}.Into(t.Context(), "project-closed")
		requireAsksRefusal(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
		assert.Nil(t, got)
	})
	t.Run("suspended, for the operator", func(t *testing.T) {
		t.Parallel()
		got, err := projectScopes{cfg, resolver()}.Into(identity.WithCaller(t.Context(), identity.Caller{Operator: true}), "project-closed")
		require.NoError(t, err)
		assert.Equal(t, "project-closed", service.ProjectScopeFromContext(got).ProjectID)
	})
	t.Run("not there", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"project-nobody", ""} {
			_, err := projectScopes{cfg, resolver()}.Into(of("project-other"), id)
			requireAsksRefusal(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
		}
	})
	t.Run("cannot be read", func(t *testing.T) {
		t.Parallel()
		down := errors.New("no connection")
		_, err := projectScopes{cfg, &asksResolver{err: down}}.Into(t.Context(), asksProject)
		require.ErrorIs(t, err, down)
		requireAsksFault(t, err)
	})
}

// asksOwnParty is the block of a project that has a relying party on its own verified name.
func asksOwnParty() service.ProjectScope {
	return service.ProjectScope{
		PrimaryAuthDomain: "login.acme.example", AuthDomains: []string{"login.acme.example"},
		Passkey: service.ProjectPasskeyConfig{RPID: "acme.example", RPName: "Acme", Origin: "https://login.acme.example"},
	}
}

const (
	asksNamedEntry   = `[{"host":"login.acme.example","rp_id":"acme.example","rp_name":"Acme sign-in","origins":["https://login.acme.example"]}]`
	asksUnnamedEntry = `[{"host":"login.acme.example","rp_id":"acme.example","origins":["https://login.acme.example","https://app.acme.example"]}]`
)

func TestProjectSettingsRelyingParty(t *testing.T) {
	t.Parallel()
	with := func(change func(*service.ProjectScope)) service.ProjectScope {
		scope := asksOwnParty()
		change(&scope)
		return scope
	}
	hosts := func(name string) service.ProjectScope {
		return service.ProjectScope{
			PrimaryAuthDomain: "login.acme.example",
			Passkey:           service.ProjectPasskeyConfig{Source: service.IntegrationSourceHostDefault, RPName: name},
		}
	}
	for name, tc := range map[string]struct {
		cfg   *config.Config
		scope service.ProjectScope
		party string
		whose string
	}{
		"a name":      {asksConfig(), asksOwnParty(), "Acme", words.FromProject},
		"an id alone": {asksConfig(), with(func(s *service.ProjectScope) { s.Passkey.RPName = "" }), "acme.example", words.FromProject},
		"one that does not hold any more is still named": {asksConfig(), with(func(s *service.ProjectScope) { s.AuthDomains = nil }), "Acme", words.FromProject},
		"the server's": {asksConfig(), hosts(""), "Example", words.FromHost},
		"the project's name with the server's party":  {asksConfig(), hosts("Acme"), "Acme", words.FromProject},
		"an entry with a name of its own":             {asksTable(t, asksNamedEntry), hosts("Acme"), "Acme sign-in", words.FromHost},
		"an entry without, and the project's name":    {asksTable(t, asksUnnamedEntry), hosts("Acme"), "Acme", words.FromProject},
		"an entry without, and no name anywhere else": {asksTable(t, asksUnnamedEntry), hosts(""), "Example", words.FromHost},
		"a table with no entry for the project": {
			asksTable(t, asksNamedEntry),
			service.ProjectScope{PrimaryAuthDomain: "login.beta.example", Passkey: service.ProjectPasskeyConfig{Source: service.IntegrationSourceHostDefault, RPName: "Beta"}},
			"", words.FromNone,
		},
		"a project of the host's own with no source": {asksConfig(), service.ProjectScope{ProjectID: asksMain}, "Example", words.FromHost},
		"none":              {asksConfig(), with(func(s *service.ProjectScope) { s.Passkey.Source = service.IntegrationSourceNone }), "", words.FromNone},
		"no block at all":   {asksConfig(), service.ProjectScope{}, "", words.FromNone},
		"a name and no one": {asksConfig(), service.ProjectScope{Passkey: service.ProjectPasskeyConfig{RPName: "Acme"}}, "", words.FromNone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The page the question is asked from is the console's, and has no say.
			ctx := service.WithRequestHost(asksIn(t, tc.cfg, tc.scope), "console.example.com")
			party, whose, err := projectSettings{cfg: tc.cfg}.RelyingParty(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.party, party)
			assert.Equal(t, tc.whose, whose)
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, _, err := projectSettings{cfg: asksConfig()}.RelyingParty(t.Context())
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsParty(t *testing.T) {
	t.Parallel()
	with := func(change func(*service.ProjectScope)) service.ProjectScope {
		scope := asksOwnParty()
		change(&scope)
		return scope
	}
	own := ways.Party{ID: "acme.example", Name: "Acme", Origins: []string{"https://login.acme.example"}}
	host := ways.Party{ID: "example.com", Name: "Example", Origins: []string{asksIssuer}}
	hostDefault := service.ProjectPasskeyConfig{Source: service.IntegrationSourceHostDefault, RPName: "Acme"}
	for name, tc := range map[string]struct {
		cfg    *config.Config
		scope  service.ProjectScope
		want   ways.PartySettings
		faulty bool
	}{
		"a block of its own": {asksConfig(), asksOwnParty(), ways.PartySettings{Source: ways.FromProject, Own: own, Host: host}, false},
		"one that says it is the project's": {
			asksConfig(), with(func(s *service.ProjectScope) { s.Passkey.Source = service.IntegrationSourceProject }),
			ways.PartySettings{Source: ways.FromProject, Own: own, Host: host},
			false,
		},
		"one on a name that is not verified any more": {
			asksConfig(), with(func(s *service.ProjectScope) { s.AuthDomains = []string{"login.beta.example"} }),
			ways.PartySettings{Source: ways.FromProject, Own: own, Host: host},
			true,
		},
		"one another project verified": {
			asksConfig(), with(func(s *service.ProjectScope) { s.PasskeyRPIDShared = true }),
			ways.PartySettings{Source: ways.FromProject, Own: own, Host: host},
			true,
		},
		"half a block": {
			asksConfig(), with(func(s *service.ProjectScope) { s.Passkey.Origin = "" }),
			ways.PartySettings{Source: ways.FromProject, Own: ways.Party{ID: "acme.example", Name: "Acme"}, Host: host},
			true,
		},
		"no block": {asksConfig(), service.ProjectScope{}, ways.PartySettings{Source: ways.FromProject, Host: host}, true},
		"none": {
			asksConfig(),
			service.ProjectScope{Passkey: service.ProjectPasskeyConfig{Source: service.IntegrationSourceNone}},
			ways.PartySettings{Source: ways.FromNone, Host: host},
			false,
		},
		"the server's one party": {
			asksConfig(),
			service.ProjectScope{Passkey: hostDefault},
			ways.PartySettings{Source: ways.FromHost, Own: ways.Party{Name: "Acme"}, Host: host},
			false,
		},
		"the server's table": {
			asksTable(t, asksUnnamedEntry),
			service.ProjectScope{Passkey: hostDefault},
			ways.PartySettings{
				Source: ways.FromHost, Own: ways.Party{Name: "Acme"}, Host: host,
				Hosts: map[string]ways.Party{"login.acme.example": {ID: "acme.example", Origins: []string{"https://login.acme.example", "https://app.acme.example"}}},
			},
			false,
		},
		"a project of the host's own with no source": {
			asksConfig(), service.ProjectScope{ProjectID: asksMain}, ways.PartySettings{Source: ways.FromHost, Host: host}, false,
		},
		"a project of the host's own with a block": {
			asksConfig(), with(func(s *service.ProjectScope) { s.ProjectID = asksMain }),
			ways.PartySettings{Source: ways.FromProject, Own: own, Host: host},
			false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := service.WithRequestHost(asksIn(t, tc.cfg, tc.scope), "login.acme.example")
			set, requestHost, err := projectSettings{cfg: tc.cfg}.Party(ctx)
			require.NoError(t, err)
			assert.Equal(t, "login.acme.example", requestHost)
			assert.Equal(t, tc.faulty, set.OwnFault != "", set.OwnFault)
			set.OwnFault = ""
			assert.Equal(t, tc.want, set)
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, _, err := projectSettings{cfg: asksConfig()}.Party(t.Context())
		requireAsksFault(t, err)
	})
}

// asksClient is the server's client at a provider.
type asksClient struct{ oauth.Exchanger }

func (asksClient) AuthorizationURL(context.Context, string, string, string) (string, error) {
	return "https://provider.example/authorize", nil
}

func asksGitHub(t *testing.T) *service.ProjectOAuthGitHub {
	t.Helper()
	sealed, err := secretcrypto.Encrypt("a client's secret", handlerSecretsKey())
	require.NoError(t, err)
	return &service.ProjectOAuthGitHub{ClientID: "acme-client", ClientSecretEnc: sealed}
}

func TestProjectSettingsClients(t *testing.T) {
	t.Parallel()
	hosts := func() *oauth.Registry {
		r := oauth.NewRegistry()
		r.Register("google", asksClient{})
		r.Register("microsoft", asksClient{})
		return r
	}
	for name, tc := range map[string]struct {
		project string
		oauth   service.ProjectOAuthConfig
		allowed []string
		want    map[string]string
	}{
		"one of each": {
			oauth:   service.ProjectOAuthConfig{GitHub: asksGitHub(t), Google: &service.ProjectOAuthGoogle{Source: service.IntegrationSourceHostDefault}},
			allowed: []string{identity.WayPassword, identity.WayProvider},
			want:    map[string]string{"github": words.FromProject, "google": words.FromHost},
		},
		"the way is off": {
			oauth:   service.ProjectOAuthConfig{GitHub: asksGitHub(t)},
			allowed: []string{identity.WayPassword},
			want:    map[string]string{},
		},
		"none": {allowed: []string{identity.WayProvider}, want: map[string]string{}},
		"one that says none, and one the server does not have": {
			oauth: service.ProjectOAuthConfig{
				Google: &service.ProjectOAuthGoogle{Source: service.IntegrationSourceNone},
				Apple:  &service.ProjectOAuthApple{Source: service.IntegrationSourceHostDefault},
			},
			allowed: []string{identity.WayProvider},
			want:    map[string]string{},
		},
		"the host's own project": {
			project: asksMain,
			allowed: []string{identity.WayProvider},
			want:    map[string]string{"google": words.FromHost, "microsoft": words.FromHost},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := asksConfig()
			auth := asksAuth(t, newFakeRepo(), cfg, hosts())
			ctx := asksIn(t, cfg, service.ProjectScope{ProjectID: tc.project, OAuth: tc.oauth}, tc.allowed...)
			got, err := projectSettings{cfg: cfg, auth: auth}.Clients(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// asksNoProjects cannot read a project's stored settings.
type asksNoProjects struct{}

func (asksNoProjects) ActiveProjectByID(context.Context, string) (*service.AdminProject, error) {
	return nil, errors.New("no connection")
}

func TestProjectSettingsAllows(t *testing.T) {
	t.Parallel()
	listed := func(entries ...string) service.ProjectScope {
		allowed, err := service.ParseProjectReturnAllowlist(entries)
		require.NoError(t, err)
		return service.ProjectScope{ReturnURLs: service.ProjectReturnURLs{Source: service.IntegrationSourceProject, Allowed: allowed}}
	}
	acme := listed("https://app.acme.example/signed-in")
	for name, tc := range map[string]struct {
		scope   service.ProjectScope
		address string
		want    bool
	}{
		"on the list":                    {acme, "https://app.acme.example/signed-in", true},
		"with more in the query":         {acme, "https://app.acme.example/signed-in?next=%2Finbox", true},
		"an app's own scheme":            {acme, "com.example.acme:/signed-in", false},
		"a fragment":                     {acme, "https://app.acme.example/signed-in#code", false},
		"an empty fragment":              {acme, "https://app.acme.example/signed-in#", false},
		"a fragment on a whole site":     {listed("https://app.acme.example"), "https://app.acme.example/#/signed-in", false},
		"another path":                   {acme, "https://app.acme.example/signed", false},
		"out of the path":                {acme, "https://app.acme.example/signed-in/../admin", false},
		"another project's address":      {acme, "https://app.beta.example/signed-in", false},
		"a name before the host":         {acme, "https://app.acme.example@beta.example/signed-in", false},
		"a name before the listed host":  {acme, "https://alice@app.acme.example/signed-in", false},
		"without https":                  {acme, "http://app.acme.example/signed-in", false},
		"no host":                        {acme, "/signed-in", false},
		"nothing":                        {acme, "", false},
		"no address at all":              {acme, "https://app.acme.example:port/", false},
		"no list":                        {service.ProjectScope{}, "https://app.acme.example/signed-in", false},
		"no list, and the server's":      {service.ProjectScope{}, "https://app.test/", false},
		"the host's project, by its own": {service.ProjectScope{ProjectID: asksMain}, "https://app.test/", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := asksConfig()
			got, err := projectSettings{cfg: cfg, auth: asksAuth(t, newFakeRepo(), cfg, nil)}.Allows(asksIn(t, cfg, tc.scope), tc.address)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("the pages that sign in at the project's own origin", func(t *testing.T) {
		t.Parallel()
		const own = "https://login.acme.example"
		withDomain := acme
		withDomain.PrimaryAuthDomain = "login.acme.example"
		main := service.ProjectScope{ProjectID: asksMain}
		for _, tc := range []struct {
			name    string
			scope   service.ProjectScope
			address string
			want    bool
		}{
			{"where an app asks", withDomain, own + "/auth/oidc", true},
			{"where the apps are", withDomain, own + "/auth/apps", true},
			{"where a program asks", withDomain, own + "/oauth/consent", true},
			{"with its request", withDomain, own + "/oauth/consent?request_id=r1", true},
			{"where a code is typed", withDomain, own + "/oauth/device", true},
			{"the main project's, at the server's address", main, asksIssuer + "/oauth/consent?request_id=r1", true},
			{"the server's address, for a project with a name of its own", withDomain, asksIssuer + "/oauth/consent", false},
			{"the server's address, for a project with none", acme, asksIssuer + "/oauth/consent", false},
			{"a path alone, for a project with none", acme, "/oauth/consent", false},
			{"another project's", withDomain, "https://login.beta.example/oauth/consent", false},
			{"a host that begins like it", withDomain, own + ".beta.example/oauth/consent", false},
			{"another port", withDomain, own + ":8443/oauth/consent", false},
			{"without https", withDomain, "http://login.acme.example/oauth/consent", false},
			{"a name before the host", withDomain, "https://alice@login.acme.example/oauth/consent", false},
			{"the host as a name", withDomain, own + "@beta.example/oauth/consent", false},
			{"a longer path", withDomain, own + "/oauth/consent/more", false},
			{"a path that ends in a slash", withDomain, own + "/oauth/consent/", false},
			{"a path written otherwise", withDomain, own + "/oauth/%63onsent", false},
			{"a path that climbs", withDomain, own + "/oauth/consent/../../", false},
			{"another page there", withDomain, own + "/oauth/authorize", false},
			{"no page", withDomain, own, false},
			{"a fragment", withDomain, own + "/oauth/consent#code", false},
			{"a request twice", withDomain, own + "/oauth/consent?request_id=r1&request_id=r2", false},
			{"a request with a code beside it", withDomain, own + "/oauth/consent?request_id=r1&code=theirs", false},
			{"a code alone", withDomain, own + "/oauth/consent?code=theirs", false},
			{"a request with no id", withDomain, own + "/oauth/consent?request_id=", false},
			{"a query that does not read", withDomain, own + "/oauth/consent?request_id=%zz", false},
			{"a query where a code is typed", withDomain, own + "/oauth/device?request_id=r1", false},
			{"a query where an app asks", withDomain, own + "/auth/oidc?request_id=r1", false},
		} {
			cfg := asksConfig()
			got, err := projectSettings{cfg: cfg, auth: asksAuth(t, newFakeRepo(), cfg, nil)}.Allows(asksIn(t, cfg, tc.scope), tc.address)
			require.NoError(t, err, tc.name)
			assert.Equal(t, tc.want, got, tc.name)
		}
	})
	t.Run("the page a provider comes back to", func(t *testing.T) {
		t.Parallel()
		cfg := asksConfig()
		p := projectSettings{cfg: cfg, auth: asksAuth(t, newFakeRepo(), cfg, nil)}
		got, err := p.Allows(asksIn(t, cfg, acme), "https://auth.test/oauth/callback/google")
		require.NoError(t, err)
		assert.False(t, got, "it is on no project's list, and whoever begins a sign-in there says that it is this server's own")
	})
	t.Run("a list that cannot be read", func(t *testing.T) {
		t.Parallel()
		cfg := asksConfig()
		p := projectSettings{cfg: cfg, auth: asksAuth(t, newFakeRepo(), cfg, nil).WithActiveProjects(asksNoProjects{})}
		got, err := p.Allows(asksIn(t, cfg, acme), "https://app.acme.example/signed-in")
		requireAsksFault(t, err)
		require.ErrorIs(t, err, service.ErrUnavailable)
		assert.False(t, got)
		assert.NotContains(t, err.Error(), "app.acme.example")
	})
}

func TestProjectSettingsOrigin(t *testing.T) {
	t.Parallel()
	noIssuer := asksConfig()
	noIssuer.JWTIssuer = ""
	for name, tc := range map[string]struct {
		cfg    *config.Config
		scope  service.ProjectScope
		origin string
		own    bool
	}{
		"a name of its own":                     {asksConfig(), service.ProjectScope{PrimaryAuthDomain: "login.acme.example"}, "https://login.acme.example", true},
		"a name of its own, and no server's":    {noIssuer, service.ProjectScope{PrimaryAuthDomain: "login.acme.example"}, "https://login.acme.example", true},
		"the main project with none":            {asksConfig(), service.ProjectScope{ProjectID: asksMain}, asksIssuer, false},
		"another project with none":             {asksConfig(), service.ProjectScope{}, asksIssuer, false},
		"another project, and a verified name":  {asksConfig(), service.ProjectScope{AuthDomains: []string{"login.acme.example"}}, asksIssuer, false},
		"the main project with a name it chose": {asksConfig(), service.ProjectScope{ProjectID: asksMain, PrimaryAuthDomain: "login.example.com"}, "https://login.example.com", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := asksIn(t, tc.cfg, tc.scope)
			// A forged host changes nothing.
			for _, ctx := range []context.Context{ctx, service.WithRequestHost(ctx, "login.beta.example")} {
				origin, own, err := projectSettings{cfg: tc.cfg}.Origin(ctx)
				require.NoError(t, err)
				assert.Equal(t, tc.origin, origin)
				assert.Equal(t, tc.own, own)
			}
		})
	}
	t.Run("neither", func(t *testing.T) {
		t.Parallel()
		ctx := service.WithRequestHost(asksIn(t, noIssuer, service.ProjectScope{}), "login.beta.example")
		origin, own, err := projectSettings{cfg: noIssuer}.Origin(ctx)
		requireAsksRefusal(t, err, connect.CodeFailedPrecondition, refusal.SettingInvalid)
		assert.Contains(t, err.Error(), "SetPrimaryAuthDomain")
		assert.Empty(t, origin)
		assert.False(t, own)
	})
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, _, err := projectSettings{cfg: asksConfig()}.Origin(t.Context())
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsOf(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	p := projectSettings{cfg: cfg}
	t.Run("a name of its own", func(t *testing.T) {
		t.Parallel()
		got, err := p.Of(asksIn(t, cfg, service.ProjectScope{PrimaryAuthDomain: "login.acme.example"}))
		require.NoError(t, err)
		assert.Equal(t, "https://login.acme.example", got)
	})
	t.Run("the main project", func(t *testing.T) {
		t.Parallel()
		got, err := p.Of(asksIn(t, cfg, service.ProjectScope{ProjectID: asksMain}))
		require.NoError(t, err)
		assert.Equal(t, asksIssuer, got)
	})
	t.Run("another project with none", func(t *testing.T) {
		t.Parallel()
		got, err := p.Of(service.WithRequestHost(asksIn(t, cfg, service.ProjectScope{}), "login.beta.example"))
		requireAsksRefusal(t, err, connect.CodeFailedPrecondition, refusal.SettingInvalid)
		assert.Empty(t, got)
	})
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, err := p.Of(t.Context())
		requireAsksFault(t, err)
	})
}

// asksAccess is what a project says about whom it lets in, held to what the server checks when it is stored.
func asksAccess(t *testing.T, a service.ProjectAccessConfig) service.ProjectAccessConfig {
	t.Helper()
	kept, err := service.NewProjectAccessConfig(a)
	require.NoError(t, err)
	return kept
}

// asksModes are the modes a project can have. The one with lists has an address and a domain on it.
func asksModes(t *testing.T) map[string]service.ProjectAccessConfig {
	t.Helper()
	return map[string]service.ProjectAccessConfig{
		"open":   asksAccess(t, service.ProjectAccessConfig{Mode: service.AccessModeOpen}),
		"listed": asksAccess(t, service.ProjectAccessConfig{Mode: service.AccessModeAllowlist, AllowedEmails: []string{"alice@acme.example.com"}, AllowedDomains: []string{"staff.example.com"}}),
		"invite": asksAccess(t, service.ProjectAccessConfig{Mode: service.AccessModeInvite}),
		"closed": asksAccess(t, service.ProjectAccessConfig{Mode: service.AccessModeClosed}),
		"unset":  {},
	}
}

func asksNames() map[string]identity.Name {
	return map[string]identity.Name{
		"on the list":              asksEmail("alice@acme.example.com", "acme.example.com"),
		"on a listed domain":       asksEmail("carol@staff.example.com", "staff.example.com"),
		"not on it":                asksEmail("bob@beta.example.com", "beta.example.com"),
		"a username":               {Kind: identity.KindUsername, Value: "alice"},
		"a number":                 {Kind: identity.KindPhone, Value: "+15550100"},
		"a provider's, listed":     {Kind: identity.KindProvider, Source: "google", Value: "1001", Address: "alice@acme.example.com"},
		"a provider's, not listed": {Kind: identity.KindProvider, Source: "google", Value: "1002", Address: "bob@beta.example.com"},
		"a provider's, no address": {Kind: identity.KindProvider, Source: "github", Value: "1003"},
		"no name":                  {},
	}
}

func TestProjectSettingsSignIn(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	p := projectSettings{cfg: cfg}
	lets := map[string][]string{
		"open": {
			"on the list", "on a listed domain", "not on it", "a username", "a number",
			"a provider's, listed", "a provider's, not listed", "a provider's, no address", "no name",
		},
		"listed": {"on the list", "on a listed domain", "a provider's, listed"},
	}
	lets["invite"] = lets["open"]
	for mode, access := range asksModes(t) {
		for who, name := range asksNames() {
			t.Run(mode+", "+who, func(t *testing.T) {
				t.Parallel()
				err := p.SignIn(asksIn(t, cfg, service.ProjectScope{Access: access}), name)
				if slices.Contains(lets[mode], who) {
					require.NoError(t, err)
					return
				}
				requireAsksRefusal(t, err, connect.CodePermissionDenied, refusal.ProjectAccessDenied)
			})
		}
	}

	blocking := asksAccess(t, service.ProjectAccessConfig{
		Mode: service.AccessModeOpen, BlockPublicEmailDomains: true,
		BlockedDomains: []string{"rival.example.com"}, ExemptEmails: []string{"erin@rival.example.com"},
	})
	for name, tc := range map[string]struct {
		name identity.Name
		lets bool
	}{
		"a blocked domain":              {asksEmail("dan@rival.example.com", "rival.example.com"), false},
		"a blocked domain, by provider": {identity.Name{Kind: identity.KindProvider, Source: "google", Value: "1004", Address: "dan@rival.example.com"}, false},
		"an exempt address on it":       {asksEmail("erin@rival.example.com", "rival.example.com"), true},
		"a public domain":               {asksEmail("frank@gmail.com", "gmail.com"), false},
		"any other":                     {asksEmail("bob@beta.example.com", "beta.example.com"), true},
		"a username":                    {identity.Name{Kind: identity.KindUsername, Value: "dan"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := p.SignIn(asksIn(t, cfg, service.ProjectScope{Access: blocking}), tc.name)
			if tc.lets {
				require.NoError(t, err)
				return
			}
			requireAsksRefusal(t, err, connect.CodePermissionDenied, refusal.ProjectAccessDenied)
		})
	}

	t.Run("the refusal is the same for every rule", func(t *testing.T) {
		t.Parallel()
		modes := asksModes(t)
		first := p.SignIn(asksIn(t, cfg, service.ProjectScope{Access: modes["closed"]}), asksNames()["not on it"])
		require.Error(t, first)
		assert.Equal(t, first, p.SignIn(asksIn(t, cfg, service.ProjectScope{Access: modes["unset"]}), asksNames()["not on it"]))
		assert.Equal(t, first, p.SignIn(asksIn(t, cfg, service.ProjectScope{Access: modes["listed"]}), asksNames()["not on it"]))
		assert.Equal(t, first, p.SignIn(asksIn(t, cfg, service.ProjectScope{Access: blocking}), asksEmail("dan@rival.example.com", "rival.example.com")))
		assert.Equal(t, first, p.SignIn(asksIn(t, cfg, service.ProjectScope{Access: blocking}), asksEmail("frank@gmail.com", "gmail.com")))
	})
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		requireAsksFault(t, p.SignIn(t.Context(), asksNames()["on the list"]))
	})
}

func TestProjectSettingsSignUp(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	p := projectSettings{cfg: cfg}
	modes, names := asksModes(t), asksNames()
	rival := asksEmail("dan@rival.example.com", "rival.example.com")
	blocking := func(mode string) service.ProjectAccessConfig {
		return asksAccess(t, service.ProjectAccessConfig{Mode: mode, BlockedDomains: []string{"rival.example.com"}})
	}
	byAdmins := service.ProjectAccountsConfig{EmailSignup: service.SignupAdmin, UsernameSignup: service.SignupAdmin}
	off := service.ProjectAccountsConfig{EmailSignup: service.SignupOff, UsernameSignup: service.SignupSelf}
	bySelf := service.ProjectAccountsConfig{UsernameSignup: service.SignupSelf}
	const denied, byInvitation = refusal.ProjectAccessDenied, refusal.SignUpByInvitationOnly
	for name, tc := range map[string]struct {
		access   service.ProjectAccessConfig
		accounts service.ProjectAccountsConfig
		name     identity.Name
		alone    refusal.Reason
		invited  refusal.Reason
	}{
		"open":                                     {access: modes["open"], name: names["not on it"]},
		"listed, and on the list":                  {access: modes["listed"], name: names["on the list"]},
		"listed, and on a listed domain":           {access: modes["listed"], name: names["on a listed domain"]},
		"listed, and not on it":                    {access: modes["listed"], name: names["not on it"], alone: denied, invited: denied},
		"invite":                                   {access: modes["invite"], name: names["not on it"], alone: byInvitation},
		"closed":                                   {access: modes["closed"], name: names["not on it"], alone: denied, invited: denied},
		"unset":                                    {access: modes["unset"], name: names["not on it"], alone: denied, invited: denied},
		"made by admins only":                      {access: modes["open"], accounts: byAdmins, name: names["not on it"], alone: byInvitation},
		"made by admins only, not on the list":     {access: modes["listed"], accounts: byAdmins, name: names["not on it"], alone: denied, invited: denied},
		"made by admins only, closed":              {access: modes["closed"], accounts: byAdmins, name: names["not on it"], alone: denied, invited: denied},
		"the kind is off":                          {access: modes["open"], accounts: off, name: names["not on it"], alone: denied, invited: denied},
		"the kind is off, invite":                  {access: modes["invite"], accounts: off, name: names["not on it"], alone: denied, invited: denied},
		"a username":                               {access: modes["open"], accounts: bySelf, name: names["a username"]},
		"a username, invite":                       {access: modes["invite"], accounts: bySelf, name: names["a username"], alone: byInvitation},
		"a username, made by admins only":          {access: modes["open"], accounts: byAdmins, name: names["a username"], alone: byInvitation},
		"a username where there are none":          {access: modes["open"], name: names["a username"], alone: denied, invited: denied},
		"a username where there is no address":     {access: modes["open"], accounts: off, name: names["a username"]},
		"a username, listed":                       {access: modes["listed"], accounts: bySelf, name: names["a username"], alone: denied, invited: denied},
		"a blocked domain":                         {access: blocking(service.AccessModeOpen), name: rival, alone: denied, invited: denied},
		"a blocked domain with an invitation":      {access: blocking(service.AccessModeInvite), name: rival, alone: denied, invited: denied},
		"another domain where one is blocked":      {access: blocking(service.AccessModeOpen), name: names["not on it"]},
		"a provider's address on a blocked domain": {access: blocking(service.AccessModeOpen), name: identity.Name{Kind: identity.KindProvider, Source: "google", Value: "1004", Address: rival.Address}, alone: denied, invited: denied},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := asksIn(t, cfg, service.ProjectScope{Access: tc.access, Accounts: tc.accounts})
			for invited, want := range map[bool]refusal.Reason{false: tc.alone, true: tc.invited} {
				err := p.SignUp(ctx, tc.name, invited)
				if want == "" {
					require.NoError(t, err, "invited: %t", invited)
					continue
				}
				requireAsksRefusal(t, err, connect.CodePermissionDenied, want)
			}
			err := p.Given(ctx, tc.name)
			if tc.invited == "" {
				require.NoError(t, err, "given by a company")
				return
			}
			requireAsksRefusal(t, err, connect.CodePermissionDenied, tc.invited)
		})
	}
	t.Run("a domain of the product's own", func(t *testing.T) {
		t.Parallel()
		ctx := asksIn(t, cfg, service.ProjectScope{Access: modes["open"]})
		project := identity.ProjectOf(ctx)
		project.Ways.MailDomains = []string{"post.example"}
		ctx = identity.WithProject(ctx, project)
		for _, domain := range []string{"post.example", "acme.post.example"} {
			name := asksEmail("alice@"+domain, domain)
			for _, invited := range []bool{false, true} {
				requireAsksRefusal(t, p.SignUp(ctx, name, invited), connect.CodePermissionDenied, refusal.DomainOfTheProduct)
			}
			require.NoError(t, p.Given(ctx, name), "a company gives it")
		}
		require.NoError(t, p.SignUp(ctx, asksEmail("alice@mypost.example", "mypost.example"), false))
	})
	t.Run("it agrees with a sign-in of the same name a moment later", func(t *testing.T) {
		t.Parallel()
		for mode, access := range modes {
			ctx := asksIn(t, cfg, service.ProjectScope{Access: access, Accounts: bySelf})
			for who, name := range names {
				for _, invited := range []bool{false, true} {
					if p.SignUp(ctx, name, invited) == nil {
						assert.NoError(t, p.SignIn(ctx, name), "%s, %s, invited: %t", mode, who, invited)
					}
				}
			}
		}
	})
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		requireAsksFault(t, p.SignUp(t.Context(), names["on the list"], true))
	})
}

func TestAccessRefusal(t *testing.T) {
	t.Parallel()
	require.NoError(t, accessRefusal(nil))
	for _, refused := range []error{service.ErrAccessNotAllowed, service.ErrSignupByInvitationOnly, service.ErrAccountKindOff} {
		requireAsksRefusal(t, accessRefusal(refused), connect.CodePermissionDenied, refusal.ProjectAccessDenied)
	}
	down := errors.New("no connection")
	requireAsksFault(t, accessRefusal(down))
	require.ErrorIs(t, accessRefusal(down), down)
}

func TestProjectSettingsBrings(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	for name, tc := range map[string]struct {
		access                 service.ProjectAccessConfig
		byInvitation, byDomain bool
	}{
		"neither":     {access: service.ProjectAccessConfig{Mode: service.AccessModeInvite}},
		"invitations": {access: service.ProjectAccessConfig{Mode: service.AccessModeInvite, AdmitTenantInvitations: true}, byInvitation: true},
		"domains":     {access: service.ProjectAccessConfig{Mode: service.AccessModeInvite, AdmitDomainJoin: true}, byDomain: true},
		"open to all": {access: service.ProjectAccessConfig{Mode: service.AccessModeOpen, AdmitTenantInvitations: true, AdmitDomainJoin: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			byInvitation, byDomain, err := projectSettings{cfg: cfg}.Brings(asksIn(t, cfg, service.ProjectScope{Access: tc.access}))
			require.NoError(t, err)
			assert.Equal(t, tc.byInvitation, byInvitation)
			assert.Equal(t, tc.byDomain, byDomain)
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, _, err := projectSettings{cfg: cfg}.Brings(t.Context())
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsInvitedSignUp(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	whole := func() service.ProjectScope {
		return service.ProjectScope{
			Access:        service.ProjectAccessConfig{Mode: service.AccessModeInvite, AdmitTenantInvitations: true},
			Accounts:      service.ProjectAccountsConfig{EmailSignup: service.SignupSelf},
			LoginDefaults: service.ProjectLoginConfig{PasswordSignup: service.PolicySwitchOn},
		}
	}
	for name, tc := range map[string]struct {
		change  func(*service.ProjectScope)
		allowed []string
		want    bool
	}{
		"all five":              {func(*service.ProjectScope) {}, []string{identity.WayPassword}, true},
		"not by invitation":     {func(s *service.ProjectScope) { s.Access.Mode = service.AccessModeOpen }, []string{identity.WayPassword}, false},
		"invitations not let":   {func(s *service.ProjectScope) { s.Access.AdmitTenantInvitations = false }, []string{identity.WayPassword}, false},
		"accounts by admins":    {func(s *service.ProjectScope) { s.Accounts.EmailSignup = service.SignupAdmin }, []string{identity.WayPassword}, false},
		"no password way":       {func(*service.ProjectScope) {}, []string{identity.WayEmailCode}, false},
		"no password sign-up":   {func(s *service.ProjectScope) { s.LoginDefaults.PasswordSignup = service.PolicySwitchOff }, []string{identity.WayPassword}, false},
		"no ways at all":        {func(*service.ProjectScope) {}, nil, false},
		"accounts with no kind": {func(s *service.ProjectScope) { s.Accounts.EmailSignup = service.SignupOff }, []string{identity.WayPassword}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scope := whole()
			tc.change(&scope)
			got, err := projectSettings{cfg: cfg}.InvitedSignUp(asksIn(t, cfg, scope, tc.allowed...))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: cfg}.InvitedSignUp(t.Context())
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsMadeAccounts(t *testing.T) {
	t.Parallel()
	byStaff, byItself := identity.Tenant{ID: "tenant-acme"}, identity.Tenant{ID: "tenant-beta", CreatedBy: "user-alice"}
	on := service.ProjectAccessConfig{AdmitManagedAccounts: true}
	both := service.ProjectAccessConfig{AdmitManagedAccounts: true, AdmitManagedAccountsSelfService: true}
	for name, tc := range map[string]struct {
		server bool
		access service.ProjectAccessConfig
		tenant identity.Tenant
		want   bool
	}{
		"on":                                      {true, on, byStaff, true},
		"the server's switch off":                 {false, both, byStaff, false},
		"the project's off":                       {true, service.ProjectAccessConfig{}, byStaff, false},
		"a company that made itself, with it":     {true, both, byItself, true},
		"a company that made itself, without":     {true, on, byItself, false},
		"the third alone is nothing by itself":    {true, service.ProjectAccessConfig{AdmitManagedAccountsSelfService: true}, byItself, false},
		"a company that staff made, with a third": {true, both, byStaff, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := asksConfig()
			cfg.ManagedAccountsEnabled = tc.server
			got, err := projectSettings{cfg: cfg}.MadeAccounts(asksIn(t, cfg, service.ProjectScope{Access: tc.access}), tc.tenant)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			tc.access.Mode = service.AccessModeInvite
			got, err = projectSettings{cfg: cfg}.DirectoryAccounts(asksIn(t, cfg, service.ProjectScope{Access: tc.access}), tc.tenant)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got, "by its directory, in a project that takes people by invitation")
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: asksConfig()}.MadeAccounts(t.Context(), byStaff)
		requireAsksFault(t, err)
		_, err = projectSettings{cfg: asksConfig()}.DirectoryAccounts(t.Context(), byStaff)
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsProvedFirst(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		login  service.ProjectLoginConfig
		server bool
		want   bool
	}{
		"on":                       {service.ProjectLoginConfig{RequireVerifiedEmail: service.PolicySwitchOn}, false, true},
		"off":                      {service.ProjectLoginConfig{RequireVerifiedEmail: service.PolicySwitchOff}, true, false},
		"the server's, on":         {service.ProjectLoginConfig{Source: service.IntegrationSourceHostDefault}, true, true},
		"the server's, off":        {service.ProjectLoginConfig{Source: service.IntegrationSourceHostDefault}, false, false},
		"nothing set, server's is": {service.ProjectLoginConfig{}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := asksConfig()
			cfg.AuthRequireVerifiedEmail = tc.server
			got, err := projectSettings{cfg: cfg}.ProvedFirst(asksIn(t, cfg, service.ProjectScope{LoginDefaults: tc.login}))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: asksConfig()}.ProvedFirst(t.Context())
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsEmailAccounts(t *testing.T) {
	t.Parallel()
	cfg := asksConfig()
	for name, tc := range map[string]struct {
		signUp string
		want   bool
	}{
		"self":        {service.SignupSelf, true},
		"admin":       {service.SignupAdmin, true},
		"off":         {service.SignupOff, false},
		"nothing set": {"", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scope := service.ProjectScope{Accounts: service.ProjectAccountsConfig{EmailSignup: tc.signUp}}
			got, err := projectSettings{cfg: cfg}.EmailAccounts(asksIn(t, cfg, scope))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: cfg}.EmailAccounts(t.Context())
		requireAsksFault(t, err)
	})
}

func TestProjectSettingsMinLength(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		login service.ProjectLoginConfig
		want  int32
	}{
		"the project's": {service.ProjectLoginConfig{PasswordMinLength: 14}, 14},
		"the project's beside the server's": {
			service.ProjectLoginConfig{Source: service.IntegrationSourceHostDefault, PasswordMinLength: 14}, 14,
		},
		"the server's": {service.ProjectLoginConfig{Source: service.IntegrationSourceHostDefault}, 16},
		"nothing set":  {service.ProjectLoginConfig{}, config.DefaultPasswordMinLength},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := asksConfig()
			cfg.PasswordMinLength = 16
			got, err := projectSettings{cfg: cfg}.MinLength(asksIn(t, cfg, service.ProjectScope{LoginDefaults: tc.login}))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, err := projectSettings{cfg: asksConfig()}.MinLength(t.Context())
		requireAsksFault(t, err)
	})
}

// asksConsoleStore keeps the settings of the console's own project, and which project was asked for.
type asksConsoleStore struct {
	service.ProjectSettingsStore
	config string
	err    error
	asked  string
}

func (c *asksConsoleStore) GetProjectConfig(_ context.Context, projectID string) (string, int64, error) {
	c.asked = projectID
	return c.config, 1, c.err
}

// asksWithConsole is a server with a console whose project says section.
func asksWithConsole(section string) (projectSettings, *asksConsoleStore) {
	cfg := asksConfig()
	stored := &asksConsoleStore{config: `{"console":` + section + `}`}
	console := service.NewProjectConsoleService(service.ProjectConsoleDeps{DeveloperProjectID: asksConsole, Settings: stored, ServerConfig: cfg})
	return projectSettings{cfg: cfg, console: console}, stored
}

func TestProjectSettingsOwnersMay(t *testing.T) {
	t.Parallel()
	all := []string{
		service.OwnerUserActionInvite, service.OwnerUserActionDeactivate, service.OwnerUserActionReactivate,
		service.OwnerUserActionSendPasswordReset, service.OwnerUserActionSetRole, service.OwnerUserActionDelete,
	}
	for name, tc := range map[string]struct {
		section string
		may     []string
	}{
		"a list": {`{"owner_user_actions":["invite","delete"]}`, []string{service.OwnerUserActionInvite, service.OwnerUserActionDelete}},
		"no list leaves out delete alone": {`{}`, []string{
			service.OwnerUserActionInvite, service.OwnerUserActionDeactivate, service.OwnerUserActionReactivate,
			service.OwnerUserActionSendPasswordReset, service.OwnerUserActionSetRole,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, stored := asksWithConsole(tc.section)
			ctx := asksIn(t, p.cfg, service.ProjectScope{})
			for _, action := range all {
				err := p.OwnersMay(ctx, action)
				assert.Equal(t, asksConsole, stored.asked)
				if slices.Contains(tc.may, action) {
					require.NoError(t, err, action)
					continue
				}
				requireAsksRefusal(t, err, connect.CodePermissionDenied, refusal.ConsoleActionOff)
			}
		})
	}
	t.Run("an unknown one", func(t *testing.T) {
		t.Parallel()
		p, _ := asksWithConsole(`{}`)
		requireAsksFault(t, p.OwnersMay(t.Context(), "dismiss"))
	})
	t.Run("cannot be read", func(t *testing.T) {
		t.Parallel()
		p, stored := asksWithConsole(`{}`)
		stored.err = errors.New("no connection")
		err := p.OwnersMay(t.Context(), service.OwnerUserActionInvite)
		requireAsksFault(t, err)
		require.ErrorIs(t, err, stored.err)
	})
	t.Run("no console", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, projectSettings{cfg: asksConfig()}.OwnersMay(t.Context(), service.OwnerUserActionDelete))
	})
}

func TestProjectSettingsOwnersInvite(t *testing.T) {
	t.Parallel()
	may, _ := asksWithConsole(`{"owner_user_actions":["invite"]}`)
	require.NoError(t, may.OwnersInvite(t.Context()))
	mayNot, _ := asksWithConsole(`{"owner_user_actions":["deactivate"]}`)
	requireAsksRefusal(t, mayNot.OwnersInvite(t.Context()), connect.CodePermissionDenied, refusal.ConsoleActionOff)
}

func TestProjectSettingsMayAddListeners(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		section string
		want    bool
	}{
		"in the list":       {`{"owner_integrations":["webhooks"]}`, true},
		"not in it":         {`{"owner_integrations":["scim"]}`, false},
		"no list allows it": {`{}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, stored := asksWithConsole(tc.section)
			got, err := p.MayAddListeners(asksIn(t, p.cfg, service.ProjectScope{}))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, asksConsole, stored.asked)
		})
	}
	t.Run("no console", func(t *testing.T) {
		t.Parallel()
		got, err := projectSettings{cfg: asksConfig()}.MayAddListeners(t.Context())
		require.NoError(t, err)
		assert.True(t, got)
	})
	t.Run("cannot be read", func(t *testing.T) {
		t.Parallel()
		p, stored := asksWithConsole(`{}`)
		stored.err = errors.New("no connection")
		got, err := p.MayAddListeners(t.Context())
		requireAsksFault(t, err)
		assert.False(t, got)
	})
}

func TestProjectSettingsMayChange(t *testing.T) {
	t.Parallel()
	const may refusal.Reason = ""
	for name, tc := range map[string]struct {
		section   string
		directory refusal.Reason
		listeners refusal.Reason
	}{
		"in the list":        {`{"owner_integrations":["scim","webhooks"]}`, may, may},
		"directories alone":  {`{"owner_integrations":["scim"]}`, may, refusal.ConsoleActionOff},
		"listeners alone":    {`{"owner_integrations":["webhooks"]}`, refusal.DirectoryOwnersMayNot, may},
		"no list allows all": {`{}`, may, may},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, stored := asksWithConsole(tc.section)
			ctx := asksIn(t, p.cfg, service.ProjectScope{})
			for integration, want := range map[string]refusal.Reason{
				service.OwnerIntegrationSCIM: tc.directory, service.OwnerIntegrationWebhooks: tc.listeners,
			} {
				err := p.MayChange(ctx, integration)
				assert.Equal(t, asksConsole, stored.asked)
				if want == may {
					require.NoError(t, err, integration)
					continue
				}
				requireAsksRefusal(t, err, connect.CodeFailedPrecondition, want)
			}
		})
	}
	t.Run("an unknown one", func(t *testing.T) {
		t.Parallel()
		p, _ := asksWithConsole(`{}`)
		requireAsksFault(t, p.MayChange(t.Context(), "payments"))
	})
	t.Run("no console", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, projectSettings{cfg: asksConfig()}.MayChange(t.Context(), service.OwnerIntegrationSCIM))
	})
}
