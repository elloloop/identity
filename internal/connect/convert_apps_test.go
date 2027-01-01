package connect

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/assurance"
)

// appsCallsSettings are the settings of an app with something in every field.
func appsCallsSettings() *identitypb.OIDCClientSettings {
	return &identitypb.OIDCClientSettings{
		Name:                   "Wiki",
		RedirectUris:           []string{"https://wiki.example.com/in", "https://wiki.example.com/back"},
		PostLogoutRedirectUris: []string{"https://wiki.example.com/bye"},
		Scopes:                 []string{"openid", "email"},
		RequirePkce:            true,
		RequireConsent:         true,
		AccessTokenSeconds:     600,
		IdTokenSeconds:         700,
		Disabled:               true,
		App: &identitypb.AppSettings{
			Kind: identitypb.AppKind_APP_KIND_SAML,
			Access: []*identitypb.AppAccess{
				{Who: &identitypb.AppAccess_UserId{UserId: "alice"}, AppRole: "Admin"},
				{Who: &identitypb.AppAccess_GroupId{GroupId: "deck"}, AppRole: "Editor"},
				{Who: &identitypb.AppAccess_LeastRole{LeastRole: "admin"}, AppRole: "Editor"},
				{Who: &identitypb.AppAccess_Everyone{Everyone: true}},
			},
			LaunchUrl:      "https://wiki.example.com",
			LogoUrl:        "https://wiki.example.com/logo.png",
			SignOutUrl:     "https://wiki.example.com/out",
			TwoSteps:       true,
			FreshSeconds:   300,
			SessionSeconds: 1200,
			Saml: &identitypb.SamlApp{
				EntityId: "https://wiki.example.com/saml", AcsUrls: []string{"https://wiki.example.com/acs"},
				NameId: apps.NameIDAddress, CertificatePem: "the certificate",
			},
		},
		ActsAt: []*identitypb.ProgramReach{
			{Resource: "https://files.example.com", Scopes: []string{"read", "write"}}, {Resource: "https://mail.example.com"},
		},
	}
}

// appsCallsRegistration is what appsCallsSettings say.
func appsCallsRegistration() apps.Registration {
	return apps.Registration{
		Name:                   "Wiki",
		RedirectURIs:           []string{"https://wiki.example.com/in", "https://wiki.example.com/back"},
		PostLogoutRedirectURIs: []string{"https://wiki.example.com/bye"},
		Scopes:                 []string{"openid", "email"},
		RequirePKCE:            true,
		RequireConsent:         true,
		AccessTokenSeconds:     600,
		IDTokenSeconds:         700,
		Disabled:               true,
		Kind:                   apps.KindSAML,
		Lines: []identity.AppAccess{
			{WhoKind: apps.WhoHuman, Who: "alice", AppRole: "Admin"},
			{WhoKind: apps.WhoGroup, Who: "deck", AppRole: "Editor"},
			{WhoKind: apps.WhoRole, Who: "admin", AppRole: "Editor"},
			{WhoKind: apps.WhoEveryone},
		},
		LaunchURL:      "https://wiki.example.com",
		LogoURL:        "https://wiki.example.com/logo.png",
		SignOutURL:     "https://wiki.example.com/out",
		TwoSteps:       true,
		FreshSeconds:   300,
		SessionSeconds: 1200,
		SAML: &apps.SAMLSettings{
			EntityID: "https://wiki.example.com/saml", ACSURLs: []string{"https://wiki.example.com/acs"},
			NameID: apps.NameIDAddress, CertificatePEM: "the certificate",
		},
		ActsAt: []identity.ProgramReach{
			{Resource: "https://files.example.com", Scopes: []string{"read", "write"}}, {Resource: "https://mail.example.com"},
		},
	}
}

// appsCallsKept is an app as its owner's list has it, with these settings.
func appsCallsKept(t *testing.T, id string, r apps.Registration) apps.Listed {
	t.Helper()
	saml := json.RawMessage(`{}`)
	if r.SAML != nil {
		var err error
		saml, err = json.Marshal(r.SAML)
		require.NoError(t, err)
	}
	reach, err := json.Marshal(r.ActsAt)
	require.NoError(t, err)
	return apps.Listed{
		Registered: apps.Registered{
			Client: store.OIDCClient{
				ProjectID: "the project", ID: id, Name: r.Name, Type: store.ClientConfidential, SecretHash: "the digest",
				RedirectURIs: r.RedirectURIs, PostLogoutRedirectURIs: r.PostLogoutRedirectURIs, Scopes: r.Scopes,
				RequirePKCE: r.RequirePKCE, RequireConsent: r.RequireConsent,
				AccessTokenSeconds: r.AccessTokenSeconds, IDTokenSeconds: r.IDTokenSeconds, Disabled: r.Disabled,
				Revision: 3, CreatedAtMs: 1000, UpdatedAtMs: 2000, SecretRotatedAtMs: 1500,
			},
			App: identity.App{
				ProjectID: "the project", ClientID: id, TenantID: "acme", Kind: r.Kind,
				LaunchURL: r.LaunchURL, LogoURL: r.LogoURL, SignOutURL: r.SignOutURL,
				TwoSteps: r.TwoSteps, FreshSeconds: r.FreshSeconds, SessionSeconds: r.SessionSeconds, SAML: saml,
				ActsAt:    reach,
				UpdatedBy: "alice", UpdatedAtMs: 2000,
			},
			Lines: r.Lines,
		},
		Inside: 4, ClosesBy: "asks", TellingFailsSinceMs: 1800, SAMLMetadataURL: "https://id.example.com/saml/metadata/wiki",
	}
}

func TestProjectAppsProvider(t *testing.T) {
	t.Parallel()
	section := service.ProjectOIDCProviderConfig{
		Enabled: true, SignInMaxAgeSeconds: 600, MaxAccessTokenSeconds: 1800, SignInPage: "https://login.acme.example/open",
	}
	bothOn := apps.Provider{
		On: true, SAMLOn: true, SignInMaxAgeSeconds: 600, MaxAccessTokenSeconds: 1800, SignInPage: "https://login.acme.example/open",
	}
	saml := service.ProjectSAMLIDPConfig{Enabled: true}
	changed := func(p apps.Provider, change func(p *apps.Provider)) apps.Provider {
		change(&p)
		return p
	}
	// None of the numbers is set: what holds for everybody who set none.
	unset := apps.Provider{SignInMaxAgeSeconds: 300, MaxAccessTokenSeconds: service.DefaultOIDCAccessTokenSeconds}

	for name, c := range map[string]struct {
		host   func(cfg *config.Config)
		scope  service.ProjectScope
		stored *service.ResolvedProject
		want   apps.Provider
	}{
		"both on": {scope: service.ProjectScope{OIDCProvider: section, SAMLIDP: saml}, want: bothOn},
		"the host's off": {
			host:  func(cfg *config.Config) { cfg.OIDCProviderEnabled = false },
			scope: service.ProjectScope{OIDCProvider: section, SAMLIDP: saml},
			want:  changed(bothOn, func(p *apps.Provider) { p.On = false }),
		},
		"the host's off for SAML": {
			host:  func(cfg *config.Config) { cfg.SAMLIDPEnabled = false },
			scope: service.ProjectScope{OIDCProvider: section, SAMLIDP: saml},
			want:  changed(bothOn, func(p *apps.Provider) { p.SAMLOn = false }),
		},
		"the project's off, with no number set": {want: unset},
		"on with no number set": {
			scope: service.ProjectScope{OIDCProvider: service.ProjectOIDCProviderConfig{Enabled: true}},
			want:  changed(unset, func(p *apps.Provider) { p.On = true }),
		},
		"SAML on alone": {
			scope: service.ProjectScope{SAMLIDP: saml},
			want:  changed(unset, func(p *apps.Provider) { p.SAMLOn = true }),
		},
		"the host's own project, by what is stored": {
			scope:  service.ProjectScope{ProjectID: asksMain},
			stored: &service.ResolvedProject{ID: asksMain, OIDCProvider: section},
			want:   bothOn,
		},
		"the host's own project, which stores nothing of it": {
			scope:  service.ProjectScope{ProjectID: asksMain, OIDCProvider: section},
			stored: &service.ResolvedProject{ID: asksMain},
			want:   changed(unset, func(p *apps.Provider) { p.SAMLOn = true }),
		},
		"the host's own project is suspended": {
			scope:  service.ProjectScope{ProjectID: asksMain},
			stored: &service.ResolvedProject{ID: asksMain, OIDCProvider: section, Suspended: true},
			want:   changed(unset, func(p *apps.Provider) { p.SAMLOn = true }),
		},
		"the host's own project is not there": {
			scope: service.ProjectScope{ProjectID: asksMain},
			want:  changed(unset, func(p *apps.Provider) { p.SAMLOn = true }),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := asksConfig()
			cfg.OIDCProviderEnabled, cfg.SAMLIDPEnabled = true, true
			if c.host != nil {
				c.host(cfg)
			}
			resolver := &asksResolver{projects: map[string]*service.ResolvedProject{asksMain: c.stored}}
			got, err := projectApps{cfg: cfg, projects: resolver}.Provider(asksIn(t, cfg, c.scope))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
			if c.scope.ProjectID != asksMain {
				assert.Zero(t, resolver.asked, "what a request carries of another project is what is stored")
			}
		})
	}

	t.Run("the read fails", func(t *testing.T) {
		t.Parallel()
		cfg, down := asksConfig(), errors.New("the store is down")
		cfg.OIDCProviderEnabled = true
		_, err := projectApps{cfg: cfg, projects: &asksResolver{err: down}}.Provider(asksIn(t, cfg, service.ProjectScope{ProjectID: asksMain}))
		requireAsksFault(t, err)
		require.ErrorIs(t, err, down)
	})

	t.Run("no scope", func(t *testing.T) {
		t.Parallel()
		_, err := projectApps{cfg: asksConfig(), projects: &asksResolver{}}.Provider(t.Context())
		requireAsksFault(t, err)
	})
}

func TestLookOfThePages(t *testing.T) {
	t.Parallel()
	look := func(own identity.ProjectLook) apppages.Look {
		return projectApps{}.Look(identity.WithProject(t.Context(), identity.Project{ID: asksMain, Look: own}))
	}
	own := identity.ProjectLook{
		Name: "Example", Color: "#12805c", LogoURL: "https://cdn.example.com/mark.png", LogoHosts: []string{"cdn.example.com"},
	}
	assert.Equal(t, apppages.Look{Name: "Example", Color: "#12805c", LogoURL: "https://cdn.example.com/mark.png"}, look(own))

	own.LogoHosts = []string{"another.example.com"}
	assert.Equal(t, apppages.Look{Name: "Example", Color: "#12805c"}, look(own), "a mark of a host that the project names no longer")
	assert.Zero(t, projectApps{}.Look(t.Context()), "a request for no project")
}

func TestProjectAppsCaptcha(t *testing.T) {
	t.Parallel()
	widget := func(siteKey string) apppages.Captcha {
		return apppages.Captcha{
			Provider: assurance.ProviderTurnstile, SiteKey: siteKey,
			Script: "https://challenges.cloudflare.com", Frame: "https://challenges.cloudflare.com",
		}
	}
	own := func(siteKey string) service.ProjectAssuranceWeb {
		return service.ProjectAssuranceWeb{
			Source: service.IntegrationSourceProject, Provider: assurance.ProviderTurnstile, SiteKey: siteKey,
		}
	}
	for name, c := range map[string]struct {
		web  service.ProjectAssuranceWeb
		off  bool
		want apppages.Captcha
	}{
		"the project's":             {web: own("0x-the-project"), want: widget("0x-the-project")},
		"the host's":                {web: service.ProjectAssuranceWeb{Source: service.IntegrationSourceHostDefault}, want: widget("0x-the-host")},
		"none":                      {web: service.ProjectAssuranceWeb{Source: service.IntegrationSourceNone}},
		"nothing said":              {},
		"a key of another shape":    {web: own(`"></script>`)},
		"the host asks nobody":      {web: own("0x-the-project"), off: true},
		"a provider with no widget": {web: service.ProjectAssuranceWeb{Source: service.IntegrationSourceProject, Provider: assurance.ProviderRecaptchaV3, SiteKey: "0x-the-project"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := asksConfig()
			cfg.AssuranceEnabled, cfg.AssuranceWebProvider = !c.off, config.AssuranceWebProviderTurnstile
			cfg.AssuranceTurnstileSiteKey = "0x-the-host"
			p := projectApps{cfg: cfg, auth: asksAuth(t, newFakeRepo(), cfg, nil)}
			got, err := p.Captcha(asksIn(t, cfg, service.ProjectScope{Assurance: service.ProjectAssuranceConfig{Web: c.web}}))
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("a widget the pages know nothing of", func(t *testing.T) {
		t.Parallel()
		_, err := captchaOf(service.HostedUICaptcha{Provider: "another", SiteKey: "0x-the-project"})
		requireAsksFault(t, err)
	})
}

// appsCallsAllRead checks that every field of one message of the settings changes what is read from them.
func appsCallsAllRead(t *testing.T, of func(*identitypb.OIDCClientSettings) proto.Message) {
	t.Helper()
	fields := of(appsCallsSettings()).ProtoReflect().Descriptor().Fields()
	for i := range fields.Len() {
		settings := appsCallsSettings()
		of(settings).ProtoReflect().Clear(fields.Get(i))
		got, err := registrationOf(settings)
		require.NoError(t, err)
		assert.NotEqual(t, appsCallsRegistration(), got, string(fields.Get(i).FullName()))
	}
}

func TestRegistrationOf(t *testing.T) {
	t.Parallel()

	t.Run("a whole one", func(t *testing.T) {
		t.Parallel()
		got, err := registrationOf(appsCallsSettings())
		require.NoError(t, err)
		assert.Equal(t, appsCallsRegistration(), got)
		appsCallsAllRead(t, func(s *identitypb.OIDCClientSettings) proto.Message { return s })
		appsCallsAllRead(t, func(s *identitypb.OIDCClientSettings) proto.Message { return s.GetApp() })
		appsCallsAllRead(t, func(s *identitypb.OIDCClientSettings) proto.Message { return s.GetApp().GetSaml() })
	})

	t.Run("no app part opens for nobody", func(t *testing.T) {
		t.Parallel()
		got, err := registrationOf(&identitypb.OIDCClientSettings{Name: "Wiki"})
		require.NoError(t, err)
		assert.Equal(t, apps.Registration{
			Name: "Wiki", Kind: apps.KindOIDC, Lines: []identity.AppAccess{}, ActsAt: []identity.ProgramReach{},
		}, got)
	})

	for name, settings := range map[string]*identitypb.OIDCClientSettings{
		"no settings": nil,
		"a kind that nobody knows": {
			App: &identitypb.AppSettings{Kind: 99},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := registrationOf(settings)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
		})
	}

	t.Run("a line that names nobody", func(t *testing.T) {
		t.Parallel()
		settings := appsCallsSettings()
		settings.App.Access[1] = &identitypb.AppAccess{AppRole: "Editor"}
		_, err := registrationOf(settings)
		requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.AppLineInvalid)
	})
}

func TestLineOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		line *identitypb.AppAccess
		want identity.AppAccess
	}{
		"everyone": {
			&identitypb.AppAccess{Who: &identitypb.AppAccess_Everyone{Everyone: true}, AppRole: "Reader"},
			identity.AppAccess{WhoKind: apps.WhoEveryone, AppRole: "Reader"},
		},
		"a group": {
			&identitypb.AppAccess{Who: &identitypb.AppAccess_GroupId{GroupId: "deck"}, AppRole: "Editor"},
			identity.AppAccess{WhoKind: apps.WhoGroup, Who: "deck", AppRole: "Editor"},
		},
		"a least role": {
			&identitypb.AppAccess{Who: &identitypb.AppAccess_LeastRole{LeastRole: "admin"}},
			identity.AppAccess{WhoKind: apps.WhoRole, Who: "admin"},
		},
		"a person": {
			&identitypb.AppAccess{Who: &identitypb.AppAccess_UserId{UserId: "alice"}, AppRole: "Admin"},
			identity.AppAccess{WhoKind: apps.WhoHuman, Who: "alice", AppRole: "Admin"},
		},
		"a group with no id, for the rules of an app to refuse": {
			&identitypb.AppAccess{Who: &identitypb.AppAccess_GroupId{}},
			identity.AppAccess{WhoKind: apps.WhoGroup},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := lineOf(c.line)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
			back, err := lineProto(got)
			require.NoError(t, err)
			callsSame(t, c.line, back)
		})
	}

	t.Run("each way to name somebody is known", func(t *testing.T) {
		t.Parallel()
		who := (&identitypb.AppAccess{}).ProtoReflect().Descriptor().Oneofs().ByName("who").Fields()
		for i := range who.Len() {
			line := &identitypb.AppAccess{}
			value := protoreflect.ValueOfString("alice")
			if who.Get(i).Kind() == protoreflect.BoolKind {
				value = protoreflect.ValueOfBool(true)
			}
			line.ProtoReflect().Set(who.Get(i), value)
			_, err := lineOf(line)
			require.NoError(t, err, string(who.Get(i).Name()))
		}
	})

	for name, line := range map[string]*identitypb.AppAccess{
		"everyone false": {Who: &identitypb.AppAccess_Everyone{}, AppRole: "Reader"},
		"none":           {AppRole: "Reader"},
		"no line at all": nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := lineOf(line)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.AppLineInvalid)
			assert.Zero(t, got)
		})
	}

	t.Run("a row that names something else", func(t *testing.T) {
		t.Parallel()
		_, err := lineProto(identity.AppAccess{WhoKind: "planet", Who: "mars"})
		requireAsksFault(t, err)
	})
}

func TestAppKindOf(t *testing.T) {
	t.Parallel()
	for number, name := range identitypb.AppKind_name {
		kind := identitypb.AppKind(number)
		got, err := appKindOf(kind)
		require.NoError(t, err, name)
		if kind == identitypb.AppKind_APP_KIND_UNSPECIFIED {
			assert.Equal(t, apps.KindOIDC, got, "one that says nothing speaks OpenID Connect")
			continue
		}
		assert.Equal(t, strings.ToLower(strings.TrimPrefix(name, "APP_KIND_")), got)
		back, err := appKindProto(got)
		require.NoError(t, err, name)
		assert.Equal(t, kind, back)
	}

	_, err := appKindOf(99)
	requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
}

func TestAppKindProto(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string]identitypb.AppKind{
		apps.KindOIDC: identitypb.AppKind_APP_KIND_OIDC,
		apps.KindSAML: identitypb.AppKind_APP_KIND_SAML,
		apps.KindGate: identitypb.AppKind_APP_KIND_GATE,
	} {
		got, err := appKindProto(kind)
		require.NoError(t, err, kind)
		assert.Equal(t, want, got, kind)
	}
	for _, kind := range []string{"", "OIDC", "door"} {
		_, err := appKindProto(kind)
		requireAsksFault(t, err)
	}
}

func TestClientTypeOf(t *testing.T) {
	t.Parallel()
	for number, name := range identitypb.OIDCClientType_name {
		kind := identitypb.OIDCClientType(number)
		got, err := clientTypeOf(kind)
		require.NoError(t, err, name)
		if kind == identitypb.OIDCClientType_OIDC_CLIENT_TYPE_UNSPECIFIED {
			assert.Empty(t, got)
			continue
		}
		assert.Equal(t, strings.ToLower(strings.TrimPrefix(name, "OIDC_CLIENT_TYPE_")), got)
		assert.Equal(t, kind, clientTypeProto(store.OIDCClient{Type: got}))
	}

	_, err := clientTypeOf(99)
	requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
}

func TestAppProto(t *testing.T) {
	t.Parallel()

	t.Run("what registrationOf read comes back", func(t *testing.T) {
		t.Parallel()
		app := appsCallsKept(t, "wiki", appsCallsRegistration())
		got, err := appProto(app)
		require.NoError(t, err)
		callsSame(t, &identitypb.OIDCClient{
			ClientId: "wiki", Type: identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: appsCallsSettings(),
			Revision: 3, CreatedAtMs: 1000, UpdatedAtMs: 2000, SecretRotatedAtMs: 1500, TenantId: "acme",
			Status:          &identitypb.AppStatus{OpenSessions: 4, ClosesBy: "asks", TellingFailsSinceMs: 1800},
			SamlMetadataUrl: "https://id.example.com/saml/metadata/wiki",
		}, got)
		for _, part := range []proto.Message{
			got, got.GetStatus(), got.GetSettings(), got.GetSettings().GetApp(), got.GetSettings().GetApp().GetSaml(),
		} {
			callsAllSet(t, part)
		}
		assert.NotContains(t, prototext.Format(got), app.Client.SecretHash)
		callsAllArrive(t, app.Client, func(client store.OIDCClient) proto.Message {
			changed := app
			changed.Client = client
			said, err := appProto(changed)
			require.NoError(t, err)
			return said
		}, "ProjectID", "SecretHash")
	})

	for _, kind := range []string{apps.KindOIDC, apps.KindGate} {
		t.Run("one of the kind "+kind+" says nothing of SAML", func(t *testing.T) {
			t.Parallel()
			r := appsCallsRegistration()
			r.Kind, r.SAML = kind, nil
			got, err := appProto(appsCallsKept(t, "wiki", r))
			require.NoError(t, err)
			callsAllSet(t, got.GetSettings().GetApp(), "saml")
		})
	}

	t.Run("a client that has no app beside it", func(t *testing.T) {
		t.Parallel()
		got, err := appProto(apps.Listed{Registered: apps.Registered{
			Client: store.OIDCClient{ID: "wiki", Name: "Wiki", Type: store.ClientPublic, Revision: 1},
			App:    identity.App{ClientID: "wiki", Kind: apps.KindOIDC, SessionSeconds: 3600},
		}})
		require.NoError(t, err)
		callsSame(t, &identitypb.OIDCClient{
			ClientId: "wiki", Type: identitypb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC, Revision: 1,
			Settings: &identitypb.OIDCClientSettings{
				Name: "Wiki", App: &identitypb.AppSettings{Kind: identitypb.AppKind_APP_KIND_OIDC, SessionSeconds: 3600},
			},
			Status: &identitypb.AppStatus{},
		}, got)
	})

	for name, change := range map[string]func(app *apps.Listed){
		"a kind that nobody knows":  func(app *apps.Listed) { app.App.Kind = "door" },
		"a line that nobody knows":  func(app *apps.Listed) { app.Lines = []identity.AppAccess{{WhoKind: "planet", Who: "mars"}} },
		"SAML that does not read":   func(app *apps.Listed) { app.App.SAML = json.RawMessage(`[]`) },
		"services that do not read": func(app *apps.Listed) { app.App.ActsAt = json.RawMessage(`{}`) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := appsCallsKept(t, "wiki", appsCallsRegistration())
			change(&app)
			_, err := appProto(app)
			requireAsksFault(t, err)
			_, err = appProtos([]apps.Listed{app})
			requireAsksFault(t, err)
		})
	}
}

// appsCallsSteps are two steps that would open an app, as a page is told of them.
func appsCallsSteps() []*identitypb.ProofStep {
	return []*identitypb.ProofStep{
		{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_PASSKEY}}},
		{AnyOf: []*identitypb.WayOption{{Way: identitypb.Way_WAY_EMAIL_CODE}}},
	}
}

func TestShownProto(t *testing.T) {
	t.Parallel()
	look := &identitypb.Look{Name: "Example"}

	t.Run("open, with every field", func(t *testing.T) {
		t.Parallel()
		shown := callsFilled[apps.Shown]()
		shown.Opening.Door = door.MoreProofNeeded
		got, err := shownProto(shown, appsCallsSteps(), look)
		require.NoError(t, err)
		callsAllSet(t, got)
		assert.Equal(t, identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED, got.GetDoor())
		assert.Len(t, got.GetSteps(), 2)
		callsSame(t, look, got.GetLook())
		write := func(shown apps.Shown) proto.Message {
			got, err := shownProto(shown, nil, nil)
			require.NoError(t, err)
			return got
		}
		callsAllArrive(t, shown, write)
		callsAllArrive(t, shown.Opening, func(opening identity.Opening) proto.Message {
			changed := shown
			changed.Opening = opening
			return write(changed)
		},
			// The steps come beside it, and the page is told nothing that the app would be.
			"Missing", "Address", "Groups", "ExpiresAtMs")
	})

	t.Run("a stranger's", func(t *testing.T) {
		t.Parallel()
		got, err := shownProto(apps.Shown{
			RequestID: "the request", Revision: 1, ClientID: "wiki", ExpiresAtMs: 9000, Opening: identity.Opening{Door: door.NotAMember},
		}, nil, look)
		require.NoError(t, err)
		assert.Equal(t, []protoreflect.Name{"client_id", "door", "look", "request_expires_at_ms", "request_id", "revision"}, proofCallsSet(got))
	})

	t.Run("a word that nobody knows", func(t *testing.T) {
		t.Parallel()
		_, err := shownProto(apps.Shown{Opening: identity.Opening{Door: "elsewhere"}}, nil, look)
		requireAsksFault(t, err)
	})
}

func TestMyAppProto(t *testing.T) {
	t.Parallel()

	t.Run("a company's, with a step", func(t *testing.T) {
		t.Parallel()
		app := callsFilled[apps.MyApp]()
		app.Door = door.MoreProofNeeded
		got, err := myAppProto(app, appsCallsSteps()[:1])
		require.NoError(t, err)
		callsAllSet(t, got)
		callsAllArrive(t, app, func(app apps.MyApp) proto.Message {
			got, err := myAppProto(app, nil)
			require.NoError(t, err)
			return got
		}, "Missing")
	})

	t.Run("the project's", func(t *testing.T) {
		t.Parallel()
		got, err := myAppProto(apps.MyApp{ClientID: "wiki", Name: "Wiki", LaunchURL: "https://wiki.example.com"}, nil)
		require.NoError(t, err)
		callsSame(t, &identitypb.MyApp{ClientId: "wiki", Name: "Wiki", LaunchUrl: "https://wiki.example.com"}, got)
	})

	t.Run("a word that nobody knows", func(t *testing.T) {
		t.Parallel()
		_, err := myAppProto(apps.MyApp{ClientID: "wiki", Door: "elsewhere"}, nil)
		requireAsksFault(t, err)
	})
}
