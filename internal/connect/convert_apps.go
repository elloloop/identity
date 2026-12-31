package connect

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/assurance"
)

// turnstileOrigin is where the browser gets the script of the one widget the pages show, and the frame it draws in.
const turnstileOrigin = "https://challenges.cloudflare.com"

// projectApps answers what the apps ask of sections of a project's settings that are not in ProjectWays or ProjectLook:
// whether it opens other apps and within which bounds, and how its pages tell people from programs. It also says whose
// the pages are. It serves apps.Settings and apppages.Settings. The project is the context's.
type projectApps struct {
	cfg      *config.Config
	projects service.ProjectScopeReader
	auth     *service.AuthService
}

// Provider returns how the project serves its apps. The host and the project must both have turned it on.
//
// For SAML the host's switch is the word of the host's own project too. Whether there is a key to sign with is not
// asked here.
func (p projectApps) Provider(ctx context.Context) (apps.Provider, error) {
	scope, err := settingsScope(ctx)
	if err != nil {
		return apps.Provider{}, err
	}
	section, isHosts := scope.OIDCProvider, p.cfg.IsDefaultProject(scope.ProjectID)
	if isHosts {
		if section, err = p.storedProvider(ctx, scope.ProjectID); err != nil {
			return apps.Provider{}, err
		}
	}
	return apps.Provider{
		On:                    p.cfg.OIDCProviderEnabled && section.Enabled,
		SAMLOn:                p.cfg.SAMLIDPEnabled && (isHosts || scope.SAMLIDP.Enabled),
		SignInMaxAgeSeconds:   int64(section.SignInMaxAge() / time.Second),
		MaxAccessTokenSeconds: section.MaxAccessToken(),
		SignInPage:            section.SignInPage,
	}, nil
}

// storedProvider reads the section of the host's own project from where it is kept, at every call: the scope of a
// request to that project may come from the environment, which says nothing of it. A project that is not there or is
// suspended opens no app.
func (p projectApps) storedProvider(ctx context.Context, projectID string) (service.ProjectOIDCProviderConfig, error) {
	project, err := p.projects.ResolveByID(ctx, projectID)
	if err != nil {
		return service.ProjectOIDCProviderConfig{}, fmt.Errorf("reading how the server's own project serves its apps: %w", err)
	}
	if project == nil || project.Suspended {
		return service.ProjectOIDCProviderConfig{}, nil
	}
	return project.OIDCProvider, nil
}

// Look returns whose pages they are.
func (p projectApps) Look(ctx context.Context) apppages.Look {
	own := identity.ProjectOf(ctx).Look
	return apppages.Look{Name: own.Name, LogoURL: words.MarkOf(own), Color: own.Color}
}

// Captcha returns what a page shows to tell people from programs, or nothing where the project asks for nothing.
func (p projectApps) Captcha(ctx context.Context) (apppages.Captcha, error) {
	return captchaOf(p.auth.HostedUICaptcha(ctx))
}

// captchaOf is a widget with the origins a page must let it load from. One of a provider with none here is a fault: its
// page would show nothing, and nobody could sign in.
func captchaOf(widget service.HostedUICaptcha) (apppages.Captcha, error) {
	switch {
	case !widget.Renders():
		return apppages.Captcha{}, nil
	case widget.Provider == assurance.ProviderTurnstile:
		return apppages.Captcha{
			Provider: widget.Provider, SiteKey: widget.SiteKey, Script: turnstileOrigin, Frame: turnstileOrigin,
		}, nil
	default:
		return apppages.Captcha{}, fmt.Errorf("the pages have no widget of %q", widget.Provider)
	}
}

// registrationOf reads the settings of an app. Without the part that makes a client an app it has no line, and so
// opens for nobody.
func registrationOf(settings *identitypb.OIDCClientSettings) (apps.Registration, error) {
	if settings == nil {
		return apps.Registration{}, badApp("settings: say how the app is set up")
	}
	app := settings.GetApp()
	kind, err := appKindOf(app.GetKind())
	if err != nil {
		return apps.Registration{}, err
	}
	lines := make([]identity.AppAccess, len(app.GetAccess()))
	for i, line := range app.GetAccess() {
		if lines[i], err = lineOf(line); err != nil {
			return apps.Registration{}, err
		}
	}
	return apps.Registration{
		Name:                   settings.GetName(),
		RedirectURIs:           settings.GetRedirectUris(),
		PostLogoutRedirectURIs: settings.GetPostLogoutRedirectUris(),
		Scopes:                 settings.GetScopes(),
		RequirePKCE:            settings.GetRequirePkce(),
		RequireConsent:         settings.GetRequireConsent(),
		AccessTokenSeconds:     settings.GetAccessTokenSeconds(),
		IDTokenSeconds:         settings.GetIdTokenSeconds(),
		Disabled:               settings.GetDisabled(),
		Kind:                   kind,
		Lines:                  lines,
		LaunchURL:              app.GetLaunchUrl(),
		LogoURL:                app.GetLogoUrl(),
		SignOutURL:             app.GetSignOutUrl(),
		TwoSteps:               app.GetTwoSteps(),
		FreshSeconds:           app.GetFreshSeconds(),
		SessionSeconds:         app.GetSessionSeconds(),
		SAML:                   samlOf(app.GetSaml()),
		ActsAt:                 reachOf(settings.GetActsAt()),
	}, nil
}

// reachOf reads the services where an app may act for people.
func reachOf(said []*identitypb.ProgramReach) []identity.ProgramReach {
	reach := make([]identity.ProgramReach, len(said))
	for i, at := range said {
		reach[i] = identity.ProgramReach{Resource: at.GetResource(), Scopes: at.GetScopes()}
	}
	return reach
}

// samlOf reads what a SAML app says of itself, or nil where nothing was sent.
func samlOf(saml *identitypb.SamlApp) *apps.SAMLSettings {
	if saml == nil {
		return nil
	}
	return &apps.SAMLSettings{
		EntityID:       saml.GetEntityId(),
		ACSURLs:        saml.GetAcsUrls(),
		NameID:         saml.GetNameId(),
		CertificatePEM: saml.GetCertificatePem(),
	}
}

// lineOf reads one line of who may open an app. One that names nobody is refused and never left out, as the line after
// it would then decide.
func lineOf(line *identitypb.AppAccess) (identity.AppAccess, error) {
	read := identity.AppAccess{AppRole: line.GetAppRole()}
	switch who := line.GetWho().(type) {
	case *identitypb.AppAccess_Everyone:
		if !who.Everyone {
			return identity.AppAccess{}, namesNobody()
		}
		read.WhoKind = apps.WhoEveryone
	case *identitypb.AppAccess_GroupId:
		read.WhoKind, read.Who = apps.WhoGroup, who.GroupId
	case *identitypb.AppAccess_LeastRole:
		read.WhoKind, read.Who = apps.WhoRole, who.LeastRole
	case *identitypb.AppAccess_UserId:
		read.WhoKind, read.Who = apps.WhoHuman, who.UserId
	default:
		return identity.AppAccess{}, namesNobody()
	}
	return read, nil
}

func namesNobody() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppLineInvalid,
		"access: each line says everyone, or names a group, a least role or a person")
}

// lineProto is one line of who may open an app, as the contract says it.
func lineProto(line identity.AppAccess) (*identitypb.AppAccess, error) {
	said := &identitypb.AppAccess{AppRole: line.AppRole}
	switch line.WhoKind {
	case apps.WhoEveryone:
		said.Who = &identitypb.AppAccess_Everyone{Everyone: true}
	case apps.WhoGroup:
		said.Who = &identitypb.AppAccess_GroupId{GroupId: line.Who}
	case apps.WhoRole:
		said.Who = &identitypb.AppAccess_LeastRole{LeastRole: line.Who}
	case apps.WhoHuman:
		said.Who = &identitypb.AppAccess_UserId{UserId: line.Who}
	default:
		return nil, fmt.Errorf("a line of access names a %q, and the contract has no word for one", line.WhoKind)
	}
	return said, nil
}

// appKindOf reads the kind of an app. None is one that speaks OpenID Connect.
func appKindOf(kind identitypb.AppKind) (string, error) {
	switch kind {
	case identitypb.AppKind_APP_KIND_UNSPECIFIED, identitypb.AppKind_APP_KIND_OIDC:
		return apps.KindOIDC, nil
	case identitypb.AppKind_APP_KIND_SAML:
		return apps.KindSAML, nil
	case identitypb.AppKind_APP_KIND_GATE:
		return apps.KindGate, nil
	default:
		return "", badApp("app.kind: no such kind of app")
	}
}

// appKindProto is a kind as the contract says it.
func appKindProto(kind string) (identitypb.AppKind, error) {
	switch kind {
	case apps.KindOIDC:
		return identitypb.AppKind_APP_KIND_OIDC, nil
	case apps.KindSAML:
		return identitypb.AppKind_APP_KIND_SAML, nil
	case apps.KindGate:
		return identitypb.AppKind_APP_KIND_GATE, nil
	default:
		return identitypb.AppKind_APP_KIND_UNSPECIFIED, fmt.Errorf("an app is of the kind %q, and the contract has no word for it", kind)
	}
}

// clientTypeOf reads whether an app holds a secret. None is "".
func clientTypeOf(kind identitypb.OIDCClientType) (string, error) {
	switch kind {
	case identitypb.OIDCClientType_OIDC_CLIENT_TYPE_UNSPECIFIED:
		return "", nil
	case identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL:
		return store.ClientConfidential, nil
	case identitypb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC:
		return store.ClientPublic, nil
	default:
		return "", badApp("type: confidential or public")
	}
}

func badApp(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppSettingsInvalid, say)
}

// clientTypeProto is a type as the contract says it.
func clientTypeProto(client store.OIDCClient) identitypb.OIDCClientType {
	if client.Confidential() {
		return identitypb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL
	}
	return identitypb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC
}

// appProto is an app as its owner sees it. It never holds the secret or its digest.
func appProto(app apps.Listed) (*identitypb.OIDCClient, error) {
	settings, err := appSettingsProto(app.Registered)
	if err != nil {
		return nil, err
	}
	client := app.Client
	var reach []identity.ProgramReach
	// A client with no app beside it acts nowhere.
	if len(app.App.ActsAt) > 0 {
		if err := json.Unmarshal(app.App.ActsAt, &reach); err != nil {
			return nil, fmt.Errorf("reading where an app acts for people: %w", err)
		}
	}
	return &identitypb.OIDCClient{
		ClientId: client.ID,
		Type:     clientTypeProto(client),
		Settings: &identitypb.OIDCClientSettings{
			Name:                   client.Name,
			RedirectUris:           client.RedirectURIs,
			PostLogoutRedirectUris: client.PostLogoutRedirectURIs,
			Scopes:                 client.Scopes,
			RequirePkce:            client.RequirePKCE,
			RequireConsent:         client.RequireConsent,
			AccessTokenSeconds:     client.AccessTokenSeconds,
			IdTokenSeconds:         client.IDTokenSeconds,
			Disabled:               client.Disabled,
			App:                    settings,
			ActsAt:                 reachProto(reach),
		},
		Revision:          client.Revision,
		CreatedAtMs:       client.CreatedAtMs,
		UpdatedAtMs:       client.UpdatedAtMs,
		SecretRotatedAtMs: client.SecretRotatedAtMs,
		TenantId:          app.App.TenantID,
		Status: &identitypb.AppStatus{
			OpenSessions:        app.Inside,
			ClosesBy:            app.ClosesBy,
			TellingFailsSinceMs: app.TellingFailsSinceMs,
		},
		SamlMetadataUrl: app.SAMLMetadataURL,
	}, nil
}

func reachProto(reach []identity.ProgramReach) []*identitypb.ProgramReach {
	said := make([]*identitypb.ProgramReach, len(reach))
	for i, at := range reach {
		said[i] = &identitypb.ProgramReach{Resource: at.Resource, Scopes: at.Scopes}
	}
	return said
}

// appProtos is appProto of each, in their order.
func appProtos(listed []apps.Listed) ([]*identitypb.OIDCClient, error) {
	said := make([]*identitypb.OIDCClient, len(listed))
	for i, app := range listed {
		var err error
		if said[i], err = appProto(app); err != nil {
			return nil, err
		}
	}
	return said, nil
}

// appSettingsProto is what makes a client an app, as the contract says it: its kind and every line, always.
func appSettingsProto(app apps.Registered) (*identitypb.AppSettings, error) {
	kind, err := appKindProto(app.App.Kind)
	if err != nil {
		return nil, err
	}
	lines := make([]*identitypb.AppAccess, len(app.Lines))
	for i, line := range app.Lines {
		if lines[i], err = lineProto(line); err != nil {
			return nil, err
		}
	}
	said := &identitypb.AppSettings{
		Kind:           kind,
		Access:         lines,
		LaunchUrl:      app.App.LaunchURL,
		LogoUrl:        app.App.LogoURL,
		SignOutUrl:     app.App.SignOutURL,
		TwoSteps:       app.App.TwoSteps,
		FreshSeconds:   app.App.FreshSeconds,
		SessionSeconds: app.App.SessionSeconds,
	}
	if app.App.Kind != apps.KindSAML {
		return said, nil
	}
	var saml apps.SAMLSettings
	if err := json.Unmarshal(app.App.SAML, &saml); err != nil {
		return nil, fmt.Errorf("reading the settings of a SAML app: %w", err)
	}
	said.Saml = &identitypb.SamlApp{
		EntityId: saml.EntityID, AcsUrls: saml.ACSURLs, NameId: saml.NameID, CertificatePem: saml.CertificatePEM,
	}
	return said, nil
}

// appDoorProto is why the door of an app's owner is closed. A word the contract has none for is a fault: a page that is
// told nothing would say that the door is open.
func appDoorProto(word string) (identitypb.TenantSelectionRefusal, error) {
	said := doorProto(word)
	if word != "" && said == identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED {
		return said, fmt.Errorf("the door of an app is closed for %q, and the contract has no word for it", word)
	}
	return said, nil
}

// shownProto is an app's request as the page is told of it.
func shownProto(shown apps.Shown, steps []*identitypb.ProofStep, look *identitypb.Look) (*identitypb.GetOIDCAuthorizationResponse, error) {
	door, err := appDoorProto(shown.Opening.Door)
	if err != nil {
		return nil, err
	}
	return &identitypb.GetOIDCAuthorizationResponse{
		RequestId:          shown.RequestID,
		Revision:           shown.Revision,
		ClientId:           shown.ClientID,
		ClientName:         shown.ClientName,
		Scopes:             shown.Scopes,
		ConsentRequired:    shown.Consent,
		RequestExpiresAtMs: shown.ExpiresAtMs,
		TenantId:           shown.TenantID,
		MayOpen:            shown.Opening.MayOpen,
		Door:               door,
		Steps:              steps,
		Fits:               shown.Opening.Fits,
		AppRole:            shown.Opening.AppRole,
		Look:               look,
	}, nil
}

// myAppProto is one app of a person's list.
func myAppProto(app apps.MyApp, steps []*identitypb.ProofStep) (*identitypb.MyApp, error) {
	door, err := appDoorProto(app.Door)
	if err != nil {
		return nil, err
	}
	return &identitypb.MyApp{
		ClientId:   app.ClientID,
		Name:       app.Name,
		LogoUrl:    app.LogoURL,
		LaunchUrl:  app.LaunchURL,
		TenantId:   app.TenantID,
		TenantName: app.TenantName,
		AppRole:    app.AppRole,
		Door:       door,
		Steps:      steps,
	}, nil
}
