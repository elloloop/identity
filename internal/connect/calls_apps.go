package connect

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
)

// AppService is what the calls about apps ask for. *apps.Service serves it.
type AppService interface {
	Authorization(ctx context.Context, id string) (apps.Shown, error)
	Decide(ctx context.Context, id string, wasRevision int64, approve bool) (string, error)
	Mine(ctx context.Context) ([]apps.MyApp, error)
	Check(ctx context.Context, clientID, appSessionID, network string) (apps.Standing, error)
	CreateClient(ctx context.Context, projectID, clientType string, r apps.Registration) (apps.Listed, string, error)
	GetClient(ctx context.Context, projectID, clientID string) (apps.Listed, error)
	ListClients(ctx context.Context, projectID, afterID string, limit int) ([]apps.Listed, error)
	UpdateClient(ctx context.Context, projectID, clientID string, wasRevision int64, r apps.Registration) (apps.Listed, error)
	RotateSecret(ctx context.Context, projectID, clientID string, wasRevision int64) (apps.Listed, string, error)
	TenantApps(ctx context.Context, tenantID string) ([]apps.Listed, error)
	SetTenantApp(ctx context.Context, want apps.TenantApp) (apps.Listed, string, error)
	RemoveTenantApp(ctx context.Context, tenantID, clientID string) error
	RotateSAMLKey(ctx context.Context, projectID string, want apps.KeyChange) (apps.KeyChanged, error)
}

// AppLooks says how a project looks, at a company's door too. *words.Service is one.
type AppLooks interface {
	Look(ctx context.Context, tenantID string) (identity.Look, error)
}

// appsCalls serves the calls about apps: opening one, a person's own list, a gate's question, and who may open what.
type appsCalls struct {
	apps   AppService
	looks  AppLooks
	offers identity.Offers
}

// askAgainSeconds is how long an answer about an app session may be used. It is why whoever leaves is out within a
// minute, so it is the same for every app and nobody sets it.
const askAgainSeconds = 60

// stepsFor is what the caller can use for each thing that is missing, or nil where nothing is.
func (c appsCalls) stepsFor(ctx context.Context, missing identity.Missing) ([]*identitypb.ProofStep, error) {
	if len(missing) == 0 {
		return nil, nil
	}
	steps, err := c.offers.Steps(ctx, identity.CallerOf(ctx).UserID, missing)
	if err != nil {
		return nil, fmt.Errorf("reading what the caller can use to open an app: %w", err)
	}
	return stepsProto(steps), nil
}

// GetOIDCAuthorization returns what the page shows of an app's request to the person who is signed in.
//
// A stranger to the app's company gets the look of the project alone.
func (c appsCalls) GetOIDCAuthorization(ctx context.Context, req *connect.Request[identitypb.GetOIDCAuthorizationRequest]) (*connect.Response[identitypb.GetOIDCAuthorizationResponse], error) {
	shown, err := c.apps.Authorization(ctx, req.Msg.GetRequestId())
	if err != nil {
		return nil, err
	}
	steps, err := c.stepsFor(ctx, shown.Opening.Missing)
	if err != nil {
		return nil, err
	}
	look, err := c.looks.Look(ctx, shown.TenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the look of an app's page: %w", err)
	}
	answer, err := shownProto(shown, steps, lookOut(look))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(answer), nil
}

// DecideOIDCAuthorization writes the person's answer to an app's request, and says where the browser goes. That
// address may hold a code, so nothing may store it.
func (c appsCalls) DecideOIDCAuthorization(ctx context.Context, req *connect.Request[identitypb.DecideOIDCAuthorizationRequest]) (*connect.Response[identitypb.DecideOIDCAuthorizationResponse], error) {
	next, err := c.apps.Decide(ctx, req.Msg.GetRequestId(), req.Msg.GetExpectedRevision(), req.Msg.GetApprove())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.DecideOIDCAuthorizationResponse{RedirectUri: next}), nil
}

// ListMyApps lists the apps the caller's login opens.
func (c appsCalls) ListMyApps(ctx context.Context, _ *connect.Request[identitypb.ListMyAppsRequest]) (*connect.Response[identitypb.ListMyAppsResponse], error) {
	mine, err := c.apps.Mine(ctx)
	if err != nil {
		return nil, err
	}
	stepsOf := c.stepsOnce()
	listed := make([]*identitypb.MyApp, len(mine))
	for i, app := range mine {
		steps, err := stepsOf(ctx, app)
		if err != nil {
			return nil, err
		}
		if listed[i], err = myAppProto(app, steps); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(&identitypb.ListMyAppsResponse{Apps: listed}), nil
}

// stepsOnce is stepsFor of an app, which asks once for the apps of one company that miss the same. Each question sends
// a query, and a company sets one rule for most of its apps.
func (c appsCalls) stepsOnce() func(context.Context, apps.MyApp) ([]*identitypb.ProofStep, error) {
	type asked struct {
		tenantID string
		missing  identity.Missing
		steps    []*identitypb.ProofStep
	}
	var before []asked
	return func(ctx context.Context, app apps.MyApp) ([]*identitypb.ProofStep, error) {
		for _, a := range before {
			if a.tenantID == app.TenantID && reflect.DeepEqual(a.missing, app.Missing) {
				return a.steps, nil
			}
		}
		steps, err := c.stepsFor(ctx, app.Missing)
		if err != nil {
			return nil, err
		}
		before = append(before, asked{tenantID: app.TenantID, missing: app.Missing, steps: steps})
		return steps, nil
	}
}

// CheckAppAccess tells an app whether one of its sessions is open. The app is the one whose secret came with the
// call, and never one the request names.
func (c appsCalls) CheckAppAccess(ctx context.Context, req *connect.Request[identitypb.CheckAppAccessRequest]) (*connect.Response[identitypb.CheckAppAccessResponse], error) {
	// A gate that sends something else would pass a rule about networks unseen.
	address := req.Msg.GetClientAddress()
	if address != "" {
		if _, err := netip.ParseAddr(address); err != nil {
			return nil, badApp("client_address: the one IP address the person's request came from, or nothing")
		}
	}
	standing, err := c.apps.Check(ctx, identity.CallerOf(ctx).Credential, req.Msg.GetAppSessionId(), address)
	if err != nil {
		return nil, err
	}
	if !standing.Open {
		return connect.NewResponse(&identitypb.CheckAppAccessResponse{}), nil
	}
	return connect.NewResponse(&identitypb.CheckAppAccessResponse{
		Open:            true,
		UserId:          standing.UserID,
		Name:            standing.Name,
		Address:         standing.Address,
		AppRole:         standing.AppRole,
		ExpiresAtMs:     standing.ExpiresAtMs,
		AskAgainSeconds: askAgainSeconds,
	}), nil
}

// ListTenantApps lists the apps of the caller's company.
func (c appsCalls) ListTenantApps(ctx context.Context, req *connect.Request[identitypb.ListTenantAppsRequest]) (*connect.Response[identitypb.ListTenantAppsResponse], error) {
	listed, err := c.apps.TenantApps(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	clients, err := appProtos(listed)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListTenantAppsResponse{Clients: clients}), nil
}

// SetTenantApp adds an app of the caller's company, or changes one.
func (c appsCalls) SetTenantApp(ctx context.Context, req *connect.Request[identitypb.SetTenantAppRequest]) (*connect.Response[identitypb.SetTenantAppResponse], error) {
	registration, err := registrationOf(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	clientType, err := clientTypeOf(req.Msg.GetType())
	if err != nil {
		return nil, err
	}
	set, secret, err := c.apps.SetTenantApp(ctx, apps.TenantApp{
		TenantID:     req.Msg.GetTenantId(),
		ClientID:     req.Msg.GetClientId(),
		WasRevision:  req.Msg.GetExpectedRevision(),
		Type:         clientType,
		Registration: registration,
		NewSecret:    req.Msg.GetNewSecret(),
		RequestID:    req.Msg.GetClientRequestId(),
		Request:      req.Msg,
	})
	if err != nil {
		return nil, err
	}
	client, err := appProto(set)
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.SetTenantAppResponse{Client: client, ClientSecret: secret}), nil
}

// RemoveTenantApp removes an app of a company.
func (c appsCalls) RemoveTenantApp(ctx context.Context, req *connect.Request[identitypb.RemoveTenantAppRequest]) (*connect.Response[identitypb.RemoveTenantAppResponse], error) {
	if err := c.apps.RemoveTenantApp(ctx, req.Msg.GetTenantId(), req.Msg.GetClientId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveTenantAppResponse{}), nil
}

// AdminRotateProjectSAMLKey gives a project a new key for its SAML apps.
func (c appsCalls) AdminRotateProjectSAMLKey(ctx context.Context, req *connect.Request[identitypb.AdminRotateProjectSAMLKeyRequest]) (*connect.Response[identitypb.AdminRotateProjectSAMLKeyResponse], error) {
	if err := aboutProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	changed, err := c.apps.RotateSAMLKey(ctx, req.Msg.GetProjectId(), apps.KeyChange{
		TenantID:       req.Msg.GetTenantId(),
		OverlapSeconds: req.Msg.GetOverlapSeconds(),
		DropPrevious:   req.Msg.GetDropPrevious(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRotateProjectSAMLKeyResponse{
		CertificateSha256:        changed.CertificateSHA256,
		NotAfterMs:               changed.NotAfterMs,
		PreviousPublishedUntilMs: changed.PreviousPublishedUntilMs,
	}), nil
}

// The calls about a project's apps are the operator's (Admin…) and those of the project's own owner or admin
// (…Project…). The two do the same: which of the two may call is the gate's to say.

// create registers an app of a project, and returns it with its secret, "" for one that holds none.
func (c appsCalls) create(ctx context.Context, projectID string, kind identitypb.OIDCClientType, settings *identitypb.OIDCClientSettings) (*identitypb.OIDCClient, string, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, "", err
	}
	registration, err := registrationOf(settings)
	if err != nil {
		return nil, "", err
	}
	clientType, err := clientTypeOf(kind)
	if err != nil {
		return nil, "", err
	}
	if clientType == "" {
		return nil, "", badApp("type: say whether the app is confidential or public")
	}
	app, secret, err := c.apps.CreateClient(ctx, projectID, clientType, registration)
	if err != nil {
		return nil, "", err
	}
	client, err := appProto(app)
	if err != nil {
		return nil, "", err
	}
	return client, secret, nil
}

// get returns an app of a project.
func (c appsCalls) get(ctx context.Context, projectID, clientID string) (*identitypb.OIDCClient, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, err
	}
	app, err := c.apps.GetClient(ctx, projectID, clientID)
	if err != nil {
		return nil, err
	}
	return appProto(app)
}

// list returns a page of a project's apps.
func (c appsCalls) list(ctx context.Context, projectID, afterID string, limit int32) ([]*identitypb.OIDCClient, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, err
	}
	listed, err := c.apps.ListClients(ctx, projectID, afterID, int(limit))
	if err != nil {
		return nil, err
	}
	return appProtos(listed)
}

// update replaces the settings of a project's app.
func (c appsCalls) update(ctx context.Context, projectID, clientID string, wasRevision int64, settings *identitypb.OIDCClientSettings) (*identitypb.OIDCClient, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, err
	}
	registration, err := registrationOf(settings)
	if err != nil {
		return nil, err
	}
	app, err := c.apps.UpdateClient(ctx, projectID, clientID, wasRevision, registration)
	if err != nil {
		return nil, err
	}
	return appProto(app)
}

// rotate gives a project's app a new secret, and returns both.
func (c appsCalls) rotate(ctx context.Context, projectID, clientID string, wasRevision int64) (*identitypb.OIDCClient, string, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, "", err
	}
	app, secret, err := c.apps.RotateSecret(ctx, projectID, clientID, wasRevision)
	if err != nil {
		return nil, "", err
	}
	client, err := appProto(app)
	if err != nil {
		return nil, "", err
	}
	return client, secret, nil
}

// AdminCreateOIDCClient registers an app of a project, for the operator.
func (c appsCalls) AdminCreateOIDCClient(ctx context.Context, req *connect.Request[identitypb.AdminCreateOIDCClientRequest]) (*connect.Response[identitypb.AdminCreateOIDCClientResponse], error) {
	client, secret, err := c.create(ctx, req.Msg.GetProjectId(), req.Msg.GetType(), req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.AdminCreateOIDCClientResponse{Client: client, ClientSecret: secret}), nil
}

// AdminGetOIDCClient returns an app of a project, for the operator.
func (c appsCalls) AdminGetOIDCClient(ctx context.Context, req *connect.Request[identitypb.AdminGetOIDCClientRequest]) (*connect.Response[identitypb.AdminGetOIDCClientResponse], error) {
	client, err := c.get(ctx, req.Msg.GetProjectId(), req.Msg.GetClientId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminGetOIDCClientResponse{Client: client}), nil
}

// AdminListOIDCClients lists the apps of a project, for the operator.
func (c appsCalls) AdminListOIDCClients(ctx context.Context, req *connect.Request[identitypb.AdminListOIDCClientsRequest]) (*connect.Response[identitypb.AdminListOIDCClientsResponse], error) {
	clients, err := c.list(ctx, req.Msg.GetProjectId(), req.Msg.GetAfterClientId(), req.Msg.GetLimit())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminListOIDCClientsResponse{Clients: clients}), nil
}

// AdminUpdateOIDCClient replaces the settings of a project's app, for the operator.
func (c appsCalls) AdminUpdateOIDCClient(ctx context.Context, req *connect.Request[identitypb.AdminUpdateOIDCClientRequest]) (*connect.Response[identitypb.AdminUpdateOIDCClientResponse], error) {
	client, err := c.update(ctx, req.Msg.GetProjectId(), req.Msg.GetClientId(), req.Msg.GetExpectedRevision(), req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminUpdateOIDCClientResponse{Client: client}), nil
}

// AdminRotateOIDCClientSecret gives a project's app a new secret, for the operator.
func (c appsCalls) AdminRotateOIDCClientSecret(ctx context.Context, req *connect.Request[identitypb.AdminRotateOIDCClientSecretRequest]) (*connect.Response[identitypb.AdminRotateOIDCClientSecretResponse], error) {
	client, secret, err := c.rotate(ctx, req.Msg.GetProjectId(), req.Msg.GetClientId(), req.Msg.GetExpectedRevision())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.AdminRotateOIDCClientSecretResponse{Client: client, ClientSecret: secret}), nil
}

// CreateProjectOIDCClient registers an app of a project, for its owner or admin.
func (c appsCalls) CreateProjectOIDCClient(ctx context.Context, req *connect.Request[identitypb.CreateProjectOIDCClientRequest]) (*connect.Response[identitypb.CreateProjectOIDCClientResponse], error) {
	client, secret, err := c.create(ctx, req.Msg.GetProjectId(), req.Msg.GetType(), req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.CreateProjectOIDCClientResponse{Client: client, ClientSecret: secret}), nil
}

// GetProjectOIDCClient returns an app of a project, for its owner or admin.
func (c appsCalls) GetProjectOIDCClient(ctx context.Context, req *connect.Request[identitypb.GetProjectOIDCClientRequest]) (*connect.Response[identitypb.GetProjectOIDCClientResponse], error) {
	client, err := c.get(ctx, req.Msg.GetProjectId(), req.Msg.GetClientId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetProjectOIDCClientResponse{Client: client}), nil
}

// ListProjectOIDCClients lists the apps of a project, for its owner or admin.
func (c appsCalls) ListProjectOIDCClients(ctx context.Context, req *connect.Request[identitypb.ListProjectOIDCClientsRequest]) (*connect.Response[identitypb.ListProjectOIDCClientsResponse], error) {
	clients, err := c.list(ctx, req.Msg.GetProjectId(), req.Msg.GetAfterClientId(), req.Msg.GetLimit())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListProjectOIDCClientsResponse{Clients: clients}), nil
}

// UpdateProjectOIDCClient replaces the settings of a project's app, for its owner or admin.
func (c appsCalls) UpdateProjectOIDCClient(ctx context.Context, req *connect.Request[identitypb.UpdateProjectOIDCClientRequest]) (*connect.Response[identitypb.UpdateProjectOIDCClientResponse], error) {
	client, err := c.update(ctx, req.Msg.GetProjectId(), req.Msg.GetClientId(), req.Msg.GetExpectedRevision(), req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateProjectOIDCClientResponse{Client: client}), nil
}

// RotateProjectOIDCClientSecret gives a project's app a new secret, for its owner or admin.
func (c appsCalls) RotateProjectOIDCClientSecret(ctx context.Context, req *connect.Request[identitypb.RotateProjectOIDCClientSecretRequest]) (*connect.Response[identitypb.RotateProjectOIDCClientSecretResponse], error) {
	client, secret, err := c.rotate(ctx, req.Msg.GetProjectId(), req.Msg.GetClientId(), req.Msg.GetExpectedRevision())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.RotateProjectOIDCClientSecretResponse{Client: client, ClientSecret: secret}), nil
}
