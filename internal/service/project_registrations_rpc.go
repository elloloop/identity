package service

import "context"

// admittedProjectID is the project an admitted call acts on: the one its
// admission resolved and scoped the context to (operatorProjectCall,
// admitProjectCall), never the id the request spelled.
func admittedProjectID(ctx context.Context) string {
	return ProjectScopeFromContext(ctx).ProjectID
}

// registrationOperator is what the operator's calls on a project's webhook
// subscriptions and SCIM token need: the managers, nil where the server does
// not serve the surface, and the reader that scopes a call to the project it
// names.
type registrationOperator struct {
	webhooks *ProjectWebhooks
	scim     *ProjectSCIM
	scopes   ProjectScopeReader
}

// WithProjectRegistrations wires the operator's calls on a project's webhook
// subscriptions and SCIM token and returns the service for chaining. A nil
// manager leaves its calls ErrWebhooksDisabled or ErrSCIMDisabled.
func (s *ControlPlaneAdminService) WithProjectRegistrations(webhooks *ProjectWebhooks, scim *ProjectSCIM, scopes ProjectScopeReader) *ControlPlaneAdminService {
	s.registrations = registrationOperator{webhooks: webhooks, scim: scim, scopes: scopes}
	return s
}

func (s *ControlPlaneAdminService) operatorWebhookCall(ctx context.Context, call OperatorCall, access operatorAccess) (context.Context, error) {
	var disabled error
	if s.registrations.webhooks == nil || s.registrations.scopes == nil {
		disabled = ErrWebhooksDisabled
	}
	ctx, _, err := s.operatorProjectCall(ctx, call, access, s.registrations.scopes, disabled)
	return ctx, err
}

func (s *ControlPlaneAdminService) operatorSCIMCall(ctx context.Context, call OperatorCall, access operatorAccess) (context.Context, error) {
	var disabled error
	if s.registrations.scim == nil || s.registrations.scopes == nil {
		disabled = ErrSCIMDisabled
	}
	ctx, _, err := s.operatorProjectCall(ctx, call, access, s.registrations.scopes, disabled)
	return ctx, err
}

// AdminCreateWebhookSubscription adds a subscription to the call's project
// and returns its signing secret, once (ProjectWebhooks.Create).
func (s *ControlPlaneAdminService) AdminCreateWebhookSubscription(ctx context.Context, call OperatorCall, url string, eventTypes []string) (*WebhookSubscription, string, error) {
	ctx, err := s.operatorWebhookCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, "", err
	}
	return s.registrations.webhooks.Create(ctx, admittedProjectID(ctx), url, eventTypes)
}

// AdminListWebhookSubscriptions lists the call's project's subscriptions.
func (s *ControlPlaneAdminService) AdminListWebhookSubscriptions(ctx context.Context, call OperatorCall) ([]*WebhookSubscription, error) {
	ctx, err := s.operatorWebhookCall(ctx, call, operatorRead)
	if err != nil {
		return nil, err
	}
	return s.registrations.webhooks.List(ctx, admittedProjectID(ctx))
}

// AdminDeleteWebhookSubscription removes a subscription of the call's
// project.
func (s *ControlPlaneAdminService) AdminDeleteWebhookSubscription(ctx context.Context, call OperatorCall, id string) error {
	ctx, err := s.operatorWebhookCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	return s.registrations.webhooks.Delete(ctx, admittedProjectID(ctx), id)
}

// AdminRotateWebhookSubscriptionSecret gives a subscription of the call's
// project a new signing secret, returned once.
func (s *ControlPlaneAdminService) AdminRotateWebhookSubscriptionSecret(ctx context.Context, call OperatorCall, id string) (*WebhookSubscription, string, error) {
	ctx, err := s.operatorWebhookCall(ctx, call, operatorWrite)
	if err != nil {
		return nil, "", err
	}
	return s.registrations.webhooks.RotateSecret(ctx, admittedProjectID(ctx), id)
}

// AdminRotateProjectSCIMToken gives the call's project a new SCIM token,
// returned once.
func (s *ControlPlaneAdminService) AdminRotateProjectSCIMToken(ctx context.Context, call OperatorCall) (string, SCIMTokenStatus, error) {
	ctx, err := s.operatorSCIMCall(ctx, call, operatorWrite)
	if err != nil {
		return "", SCIMTokenStatus{}, err
	}
	return s.registrations.scim.Rotate(ctx, admittedProjectID(ctx))
}

// AdminRevokeProjectSCIMToken removes the call's project's SCIM token.
func (s *ControlPlaneAdminService) AdminRevokeProjectSCIMToken(ctx context.Context, call OperatorCall) error {
	ctx, err := s.operatorSCIMCall(ctx, call, operatorWrite)
	if err != nil {
		return err
	}
	return s.registrations.scim.Revoke(ctx, admittedProjectID(ctx))
}

// AdminGetProjectSCIMToken reports whether the call's project has a SCIM
// token and when it was set.
func (s *ControlPlaneAdminService) AdminGetProjectSCIMToken(ctx context.Context, call OperatorCall) (SCIMTokenStatus, error) {
	ctx, err := s.operatorSCIMCall(ctx, call, operatorRead)
	if err != nil {
		return SCIMTokenStatus{}, err
	}
	return s.registrations.scim.Status(ctx, admittedProjectID(ctx))
}

// WithProjectRegistrations wires the console's calls on a project's webhook
// subscriptions and SCIM token and returns the service for chaining. A nil
// manager leaves its calls ErrWebhooksDisabled or ErrSCIMDisabled.
func (s *ProjectConsoleService) WithProjectRegistrations(webhooks *ProjectWebhooks, scim *ProjectSCIM) *ProjectConsoleService {
	s.webhooks = webhooks
	s.scim = scim
	return s
}

// The console's calls on a project's webhook subscriptions and SCIM token
// are an owner's or admin's of the project, and a change needs a recent
// sign-in in a live session that proved a second factor (admitProjectCall),
// as a project secret does: both are credentials that move the project's
// people's data to or from another system. A change also needs the
// integration among console.owner_integrations, so the operator can keep it
// to themselves. Whether the server serves the integration at all is
// answered only to a caller admitted to the project, as the operator's
// calls do.

// admitIntegration admits a console call on integration of the call's
// project (admitProjectCall), then refuses a change the operator kept from
// owners, then a server that does not serve it (off).
func (s *ProjectConsoleService) admitIntegration(ctx context.Context, call ConsoleCall, change bool, integration string, off bool, offErr error) (context.Context, error) {
	ctx, caller, _, err := s.admitProjectCall(ctx, call, change)
	if err != nil {
		return nil, err
	}
	if change && !caller.settings.allowsIntegration(integration) {
		return nil, ErrOwnerIntegrationDisabled
	}
	if off {
		return nil, offErr
	}
	return ctx, nil
}

func (s *ProjectConsoleService) admitWebhooks(ctx context.Context, call ConsoleCall, change bool) (context.Context, error) {
	return s.admitIntegration(ctx, call, change, OwnerIntegrationWebhooks, s.webhooks == nil, ErrWebhooksDisabled)
}

func (s *ProjectConsoleService) admitSCIM(ctx context.Context, call ConsoleCall, change bool) (context.Context, error) {
	return s.admitIntegration(ctx, call, change, OwnerIntegrationSCIM, s.scim == nil, ErrSCIMDisabled)
}

// CreateProjectWebhookSubscription adds a subscription to the call's project
// and returns its signing secret, once.
func (s *ProjectConsoleService) CreateProjectWebhookSubscription(ctx context.Context, call ConsoleCall, url string, eventTypes []string) (*WebhookSubscription, string, error) {
	ctx, err := s.admitWebhooks(ctx, call, true)
	if err != nil {
		return nil, "", err
	}
	return s.webhooks.Create(ctx, admittedProjectID(ctx), url, eventTypes)
}

// ListProjectWebhookSubscriptions lists the call's project's subscriptions.
func (s *ProjectConsoleService) ListProjectWebhookSubscriptions(ctx context.Context, call ConsoleCall) ([]*WebhookSubscription, error) {
	ctx, err := s.admitWebhooks(ctx, call, false)
	if err != nil {
		return nil, err
	}
	return s.webhooks.List(ctx, admittedProjectID(ctx))
}

// DeleteProjectWebhookSubscription removes a subscription of the call's
// project.
func (s *ProjectConsoleService) DeleteProjectWebhookSubscription(ctx context.Context, call ConsoleCall, id string) error {
	ctx, err := s.admitWebhooks(ctx, call, true)
	if err != nil {
		return err
	}
	return s.webhooks.Delete(ctx, admittedProjectID(ctx), id)
}

// RotateProjectWebhookSubscriptionSecret gives a subscription of the call's
// project a new signing secret, returned once.
func (s *ProjectConsoleService) RotateProjectWebhookSubscriptionSecret(ctx context.Context, call ConsoleCall, id string) (*WebhookSubscription, string, error) {
	ctx, err := s.admitWebhooks(ctx, call, true)
	if err != nil {
		return nil, "", err
	}
	return s.webhooks.RotateSecret(ctx, admittedProjectID(ctx), id)
}

// RotateProjectSCIMToken gives the call's project a new SCIM token, returned
// once.
func (s *ProjectConsoleService) RotateProjectSCIMToken(ctx context.Context, call ConsoleCall) (string, SCIMTokenStatus, error) {
	ctx, err := s.admitSCIM(ctx, call, true)
	if err != nil {
		return "", SCIMTokenStatus{}, err
	}
	return s.scim.Rotate(ctx, admittedProjectID(ctx))
}

// RevokeProjectSCIMToken removes the call's project's SCIM token.
func (s *ProjectConsoleService) RevokeProjectSCIMToken(ctx context.Context, call ConsoleCall) error {
	ctx, err := s.admitSCIM(ctx, call, true)
	if err != nil {
		return err
	}
	return s.scim.Revoke(ctx, admittedProjectID(ctx))
}

// GetProjectSCIMToken reports whether the call's project has a SCIM token
// and when it was set.
func (s *ProjectConsoleService) GetProjectSCIMToken(ctx context.Context, call ConsoleCall) (SCIMTokenStatus, error) {
	ctx, err := s.admitSCIM(ctx, call, false)
	if err != nil {
		return SCIMTokenStatus{}, err
	}
	return s.scim.Status(ctx, admittedProjectID(ctx))
}
