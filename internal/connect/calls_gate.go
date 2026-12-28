package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
)

// machineMaker makes the non-human identity beside the first platform admin.
type machineMaker interface {
	Create(ctx context.Context, surface nonhuman.Surface, n nonhuman.NewIdentity) (nonhuman.Identity, error)
	AddKey(ctx context.Context, surface nonhuman.Surface, n nonhuman.NewKey) (identity.NonHumanKey, error)
}

// gateCalls serves the audit list of a project, the host's platform admins, and where a project's events are sent. Who
// may call was asked before any of them runs, and which project it is about is in the context.
type gateCalls struct {
	gate     *gate.Service
	events   *event.Service
	machines machineMaker
}

// ListAuditEvents lists what was done in the project, the newest first.
func (c gateCalls) ListAuditEvents(ctx context.Context, req *connect.Request[identitypb.ListAuditEventsRequest]) (*connect.Response[identitypb.ListAuditEventsResponse], error) {
	page, err := c.events.ListAudit(ctx, auditAskedFrom(req.Msg))
	if err != nil {
		return nil, err
	}
	lines := make([]*identitypb.AuditEvent, len(page.Lines))
	for i, line := range page.Lines {
		lines[i] = auditEventProto(line)
	}
	return connect.NewResponse(&identitypb.ListAuditEventsResponse{Events: lines, NextCursor: page.Next}), nil
}

// CreateFirstPlatformAdmin makes the host's first platform admin, with the server's own secret. With a machine_key it
// makes a non-human identity of theirs too, so that a set-up script needs the secret once.
func (c gateCalls) CreateFirstPlatformAdmin(ctx context.Context, req *connect.Request[identitypb.CreateFirstPlatformAdminRequest]) (*connect.Response[identitypb.CreateFirstPlatformAdminResponse], error) {
	first, err := c.makeFirst(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CreateFirstPlatformAdminResponse{
		AdminId: first.UserID, Email: first.Email, GeneratedPassword: first.Password,
		NonHumanIdentityId: first.MachineID, KeyId: first.KeyID,
	}), nil
}

// makeFirst makes the person, and beside them the non-human identity a script asked for with its key.
func (c gateCalls) makeFirst(ctx context.Context, m *identitypb.CreateFirstPlatformAdminRequest) (gate.FirstAdmin, error) {
	key := m.GetMachineKey()
	if key == nil {
		return c.gate.MakeFirstAdmin(ctx, m.GetEmail(), m.GetPassword())
	}
	if key.GetNonHumanIdentityId() != "" {
		return gate.FirstAdmin{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			"machine_key: names an identity, and this call makes one")
	}
	return c.gate.MakeFirstAdminAndMachine(ctx, m.GetEmail(), m.GetPassword(), c.machineWith(newNonHumanKeyOf(key)))
}

// machineWith is an identity that is named as its one key is, so that whoever lists the platform admins knows it by the
// name the script gave.
func (c gateCalls) machineWith(key nonhuman.NewKey) gate.FirstMachine {
	return gate.FirstMachine{
		PublicKey: key.PublicKey,
		Make: func(ctx context.Context, ownerUserID string) (identityID, keyID string, err error) {
			made, err := c.machines.Create(ctx, nonhuman.SurfaceOperator, nonhuman.NewIdentity{Name: key.Name, OwnerUserID: ownerUserID})
			if err != nil {
				return "", "", err
			}
			its := key
			its.IdentityID = made.ID
			added, err := c.machines.AddKey(ctx, nonhuman.SurfaceOperator, its)
			if err != nil {
				return "", "", err
			}
			return made.ID, added.ID, nil
		},
	}
}

// AdminGrantPlatformAdmin gives an account of the staff project the role.
func (c gateCalls) AdminGrantPlatformAdmin(ctx context.Context, req *connect.Request[identitypb.AdminGrantPlatformAdminRequest]) (*connect.Response[identitypb.AdminGrantPlatformAdminResponse], error) {
	granted, err := c.gate.GrantPlatformAdmin(ctx, req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminGrantPlatformAdminResponse{Granted: granted}), nil
}

// AdminRevokePlatformAdmin takes the role away.
func (c gateCalls) AdminRevokePlatformAdmin(ctx context.Context, req *connect.Request[identitypb.AdminRevokePlatformAdminRequest]) (*connect.Response[identitypb.AdminRevokePlatformAdminResponse], error) {
	revoked, err := c.gate.RevokePlatformAdmin(ctx, req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRevokePlatformAdminResponse{Revoked: revoked}), nil
}

// AdminListPlatformAdmins lists who has the role.
func (c gateCalls) AdminListPlatformAdmins(ctx context.Context, _ *connect.Request[identitypb.AdminListPlatformAdminsRequest]) (*connect.Response[identitypb.AdminListPlatformAdminsResponse], error) {
	admins, err := c.gate.PlatformAdmins(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*identitypb.PlatformAdmin, len(admins))
	for i, admin := range admins {
		out[i] = platformAdminProto(admin)
	}
	return connect.NewResponse(&identitypb.AdminListPlatformAdminsResponse{PlatformAdmins: out}), nil
}

// saysProject refuses a call about a project's listeners that does not say which project. The gate takes such a call for
// one about the project of the caller's token, which is the console or the host's own here, and never what was meant.
func saysProject(projectID string) error {
	if projectID == "" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ProjectNotNamed, "project_id: say which project this is about")
	}
	return nil
}

// AdminCreateWebhookSubscription adds a listener to any project, for the host's staff.
func (c gateCalls) AdminCreateWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.AdminCreateWebhookSubscriptionRequest]) (*connect.Response[identitypb.AdminCreateWebhookSubscriptionResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	added, secret, err := c.events.AddListener(ctx, req.Msg.GetUrl(), req.Msg.GetEventTypes(), false)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminCreateWebhookSubscriptionResponse{
		Subscription: listenerProto(added), SigningSecret: secret,
	}), nil
}

// AdminDeleteWebhookSubscription deletes a listener of any project.
func (c gateCalls) AdminDeleteWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.AdminDeleteWebhookSubscriptionRequest]) (*connect.Response[identitypb.AdminDeleteWebhookSubscriptionResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.events.RemoveListener(ctx, req.Msg.GetSubscriptionId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminDeleteWebhookSubscriptionResponse{}), nil
}

// AdminListWebhookSubscriptions lists the listeners of any project.
func (c gateCalls) AdminListWebhookSubscriptions(ctx context.Context, req *connect.Request[identitypb.AdminListWebhookSubscriptionsRequest]) (*connect.Response[identitypb.AdminListWebhookSubscriptionsResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	listeners, err := c.events.Listeners(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminListWebhookSubscriptionsResponse{Subscriptions: listenerProtos(listeners)}), nil
}

// AdminRotateWebhookSubscriptionSecret gives a listener of any project a new secret.
func (c gateCalls) AdminRotateWebhookSubscriptionSecret(ctx context.Context, req *connect.Request[identitypb.AdminRotateWebhookSubscriptionSecretRequest]) (*connect.Response[identitypb.AdminRotateWebhookSubscriptionSecretResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	rotated, secret, err := c.events.RotateListenerSecret(ctx, req.Msg.GetSubscriptionId(), false)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRotateWebhookSubscriptionSecretResponse{
		Subscription: listenerProto(rotated), SigningSecret: secret,
	}), nil
}

// CreateProjectWebhookSubscription adds a listener to the caller's own product, from the console.
func (c gateCalls) CreateProjectWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.CreateProjectWebhookSubscriptionRequest]) (*connect.Response[identitypb.CreateProjectWebhookSubscriptionResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	added, secret, err := c.events.AddListener(ctx, req.Msg.GetUrl(), req.Msg.GetEventTypes(), true)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CreateProjectWebhookSubscriptionResponse{
		Subscription: listenerProto(added), SigningSecret: secret,
	}), nil
}

// DeleteProjectWebhookSubscription deletes a listener of the caller's own product.
func (c gateCalls) DeleteProjectWebhookSubscription(ctx context.Context, req *connect.Request[identitypb.DeleteProjectWebhookSubscriptionRequest]) (*connect.Response[identitypb.DeleteProjectWebhookSubscriptionResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.events.RemoveListener(ctx, req.Msg.GetSubscriptionId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteProjectWebhookSubscriptionResponse{}), nil
}

// ListProjectWebhookSubscriptions lists the listeners of the caller's own product.
func (c gateCalls) ListProjectWebhookSubscriptions(ctx context.Context, req *connect.Request[identitypb.ListProjectWebhookSubscriptionsRequest]) (*connect.Response[identitypb.ListProjectWebhookSubscriptionsResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	listeners, err := c.events.Listeners(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListProjectWebhookSubscriptionsResponse{Subscriptions: listenerProtos(listeners)}), nil
}

// RotateProjectWebhookSubscriptionSecret gives a listener of the caller's own product a new secret.
func (c gateCalls) RotateProjectWebhookSubscriptionSecret(ctx context.Context, req *connect.Request[identitypb.RotateProjectWebhookSubscriptionSecretRequest]) (*connect.Response[identitypb.RotateProjectWebhookSubscriptionSecretResponse], error) {
	if err := saysProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	rotated, secret, err := c.events.RotateListenerSecret(ctx, req.Msg.GetSubscriptionId(), true)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RotateProjectWebhookSubscriptionSecretResponse{
		Subscription: listenerProto(rotated), SigningSecret: secret,
	}), nil
}
