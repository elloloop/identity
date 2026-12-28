package connect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// addressKeySays is what the answer to a new address key says the key is for.
const addressKeySays = "The key the digests of this product's addresses are made with. The server makes it, and nobody is ever shown it."

// settingsCalls serves the calls about a project's settings that work with the ways, the look or the address keys.
// console is nil on a server without the project console, and admin on one without a control plane. Their calls are
// then Unimplemented.
type settingsCalls struct {
	settings *settings.Service
	console  *service.ProjectConsoleService
	admin    *service.ControlPlaneAdminService
}

// DescribeProjectSettings lists every setting a project has, with what it may be, its default and what it changes, and
// every type of event there is, so that a console needs no list of its own.
//
// Nothing of the project is read: the answer is the same for every one, and no value of any can be in it.
func (c settingsCalls) DescribeProjectSettings(_ context.Context, req *connect.Request[identitypb.DescribeProjectSettingsRequest]) (*connect.Response[identitypb.DescribeProjectSettingsResponse], error) {
	if err := c.consoleFor(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	catalog, err := service.DescribeProjectSettings()
	if err != nil {
		return nil, fmt.Errorf("reading the list of settings: %w", err)
	}
	sections, described := settingsOut(catalog)
	return connect.NewResponse(&identitypb.DescribeProjectSettingsResponse{
		Sections:        sections,
		Settings:        described,
		AuditEventTypes: typesOut(identity.AuditEventTypes, audit.EventTypes()),
		EventTypes:      typesOut(identity.EventTypes, events.EventTypes()),
	}), nil
}

// UpdateProjectSettings changes the sections of a project's settings its owners may change, or only says what a change
// would do. The count of tenants nobody could enter is 0 for a write, as a write with any is refused.
func (c settingsCalls) UpdateProjectSettings(ctx context.Context, req *connect.Request[identitypb.UpdateProjectSettingsRequest]) (*connect.Response[identitypb.UpdateProjectSettingsResponse], error) {
	if err := c.consoleFor(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	caller := identity.CallerOf(ctx)
	if caller.UserID == "" { // A machine credential has no account, and the console knows people by theirs.
		return nil, toConnectError(service.ErrUnauthenticated)
	}
	stored, version, shutOut, err := c.console.UpdateProjectSettings(ctx, caller.UserID,
		req.Msg.GetProjectId(), req.Msg.GetSettingsJson(), req.Msg.GetExpectedVersion(), req.Msg.GetTryOnly(),
		caller.Network, caller.UserAgent)
	if err != nil {
		return nil, settingsAnswer(err)
	}
	return connect.NewResponse(&identitypb.UpdateProjectSettingsResponse{
		SettingsJson:           stored,
		Version:                version,
		TenantsLeftWithoutAWay: intToProtoInt32(shutOut),
	}), nil
}

// AdminSetProjectSecret stores or clears one of a project's secrets, or has the server make the project a new address
// key.
func (c settingsCalls) AdminSetProjectSecret(ctx context.Context, req *connect.Request[identitypb.AdminSetProjectSecretRequest]) (*connect.Response[identitypb.AdminSetProjectSecretResponse], error) {
	projectID, name := req.Msg.GetProjectId(), req.Msg.GetName()
	if err := aboutProject(projectID); err != nil {
		return nil, err
	}
	if c.admin == nil {
		return nil, errOperatorSurfaceOff
	}
	if name == settings.SecretAddressKey {
		return c.newAddressKey(ctx, projectID, req.Msg.GetValue())
	}
	status, err := c.admin.AdminSetProjectSecret(ctx, projectID, name, req.Msg.GetValue())
	if err != nil {
		return nil, settingsAnswer(err)
	}
	return connect.NewResponse(&identitypb.AdminSetProjectSecretResponse{Secret: projectSecretStatusToProto(status)}), nil
}

// newAddressKey has the server make a project's next address key. A value is refused, and said nowhere: a key somebody
// chose is one somebody knows, and whoever knows it can find a person by their address.
func (c settingsCalls) newAddressKey(ctx context.Context, projectID, value string) (*connect.Response[identitypb.AdminSetProjectSecretResponse], error) {
	if value != "" {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.AddressKeyGiven, "The server makes this key itself. Send no value.")
	}
	if err := c.settings.NewKey(ctx, projectID); err != nil {
		return nil, err
	}
	madeAtMs, err := c.settings.KeyMadeAtMs(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminSetProjectSecretResponse{Secret: &identitypb.ProjectSecretStatus{
		Name: settings.SecretAddressKey, Description: addressKeySays, Set: true, SetAtMs: madeAtMs,
	}}), nil
}

// consoleFor refuses a call of the console that does not say which project, and every one on a server without a console.
func (c settingsCalls) consoleFor(projectID string) error {
	if err := aboutProject(projectID); err != nil {
		return err
	}
	if c.console == nil {
		return connect.NewError(connect.CodeUnimplemented, service.ErrUnimplemented)
	}
	return nil
}

// aboutProject refuses a call that does not say which project it is about. The gate takes such a call for one about the
// project of the caller's token, which is the console here, and never what was meant.
func aboutProject(projectID string) error {
	if strings.TrimSpace(projectID) == "" {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.ProjectNotNamed, "Say which product this is about.")
	}
	return nil
}

// settingsAnswer turns an error of the console or the control plane into what the contract answers. A refusal comes
// back as it is, as its code and reason are known where it is answered. So does a fault: its cause is for the log, and
// not for whoever called. A save that came second is the refusal of the newer calls, whichever of the two stores it.
func settingsAnswer(err error) error {
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return err
	}
	if errors.Is(err, service.ErrProjectConfigConflict) {
		return settings.ErrConflict
	}
	answer := toConnectError(err)
	if answer.Code() == connect.CodeInternal {
		return err
	}
	return answer
}

// settingsOut turns the list of settings into the two lists both describe calls answer with.
func settingsOut(catalog *service.ProjectSettingsCatalog) ([]*identitypb.ProjectSettingsSection, []*identitypb.ProjectSettingDescriptor) {
	sections := make([]*identitypb.ProjectSettingsSection, 0, len(catalog.Sections))
	for _, s := range catalog.Sections {
		sections = append(sections, &identitypb.ProjectSettingsSection{
			Name:                              s.Name,
			Description:                       s.Description,
			MemberEditable:                    s.MemberEditable,
			OperatorOnlyWithProductGuardrails: s.OperatorOnlyWithProductGuardrails,
		})
	}
	described := make([]*identitypb.ProjectSettingDescriptor, 0, len(catalog.Settings))
	for _, s := range catalog.Settings {
		described = append(described, projectSettingToProto(s))
	}
	return sections, described
}

// typesOut joins lists of names to one, each name once, sorted. The lists given stay as they are.
func typesOut(lists ...[]string) []string {
	all := slices.Concat(lists...)
	slices.Sort(all)
	return slices.Compact(all)
}
