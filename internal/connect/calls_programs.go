package connect

import (
	"context"
	"fmt"
	"slices"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
)

// SayOwnersMayNotServices is what an owner hears who may not change the services of a project. The console page looks for it.
const SayOwnersMayNotServices = "owner_action_disabled: this server does not let a project's owners change its services"

// ProgramService is what the calls about programs, and about the services they act at, ask for. *grant.Service serves it.
type ProgramService interface {
	Look(ctx context.Context, requestID, code string) (grant.Asking, error)
	Answer(ctx context.Context, a grant.Answer) (string, error)
	AskTenant(ctx context.Context, requestID, tenantID, note string) error
	Mine(ctx context.Context, cursor string, limit int) ([]grant.ShownGrant, string, error)
	EndMine(ctx context.Context, which grant.Which) (int, error)
	Offered(ctx context.Context) (grant.Offered, error)
	Make(ctx context.Context, m grant.HandMade) (grant.ShownGrant, string, error)
	OfCompany(ctx context.Context, tenantID string, waiting bool, cursor string, limit int) ([]grant.CompanyProgram, string, error)
	SetForCompany(ctx context.Context, said grant.SaidByCompany) (grant.CompanyProgram, error)
	GrantsOfCompany(ctx context.Context, tenantID string, of grant.Which, cursor string, limit int) ([]grant.ShownGrant, string, error)
	EndForCompany(ctx context.Context, tenantID string, which grant.Which, reason string) (int, error)
	OfProject(ctx context.Context, projectID, search, cursor string, limit int) ([]grant.ProjectProgram, string, error)
	SetForProject(ctx context.Context, projectID string, said grant.SaidByProject) (grant.ProjectProgram, error)
	EndForProject(ctx context.Context, projectID string, which grant.Which, reason string) (int, error)
	AddService(ctx context.Context, projectID, resource string, settings *grant.ServiceSettings) (identity.ResourceServer, string, error)
	ServicesOf(ctx context.Context, projectID string) ([]identity.ResourceServer, error)
	UpdateService(ctx context.Context, projectID, id string, settings grant.ServiceSettings, was int64) (identity.ResourceServer, error)
	RotateSecret(ctx context.Context, projectID, id string) (identity.ResourceServer, string, error)
	RemoveService(ctx context.Context, projectID, id string) error
}

var _ ProgramService = (*grant.Service)(nil)

// ProgramLooks says how a project looks, and how companies are shown. *words.Service is one.
type ProgramLooks interface {
	Look(ctx context.Context, tenantID string) (identity.Look, error)
	Shown(ctx context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error)
}

// ProjectOwners says what the console lets the owners of projects do. *service.ProjectConsoleService does.
type ProjectOwners interface {
	OwnerActions(ctx context.Context) (onPeople, onNonHumans []string, err error)
}

// ownersOf is the console that says it, and nothing on a host without one.
func ownersOf(console *service.ProjectConsoleService) ProjectOwners {
	if console == nil {
		return nil
	}
	return console
}

// programCalls serves the calls about programs that act for people: the page that asks, a person's own list, a company's
// say, the project's say, and the services themselves.
type programCalls struct {
	programs ProgramService
	looks    ProgramLooks
	offers   identity.Offers
	owners   ProjectOwners
}

// GetAskingProgram shows a request to the person it is put to, by its id or by the code they typed.
func (c programCalls) GetAskingProgram(ctx context.Context, req *connect.Request[identitypb.GetAskingProgramRequest]) (*connect.Response[identitypb.GetAskingProgramResponse], error) {
	asking, err := c.programs.Look(ctx, req.Msg.GetRequestId(), req.Msg.GetCode())
	if err != nil {
		return nil, err
	}
	places, err := c.askingPlaces(ctx, asking.Places)
	if err != nil {
		return nil, err
	}
	tenantID := ""
	if len(asking.Places) == 1 {
		tenantID = asking.Places[0].TenantID
	}
	look, err := c.looks.Look(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the look of the page of a program: %w", err)
	}
	answer, err := askingOut(asking, places, lookOut(look))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(answer), nil
}

// askingPlaces are the places of a request, with their companies, which are read once for all, and with what the caller can
// use where a place asks them to prove more.
func (c programCalls) askingPlaces(ctx context.Context, places []grant.ShownPlace) ([]*identitypb.ProgramPlace, error) {
	tenantIDs := make([]string, len(places))
	for i, place := range places {
		tenantIDs[i] = place.TenantID
	}
	shown, err := c.programTenants(ctx, tenantIDs)
	if err != nil {
		return nil, err
	}
	list := make([]*identitypb.ProgramPlace, len(places))
	for i, place := range places {
		var steps []*identitypb.ProofStep
		if place.State == grant.MoreProof {
			offered, err := c.offers.Steps(ctx, identity.CallerOf(ctx).UserID, place.Missing)
			if err != nil {
				return nil, fmt.Errorf("reading what the caller can use to let a program in: %w", err)
			}
			steps = stepsProto(offered)
		}
		list[i] = placeOut(place, shown, steps)
	}
	return list, nil
}

// AnswerProgram writes down what the person said, and returns where their browser goes with it. That address may hold a
// code, so nothing may store it.
func (c programCalls) AnswerProgram(ctx context.Context, req *connect.Request[identitypb.AnswerProgramRequest]) (*connect.Response[identitypb.AnswerProgramResponse], error) {
	next, err := c.programs.Answer(ctx, grant.Answer{
		RequestID:        req.Msg.GetRequestId(),
		ExpectedRevision: req.Msg.GetExpectedRevision(),
		Yes:              req.Msg.GetYes(),
		TenantID:         req.Msg.GetTenantId(),
		ActsAsUserID:     req.Msg.GetActsAsUserId(),
		Scopes:           req.Msg.GetScopes(),
		EndsAtMs:         grantEndMs(req.Msg.GetEndsAt()),
	})
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.AnswerProgramResponse{RedirectUri: next}), nil
}

// AskTenantForProgram asks the admins of a company to allow a program.
func (c programCalls) AskTenantForProgram(ctx context.Context, req *connect.Request[identitypb.AskTenantForProgramRequest]) (*connect.Response[identitypb.AskTenantForProgramResponse], error) {
	if err := c.programs.AskTenant(ctx, req.Msg.GetRequestId(), req.Msg.GetTenantId(), req.Msg.GetNote()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AskTenantForProgramResponse{}), nil
}

// ListMyPrograms lists the programs that act for the caller.
func (c programCalls) ListMyPrograms(ctx context.Context, req *connect.Request[identitypb.ListMyProgramsRequest]) (*connect.Response[identitypb.ListMyProgramsResponse], error) {
	mine, next, err := c.programs.Mine(ctx, req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	grants, err := c.grantsOut(ctx, mine)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListMyProgramsResponse{Grants: grants, NextCursor: next}), nil
}

// EndMyPrograms ends what the caller lets act for them.
func (c programCalls) EndMyPrograms(ctx context.Context, req *connect.Request[identitypb.EndMyProgramsRequest]) (*connect.Response[identitypb.EndMyProgramsResponse], error) {
	ended, err := c.programs.EndMine(ctx, whichOf(req.Msg))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.EndMyProgramsResponse{Ended: intToProtoInt32(ended)}), nil
}

// ListProgramServices lists what the caller may make a token by hand for.
func (c programCalls) ListProgramServices(ctx context.Context, _ *connect.Request[identitypb.ListProgramServicesRequest]) (*connect.Response[identitypb.ListProgramServicesResponse], error) {
	offered, err := c.programs.Offered(ctx)
	if err != nil {
		return nil, err
	}
	services := make([]*identitypb.ProgramService, len(offered.Services))
	for i, service := range offered.Services {
		services[i] = programServiceOut(service)
	}
	return connect.NewResponse(&identitypb.ListProgramServicesResponse{
		Services: services, TokensByHand: offered.ByHand, ByHandDays: intToProtoInt32(offered.Days),
	}), nil
}

// CreateProgramToken makes a token for the caller to give to a program by hand, and shows it this one time.
func (c programCalls) CreateProgramToken(ctx context.Context, req *connect.Request[identitypb.CreateProgramTokenRequest]) (*connect.Response[identitypb.CreateProgramTokenResponse], error) {
	// The company is read first. Once there is a token, an error would lose it, as it is shown this one time.
	shown, err := c.programTenants(ctx, []string{req.Msg.GetTenantId()})
	if err != nil {
		return nil, err
	}
	made, token, err := c.programs.Make(ctx, grant.HandMade{
		Name:            req.Msg.GetName(),
		Resource:        req.Msg.GetResource(),
		Scopes:          req.Msg.GetScopes(),
		TenantID:        req.Msg.GetTenantId(),
		ActsAsUserID:    req.Msg.GetActsAsUserId(),
		EndsAtMs:        grantEndMs(req.Msg.GetEndsAt()),
		ClientRequestID: req.Msg.GetClientRequestId(),
	})
	if err != nil {
		return nil, err
	}
	given, err := grantOut(made, shown)
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.CreateProgramTokenResponse{Grant: given, Token: token}), nil
}

// ListTenantPrograms lists the programs a company has to do with.
func (c programCalls) ListTenantPrograms(ctx context.Context, req *connect.Request[identitypb.ListTenantProgramsRequest]) (*connect.Response[identitypb.ListTenantProgramsResponse], error) {
	listed, next, err := c.programs.OfCompany(ctx, req.Msg.GetTenantId(), req.Msg.GetWaiting(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	programs := make([]*identitypb.TenantProgram, len(listed))
	for i, program := range listed {
		if programs[i], err = tenantProgramOut(program); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(&identitypb.ListTenantProgramsResponse{Programs: programs, NextCursor: next}), nil
}

// SetTenantProgram writes what a company says of one program, or takes it back.
func (c programCalls) SetTenantProgram(ctx context.Context, req *connect.Request[identitypb.SetTenantProgramRequest]) (*connect.Response[identitypb.SetTenantProgramResponse], error) {
	word, err := programWordIn(req.Msg.GetWord(), identity.ProgramAllowed, identity.ProgramRefused)
	if err != nil {
		return nil, err
	}
	set, err := c.programs.SetForCompany(ctx, grant.SaidByCompany{
		TenantID:         req.Msg.GetTenantId(),
		ClientID:         req.Msg.GetClientId(),
		Word:             word,
		Reach:            reachOf(req.Msg.GetReach()),
		Note:             req.Msg.GetNote(),
		ExpectedRevision: req.Msg.GetExpectedRevision(),
	})
	if err != nil {
		return nil, err
	}
	program, err := tenantProgramOut(set)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetTenantProgramResponse{Program: program}), nil
}

// ListTenantProgramGrants lists what may act in a company.
func (c programCalls) ListTenantProgramGrants(ctx context.Context, req *connect.Request[identitypb.ListTenantProgramGrantsRequest]) (*connect.Response[identitypb.ListTenantProgramGrantsResponse], error) {
	of := grant.Which{ClientID: req.Msg.GetClientId(), UserID: req.Msg.GetUserId()}
	listed, next, err := c.programs.GrantsOfCompany(ctx, req.Msg.GetTenantId(), of, req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	grants, err := c.grantsOut(ctx, listed)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListTenantProgramGrantsResponse{Grants: grants, NextCursor: next}), nil
}

// EndTenantPrograms ends what may act in a company.
func (c programCalls) EndTenantPrograms(ctx context.Context, req *connect.Request[identitypb.EndTenantProgramsRequest]) (*connect.Response[identitypb.EndTenantProgramsResponse], error) {
	ended, err := c.programs.EndForCompany(ctx, req.Msg.GetTenantId(), whichOf(req.Msg), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.EndTenantProgramsResponse{Ended: intToProtoInt32(ended)}), nil
}

// ListProjectPrograms lists the programs of a project.
func (c programCalls) ListProjectPrograms(ctx context.Context, req *connect.Request[identitypb.ListProjectProgramsRequest]) (*connect.Response[identitypb.ListProjectProgramsResponse], error) {
	if err := aboutProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	listed, next, err := c.programs.OfProject(ctx, req.Msg.GetProjectId(), req.Msg.GetSearch(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	programs := make([]*identitypb.ProjectProgram, len(listed))
	for i, program := range listed {
		if programs[i], err = projectProgramOut(program); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(&identitypb.ListProjectProgramsResponse{Programs: programs, NextCursor: next}), nil
}

// SetProjectProgram writes what the staff of a project say of one program, or takes it back.
func (c programCalls) SetProjectProgram(ctx context.Context, req *connect.Request[identitypb.SetProjectProgramRequest]) (*connect.Response[identitypb.SetProjectProgramResponse], error) {
	if err := aboutProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	word, err := programWordIn(req.Msg.GetWord(), identity.ProgramVouched, identity.ProgramRefused)
	if err != nil {
		return nil, err
	}
	set, err := c.programs.SetForProject(ctx, req.Msg.GetProjectId(), grant.SaidByProject{
		ClientID:         req.Msg.GetClientId(),
		Word:             word,
		Name:             req.Msg.GetName(),
		LogoURL:          req.Msg.GetLogoUrl(),
		Reason:           req.Msg.GetReason(),
		ExpectedRevision: req.Msg.GetExpectedRevision(),
	})
	if err != nil {
		return nil, err
	}
	program, err := projectProgramOut(set)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetProjectProgramResponse{Program: program}), nil
}

// EndProjectPrograms ends what programs may do anywhere in a project.
func (c programCalls) EndProjectPrograms(ctx context.Context, req *connect.Request[identitypb.EndProjectProgramsRequest]) (*connect.Response[identitypb.EndProjectProgramsResponse], error) {
	if err := aboutProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	ended, err := c.programs.EndForProject(ctx, req.Msg.GetProjectId(), whichOf(req.Msg), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.EndProjectProgramsResponse{Ended: intToProtoInt32(ended)}), nil
}

// The calls about a project's services are the operator's (Admin…) and those of the project's own owner or admin
// (…Project…). The two do the same: which of the two may call is the gate's to say.

// addService registers a service, and returns it with its secret.
func (c programCalls) addService(ctx context.Context, projectID, resource string, settings *identitypb.ResourceServerSettings) (*identitypb.ResourceServer, string, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, "", err
	}
	said, err := settingsIn(settings)
	if err != nil {
		return nil, "", err
	}
	row, secret, err := c.programs.AddService(ctx, projectID, resource, said)
	if err != nil {
		return nil, "", err
	}
	server, err := serverOut(row)
	if err != nil {
		return nil, "", err
	}
	return server, secret, nil
}

// listServices lists the services of a project.
func (c programCalls) listServices(ctx context.Context, projectID string) ([]*identitypb.ResourceServer, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, err
	}
	rows, err := c.programs.ServicesOf(ctx, projectID)
	if err != nil {
		return nil, err
	}
	servers := make([]*identitypb.ResourceServer, len(rows))
	for i, row := range rows {
		if servers[i], err = serverOut(row); err != nil {
			return nil, err
		}
	}
	return servers, nil
}

// updateService replaces what a service says of itself. Settings that are left out would take every scope away, so they are
// asked for.
func (c programCalls) updateService(ctx context.Context, projectID, id string, settings *identitypb.ResourceServerSettings, was int64) (*identitypb.ResourceServer, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, err
	}
	said, err := settingsIn(settings)
	if err != nil {
		return nil, err
	}
	if said == nil {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ServiceInvalid, "settings: say what the service lets programs do")
	}
	row, err := c.programs.UpdateService(ctx, projectID, id, *said, was)
	if err != nil {
		return nil, err
	}
	return serverOut(row)
}

// rotateService gives a service a new secret.
func (c programCalls) rotateService(ctx context.Context, projectID, id string) (*identitypb.ResourceServer, string, error) {
	if err := aboutProject(projectID); err != nil {
		return nil, "", err
	}
	row, secret, err := c.programs.RotateSecret(ctx, projectID, id)
	if err != nil {
		return nil, "", err
	}
	server, err := serverOut(row)
	if err != nil {
		return nil, "", err
	}
	return server, secret, nil
}

// ownersMay refuses a change of a project's services where the console does not let its owners make one.
//
// The console's own project decides, whatever project the call is about. Without a console only staff call, and staff may.
func (c programCalls) ownersMay(ctx context.Context) error {
	if c.owners == nil {
		return nil
	}
	_, onNonHumans, err := c.owners.OwnerActions(ctx)
	if err != nil {
		return fmt.Errorf("reading what the owners of projects may do: %w", err)
	}
	if !slices.Contains(onNonHumans, service.NonHumanIdentityActionManageResourceServers) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConsoleActionOff,
			SayOwnersMayNotServices)
	}
	return nil
}

// AdminRegisterResourceServer registers a service of a project, for whoever runs the server.
func (c programCalls) AdminRegisterResourceServer(ctx context.Context, req *connect.Request[identitypb.AdminRegisterResourceServerRequest]) (*connect.Response[identitypb.AdminRegisterResourceServerResponse], error) {
	server, secret, err := c.addService(ctx, req.Msg.GetProjectId(), req.Msg.GetResource(), req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.AdminRegisterResourceServerResponse{ResourceServer: server, Secret: secret}), nil
}

// AdminListResourceServers lists the services of a project, for whoever runs the server.
func (c programCalls) AdminListResourceServers(ctx context.Context, req *connect.Request[identitypb.AdminListResourceServersRequest]) (*connect.Response[identitypb.AdminListResourceServersResponse], error) {
	servers, err := c.listServices(ctx, req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminListResourceServersResponse{ResourceServers: servers}), nil
}

// AdminUpdateResourceServer replaces what a service of a project says of itself, for whoever runs the server.
func (c programCalls) AdminUpdateResourceServer(ctx context.Context, req *connect.Request[identitypb.AdminUpdateResourceServerRequest]) (*connect.Response[identitypb.AdminUpdateResourceServerResponse], error) {
	server, err := c.updateService(ctx, req.Msg.GetProjectId(), req.Msg.GetResourceServerId(), req.Msg.GetSettings(), req.Msg.GetExpectedRevision())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminUpdateResourceServerResponse{ResourceServer: server}), nil
}

// AdminRotateResourceServerSecret gives a service of a project a new secret, for whoever runs the server.
func (c programCalls) AdminRotateResourceServerSecret(ctx context.Context, req *connect.Request[identitypb.AdminRotateResourceServerSecretRequest]) (*connect.Response[identitypb.AdminRotateResourceServerSecretResponse], error) {
	server, secret, err := c.rotateService(ctx, req.Msg.GetProjectId(), req.Msg.GetResourceServerId())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.AdminRotateResourceServerSecretResponse{ResourceServer: server, Secret: secret}), nil
}

// AdminDeleteResourceServer removes a service of a project, for whoever runs the server.
func (c programCalls) AdminDeleteResourceServer(ctx context.Context, req *connect.Request[identitypb.AdminDeleteResourceServerRequest]) (*connect.Response[identitypb.AdminDeleteResourceServerResponse], error) {
	if err := aboutProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.programs.RemoveService(ctx, req.Msg.GetProjectId(), req.Msg.GetResourceServerId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminDeleteResourceServerResponse{}), nil
}

// RegisterProjectResourceServer registers a service of a project, for its owner or admin.
func (c programCalls) RegisterProjectResourceServer(ctx context.Context, req *connect.Request[identitypb.RegisterProjectResourceServerRequest]) (*connect.Response[identitypb.RegisterProjectResourceServerResponse], error) {
	if err := c.ownersMay(ctx); err != nil {
		return nil, err
	}
	server, secret, err := c.addService(ctx, req.Msg.GetProjectId(), req.Msg.GetResource(), req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.RegisterProjectResourceServerResponse{ResourceServer: server, Secret: secret}), nil
}

// ListProjectResourceServers lists the services of a project, for its owner or admin.
func (c programCalls) ListProjectResourceServers(ctx context.Context, req *connect.Request[identitypb.ListProjectResourceServersRequest]) (*connect.Response[identitypb.ListProjectResourceServersResponse], error) {
	servers, err := c.listServices(ctx, req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListProjectResourceServersResponse{ResourceServers: servers}), nil
}

// UpdateProjectResourceServer replaces what a service of a project says of itself, for its owner or admin.
func (c programCalls) UpdateProjectResourceServer(ctx context.Context, req *connect.Request[identitypb.UpdateProjectResourceServerRequest]) (*connect.Response[identitypb.UpdateProjectResourceServerResponse], error) {
	if err := c.ownersMay(ctx); err != nil {
		return nil, err
	}
	server, err := c.updateService(ctx, req.Msg.GetProjectId(), req.Msg.GetResourceServerId(), req.Msg.GetSettings(), req.Msg.GetExpectedRevision())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateProjectResourceServerResponse{ResourceServer: server}), nil
}

// RotateProjectResourceServerSecret gives a service of a project a new secret, for its owner or admin.
func (c programCalls) RotateProjectResourceServerSecret(ctx context.Context, req *connect.Request[identitypb.RotateProjectResourceServerSecretRequest]) (*connect.Response[identitypb.RotateProjectResourceServerSecretResponse], error) {
	if err := c.ownersMay(ctx); err != nil {
		return nil, err
	}
	server, secret, err := c.rotateService(ctx, req.Msg.GetProjectId(), req.Msg.GetResourceServerId())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.RotateProjectResourceServerSecretResponse{ResourceServer: server, Secret: secret}), nil
}

// DeleteProjectResourceServer removes a service of a project, for its owner or admin.
func (c programCalls) DeleteProjectResourceServer(ctx context.Context, req *connect.Request[identitypb.DeleteProjectResourceServerRequest]) (*connect.Response[identitypb.DeleteProjectResourceServerResponse], error) {
	if err := c.ownersMay(ctx); err != nil {
		return nil, err
	}
	if err := aboutProject(req.Msg.GetProjectId()); err != nil {
		return nil, err
	}
	if err := c.programs.RemoveService(ctx, req.Msg.GetProjectId(), req.Msg.GetResourceServerId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteProjectResourceServerResponse{}), nil
}
