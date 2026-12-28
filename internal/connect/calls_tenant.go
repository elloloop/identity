package connect

import (
	"context"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/tenant"
)

// tenantCalls serves the calls about companies: making them, their rules, their domains and addresses, who governs
// them, what happened in them, and a project's groups.
//
// The reason that some of these calls carry came with the caller, as the gate read it, so no handler reads it.
type tenantCalls struct {
	tenants *tenant.Service
}

// CreateTenant makes a company for the caller, who is its first owner, and enters it. There is no token in the answer
// where the company's rule asks for more than the caller has proved.
func (c tenantCalls) CreateTenant(ctx context.Context, req *connect.Request[identitypb.CreateTenantRequest]) (*connect.Response[identitypb.CreateTenantResponse], error) {
	made, err := c.tenants.Create(ctx, tenant.Creating{
		Name:         req.Msg.GetName(),
		IdentifierID: req.Msg.GetIdentifierId(),
		RequestID:    req.Msg.GetClientRequestId(),
		Request:      req.Msg,
	})
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.CreateTenantResponse{
		TenantId:    made.Tenant.ID,
		Name:        made.Tenant.Name,
		Membership:  memberProto(made.Membership),
		AccessToken: made.Token.AccessToken,
		ExpiresIn:   intToProtoInt32(int(made.Token.ExpiresIn)),
	})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}

// AdminCreateTenant makes a company with nobody in it, for the product's staff.
func (c tenantCalls) AdminCreateTenant(ctx context.Context, req *connect.Request[identitypb.AdminCreateTenantRequest]) (*connect.Response[identitypb.AdminCreateTenantResponse], error) {
	made, err := c.tenants.StaffCreate(ctx, tenant.StaffCreating{
		Name:          req.Msg.GetName(),
		PrimaryDomain: req.Msg.GetPrimaryDomain(),
		RequestID:     req.Msg.GetClientRequestId(),
		Request:       req.Msg,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminCreateTenantResponse{TenantId: made.ID}), nil
}

// AdminGetTenant returns one company, for the product's staff.
func (c tenantCalls) AdminGetTenant(ctx context.Context, req *connect.Request[identitypb.AdminGetTenantRequest]) (*connect.Response[identitypb.AdminGetTenantResponse], error) {
	company, err := c.tenants.Get(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminGetTenantResponse{Tenant: tenantProto(company)}), nil
}

// AdminListTenants returns a page of the project's companies, the newest first.
func (c tenantCalls) AdminListTenants(ctx context.Context, req *connect.Request[identitypb.AdminListTenantsRequest]) (*connect.Response[identitypb.AdminListTenantsResponse], error) {
	companies, next, err := c.tenants.List(ctx, req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	answer := &identitypb.AdminListTenantsResponse{Tenants: make([]*identitypb.Tenant, len(companies)), NextCursor: next}
	for i, company := range companies {
		answer.Tenants[i] = tenantProto(company)
	}
	return connect.NewResponse(answer), nil
}

// AdminSuspendTenant stops a company on the word of the product's staff.
func (c tenantCalls) AdminSuspendTenant(ctx context.Context, req *connect.Request[identitypb.AdminSuspendTenantRequest]) (*connect.Response[identitypb.AdminSuspendTenantResponse], error) {
	company, err := c.tenants.Suspend(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminSuspendTenantResponse{Tenant: tenantProto(company)}), nil
}

// AdminRestoreTenant lets a suspended company go on.
func (c tenantCalls) AdminRestoreTenant(ctx context.Context, req *connect.Request[identitypb.AdminRestoreTenantRequest]) (*connect.Response[identitypb.AdminRestoreTenantResponse], error) {
	company, err := c.tenants.Restore(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRestoreTenantResponse{Tenant: tenantProto(company)}), nil
}

// AdminRecoverTenantOwnership names an owner for a company nobody governs any more, on the word of the product's
// staff.
func (c tenantCalls) AdminRecoverTenantOwnership(ctx context.Context, req *connect.Request[identitypb.AdminRecoverTenantOwnershipRequest]) (*connect.Response[identitypb.AdminRecoverTenantOwnershipResponse], error) {
	owner, err := c.tenants.Appoint(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminRecoverTenantOwnershipResponse{Membership: memberProto(owner)}), nil
}

// TransferTenantOwnership makes a member an owner and the caller an admin.
func (c tenantCalls) TransferTenantOwnership(ctx context.Context, req *connect.Request[identitypb.TransferTenantOwnershipRequest]) (*connect.Response[identitypb.TransferTenantOwnershipResponse], error) {
	owner, previous, err := c.tenants.HandOver(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.TransferTenantOwnershipResponse{
		Owner: memberProto(owner), PreviousOwner: memberProto(previous),
	}), nil
}

// SetTenantMemberRole makes a member an admin, with some duties or all, or a member again, or changes somebody between
// member and guest.
func (c tenantCalls) SetTenantMemberRole(ctx context.Context, req *connect.Request[identitypb.SetTenantMemberRoleRequest]) (*connect.Response[identitypb.SetTenantMemberRoleResponse], error) {
	member, err := c.tenants.SetMemberRole(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId(), req.Msg.GetRole(), req.Msg.GetDuties())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetTenantMemberRoleResponse{Membership: memberProto(member)}), nil
}

// GetTenantRule returns a company's rule for the page it is edited on, with what its project allows.
func (c tenantCalls) GetTenantRule(ctx context.Context, req *connect.Request[identitypb.GetTenantRuleRequest]) (*connect.Response[identitypb.GetTenantRuleResponse], error) {
	shown, err := c.tenants.GetRule(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	rule, err := ruleProto(shown.Rule)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetTenantRuleResponse{
		Rule:             rule,
		ProjectWays:      waysOut(shown.Ways),
		ProjectProviders: shown.Providers,
		AdminsMayChange:  shown.AdminsMayChange,
	}), nil
}

// SetTenantRule tries a rule, or saves it as a whole at the version its writer read. Where the writer could not come in
// by it, the refusal says which steps are missing, so the page asks for them and sends the same request again.
func (c tenantCalls) SetTenantRule(ctx context.Context, req *connect.Request[identitypb.SetTenantRuleRequest]) (*connect.Response[identitypb.SetTenantRuleResponse], error) {
	saving, err := ruleSavingOf(req.Msg)
	if err != nil {
		return nil, err
	}
	saved, err := c.tenants.SetRule(ctx, saving)
	if err != nil {
		return nil, err
	}
	answer, err := shutOutProto(saved)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(answer), nil
}

// CreateDomain adds a domain a company says is its own, or one the product's mail service gives it. One that is verified
// at once has no record to publish.
func (c tenantCalls) CreateDomain(ctx context.Context, req *connect.Request[identitypb.CreateDomainRequest]) (*connect.Response[identitypb.CreateDomainResponse], error) {
	added, err := c.tenants.AddDomain(ctx, req.Msg.GetTenantId(), req.Msg.GetDomain(), req.Msg.GetVerificationMethod())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CreateDomainResponse{
		Domain: tenantDomainProto(added.Domain), DnsTxtName: added.RecordName, DnsTxtValue: added.RecordValue,
	}), nil
}

// VerifyDomain asks for a domain's record, or takes the word of the product's staff. That the domain is of tenant_id
// was asked by the gate.
func (c tenantCalls) VerifyDomain(ctx context.Context, req *connect.Request[identitypb.VerifyDomainRequest]) (*connect.Response[identitypb.VerifyDomainResponse], error) {
	domain, err := c.tenants.CheckDomain(ctx, req.Msg.GetDomainId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.VerifyDomainResponse{Domain: tenantDomainProto(domain)}), nil
}

// RemoveDomain gives a domain up. It goes only when nobody belongs by it.
func (c tenantCalls) RemoveDomain(ctx context.Context, req *connect.Request[identitypb.RemoveDomainRequest]) (*connect.Response[identitypb.RemoveDomainResponse], error) {
	takenBack, err := c.tenants.RemoveDomain(ctx, req.Msg.GetTenantId(), req.Msg.GetDomainId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveDomainResponse{AddressesTakenBack: intToProtoInt32(takenBack)}), nil
}

// SetDomainMailboxes says whether the mailboxes on a domain open with this login, or tries what that would do.
func (c tenantCalls) SetDomainMailboxes(ctx context.Context, req *connect.Request[identitypb.SetDomainMailboxesRequest]) (*connect.Response[identitypb.SetDomainMailboxesResponse], error) {
	marked, err := c.tenants.SetMailboxes(ctx, req.Msg.GetTenantId(), req.Msg.GetDomainId(), req.Msg.GetMailboxesHere(), req.Msg.GetTryOnly())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetDomainMailboxesResponse{
		Domain: tenantDomainProto(marked.Domain), WithoutAWay: intToProtoInt32(marked.WithoutAWay), Saved: marked.Saved,
	}), nil
}

// SetDomainAlias makes a domain another name of one, ends that, or swaps the two.
func (c tenantCalls) SetDomainAlias(ctx context.Context, req *connect.Request[identitypb.SetDomainAliasRequest]) (*connect.Response[identitypb.SetDomainAliasResponse], error) {
	aliased, err := c.tenants.SetAlias(ctx, req.Msg.GetDomainId(), req.Msg.GetAliasOfDomainId(), req.Msg.GetSwap())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetDomainAliasResponse{
		Domain: tenantDomainProto(aliased.Domain), Joined: intToProtoInt32(aliased.Joined),
	}), nil
}

// SetDomainJoin turns joining by a domain on or off.
func (c tenantCalls) SetDomainJoin(ctx context.Context, req *connect.Request[identitypb.SetDomainJoinRequest]) (*connect.Response[identitypb.SetDomainJoinResponse], error) {
	domain, err := c.tenants.SetJoin(ctx, req.Msg.GetDomainId(), req.Msg.GetAllowJoin())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetDomainJoinResponse{Domain: tenantDomainProto(domain)}), nil
}

// ListTenantDomains returns a company's domains, the newest first.
func (c tenantCalls) ListTenantDomains(ctx context.Context, req *connect.Request[identitypb.ListTenantDomainsRequest]) (*connect.Response[identitypb.ListTenantDomainsResponse], error) {
	domains, err := c.tenants.ListDomains(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListTenantDomainsResponse{Domains: make([]*identitypb.Domain, len(domains))}
	for i, domain := range domains {
		answer.Domains[i] = tenantDomainProto(domain)
	}
	return connect.NewResponse(answer), nil
}

// ListTenantAddresses returns a page of the addresses on a company's domains.
func (c tenantCalls) ListTenantAddresses(ctx context.Context, req *connect.Request[identitypb.ListTenantAddressesRequest]) (*connect.Response[identitypb.ListTenantAddressesResponse], error) {
	addresses, next, err := c.tenants.ListAddresses(ctx, req.Msg.GetTenantId(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListTenantAddressesResponse{
		Addresses: make([]*identitypb.TenantAddress, len(addresses)), NextCursor: next,
	}
	for i, address := range addresses {
		answer.Addresses[i] = tenantAddressProto(address)
	}
	return connect.NewResponse(answer), nil
}

// GiveAddress gives a member an address on a domain of the company's.
func (c tenantCalls) GiveAddress(ctx context.Context, req *connect.Request[identitypb.GiveAddressRequest]) (*connect.Response[identitypb.GiveAddressResponse], error) {
	given, err := c.tenants.GiveAddress(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId(), req.Msg.GetAddress(), req.Msg.GetMovePlace())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GiveAddressResponse{Address: tenantAddressProto(given)}), nil
}

// KeepAddress keeps an address on a domain of the company's for nobody.
func (c tenantCalls) KeepAddress(ctx context.Context, req *connect.Request[identitypb.KeepAddressRequest]) (*connect.Response[identitypb.KeepAddressResponse], error) {
	kept, err := c.tenants.KeepAddress(ctx, req.Msg.GetTenantId(), req.Msg.GetAddress(), req.Msg.GetNote())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.KeepAddressResponse{Address: tenantAddressProto(kept)}), nil
}

// FreeAddress ends that. An address that was not kept is answered the same.
func (c tenantCalls) FreeAddress(ctx context.Context, req *connect.Request[identitypb.FreeAddressRequest]) (*connect.Response[identitypb.FreeAddressResponse], error) {
	if err := c.tenants.FreeAddress(ctx, req.Msg.GetTenantId(), req.Msg.GetAddress()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.FreeAddressResponse{}), nil
}

// ListTenantAuditEvents returns a page of what happened at a company's door and to its settings, the newest first.
func (c tenantCalls) ListTenantAuditEvents(ctx context.Context, req *connect.Request[identitypb.ListTenantAuditEventsRequest]) (*connect.Response[identitypb.ListTenantAuditEventsResponse], error) {
	lines, next, err := c.tenants.ListAudit(ctx, tenant.AuditAsk{
		TenantID: req.Msg.GetTenantId(),
		Type:     req.Msg.GetType(),
		UserID:   req.Msg.GetUserId(),
		FromMs:   auditTimeMs(req.Msg.GetFrom()),
		ToMs:     auditTimeMs(req.Msg.GetTo()),
		Cursor:   req.Msg.GetCursor(),
		Limit:    int(req.Msg.GetLimit()),
	})
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListTenantAuditEventsResponse{
		Events: make([]*identitypb.TenantAuditEvent, len(lines)), NextCursor: next,
	}
	for i, line := range lines {
		answer.Events[i] = tenantAuditProto(line)
	}
	return connect.NewResponse(answer), nil
}

// auditTimeMs is a time of the audit list that somebody asks for, in milliseconds, and 0 for none.
func auditTimeMs(at *timestamppb.Timestamp) int64 {
	if at == nil {
		return 0
	}
	return at.AsTime().UnixMilli()
}

// projectsGroups refuses a call about the project's own groups that names a company. A company's groups are another list
// with calls of its own, so whoever names one would be answered about something else than they asked for.
func projectsGroups(tenantID string) error {
	if tenantID == "" {
		return nil
	}
	return identity.Refuse(connect.CodeInvalidArgument, refusal.GroupInvalid,
		"These are the project's own groups. A tenant's groups are made with SetTenantGroup and listed with ListTenantGroups.")
}

// CreateGroup makes a group of a project's accounts. created_by is not read, as whoever made it is the caller.
func (c tenantCalls) CreateGroup(ctx context.Context, req *connect.Request[identitypb.CreateGroupRequest]) (*connect.Response[identitypb.CreateGroupResponse], error) {
	if err := projectsGroups(req.Msg.GetTenantId()); err != nil {
		return nil, err
	}
	group, err := c.tenants.CreateGroup(ctx, req.Msg.GetName(), req.Msg.GetDescription())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CreateGroupResponse{Group: storedGroupProto(group)}), nil
}

// UpdateGroup gives a group another name or description.
func (c tenantCalls) UpdateGroup(ctx context.Context, req *connect.Request[identitypb.UpdateGroupRequest]) (*connect.Response[identitypb.UpdateGroupResponse], error) {
	group, err := c.tenants.ChangeGroup(ctx, req.Msg.GetGroupId(), req.Msg.GetName(), req.Msg.GetDescription())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateGroupResponse{Group: storedGroupProto(group)}), nil
}

// DeleteGroup deletes a group.
func (c tenantCalls) DeleteGroup(ctx context.Context, req *connect.Request[identitypb.DeleteGroupRequest]) (*connect.Response[identitypb.DeleteGroupResponse], error) {
	if err := c.tenants.DeleteGroup(ctx, req.Msg.GetGroupId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteGroupResponse{}), nil
}

// ListGroups returns a page of the project's groups by name.
func (c tenantCalls) ListGroups(ctx context.Context, req *connect.Request[identitypb.ListGroupsRequest]) (*connect.Response[identitypb.ListGroupsResponse], error) {
	if err := projectsGroups(req.Msg.GetTenantId()); err != nil {
		return nil, err
	}
	groups, next, err := c.tenants.ListGroups(ctx, req.Msg.GetNameFilter(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListGroupsResponse{Groups: make([]*identitypb.Group, len(groups)), NextCursor: next}
	for i, group := range groups {
		answer.Groups[i] = storedGroupProto(group)
	}
	return connect.NewResponse(answer), nil
}

// AddGroupMember puts an account into a group.
func (c tenantCalls) AddGroupMember(ctx context.Context, req *connect.Request[identitypb.AddGroupMemberRequest]) (*connect.Response[identitypb.AddGroupMemberResponse], error) {
	if err := c.tenants.AddToGroup(ctx, req.Msg.GetGroupId(), req.Msg.GetUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AddGroupMemberResponse{}), nil
}

// RemoveGroupMember takes an account out of a group.
func (c tenantCalls) RemoveGroupMember(ctx context.Context, req *connect.Request[identitypb.RemoveGroupMemberRequest]) (*connect.Response[identitypb.RemoveGroupMemberResponse], error) {
	if err := c.tenants.RemoveFromGroup(ctx, req.Msg.GetGroupId(), req.Msg.GetUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveGroupMemberResponse{}), nil
}

// ListGroupMembers returns the accounts in a group, each as the account calls show a user to a project's admin: a page
// of them where the request has a limit, and else all.
func (c tenantCalls) ListGroupMembers(ctx context.Context, req *connect.Request[identitypb.ListGroupMembersRequest]) (*connect.Response[identitypb.ListGroupMembersResponse], error) {
	users, next, err := c.tenants.GroupMembers(ctx, req.Msg.GetGroupId(), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListGroupMembersResponse{Members: make([]*identitypb.User, len(users)), NextCursor: next}
	for i := range users {
		answer.Members[i] = accountProto(&users[i], "")
	}
	return connect.NewResponse(answer), nil
}
