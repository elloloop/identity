package tenant

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Who may make companies in a project (ProjectWays.Companies), beside its staff.
const (
	companiesByPeople = "people"
	companiesByNobody = "none"
)

// madeByHuman stands in a tenant_created line for whoever made a company for themself. What stands there for staff is
// their operatorKind.
const madeByHuman = "person"

// Creating is a company somebody makes for themself. Request is the call as it came, which a repeat is compared with.
type Creating struct {
	Name         string
	IdentifierID string
	RequestID    string
	Request      proto.Message
}

// Made is a company its maker is in. Token is empty where the rule it starts with asks for more than the session has
// proved, which the maker is then asked for as at any door.
type Made struct {
	Tenant     identity.Tenant
	Membership store.Member
	Token      identity.Token
}

// Create makes a company for a person, who is its first owner by an address of theirs. It has no domain, and nothing
// asks for one.
//
// The company is entered once it is there, as that signs a token. A fault then leaves the company: the same call sent
// again finds it and enters it.
func (s *Service) Create(ctx context.Context, c Creating) (Made, error) {
	name, err := s.tidyName(c.Name)
	if err != nil {
		return Made{}, err
	}
	var tenantID string
	err = s.d.Events.Once(ctx, c.RequestID, c.Request, &tenantID, func(ctx context.Context) (err error) {
		tenantID, err = s.makeFor(ctx, name, c.IdentifierID)
		return err
	})
	if err != nil {
		return Made{}, err
	}
	caller := identity.CallerOf(ctx)
	var made Made
	if made.Tenant, err = s.made(ctx, tenantID); err != nil {
		return Made{}, err
	}
	if made.Membership, err = s.d.Roles.Member(ctx, tenantID, caller.UserID); err != nil {
		return Made{}, fmt.Errorf("reading the place of whoever made a company: %w", err)
	}
	made.Token, err = s.d.Sessions.Enter(ctx, caller.SID, tenantID)
	var closed *identity.Refusal
	if errors.As(err, &closed) { // The company is made, and its door says itself what it still asks for.
		made.Token = identity.Token{}
	} else if err != nil {
		return Made{}, fmt.Errorf("entering the company that was made: %w", err)
	}
	return made, nil
}

// made reads a company that was just made, or that the first of two same calls made.
func (s *Service) made(ctx context.Context, tenantID string) (identity.Tenant, error) {
	company, err := s.d.Tenants.ByID(ctx, tenantID)
	if err != nil {
		return identity.Tenant{}, fmt.Errorf("reading the company that was made: %w", err)
	}
	if company == nil {
		return identity.Tenant{}, errors.New("the company that was made is not there")
	}
	return *company, nil
}

// makeFor writes the company and its maker's place, in the transaction of Once, and returns the company's id.
//
// Nobody in a guardian's care makes a company, as nobody in one may govern it. The account's lock has two calls of one
// person count what they made one after the other. No rule is written: until somebody saves one the company has the
// project's, with its maker named to come in past it (Of).
func (s *Service) makeFor(ctx context.Context, name, identifierID string) (tenantID string, err error) {
	caller := identity.CallerOf(ctx)
	accounts, err := s.d.People.Lock(ctx, caller.UserID)
	if err != nil {
		return "", fmt.Errorf("holding the account of whoever makes a company: %w", err)
	}
	if !peopleMake(ctx) || len(accounts) == 0 || !mayMake(accounts[0]) {
		return "", notMadeHere(ctx)
	}
	child, err := s.inCare(ctx, caller.UserID)
	if err != nil {
		return "", err
	}
	if child {
		return "", notMadeHere(ctx)
	}
	address, err := s.belongsBy(ctx, caller, identifierID)
	if err != nil {
		return "", err
	}
	now := s.now()
	if err := s.countMade(ctx, caller.UserID, now); err != nil {
		return "", err
	}
	company := identity.Tenant{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Name: name, Status: stateClaimed,
		CreatedBy: caller.UserID, CreatedAtMs: now, UpdatedAtMs: now,
	}
	if err := s.d.Tenants.Add(ctx, company); err != nil {
		return "", fmt.Errorf("writing a company: %w", err)
	}
	if _, err := s.d.Members.Join(ctx, identity.NewPlace{
		TenantID: company.ID, UserID: caller.UserID, IdentifierID: address.ID,
		Source: identity.ByCreating, Role: identity.RoleOwner,
	}); err != nil {
		return "", fmt.Errorf("giving whoever made a company their place: %w", err)
	}
	// The settings are asked once more and stay as they are until the company is there. That comes last, as the project
	// is held after every account and company, here and everywhere.
	held, err := s.d.Projects.Hold(ctx)
	if err != nil {
		return "", fmt.Errorf("holding the settings of the project: %w", err)
	}
	if !peopleMake(held) {
		return "", notMadeHere(ctx)
	}
	if err := s.auditMade(ctx, company, madeByHuman); err != nil {
		return "", err
	}
	return company.ID, nil
}

// peopleMake says whether the project lets people make companies for themselves.
func peopleMake(ctx context.Context) bool {
	return identity.ProjectOf(ctx).Ways.Companies == companiesByPeople
}

// notMadeHere refuses to make a company where the project leaves that to its staff, or has no companies at all.
func notMadeHere(ctx context.Context) error {
	says := "only the product's staff make companies here"
	if identity.ProjectOf(ctx).Ways.Companies == companiesByNobody {
		says = "this project has no companies"
	}
	return identity.Refuse(connect.CodePermissionDenied, refusal.TenantNotMadeHere, says)
}

// mayMake says whether an account may make a company once it has an address to belong by: one that could govern a
// company, and that no company made for its own people. So whoever may never make one is not told to prove an address.
func mayMake(account identity.User) bool {
	return account.ManagedByTenantID == "" && mayGovern(account)
}

// belongsBy returns the address the caller is to belong to their company by.
func (s *Service) belongsBy(ctx context.Context, caller identity.Caller, identifierID string) (identity.Identifier, error) {
	names, err := s.standing(ctx, caller.UserID)
	if err != nil {
		return identity.Identifier{}, err
	}
	var visitor identity.Visitor
	if identifierID == "" {
		if visitor, err = s.d.Visitors.Visitor(ctx, caller.SID, "", caller.Network); err != nil {
			return identity.Identifier{}, fmt.Errorf("reading what the session proved: %w", err)
		}
	}
	return chosenAddress(names, visitor.Proofs, identifierID)
}

// countMade refuses where an account has made as many companies as the host lets one make in its window.
func (s *Service) countMade(ctx context.Context, userID string, nowMs int64) error {
	limits, err := s.d.Limits(ctx)
	if err != nil {
		return fmt.Errorf("reading how many companies somebody may make: %w", err)
	}
	if limits.MadeMost <= 0 {
		return nil
	}
	made, err := s.d.Tenants.MadeSince(ctx, userID, nowMs-limits.MadeWindowMs)
	if err != nil {
		return fmt.Errorf("counting the companies an account made: %w", err)
	}
	if made < limits.MadeMost {
		return nil
	}
	observability.LoggerFor(ctx, s.d.Log).Info("tenant_limit_reached",
		zap.String("project_id", identity.ProjectOf(ctx).ID), zap.String("user_id", userID), zap.Int("made", made))
	return identity.Refuse(connect.CodeResourceExhausted, refusal.TenantTooManyMade,
		"you have made as many companies as you can for now")
}

// auditMade writes down that a company was made. by is madeByHuman or the operatorKind of whoever made it. The domain
// staff give it is a label, and proves nothing.
func (s *Service) auditMade(ctx context.Context, company identity.Tenant, by string) error {
	details, err := json.Marshal(struct {
		MadeBy        string `json:"made_by"`
		PrimaryDomain string `json:"primary_domain,omitempty"`
	}{by, company.PrimaryDomain})
	if err != nil {
		return fmt.Errorf("writing how a company was made: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "tenant_created", TenantID: company.ID, Target: company.ID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing down that a company was made: %w", err)
	}
	return nil
}

// chosenAddress picks the address a maker belongs by: the one named, or the one this session proved last, or else
// their main one. names are those they can belong by (standing). One that is not among them is refused in the same
// words, whether it cannot be used or is somebody else's, so nobody finds out whose it is.
func chosenAddress(names []identity.Identifier, proofs []identity.SessionProof, identifierID string) (identity.Identifier, error) {
	proved := make(map[string]int64, len(proofs))
	for _, proof := range proofs {
		proved[proof.IdentifierID] = max(proved[proof.IdentifierID], proof.ProvedAtMs)
	}
	var fit []identity.Identifier
	for _, name := range names {
		if name.ID == identifierID || identifierID == "" && (name.IsMain || proved[name.ID] > 0) {
			fit = append(fit, name)
		}
	}
	if len(fit) == 0 {
		return identity.Identifier{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantMakerNeedsAddress,
			"prove an email address of yours first, and belong to the company by it")
	}
	return slices.MaxFunc(fit, func(a, b identity.Identifier) int { return cmp.Compare(proved[a.ID], proved[b.ID]) }), nil
}

// StaffCreating is a company the project's staff make. PrimaryDomain is a label they give it and proves nothing.
type StaffCreating struct {
	Name          string
	PrimaryDomain string
	RequestID     string
	Request       proto.Message
}

// StaffCreate makes a company with nobody in it, for the staff of the project. Its domain is added next
// (CreateDomain), and its people come by joining, by an invitation, or by being appointed. There is no event, as there
// is nobody it would be news to.
func (s *Service) StaffCreate(ctx context.Context, c StaffCreating) (identity.Tenant, error) {
	name, err := s.tidyName(c.Name)
	if err != nil {
		return identity.Tenant{}, err
	}
	domain := ""
	if c.PrimaryDomain != "" {
		if domain, err = tidyDomain(c.PrimaryDomain); err != nil {
			return identity.Tenant{}, err
		}
	}
	var tenantID string
	err = s.d.Events.Once(ctx, c.RequestID, c.Request, &tenantID, func(ctx context.Context) (err error) {
		tenantID, err = s.staffMake(ctx, name, domain)
		return err
	})
	if err != nil {
		return identity.Tenant{}, err
	}
	return s.made(ctx, tenantID)
}

// staffMake writes a company the staff make, in the transaction of Once, and returns its id. It keeps which kind of
// operator made it, as the project's own staff answer for the companies they make and the host does not.
func (s *Service) staffMake(ctx context.Context, name, domain string) (tenantID string, err error) {
	ctx, err = s.d.Projects.Hold(ctx)
	if err != nil {
		return "", fmt.Errorf("holding the settings of the project: %w", err)
	}
	project, now := identity.ProjectOf(ctx), s.now()
	if project.Ways.Companies == companiesByNobody {
		return "", notMadeHere(ctx)
	}
	company := identity.Tenant{
		ID: identity.NewID(), ProjectID: project.ID, Name: name, PrimaryDomain: domain, Status: stateClaimed,
		CreatorOperatorKind: operatorKind(identity.CallerOf(ctx)), CreatedAtMs: now, UpdatedAtMs: now,
	}
	if err := s.d.Tenants.Add(ctx, company); err != nil {
		return "", fmt.Errorf("writing a company: %w", err)
	}
	if err := s.auditMade(ctx, company, company.CreatorOperatorKind); err != nil {
		return "", err
	}
	return company.ID, nil
}
