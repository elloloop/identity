package tenant

import (
	"context"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The words of Tenant.CreatorOperatorKind.
const (
	madeByStaff = "tenant_operator"
	madeByHost  = "admin_secret"
)

// How many companies a page of the list has where nobody says, and at most.
const (
	companiesUsual = 50
	companiesMost  = 200
)

// What staff did to a company, as its owners and admins are told, and the types of the audit lines beside it.
const (
	companySuspended = "tenant_suspended"
	companyRestored  = "tenant_restored"
)

// operatorKind says which kind of operator a caller is, as a company keeps it of whoever made it. The project's own
// staff answer for the companies they make, whether they came with a credential or in person. The host does not.
func operatorKind(c identity.Caller) string {
	if c.Credential != "" || c.UserID != "" && !c.Operator {
		return madeByStaff
	}
	return madeByHost
}

// Get returns one company, for staff.
func (s *Service) Get(ctx context.Context, tenantID string) (identity.Tenant, error) {
	company, err := s.d.Tenants.ByID(ctx, tenantID)
	if err != nil {
		return identity.Tenant{}, fmt.Errorf("reading a company: %w", err)
	}
	if company == nil {
		return identity.Tenant{}, noCompany()
	}
	return *company, nil
}

func noCompany() error {
	return identity.Refuse(connect.CodeNotFound, refusal.TenantUnknown, "there is no company with this id")
}

// List returns a page of the project's companies, the newest first, and the cursor of the next one, empty at the end.
func (s *Service) List(ctx context.Context, cursor string, limit int) ([]identity.Tenant, string, error) {
	beforeMs, beforeID, err := readCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	size := pageOf(limit, companiesUsual, companiesMost)
	// One more than is shown says whether there is a next page.
	companies, err := s.d.Tenants.Page(ctx, beforeMs, beforeID, size+1)
	if err != nil {
		return nil, "", fmt.Errorf("reading a page of companies: %w", err)
	}
	if len(companies) <= size {
		return companies, "", nil
	}
	companies = companies[:size]
	last := companies[size-1]
	return companies, writeCursor(last.CreatedAtMs, last.ID), nil
}

// Suspend stops a company: nobody enters it, and what acts for it stops at once. Its places stay as they are, and so
// does its hold on its domains and addresses.
//
// A token of the company that is out ends within minutes, as no renewal gives another, and whoever checks one here asks
// the company's state.
func (s *Service) Suspend(ctx context.Context, tenantID string) (identity.Tenant, error) {
	return s.turn(ctx, tenantID, stateSuspended, companySuspended, func(ctx context.Context, company identity.Tenant) error {
		if _, err := s.d.Passes.EndIn(ctx, company.ID); err != nil {
			return fmt.Errorf("ending the app passwords of a company: %w", err)
		}
		which := identity.Which{ProjectID: company.ProjectID, TenantID: company.ID}
		if _, err := s.d.Apps.End(ctx, which, companySuspended); err != nil {
			return fmt.Errorf("ending what the apps of a company opened: %w", err)
		}
		if err := s.d.NonHumans.TenantSuspended(ctx, company.ID); err != nil {
			return fmt.Errorf("ending the sessions of non-human identities in a company: %w", err)
		}
		return nil
	})
}

// Restore lets a suspended company go on, where somebody answers for it. Nothing that was stopped comes back by itself:
// app passwords are made anew.
func (s *Service) Restore(ctx context.Context, tenantID string) (identity.Tenant, error) {
	return s.turn(ctx, tenantID, stateClaimed, companyRestored, func(ctx context.Context, company identity.Tenant) error {
		governors, err := s.d.Places.Governors(ctx, company.ProjectID, company.ID, s.now())
		if err != nil {
			return fmt.Errorf("reading who governs a company: %w", err)
		}
		if !answered(company, governors, identity.CallerOf(ctx)) {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantUnanswered,
				"nobody answers for this company: name an owner first")
		}
		return nil
	})
}

// turn gives a company that somebody claimed the status to, on the word of staff who say why, and does what goes with
// it in the same transaction. One that has the status already is returned as it is, and nothing is written, so the same
// call sent again answers as the first did.
func (s *Service) turn(ctx context.Context, tenantID, to, what string, with func(context.Context, identity.Tenant) error) (turned identity.Tenant, err error) {
	caller := identity.CallerOf(ctx)
	if _, err := whyGiven(caller); err != nil {
		return identity.Tenant{}, err
	}
	err = s.d.DB.Change(ctx, companyChanged(), func(ctx context.Context) error {
		locked, err := s.d.Tenants.Lock(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("holding a company: %w", err)
		}
		if len(locked) == 0 {
			return noCompany()
		}
		company := locked[0]
		if company.Status == stateLatent {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.TenantLatent, "nobody has claimed this company yet")
		}
		if company.Status == to {
			turned = company
			return nil
		}
		if err := with(ctx, company); err != nil {
			return err
		}
		moved, err := s.d.Tenants.Move(ctx, tenantID, company.Status, to, s.now())
		if err != nil {
			return fmt.Errorf("changing the status of a company: %w", err)
		}
		if moved == nil {
			return companyChanged()
		}
		turned = *moved
		return s.auditTurned(ctx, caller, tenantID, what)
	})
	if err != nil {
		return identity.Tenant{}, err
	}
	return turned, nil
}

// auditTurned writes down that staff suspended or restored a company, and the line that has its owners and admins told.
func (s *Service) auditTurned(ctx context.Context, caller identity.Caller, tenantID, what string) error {
	told, err := staffChange(caller, tenantID, tenantID, what)
	if err != nil {
		return err
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{EventType: what, TenantID: tenantID, Target: tenantID, Success: true}, told)
	if err != nil {
		return fmt.Errorf("writing down that staff changed a company: %w", err)
	}
	return nil
}

// answered says whether anybody answers for a company that is to be restored: whoever made it for themself, somebody
// who governs it, or the project's staff for one that the project's staff made.
func answered(t identity.Tenant, governors []string, c identity.Caller) bool {
	return t.CreatedBy != "" || len(governors) > 0 ||
		t.CreatorOperatorKind == madeByStaff && operatorKind(c) == madeByStaff
}

// Appoint names an owner for a company that nobody can govern any more, a suspended one too. While one owner or admin
// of it can still sign in, that is who names the next one, and staff cannot.
//
// Where the company has a rule of its own, whoever is named in it to come in past it and can sign in no more goes off
// that list, and the new owner is on it where nobody was left.
func (s *Service) Appoint(ctx context.Context, tenantID, userID string) (owner store.Member, err error) {
	reason, err := whyGiven(identity.CallerOf(ctx))
	if err != nil {
		return store.Member{}, err
	}
	owner, err = s.d.Roles.AppointOwner(ctx, tenantID, userID, reason, func(ctx context.Context) error {
		if err := s.Leaves(ctx, tenantID, userID); err != nil {
			return fmt.Errorf("naming the owner to come in past the rule: %w", err)
		}
		return nil
	})
	if err != nil {
		return store.Member{}, fmt.Errorf("appointing an owner: %w", err)
	}
	return owner, nil
}

func companyChanged() error {
	return identity.Refuse(connect.CodeAborted, refusal.TenantChangedMeanwhile, "the company was changed meanwhile: try again")
}
