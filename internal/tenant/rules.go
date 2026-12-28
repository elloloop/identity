package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// Providers says which sign-in providers a project has turned on, sorted and in lower case.
type Providers interface {
	Offered(ctx context.Context) ([]string, error)
}

// Of returns the rule a company lets people in by: its own, or the project's at version 0. It serves identity.Rules.
//
// Until somebody saves a rule the company follows the project's, also when that changes, and its active owners are the
// ones who may come in past it. A company nobody has heard of has no owners and the same rule: whoever asks for an
// address on no company's domain gets an answer and no error.
//
// What the project says of programs is not in it: door.Programs asks the project where a company says nothing. Were it
// here, the first rule somebody saves would make it the company's own word, and it would stay when the project's changes.
func (s *Service) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	kept, err := s.d.Rules.Of(ctx, tenantID)
	if err != nil {
		return identity.TenantRule{}, fmt.Errorf("reading the rule of a company: %w", err)
	}
	if kept != nil {
		return *kept, nil
	}
	project := identity.ProjectOf(ctx)
	rule, err := door.Default(project.Ways, tenantID)
	if err != nil {
		return identity.TenantRule{}, fmt.Errorf("reading the rule a project gives its companies: %w", err)
	}
	rule.ProjectID, rule.Programs = project.ID, slices.Clone(saysNothing)
	if rule.BreakGlassUserIDs, err = s.activeOwners(ctx, tenantID); err != nil {
		return identity.TenantRule{}, err
	}
	return rule, nil
}

func (s *Service) activeOwners(ctx context.Context, tenantID string) ([]string, error) {
	owners, err := s.d.Places.Owners(ctx, identity.ProjectOf(ctx).ID, tenantID, s.now())
	if err != nil {
		return nil, fmt.Errorf("reading the owners of a company: %w", err)
	}
	return owners, nil
}

// Hold returns the rule and keeps it, the company's domains and its own sign-in as they are until the transaction
// ends. Whoever writes something a rule allows calls it first.
//
// It is the company's row that is locked and not the rule's, as most companies have no rule of their own yet. Outside
// a transaction it is an error: the lock would be gone before the answer is read.
func (s *Service) Hold(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	locked, err := s.d.Tenants.Lock(ctx, tenantID)
	if err != nil {
		return identity.TenantRule{}, fmt.Errorf("locking a company: %w", err)
	}
	if len(locked) == 0 {
		return identity.TenantRule{}, noCompany()
	}
	return s.Of(ctx, tenantID)
}

// Controller returns the company that verified a domain, with its rule as it holds for an address there
// (door.RuleForAddress), or nil when none has. A company that is suspended still controls its addresses: its rule holds
// for them, and they are nobody's own meanwhile.
func (s *Service) Controller(ctx context.Context, domain string) (*identity.Controller, error) {
	if domain == "" {
		return nil, nil //nolint:nilnil // An address without a domain is under no company, which is an answer.
	}
	control, err := s.d.Domains.Control(ctx, strings.ToLower(domain))
	if err != nil {
		return nil, fmt.Errorf("reading who verified a domain: %w", err)
	}
	if control == nil {
		return nil, nil //nolint:nilnil // A domain that nobody verified is an answer.
	}
	rule, err := s.Of(ctx, control.TenantID)
	if err != nil {
		return nil, err
	}
	return &identity.Controller{
		TenantID: control.TenantID, DomainID: control.ID, Domain: control.Domain.Domain,
		VerifiedAtMs: control.NameVerifiedAtMs, Rule: door.RuleForAddress(rule, control.NameMailboxesHere),
		MailboxesHere: control.NameMailboxesHere,
	}, nil
}

// Leaves takes whoever is no active owner off the list of those who may come in past the rule. Where that empties it,
// every active owner is named instead. The caller has already written what changed about userID, and holds the company.
//
// The rule keeps its version, so an admin who has it open can still save it.
func (s *Service) Leaves(ctx context.Context, tenantID, userID string) error {
	kept, err := s.d.Rules.Of(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("reading the rule of a company: %w", err)
	}
	if kept == nil {
		return nil
	}
	owners, err := s.activeOwners(ctx, tenantID)
	if err != nil {
		return err
	}
	before := kept.BreakGlassUserIDs
	stay := keeping(before, func(id string) bool { return slices.Contains(owners, id) })
	if len(stay) == 0 {
		stay = owners
	}
	if slices.Equal(stay, before) {
		return nil
	}
	found, err := s.d.Rules.SetBreakGlass(ctx, tenantID, stay)
	if err != nil {
		return fmt.Errorf("writing who may come in past a rule: %w", err)
	}
	if !found {
		return errors.New("the rule of a company went while the company was held")
	}
	return s.recordBreakGlass(ctx, tenantID, userID, before, stay)
}

// recordBreakGlass writes that the list of those who may come in past a rule is another one because of userID, and
// tells whoever is new on it.
func (s *Service) recordBreakGlass(ctx context.Context, tenantID, userID string, before, after []string) error {
	named := newlyNamed(before, after)
	details, err := json.Marshal(struct {
		TakenOff []string `json:"taken_off,omitempty"`
		Named    []string `json:"named,omitempty"`
	}{newlyNamed(after, before), named})
	if err != nil {
		return fmt.Errorf("writing who may come in past a rule: %w", err)
	}
	if err := s.tellNamed(ctx, tenantID, named); err != nil {
		return err
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "break_glass", TenantID: tenantID, Target: userID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing down who may come in past a rule: %w", err)
	}
	return nil
}

// tellNamed writes an event for each owner who may come in past the rule now and could not before.
func (s *Service) tellNamed(ctx context.Context, tenantID string, userIDs []string) error {
	if len(userIDs) == 0 {
		return nil
	}
	events := make([]identity.Event, 0, len(userIDs))
	for _, userID := range userIDs {
		events = append(events, identity.Event{Type: "break_glass.named", TenantID: tenantID, UserID: userID})
	}
	if err := s.d.Events.Write(ctx, events...); err != nil {
		return fmt.Errorf("writing who may come in past a rule: %w", err)
	}
	return nil
}

// newlyNamed returns those on the list after who were not on the one before.
func newlyNamed(before, after []string) []string {
	return keeping(after, func(id string) bool { return !slices.Contains(before, id) })
}

// keeping returns the words that stay, in their order, and leaves the list it is given as it is.
func keeping(words []string, stays func(string) bool) []string {
	return slices.DeleteFunc(slices.Clone(words), func(word string) bool { return !stays(word) })
}

// PeopleElsewhere says whether a company has people whose addresses are not on its own domains. Its sign-in then asks
// somebody new whether they have an account here already, before it makes a second one. It names nobody, as whoever is
// asked is not signed in.
func (s *Service) PeopleElsewhere(ctx context.Context, tenantID string) (bool, error) {
	there, err := s.d.Addresses.AnyElsewhere(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("reading whether a company has people on other domains: %w", err)
	}
	return there, nil
}

// Shown is a company's rule with what may be chosen from.
type Shown struct {
	Rule            identity.TenantRule
	Ways            []string
	Providers       []string
	AdminsMayChange []string
}

// GetRule reads a rule for the page it is edited on. Recovery codes are not among the ways to choose from, as they come
// with an authenticator. AdminsMayChange names every field an admin may change by itself, also where the rule names a
// whole part, and is the same for staff: it says what the company's admins may do.
func (s *Service) GetRule(ctx context.Context, tenantID string) (Shown, error) {
	rule, err := s.Of(ctx, tenantID)
	if err != nil {
		return Shown{}, err
	}
	providers, err := s.d.Providers.Offered(ctx)
	if err != nil {
		return Shown{}, fmt.Errorf("reading the providers of a project: %w", err)
	}
	return Shown{
		Rule: rule,
		Ways: keeping(identity.ProjectOf(ctx).Ways.Allowed, func(way string) bool {
			return way != identity.WayRecoveryCode
		}),
		Providers:       providers,
		AdminsMayChange: keeping(ruleFields(), func(name string) bool { return isChangeable(name, rule.AdminsMayChange) }),
	}, nil
}

// ShutOut counts who could not come in under the rule a company has, if only these of its own sign-ins were on. A
// connection that is to go is judged by it, with the count a try of a rule gives. The caller holds the rule.
//
// An owner who may come in past the rule counts as shut out: that door is for repairs and not for work.
func (s *Service) ShutOut(ctx context.Context, tenantID string, left []identity.SignInConnection) (int, error) {
	rule, err := s.Of(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	visitors, err := s.d.Visitors.OfTenant(ctx, tenantID, left)
	if err != nil {
		return 0, fmt.Errorf("reading the people of a company: %w", err)
	}
	members, guests, _ := inside(visitors, rule, rule)
	return members + guests, nil
}
