package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// asked is one call as the decision sees it: what it asks, who calls, and what the request names.
type asked struct {
	procedure string
	rule      identity.Rule
	caller    identity.Caller
	named     identity.Named
	// credentialKind is the kind of the machine credential that calls, and empty for anybody else.
	credentialKind string
	// projectID is the project the token is for.
	projectID string
	host      Host
}

// facts are what was read for one call. Beside what the contract of the gate calls Seen, they hold what a decision
// needs to say no in the right words.
type facts struct {
	identity.Seen
	// CallerRole and CallerDuties are the caller's in the tenant of their token while their place there is open, and
	// CallerHasPlace says there is a place, open or not. For whoever leaves a tenant from their own space it is that
	// tenant's, and no role comes with it. CallerPastRule says that the tenant lets its owner of that name in past its
	// rule. CallerProjectRole is their role in the token's project.
	CallerRole        string
	CallerDuties      []string
	CallerHasPlace    bool
	CallerPastRule    bool
	CallerProjectRole string
	// TenantKnown says there is a tenant of that id in the token's project.
	TenantKnown bool
	// TargetNonHuman says that a non-human identity is among whom the request means, and TargetProjectRole is the highest
	// role in the project that any of them has.
	TargetNonHuman    bool
	TargetProjectRole string
	// NonHumanKnown says there is an identity of that id in the token's project.
	NonHumanKnown bool
	// PlatformAdmin says the caller holds that role in the staff project.
	PlatformAdmin bool
	// HoldUntilMs is when the session's recovery hold ends, where it is in one.
	HoldUntilMs int64
}

// ruleOf returns the row of a call. One without a row is a fault, and nobody passes.
func (s *Service) ruleOf(procedure string) (identity.Rule, error) {
	rule, ok := s.asks[procedure]
	if !ok {
		return identity.Rule{}, fmt.Errorf("no row says what the call %q asks", procedure)
	}
	return rule, nil
}

// read reads the facts of one call, in one query, or none where the row needs none. An address the call names is put
// into the form it is kept in first, by whoever keeps addresses.
func (s *Service) read(ctx context.Context, a asked) (facts, error) {
	address, err := s.addressValues(ctx, a)
	if err != nil {
		return facts{}, fmt.Errorf("reading the address %s names: %w", a.procedure, err)
	}
	ways, now := identity.ProjectOf(ctx).Ways, s.now()
	q := wants(a, address, now, ways.Times.RecoveryHoldDays)
	if asksNothing(q) {
		return facts{}, nil
	}
	row, err := s.reads.Row(ctx, q)
	if err != nil {
		return facts{}, fmt.Errorf("reading what decides %s: %w", a.procedure, err)
	}
	f, err := factsOf(a, row, ways.DefaultRule, now, ways.Times.RecoveryHoldDays)
	if err != nil {
		return facts{}, fmt.Errorf("reading what decides %s: %w", a.procedure, err)
	}
	if !f.InHold {
		return f, nil
	}
	// A way that needs no wait may have been proved in the same session, and which ones end a hold is the door's to know.
	held, err := s.sessions.Held(ctx, a.caller.SID)
	if err != nil {
		return facts{}, fmt.Errorf("reading whether the session that calls %s is held: %w", a.procedure, err)
	}
	if !held {
		f.InHold, f.HoldUntilMs = false, 0
	}
	return f, nil
}

// addressValues returns what the address a request names may be kept as, where the row compares its holder with the
// caller. It is read as the handler reads it, so that no other spelling of it is a way round.
func (s *Service) addressValues(ctx context.Context, a asked) ([]string, error) {
	if !a.rule.Over || a.named.UserID != "" || a.named.Address == "" {
		return nil, nil
	}
	name, err := s.addresses.Typed(ctx, identity.KindEmail, a.named.Address)
	if err != nil {
		return nil, err
	}
	return s.addresses.Values(ctx, name)
}

// wants says what to read for one call. The zero query reads nothing.
//
// A field is filled only where the row compares it and the request names it, so a call that needs no more than its
// token costs no query. How the caller stands is read with whatever else is, and by itself where the row compares it.
func wants(a asked, address []string, nowMs int64, holdDays int) store.GateQuery {
	var q store.GateQuery
	if a.rule.Ask == identity.AskNothing {
		return q
	}
	if !a.rule.Held && a.caller.SID != "" {
		q.SID, q.HoldAfterMs = a.caller.SID, nowMs-holdMs(holdDays)
	}
	if comparesTenant(a.rule) && a.named.TenantID != "" {
		q.TenantID, q.DomainIDs = a.named.TenantID, a.named.DomainIDs
		q.InvitationID, q.ConnectionID = a.named.InvitationID, a.named.ConnectionID
	}
	if a.rule.Ask == identity.AskItsOwner && a.named.TenantID == "" && a.named.NonHumanID != "" {
		// Such a request says only which identity it is about, and a tenant's people reach their tenant's alone.
		q.TenantID = a.caller.Claims.Tenant
	}
	if a.rule.Over && ofTokensProject(a) {
		q.HumanID = a.named.UserID
		if q.HumanID == "" {
			q.AddressValues = address
		}
	}
	if a.rule.Ask == identity.AskItsOwner || a.rule.Owns || a.rule.Reach && ofTokensProject(a) {
		q.NonHumanID = a.named.NonHumanID
	}
	if a.rule.Guardian != "" {
		q.ChildID = a.named.ChildUserID
	}
	ofProject := a.rule.Ask == identity.AskProject || a.rule.Ask == identity.AskOperator
	if ofProject && a.caller.UserID != "" {
		q.NamedProjectID = a.named.ProjectID
	}
	if (ofProject || a.rule.Reach) && a.caller.UserID != "" {
		q.PlatformAdmin = ofStaffProject(a)
	}
	if asksNothing(q) && (a.caller.UserID == "" || !comparesCaller(a.rule)) {
		return q
	}
	q.ProjectID, q.CallerID, q.CallerTenantID = a.projectID, a.caller.UserID, a.caller.Claims.Tenant
	if leavesFromOwnSpace(a) {
		q.CallerTenantID = a.named.TenantID
	}
	q.AdminRoles = byNonHuman(a)
	return q
}

// comparesCaller says whether a row looks at the caller's own role, in a tenant or in the project.
func comparesCaller(rule identity.Rule) bool {
	switch rule.Ask {
	case identity.AskTenant, identity.AskItsOwner, identity.AskProject:
		return true
	default:
		return rule.Role != "" || rule.ProjectRole != ""
	}
}

// asksNothing says whether there is nothing to read.
func asksNothing(q store.GateQuery) bool { return reflect.ValueOf(q).IsZero() }

// comparesTenant says whether a row looks at the tenant a request names.
func comparesTenant(rule identity.Rule) bool {
	return rule.Ask == identity.AskTenant || rule.Ask == identity.AskItsOwner || rule.Latent || rule.Staff ||
		rule.Ask == identity.AskOwnSpace && rule.Role != ""
}

// ofTokensProject says whether whom a request names is in the project of the token. Another project's accounts are out
// of reach of the token's, and none of them stands above an admin of that project: its owner is an account of the
// console.
func ofTokensProject(a asked) bool {
	return a.named.ProjectID == "" || a.named.ProjectID == a.projectID
}

// holdMs is how long a recovery hold is.
func holdMs(days int) int64 { return int64(days) * (24 * time.Hour).Milliseconds() }

// factsOf turns the row that was read into what the decision compares. It fails where the project's default rule is
// needed and cannot be read.
func factsOf(a asked, row store.GateRow, defaultRule []byte, nowMs int64, holdDays int) (facts, error) {
	f := facts{
		Seen: identity.Seen{
			TenantState: tenantState(row.TenantStatus), HasMembers: row.HasMembers,
			Elsewhere:    row.Elsewhere,
			ManagesChild: row.Manages, AwaitsConsent: row.AwaitsParent,
			NonHumanOwner: row.IdentityOwner, NonHumanTenant: row.IdentityTenant,
			ProjectRole: row.ProjectRole, AdminRolesAllowed: row.AdminRoles,
		},
		TenantKnown:   row.TenantStatus != "",
		NonHumanKnown: row.IdentityID != "", PlatformAdmin: row.PlatformAdmin,
	}
	f.stands(a, row, nowMs)
	f.means(row.Accounts, row.InvitedRole)
	if f.NonHumanKnown {
		ownRole := projectRole(a, f)
		if isPlatformAdmin(a, f) {
			ownRole = identity.RoleOwner
		}
		f.NonHumanOutranks = outranks(ownRole, placesNow(a, f, row.Places, nowMs), row.IdentityRole)
		f.SuspendedFromAbove = identity.NonHumanIdentityAuthority(row.SuspendedAuthority).Outranks(authorityOver(a, f))
	}
	if row.HoldStartedAtMs > 0 {
		if until := row.HoldStartedAtMs + holdMs(holdDays); until > nowMs {
			f.InHold, f.HoldUntilMs = true, until
		}
	}
	if !a.rule.Owns {
		return f, nil
	}
	var err error
	f.MayAddNonHuman, err = mayAdd(row.MayAdd, defaultRule)
	return f, err
}

// stands is how the caller stands as the database has it at this moment, and not as their token says. So a role, a duty
// and a place that was taken from them counts for nothing at once, and one they were given counts at once too. A token
// for no tenant brings no role in one, whatever place was read.
func (f *facts) stands(a asked, row store.GateRow, nowMs int64) {
	if row.CallerRole == identity.RoleAdmin { // No other role of an account runs anything in its project.
		f.CallerProjectRole = row.CallerRole
	}
	place := row.CallerPlace
	if place == nil {
		return
	}
	f.CallerHasPlace = true
	if place.Open && !hasEnded(place.EndsAtMs, nowMs) && a.caller.Claims.Tenant != "" {
		f.CallerRole, f.CallerDuties, f.CallerPastRule = place.Role, place.Duties, place.PastRule
	}
}

// hasEnded says whether a place that ends by itself has. It stays in the table as an active one until somebody closes it.
func hasEnded(endsAtMs, nowMs int64) bool { return endsAtMs != 0 && endsAtMs <= nowMs }

// means puts together everybody a request means, as one somebody above whom the caller has to stand: the highest role
// of any of them in the tenant and in the project, and of admins the duties of all. So whoever may act on that one may
// act on each. An invitation says no duties, so one for an admin counts as with all of them.
func (f *facts) means(accounts []store.GateAccount, invitedRole string) {
	for _, account := range accounts {
		f.TargetNonHuman = f.TargetNonHuman || account.Kind == identity.UserKindNonHuman
		if above(account.ProjectRole, f.TargetProjectRole) {
			f.TargetProjectRole = account.ProjectRole
		}
		f.meansPlace(account.PlaceRole, account.PlaceDuties)
	}
	f.meansPlace(invitedRole, nil)
}

// meansPlace adds one place in the tenant to those a request means.
func (f *facts) meansPlace(role string, duties []string) {
	switch {
	case above(role, f.TargetRole):
		f.TargetRole, f.TargetDuties = role, duties
	case role != identity.RoleAdmin || f.TargetRole != identity.RoleAdmin:
	case len(duties) == 0 || len(f.TargetDuties) == 0:
		f.TargetDuties = nil
	default:
		f.TargetDuties = append(slices.Clip(f.TargetDuties), duties...)
	}
}

// tenantState is a tenant's status in the words of the gate. A tenant that is not there has none.
func tenantState(status string) string {
	if status == "claimed" {
		return tenantIsLive
	}
	return status
}

// placesNow are the places of an identity beside the caller's roles. In the tenant of the token the caller has the role
// that everything else in the decision counts, and in any other the one that was read, until it ends.
func placesNow(a asked, f facts, read []store.GatePlace, nowMs int64) []store.GatePlace {
	places := slices.Clone(read)
	for i := range places {
		place := &places[i]
		switch {
		case place.TenantID == a.caller.Claims.Tenant:
			place.CallerRole, place.CallerDuties = roleInTenant(a, f)
		case hasEnded(place.CallerEndsAtMs, nowMs):
			place.CallerRole, place.CallerDuties = "", nil
		}
	}
	return places
}

// authorityOver is the standing in which the caller would wake the identity that was read, the highest they have. One
// that is not theirs to manage they have none over.
func authorityOver(a asked, f facts) identity.NonHumanIdentityAuthority {
	role, duties := roleInTenant(a, f)
	switch {
	case isPlatformAdmin(a, f):
		return identity.NonHumanIdentityAuthorityOperator
	case holds(projectRole(a, f), identity.RoleAdmin):
		return identity.NonHumanIdentityAuthorityProjectAdmin
	case f.NonHumanTenant != "" && f.NonHumanTenant == a.caller.Claims.Tenant && hasDuty(role, duties, identity.DutyNonHuman):
		return identity.NonHumanIdentityAuthorityTenantAdmin
	case f.NonHumanOwner != "" && f.NonHumanOwner == a.caller.UserID:
		return identity.NonHumanIdentityAuthorityOwner
	default:
		return identity.NonHumanIdentityAuthorityNone
	}
}

// mayAdd is who may bring an identity of their own into a tenant: what its rule says or, where it says nothing, what
// the project's default does. Where neither says a word it is the owners and admins, as in the rule a tenant is shown.
// A word that is none of the three lets nobody.
func mayAdd(ofTenant string, defaultRule []byte) (string, error) {
	word := ofTenant
	if word == "" && len(defaultRule) > 0 {
		var rule struct {
			NonHuman identity.NonHumanRule `json:"non_human"`
		}
		if err := json.Unmarshal(defaultRule, &rule); err != nil {
			return "", fmt.Errorf("reading ways.default_rule: %w", err)
		}
		word = rule.NonHuman.MayAdd
	}
	switch word {
	case "":
		return identity.NonHumanAddOwnersAdmins, nil
	case identity.NonHumanAddMembers, identity.NonHumanAddOwnersAdmins:
		return word, nil
	default:
		return identity.NonHumanAddNobody, nil
	}
}
