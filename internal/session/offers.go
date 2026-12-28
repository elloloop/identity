package session

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// known is what options are made from: how companies are shown, by id, the company of each connection, and the
// account's identifiers and attached logins by id, with which of those the reader may be shown.
type known struct {
	tenants     map[string]identity.ShownTenant
	connections map[string]string
	names       map[string]shownName
	// own are the steps that open the person's own space, which come before an option that adds something, as nothing
	// can be added while it is closed. Empty where it is open, and where nobody is signed in.
	own identity.Missing
}

// shownName is one address or number of an account. Value is empty where only a digest of it is kept, and then its
// domain is all there is. MayShow is whether the reader may see its two ends.
type shownName struct {
	kind    string
	value   string
	domain  string
	mayShow bool
}

// Steps turns what is missing into the options a page shows: names, marks and addresses with their middle hidden, and
// of those only what the caller's session may know.
//
// Where nobody is signed in, and for the ways of another account than the caller's, no option names an address or a
// number: the person types it. So neither the first step of a sign-in nor a proof of an address that somebody else
// holds says what else an account is known by.
func (s *Service) Steps(ctx context.Context, userID string, missing identity.Missing) ([]identity.Step, error) {
	if len(missing) == 0 {
		return nil, nil
	}
	caller := identity.CallerOf(ctx)
	if userID == "" || userID != caller.UserID {
		return s.offer(ctx, store.Visiting{}, missing)
	}
	v, err := s.live(ctx, caller.SID, "")
	if err != nil {
		return nil, err
	}
	return s.offer(ctx, *v, missing)
}

// offer makes the options of one visitor's missing steps.
func (s *Service) offer(ctx context.Context, v store.Visiting, missing identity.Missing) ([]identity.Step, error) {
	k, err := s.knows(ctx, v, []identity.Missing{missing})
	if err != nil {
		return nil, err
	}
	return optionsOf(missing, k), nil
}

// knows reads what the options for some needs are made from, and how these companies are shown beside them, with one
// read of the companies however many there are. The needs may be of many doors. person is the session at any of them:
// without a session the options name no address and no number.
func (s *Service) knows(ctx context.Context, person store.Visiting, missing []identity.Missing, tenantIDs ...string) (known, error) {
	var k known
	asked := missing
	if person.Session.SID != "" {
		own := s.door.OwnSpace(person.Visitor)
		k.names = shownNames(person, len(own) == 0)
		if slices.ContainsFunc(missing, asksToAdd) {
			k.own = own
			asked = append(slices.Clone(missing), own)
		}
	}
	var err error
	if k.connections, err = s.connectionTenants(ctx, person, asked); err != nil {
		return known{}, err
	}
	ids := slices.AppendSeq(slices.Clone(tenantIDs), maps.Values(k.connections))
	slices.Sort(ids)
	if k.tenants, err = s.d.Looks.Shown(ctx, slices.Compact(ids)...); err != nil {
		return known{}, fmt.Errorf("reading how the companies of a session are shown: %w", err)
	}
	return k, nil
}

// asksToAdd says whether a step can only be met by adding something first.
func asksToAdd(missing identity.Missing) bool {
	return slices.ContainsFunc(missing, addsOnly)
}

// addsOnly says whether the person has nothing yet that would meet a step.
func addsOnly(step []identity.Need) bool {
	return len(step) > 0 && !slices.ContainsFunc(step, func(need identity.Need) bool { return !need.Add })
}

// shownNames are the account's addresses and numbers by id, with those that are only attached to it, and whether the
// session may see each.
func shownNames(v store.Visiting, own bool) map[string]shownName {
	names := make(map[string]shownName, len(v.Identifiers)+len(v.Attached))
	for _, i := range v.Identifiers {
		name := nameOf(i)
		name.mayShow = mayKnowName(v, own, i.ID)
		names[i.ID] = name
	}
	for _, login := range v.Attached {
		names[login.ID] = shownName{kind: login.Kind, value: login.Value, mayShow: mayKnowName(v, own, login.ID)}
	}
	return names
}

// nameOf is what an identifier says to a person: an address or a username on its company's main domain, a number, or the
// address an account at a provider or a company names, as what such an account is known by there means nothing to a
// reader. Where only a digest of an address is kept its domain is all there is.
func nameOf(i identity.Identifier) shownName {
	name := shownName{kind: i.Kind, value: i.Value, domain: i.Domain}
	switch i.Kind {
	case identity.KindEmail, identity.KindUsername:
		name.value = i.OnMainDomain()
	case identity.KindProvider, identity.KindCompany:
		name.kind, name.value = identity.KindEmail, i.OnMainDomain()
	}
	return name
}

// connectionTenants says whose the companies' sign-ins among some needs are. Those of the person's own addresses are
// known with the person, and only the others are read.
func (s *Service) connectionTenants(ctx context.Context, person store.Visiting, missing []identity.Missing) (map[string]string, error) {
	theirs := make(map[string]string, len(person.Connections))
	for identifierID, connectionID := range person.Connections {
		theirs[connectionID] = person.ControlledBy[identifierID]
	}
	tenants := map[string]string{}
	var others []string
	for _, step := range slices.Concat(missing...) {
		for _, need := range step {
			if need.Way != identity.WayCompany {
				continue
			}
			if tenantID := theirs[need.Source]; tenantID != "" {
				tenants[need.Source] = tenantID
			} else if !slices.Contains(others, need.Source) {
				others = append(others, need.Source)
			}
		}
	}
	found, err := s.d.Visitors.ConnectionTenants(ctx, others)
	if err != nil {
		return nil, fmt.Errorf("reading whose the sign-ins of a step are: %w", err)
	}
	maps.Copy(tenants, found)
	return tenants, nil
}

// optionsOf turns the steps of one door into options, in the order of the door.
//
// The steps that open the person's own space come before the first that only something new would meet, unless they are
// asked for already, so a page never offers to add a passkey to a session that may add nothing.
//
// Where nothing would meet a step, or something is to be added and nothing opens the person's own space, the answer is
// the one step without an option: the page says that nothing they have would do. No steps at all say that it is open.
func optionsOf(missing identity.Missing, k known) []identity.Step {
	if len(missing) == 0 {
		return nil
	}
	if door.IsNever(missing) {
		return stepsOf(door.Never(), k)
	}
	steps := stepsOf(missing, k)
	first := slices.IndexFunc(missing, addsOnly)
	if first < 0 || len(k.own) == 0 {
		return steps
	}
	if door.IsNever(k.own) {
		return stepsOf(door.Never(), k)
	}
	var opening []identity.Step
	for _, step := range stepsOf(k.own, k) {
		at := slices.IndexFunc(steps, func(other identity.Step) bool { return reflect.DeepEqual(step, other) })
		if at >= 0 && at < first {
			continue
		}
		if at > first {
			steps = slices.Delete(steps, at, at+1)
		}
		opening = append(opening, step)
	}
	return slices.Insert(steps, first, opening...)
}

// stepsOf makes the options of each step, two that read the same once.
func stepsOf(missing identity.Missing, k known) []identity.Step {
	steps := make([]identity.Step, 0, len(missing))
	for _, needs := range missing {
		step := make(identity.Step, 0, len(needs))
		for _, need := range needs {
			made := option(need, k)
			if !slices.ContainsFunc(step, func(other identity.Option) bool { return reflect.DeepEqual(made, other) }) {
				step = append(step, made)
			}
		}
		steps = append(steps, step)
	}
	return steps
}

// option is one way as a page offers it. It has a name where the page needs one: a provider's, or the company's whose
// own sign-in it is, with its mark. For a code or a passkey the page has its own words.
//
// The address or number is named only where the session may know it. Where only a digest of it is kept it has to be
// typed, so its domain is shown and its id is not told. An option without either is for the caller to type the whole.
func option(need identity.Need, k known) identity.Option {
	made := identity.Option{Need: need}
	switch need.Way {
	case identity.WayProvider:
		made.Name = providerName(need.Source)
	case identity.WayCompany:
		tenant := k.tenants[k.connections[need.Source]]
		made.Name, made.LogoURL = tenant.Name, tenant.LogoURL
	}
	name := k.names[need.IdentifierID]
	switch {
	case !name.mayShow:
		made.IdentifierID = ""
	case name.value != "":
		made.Shown = identity.Hidden(name.kind, name.value)
	case name.domain != "":
		made.IdentifierID, made.Shown = "", name.domain
	}
	return made
}

// providerName is what a provider calls itself, or the word the project knows it by where it is none of these.
func providerName(source string) string {
	names := map[string]string{"google": "Google", "apple": "Apple", "microsoft": "Microsoft", "github": "GitHub", "x": "X"}
	return cmp.Or(names[source], source)
}

// mayKnowName says whether a session may see the ends of one of the account's addresses or numbers.
//
// With the person's own space open it may see every one of theirs. Else it sees only what it has proved: an address on
// a company's domain is not shown to a session that another company opened, and neither is the person's own. A phone or
// an address a company attached is shown to a session that company's own ways opened as well, as the company put it
// there.
func mayKnowName(v store.Visiting, own bool, identifierID string) bool {
	if own {
		return true
	}
	attachedBy := ""
	for _, login := range v.Attached {
		if login.ID == identifierID {
			attachedBy = login.TenantID
		}
	}
	return slices.ContainsFunc(v.Proofs, func(p identity.SessionProof) bool {
		named := nameProved(p)
		return (named != "" && named == identifierID) || (attachedBy != "" && companyShown(v, p) == attachedBy)
	})
}

// nameProved is the address, number or account elsewhere a proof was made with, or empty for one of the account itself.
// The name a password was typed with is none: whoever knows a password has not shown that a mailbox is theirs.
func nameProved(p identity.SessionProof) string {
	switch p.Way {
	case identity.WayEmailCode, identity.WayPhoneCode, identity.WayProvider, identity.WayCompany:
		return p.IdentifierID
	default:
		return ""
	}
}

// companyShown is the company whose way a proof says who somebody is by, or empty for one of the person's own: the
// company that attached the login, whose domain the address is on, or whose way the password, the passkey or the address
// counts as. A second step says nothing by itself, so it is nobody's here. How a session from before proofs were kept was
// opened is not known, but where all the ways of the account are one company's it was one of those.
func companyShown(v store.Visiting, p identity.SessionProof) string {
	kind, id := "", ""
	switch p.Way {
	case identity.WayEarlier:
		return door.HeldBy(v.Visitor)
	case identity.WayPassword:
		kind = door.HeldPassword
	case identity.WayPasskey:
		kind, id = door.HeldPasskey, p.CredentialID
	default:
		id = nameProved(p)
		if id == "" {
			return ""
		}
		kind = door.HeldIdentifier
		for _, login := range v.Attached {
			if login.ID == id {
				return login.TenantID
			}
		}
		if tenantID := v.ControlledBy[id]; tenantID != "" {
			return tenantID
		}
	}
	for _, mark := range v.UnderTenant {
		if mark.Kind == kind && mark.CredentialID == id {
			return mark.TenantID
		}
	}
	return ""
}
