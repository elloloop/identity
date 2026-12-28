package apps

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
)

// Opened is an Opening with the line that fitted, which the opening hangs on.
type Opened struct {
	identity.Opening
	Line identity.AppAccess
	// Name is what the app is called. Only an opening that is about to be written has it.
	Name string
}

// Open says whether somebody may open an app now, and as what. It reads nothing: token, v and groups are what the
// caller read, v at the door of the app's owner and groups by id. Proofs made before sinceMs do not count, for an app
// that asked for a newer sign-in.
func Open(a identity.App, lines []identity.AppAccess, token identity.Claims, v identity.Visitor, groups []string, sinceMs int64) Opened {
	if !mayOpenApps(token, v) {
		return Opened{}
	}
	if shut := closed(a, v); shut != "" {
		return Opened{Opening: identity.Opening{Door: shut}}
	}
	role := token.Role
	if a.TenantID != "" {
		role = v.Membership.Role
	}
	line, fits := fitting(lines, v.UserID, role, groups)
	o := Opened{Line: line, Opening: identity.Opening{
		Missing:     asks(a, v, sinceMs),
		Fits:        fits,
		AppRole:     line.AppRole,
		Address:     knownBy(a, v),
		ExpiresAtMs: endsAt(a, v),
	}}
	if len(o.Missing) > 0 && len(ownersDoor(a, v)) > 0 {
		o.Door = door.MoreProofNeeded
	}
	o.MayOpen = o.Door == "" && len(o.Missing) == 0 && fits
	return o
}

// ownersDoor says what is missing at the door of whoever owns an app: its company's, or the person's own space for an
// app of the project.
func ownersDoor(a identity.App, v identity.Visitor) identity.Missing {
	if a.TenantID != "" {
		return door.New().Company(v)
	}
	return door.New().OwnSpace(v)
}

// mayOpenApps says whether an account opens other apps at all. Only a person who manages their own account does, and not
// by a token they got to come in past a company's rule.
func mayOpenApps(token identity.Claims, v identity.Visitor) bool {
	return token.Kind == identity.ClaimPerson && !v.ManagedChild && !token.BreakGlass
}

// closed says why the door of the app's owner stays shut whatever is proved, or "". A visitor who stands at another door
// than the owner's is a fault of the caller, and is answered as somebody who does not belong there.
func closed(a identity.App, v identity.Visitor) string {
	if v.Membership.TenantID != a.TenantID {
		return door.NotAMember
	}
	if a.TenantID == "" {
		return ""
	}
	return door.Closed(v)
}

// roleOrder are the roles a line may ask for, the least first. A project has the last two of them.
var roleOrder = []string{identity.RoleGuest, identity.RoleMember, identity.RoleAdmin, identity.RoleOwner}

// fitting returns the first line that fits somebody. Lines are an ordered list, so a line for a few stands before one
// for all. The order is the one the owner gave them, whatever order they were read in.
func fitting(lines []identity.AppAccess, userID, role string, groups []string) (identity.AppAccess, bool) {
	inOrder := slices.SortedStableFunc(slices.Values(lines), func(a, b identity.AppAccess) int {
		return cmp.Compare(a.Position, b.Position)
	})
	for _, line := range inOrder {
		if fitsLine(line, userID, role, groups) {
			return line, true
		}
	}
	return identity.AppAccess{}, false
}

// fitsLine says whether one line is about somebody. One that names nobody fits nobody, and neither does one of a kind that
// is not known.
func fitsLine(line identity.AppAccess, userID, role string, groups []string) bool {
	if line.WhoKind == WhoEveryone {
		return true
	}
	if line.Who == "" {
		return false
	}
	switch line.WhoKind {
	case WhoGroup:
		return slices.Contains(groups, line.Who)
	case WhoRole:
		least := slices.Index(roleOrder, line.Who)
		return least >= 0 && slices.Index(roleOrder, role) >= least
	case WhoHuman:
		return line.Who == userID
	default:
		return false
	}
}

// knownBy returns the one address the app's owner knows somebody by: for a company's app the one they belong to it by, and
// for a project's their main one. It is "" where there is none to tell: they belong by a phone, it does not stand
// (identity.Identifier.Stands), the project keeps only a digest of it, or it keeps addresses out of tokens.
func knownBy(a identity.App, v identity.Visitor) string {
	if !v.Project.AddressInTokens {
		return ""
	}
	for _, i := range v.Identifiers {
		if !i.Stands(v.ControlledBy[i.ID]) {
			continue
		}
		if a.TenantID == "" && i.Kind == identity.KindEmail && i.IsMain {
			return i.Address
		}
		if a.TenantID != "" && i.ID == v.Membership.IdentifierID {
			return belongingAddress(i)
		}
	}
	return ""
}

// belongingAddress is the address an identifier names, as the company and its other apps read it. It is "" for a phone,
// for a username, and for an address of which only a digest is kept.
func belongingAddress(i identity.Identifier) string {
	switch i.Kind {
	case identity.KindEmail, identity.KindProvider, identity.KindCompany:
		return i.OnMainDomain()
	default:
		return ""
	}
}

// endsAt returns when an opening made now is over: the app's own time, and never later than the place in the company ends
// or its rule asks for a newer proof. Where the app asks for two steps, that is when the first of the two is too old.
func endsAt(a identity.App, v identity.Visitor) int64 {
	ends := v.NowMs + int64(a.SessionSeconds)*1000
	if a.TenantID == "" {
		return ends
	}
	for _, moment := range []int64{v.Membership.EndsAtMs, door.Until(stricter(a, v, 0))} {
		if moment > 0 {
			ends = min(ends, moment)
		}
	}
	return ends
}

// asks returns what is missing for an app: all that its owner's door asks, and on top the app's two steps and the
// freshness the app or its request wants. It is never less than the door asks, and the door's own steps come first.
func asks(a identity.App, v identity.Visitor, sinceMs int64) identity.Missing {
	if a.FreshSeconds > 0 {
		sinceMs = max(sinceMs, v.NowMs-int64(a.FreshSeconds)*1000)
	}
	strict := stricter(a, v, sinceMs)
	missing := ownersDoor(a, strict)
	if a.TenantID == "" && a.TwoSteps && len(missing) == 0 {
		return ownSecondStep(strict)
	}
	return missing
}

// stricter returns the visitor as an app sees them: without the proofs that are too old for it, without a visit made
// past the rule, and at a rule that asks for two steps where the app does. v is not changed.
//
// The one proof of a session from before proofs were kept is of no known age, so it is too old wherever age is asked.
func stricter(a identity.App, v identity.Visitor, sinceMs int64) identity.Visitor {
	if sinceMs > 0 {
		var fresh []identity.SessionProof
		for _, p := range v.Proofs {
			if p.Way != identity.WayEarlier && p.ProvedAtMs >= sinceMs {
				fresh = append(fresh, p)
			}
		}
		v.Proofs = fresh
	}
	v.Visit.GlassBrokenAtMs = 0
	if a.TenantID == "" || !a.TwoSteps {
		return v
	}
	v.Rule.Members = withTwoSteps(v.Rule.Members)
	v.Rule.Guests = withTwoSteps(v.Rule.Guests)
	// Without one of their own, these two are asked what the members are.
	if isSet(v.Rule.Children) {
		v.Rule.Children = withTwoSteps(v.Rule.Children)
	}
	if isSet(v.Rule.Ours) {
		v.Rule.Ours = withTwoSteps(v.Rule.Ours)
	}
	v.Rule.Groups = door.EachGroup(v.Rule.Groups, withTwoSteps)
	return v
}

// isSet says whether a company has a rule of its own in a column: a null one is none.
func isSet(raw json.RawMessage) bool {
	value := bytes.TrimSpace(raw)
	return len(value) > 0 && !bytes.Equal(value, []byte("null"))
}

// withTwoSteps returns a door's rule that asks for two steps beside all it asked for. One that cannot be read comes
// back as it is, and opens for nobody.
func withTwoSteps(raw json.RawMessage) json.RawMessage {
	rule, err := door.Read(raw)
	if err != nil {
		return raw
	}
	rule.TwoSteps = true
	asking, err := json.Marshal(rule)
	if err != nil {
		// It is no JSON, so the door reads no rule in it and opens for nobody.
		return json.RawMessage("{")
	}
	return asking
}

// secondSteps are the ways that make a second step, in the order they are offered. A project has recovery codes where it
// has authenticators, as one stands in for the other.
var secondSteps = []struct{ way, kind, allowedBy string }{
	{identity.WayPasskey, door.HeldPasskey, identity.WayPasskey},
	{identity.WayAuthenticator, door.HeldAuthenticator, identity.WayAuthenticator},
	{identity.WayRecoveryCode, door.HeldRecoveryCodes, identity.WayAuthenticator},
}

// ownSecondStep returns the second step a person still owes in their own space, for an app of the project that asks for
// two, or nil. Their own space itself never asks for it.
//
// It is offered by what they have of their own. An account that has only one company's ways is opened by those, so there
// they are what it is offered by. Whoever has none may add one the project has.
//
// A passkey that was shown and not unlocked may be one that never can be. So whatever else signs them in makes two steps
// with it and is offered beside it, and another way may be added.
func ownSecondStep(v identity.Visitor) identity.Missing {
	counted := door.CountedOwn(v)
	if door.Two(counted) {
		return nil
	}

	var held, toAdd []identity.Need
	touched := slices.ContainsFunc(counted, func(p identity.SessionProof) bool { return p.Way == identity.WayPasskey })
	if touched {
		held = signsIn(v)
	}
	enough := false
	ways, noneOwn := door.Ways(v), door.OwnWays(v) == 0
	for _, step := range secondSteps {
		if !slices.Contains(v.Project.Allowed, step.allowedBy) {
			continue
		}
		has := slices.ContainsFunc(ways, func(way door.Held) bool {
			return way.Kind == step.kind && way.Live && (way.Own || (noneOwn && way.TenantID != ""))
		})
		if has {
			if !slices.ContainsFunc(held, func(option identity.Need) bool { return option.Way == step.way }) {
				held = append(held, identity.Need{Way: step.way})
			}
			enough = enough || !touched || step.way != identity.WayPasskey
		}
		if step.kind != door.HeldRecoveryCodes {
			toAdd = append(toAdd, identity.Need{Way: step.way, Add: true})
		}
	}
	if !enough {
		held = append(held, toAdd...)
	}
	if len(held) == 0 {
		return door.Never()
	}
	return identity.Missing{held}
}

// signsIn are the ways that open a person's own space, each as an option. The space is open to them already.
func signsIn(v identity.Visitor) []identity.Need {
	v.Proofs = nil
	missing := door.New().OwnSpace(v)
	if len(missing) == 0 {
		return nil
	}
	return slices.Clone(missing[0])
}
