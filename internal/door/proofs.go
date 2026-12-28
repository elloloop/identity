package door

import (
	"cmp"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// standing is a proof of the session that still means something, and whose way it was made with. TenantID is empty for
// one of the person's own, and for one that is nobody's. Own tells those two apart.
type standing struct {
	identity.SessionProof
	TenantID string
	Own      bool
	// AttachedAt is the company of the attached login it was made with. Such a proof counts at that company only.
	AttachedAt string
	// Identifier is what it was made with, and is nil for a proof of the account itself.
	Identifier *identity.Identifier
}

// Counted are the proofs that count at the company's door, in the order they were made: what its token may say of how
// and when they signed in. The newest of the person's own is among them where the rule asks for one. At a door that is
// closed whatever they prove, or whose rule cannot be read, none counts.
func Counted(v identity.Visitor) []identity.SessionProof {
	rule, err := RuleFor(v)
	if err != nil || Closed(v) != "" {
		return nil
	}
	counted := countedAt(v, rule)
	if rule.OwnWayToo {
		counted = withNewest(counted, ownProofs(v))
	}
	return sessionProofs(counted)
}

// CountedOwn are the proofs that count in the person's own space, in the order they were made: those of their own ways,
// and an authenticator or a recovery code of their own beside one of them. Where the account has no way of its own,
// they are the companies' that opened it. So a token never says that a company's code was a sign-in in a space of the
// person's own.
func CountedOwn(v identity.Visitor) []identity.SessionProof {
	if OwnWays(v) == 0 {
		if len(Door{}.OwnSpace(v)) > 0 {
			return nil
		}
		return sessionProofs(standingWhere(stands(v), func(p standing) bool { return p.TenantID != "" }))
	}
	first := ownProofs(v)
	if len(first) == 0 {
		return nil
	}
	second := standingWhere(stands(v), func(p standing) bool { return p.Own && p.secondStep() })
	return sessionProofs(asMade(append(first, second...)))
}

// stands reads the session's proofs against what the account still has, and leaves out those that mean nothing any
// more. A proof written at the same moment as its address was taken back, or its passkey removed, is so left out.
func stands(v identity.Visitor) []standing {
	var all []standing
	for _, proof := range v.Proofs {
		if p, ok := standingOf(v, proof); ok {
			all = append(all, p)
		}
	}
	return all
}

// standingOf says whose way a proof was made with, and false where the account has that way no more.
func standingOf(v identity.Visitor, proof identity.SessionProof) (standing, bool) {
	p := standing{SessionProof: proof}
	switch proof.Way {
	case identity.WayEarlier:
		return p, true
	case identity.WayAnonymous:
		// It says who made an account without a name, and nothing once the account has one.
		return p, v.Kind == identity.ClaimAnonymous
	}
	// A proof of the account itself stands by its credential: the name a password was typed with may be taken back.
	if kind, id, ofAccount := credentialOf(proof); ofAccount {
		p.TenantID = markOf(v, kind, id)
		p.Own = p.TenantID == ""
		return p, stillThere(v, kind, id)
	}
	if i := identifierAmong(v.Identifiers, proof.IdentifierID); i != nil {
		p.Identifier = i
		p.TenantID = controllerOf(v, *i)
		p.Own = ownIdentifier(v, *i)
		return p, i.State == identity.IdentifierActive
	}
	login := attachedAmong(v.Attached, proof.IdentifierID)
	if login == nil {
		return p, false
	}
	p.AttachedAt = login.TenantID
	return p, true
}

// credentialOf names the credential a proof was made with, in the words of Held, and says whether it was made with one.
func credentialOf(proof identity.SessionProof) (kind, id string, ofAccount bool) {
	switch proof.Way {
	case identity.WayPassword:
		return HeldPassword, "", true
	case identity.WayPasskey:
		return HeldPasskey, proof.CredentialID, true
	case identity.WayAuthenticator:
		return HeldAuthenticator, "", true
	case identity.WayRecoveryCode:
		return HeldRecoveryCodes, "", true
	default:
		return "", "", false
	}
}

// stillThere says whether the account has a credential. The code just used may have been the last one, so recovery
// codes are there for as long as the authenticator they stand in for.
func stillThere(v identity.Visitor, kind, id string) bool {
	return slices.ContainsFunc(v.Credentials, func(c identity.Credential) bool {
		return (c.Kind == kind && c.ID == id) || (kind == HeldRecoveryCodes && c.Kind == HeldAuthenticator)
	})
}

// secondStep says whether a proof is only ever a second step: it says nothing without a first.
func (p standing) secondStep() bool {
	return p.Way == identity.WayAuthenticator || p.Way == identity.WayRecoveryCode
}

// Proven says whether the session has any proof left that means something. One that has none is over. It asks no rule,
// so a session whose proofs are only too old for a door is still one.
func Proven(v identity.Visitor) bool {
	return len(stands(v)) > 0
}

// ownProofs are the standing proofs that say who somebody is, made with a way of the person's own. An authenticator and
// a recovery code are not among them, as they say nothing without a first step. The one proof of a session from before
// proofs were kept is, only where no company's way can have made it.
func ownProofs(v identity.Visitor) []standing {
	return standingWhere(stands(v), func(p standing) bool {
		if p.Way == identity.WayEarlier {
			return noCompanys(v)
		}
		return p.Own && !p.secondStep()
	})
}

// noCompanys says whether no company has anything of the account's. An address that a company took back counts too, as a
// session from before proofs were kept may have been opened with it.
func noCompanys(v identity.Visitor) bool {
	return len(v.ControlledBy) == 0 && len(v.UnderTenant) == 0
}

// Unplaced says whether nobody can say what a session opens. All it has is the one proof from before proofs were kept, and
// the account has a way of its own and something of a company's, or ways of two companies.
func Unplaced(v identity.Visitor) bool {
	proofs := stands(v)
	if len(proofs) == 0 || slices.ContainsFunc(proofs, func(p standing) bool { return p.Way != identity.WayEarlier }) {
		return false
	}
	if OwnWays(v) > 0 {
		return !noCompanys(v)
	}
	return len(companiesOfAll(v)) > 1
}

// countedAt are the standing proofs that count at this company's door under its rule, in the order they were made.
func countedAt(v identity.Visitor, rule identity.DoorRule) []standing {
	since := freshSince(v, rule)
	return standingWhere(stands(v), func(p standing) bool {
		return p.ProvedAtMs > since && doorTakes(v, rule, p)
	})
}

// doorTakes says whether a rule takes a standing proof, whenever it was made.
func doorTakes(v identity.Visitor, rule identity.DoorRule, p standing) bool {
	if p.Way == identity.WayEarlier {
		return takesAnyWay(v)
	}
	if !slices.Contains(rule.Ways, p.Way) {
		return false
	}
	if p.AttachedAt != "" {
		return attachedStands(v, rule, p.IdentifierID)
	}
	if p.Identifier == nil {
		return takesStepOf(rule, v.Membership.TenantID, p.TenantID)
	}
	if p.Way == identity.WayProvider && !ProviderTaken(rule.Providers, p.Source) {
		return false
	}
	return signsIn(*p.Identifier) &&
		AddressTaken(v, rule, p.IdentifierID) && provedAsAsked(v, p)
}

// takesAnyWay says whether the company's rule names no way itself. Only such a rule takes a session of which nobody
// knows how it was opened.
func takesAnyWay(v identity.Visitor) bool {
	rule, err := asked(v)
	return err == nil && len(rule.Ways) == 0
}

// takesStepOf says whether a step another company controls counts here. One of the person's own and one of this
// company's always do.
func takesStepOf(rule identity.DoorRule, here, owner string) bool {
	return owner == "" || owner == here || rule.TakesOtherTenantsSteps ||
		slices.Contains(rule.TakesStepsOfTenantIDs, owner)
}

// standingWhere returns the proofs that a question is answered yes for, in their order.
func standingWhere(proofs []standing, wanted func(standing) bool) []standing {
	var kept []standing
	for _, p := range proofs {
		if wanted(p) {
			kept = append(kept, p)
		}
	}
	return kept
}

// asMade returns proofs in the order they were made. Those of one moment keep the order they came in.
func asMade(proofs []standing) []standing {
	slices.SortStableFunc(proofs, func(a, b standing) int { return cmp.Compare(a.ProvedAtMs, b.ProvedAtMs) })
	return proofs
}

// withNewest adds the newest of some proofs to others, unless it is among them.
func withNewest(proofs, some []standing) []standing {
	if len(some) == 0 {
		return proofs
	}
	newest := slices.MaxFunc(some, func(a, b standing) int { return cmp.Compare(a.ProvedAtMs, b.ProvedAtMs) })
	if slices.ContainsFunc(proofs, func(p standing) bool { return p.SessionProof == newest.SessionProof }) {
		return proofs
	}
	return asMade(append(proofs, newest))
}

// sessionProofs returns the proofs as the session keeps them.
func sessionProofs(proofs []standing) []identity.SessionProof {
	var all []identity.SessionProof
	for _, p := range proofs {
		all = append(all, p.SessionProof)
	}
	return all
}
