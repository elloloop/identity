package door

import (
	"encoding/json"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// stepsPart is one of the short lists' entries that every visitor of TestEveryDoorAgreesWithItself is made of.
type stepsPart struct {
	name string
	with stepsWith
}

// stepsProofs is a set of proofs, made some milliseconds ago.
type stepsProofs struct {
	name string
	made func(agoMs int64) stepsWith
}

// stepsDoor is one question to a door.
type stepsDoor struct {
	name string
	asks func(v identity.Visitor) identity.Missing
}

func stepsDoors() []stepsDoor {
	d := New()
	return []stepsDoor{
		{"the company's door", d.Company},
		{"the company's door, strictly", d.CompanyStrong},
		{"the own space", d.OwnSpace},
		{"the own space, recently", d.OwnSpaceRecent},
		{"two steps of their own", d.OwnStrong},
		{"the way past the rule", d.BreakGlass},
	}
}

// stepsAll puts changes together.
func stepsAll(changes ...stepsWith) stepsWith {
	return func(v *identity.Visitor) {
		for _, change := range changes {
			change(v)
		}
	}
}

// stepsAccounts are the kinds of account. Each belongs to Acme.
func stepsAccounts() []stepsPart {
	return []stepsPart{
		{"an address of Acme's", stepsConnected("acme-sign-in", "work")},
		{"an address Acme's domain came to after it was proved", stepsClaimed("work", stepsHour)},
		{"an address Acme gave, which nobody proved", stepsGiven("work", "acme")},
		{
			"an address of their own, and one that is suspended",
			stepsAll(stepsMoved, stepsAddress("old", "alice@example.org"), stepsIn("old", identity.IdentifierSuspended)),
		},
		{
			"an address of Beta's, and one of Acme's",
			stepsAll(stepsAddress("other", "alice@beta.example"), stepsOnDomainOf("beta", "other"),
				stepsConnected("beta-sign-in", "other"),
				stepsPlace(func(place *identity.TenantMembership) { place.IdentifierID = "other" })),
		},
		{
			"an address of Acme's, and a suspended one of Beta's",
			stepsAll(stepsAddress("other", "alice@beta.example"), stepsOnDomainOf("beta", "other"),
				stepsIn("other", identity.IdentifierSuspended)),
		},
		{
			"an address of Acme's, and one on a domain nobody verified where only public mail is one's own",
			stepsAll(stepsAddress("other", "alice@example.org"),
				func(v *identity.Visitor) { v.Project.OwnAddresses = ownPublicMail }),
		},
		{
			"an address of Acme's, with a phone and an address attached",
			stepsAll(stepsAttached("shared", "acme", identity.KindPhone, "+15550101"),
				stepsAttached("private", "acme", identity.KindEmail, "alice@example.net")),
		},
	}
}

// stepsHeld are the sets of ways an account has beside its address.
func stepsHeld() []stepsPart {
	second := stepsAll(stepsHas(HeldAuthenticator, ""), stepsHas(HeldRecoveryCodes, ""))
	return []stepsPart{
		{"nothing", stepsAll()},
		{"a password", stepsHas(HeldPassword, "")},
		{"a passkey", stepsHas(HeldPasskey, "key")},
		{"a password and an authenticator", stepsAll(stepsHas(HeldPassword, ""), second)},
		{
			"a password, a passkey and an authenticator that count as Beta's",
			stepsAll(stepsHas(HeldPassword, ""), stepsHas(HeldPasskey, "key"), second,
				stepsMarked("beta", HeldPassword, ""), stepsMarked("beta", HeldPasskey, "key"),
				stepsMarked("beta", HeldAuthenticator, ""), stepsMarked("beta", HeldRecoveryCodes, "")),
		},
		{
			"a phone, an account at a provider, and a passkey that counts as Acme's",
			stepsAll(stepsPhone("mobile", "+15550100"),
				stepsAccountAt("account", identity.KindProvider, "google", "alice@example.com"),
				stepsHas(HeldPasskey, "key"), stepsMarked("acme", HeldPasskey, "key")),
		},
	}
}

// stepsSessions are the sets of proofs. One that is made with what the account does not have means nothing.
func stepsSessions() []stepsProofs {
	account := func(ways ...string) func(int64) stepsWith {
		return func(agoMs int64) stepsWith {
			return func(v *identity.Visitor) {
				for _, way := range ways {
					id := ""
					if way == identity.WayPasskey {
						id = "key"
					}
					stepsProved(way, id, agoMs)(v)
				}
			}
		}
	}
	code := func(agoMs int64) stepsWith {
		return func(v *identity.Visitor) {
			stepsProvesAddress(v, identity.SessionProof{Way: identity.WayEmailCode, ProvedAtMs: stepsNow - agoMs})
		}
	}
	return []stepsProofs{
		{"nothing", account()},
		{"a code", code},
		{"a password", account(identity.WayPassword)},
		{"a passkey", account(identity.WayPasskey)},
		{"a passkey that was not unlocked", func(agoMs int64) stepsWith { return stepsTouched("key", agoMs) }},
		{"a password and an authenticator", account(identity.WayPassword, identity.WayAuthenticator)},
		{"a code and an authenticator", func(agoMs int64) stepsWith {
			return stepsAll(code(agoMs), account(identity.WayAuthenticator)(agoMs))
		}},
		{"the sign-in of the company whose address it is, in two steps", func(agoMs int64) stepsWith {
			return func(v *identity.Visitor) {
				connection := v.Connections[v.Membership.IdentifierID]
				if connection == "" {
					return
				}
				stepsProvesAddress(v, identity.SessionProof{
					Way: identity.WayCompany, Source: connection, TwoSteps: true, ProvedAtMs: stepsNow - agoMs,
				})
			}
		}},
		{"a sign-in from before proofs were kept", account(identity.WayEarlier)},
	}
}

// stepsProvesAddress has the session prove the address the visitor belongs by, which the account then remembers.
func stepsProvesAddress(v *identity.Visitor, proof identity.SessionProof) {
	belongs := identifierAmong(v.Identifiers, v.Membership.IdentifierID)
	proof.SID, proof.IdentifierID = "session", belongs.ID
	belongs.ProvedAtMs = max(belongs.ProvedAtMs, proof.ProvedAtMs)
	v.Proofs = append(v.Proofs, proof)
}

// stepsRules are the rules of the company.
func stepsRules() []identity.DoorRule {
	return []identity.DoorRule{
		{},
		{Ways: []string{identity.WayEmailCode}},
		{Ways: []string{identity.WayPassword, identity.WayPasskey}},
		{Ways: []string{identity.WayPassword}},
		{Ways: []string{identity.WayCompany}, Address: identity.AddressOnOurDomains},
		{Address: identity.AddressTheOneTheyBelong, AgainAfterSeconds: 600},
		{Address: identity.AddressOnOurDomains, TwoSteps: true},
		{TwoSteps: true},
		{TwoSteps: true, TakesStepsOfTenantIDs: []string{"beta"}},
		{TwoSteps: true, TakesOtherTenantsSteps: true, AgainAfterSeconds: 3600},
		{Ways: []string{identity.WayEmailCode, identity.WayPhoneCode}, OwnWayToo: true},
		{VerifiedPhone: true, PhoneCallingCodes: []string{"1"}},
		{TwoSteps: true, OwnWayToo: true, VerifiedPhone: true, Networks: []string{"192.0.2.0/24"}},
	}
}

// stepsStricter are the rules that ask for more than a rule in one thing each, or for the same.
func stepsStricter(rule identity.DoorRule) []identity.DoorRule {
	changes := []func(r *identity.DoorRule){
		func(r *identity.DoorRule) { r.TwoSteps = true },
		func(r *identity.DoorRule) { r.OwnWayToo = true },
		func(r *identity.DoorRule) { r.VerifiedPhone = true },
		func(r *identity.DoorRule) { r.TakesOtherTenantsSteps, r.TakesStepsOfTenantIDs = false, nil },
		func(r *identity.DoorRule) { r.Address = identity.AddressOnOurDomains },
		func(r *identity.DoorRule) {
			if r.Address == "" {
				r.Address = identity.AddressTheOneTheyBelong
			}
		},
		func(r *identity.DoorRule) {
			if r.AgainAfterSeconds == 0 || r.AgainAfterSeconds > 300 {
				r.AgainAfterSeconds = 300
			}
		},
		func(r *identity.DoorRule) {
			if len(r.Networks) == 0 {
				r.Networks = []string{"192.0.2.0/24"}
			}
		},
		func(r *identity.DoorRule) {
			switch len(r.Ways) {
			case 0:
				r.Ways = []string{identity.WayEmailCode, identity.WayPassword, identity.WayAuthenticator}
			case 1:
			default:
				r.Ways = r.Ways[1:]
			}
		},
	}
	stricter := make([]identity.DoorRule, 0, len(changes))
	for _, change := range changes {
		r := rule
		change(&r)
		stricter = append(stricter, r)
	}
	return stricter
}

// stepsWritten is a rule as the table keeps it.
func stepsWritten(t *testing.T, rule identity.DoorRule) string {
	t.Helper()
	raw, err := json.Marshal(rule)
	require.NoError(t, err)
	return string(raw)
}

// stepsTake is the visitor after they took one option just now. What they add counts as a way of the company that holds
// the account, and as their own where none does.
func stepsTake(v identity.Visitor, option identity.Need) identity.Visitor {
	holder := HeldBy(v)
	v.Proofs, v.Credentials = slices.Clone(v.Proofs), slices.Clone(v.Credentials)
	v.Identifiers = slices.Clone(v.Identifiers)
	proof := identity.SessionProof{
		SID: "session", Way: option.Way, Source: option.Source, IdentifierID: option.IdentifierID,
		TwoSteps:   option.Way == identity.WayCompany || option.Way == identity.WayPasskey,
		ProvedAtMs: v.NowMs,
	}
	if option.Add {
		switch option.Way {
		case identity.WayPasskey:
			stepsHas(HeldPasskey, "added")(&v)
		case identity.WayPassword:
			stepsHas(HeldPassword, "")(&v)
		case identity.WayAuthenticator:
			stepsHas(HeldAuthenticator, "")(&v)
		case identity.WayPhoneCode:
			number := "+15550102"
			if len(option.CallingCodes) > 0 {
				number = "+" + option.CallingCodes[0] + "5550102"
			}
			proof.IdentifierID = "added"
			stepsPhone("added", number)(&v)
		case identity.WayEmailCode:
			proof.IdentifierID = "added"
			stepsAddress("added", "alice.b@example.com")(&v)
		}
		if holder != "" {
			v.UnderTenant = append(slices.Clone(v.UnderTenant), stepsMarkOfAdded(holder, option.Way))
		}
	}
	if option.Way == identity.WayPasskey {
		for _, c := range v.Credentials {
			if c.Kind == HeldPasskey {
				proof.CredentialID = c.ID
			}
		}
	}
	if i := identifierAmong(v.Identifiers, proof.IdentifierID); i != nil {
		i.ProvedAtMs, i.LastUsedAtMs = v.NowMs, v.NowMs
	}
	v.Proofs = append(v.Proofs, proof)
	return v
}

// stepsMarkOfAdded is the mark of what stepsTake adds in a way.
func stepsMarkOfAdded(holder, way string) identity.CredentialUnderTenant {
	mark := identity.CredentialUnderTenant{TenantID: holder, Kind: HeldIdentifier, CredentialID: "added"}
	switch way {
	case identity.WayPasskey:
		mark.Kind = HeldPasskey
	case identity.WayPassword, identity.WayAuthenticator:
		mark.Kind, mark.CredentialID = way, ""
	}
	return mark
}

// stepsCompanyOf is the company whose way a proof was made with, or empty.
func stepsCompanyOf(v identity.Visitor, proof identity.SessionProof) string {
	if kind, id, ofAccount := credentialOf(proof); ofAccount {
		return markOf(v, kind, id)
	}
	if login := attachedAmong(v.Attached, proof.IdentifierID); login != nil {
		return login.TenantID
	}
	return v.ControlledBy[proof.IdentifierID]
}

// stepsShutAfterAll says where proving every step a door names does not open it. Of each step it takes the first
// option.
func stepsShutAfterAll(v identity.Visitor) string {
	for _, door := range stepsDoors() {
		missing := door.asks(v)
		if IsNever(missing) {
			continue
		}
		after := v
		for _, step := range missing {
			after = stepsTake(after, step[0])
		}
		if left := door.asks(after); len(left) > 0 {
			return fmt.Sprintf("%s asks for %q after %q", door.name, stepsMissing(left), stepsMissing(missing))
		}
	}
	return ""
}

// stepsShutByMore says where one proof more closes a door that is open.
func stepsShutByMore(v identity.Visitor) string {
	for _, door := range stepsDoors() {
		if len(door.asks(v)) > 0 {
			continue
		}
		for _, proof := range provable(v) {
			more := v
			more.Proofs = append(slices.Clone(v.Proofs), proof)
			if left := door.asks(more); len(left) > 0 {
				return fmt.Sprintf("%s asks for %q after one more %s", door.name, stepsMissing(left), proof.Way)
			}
		}
	}
	return ""
}

// stepsOpenByLess says where a stricter rule opens the company's door and the visitor's own does not.
func stepsOpenByLess(v identity.Visitor, stricter []string) string {
	if len(New().Company(v)) == 0 {
		return ""
	}
	for _, raw := range stricter {
		strict := v
		stepsRule(raw)(&strict)
		if len(New().Company(strict)) == 0 {
			return "the stricter rule opens: " + raw
		}
	}
	return ""
}

// stepsOwnByACompany says where the proofs a company controls open the own space of an account with a way of its own.
func stepsOwnByACompany(v identity.Visitor) string {
	if OwnWays(v) == 0 {
		return ""
	}
	of := v
	of.Proofs = slices.DeleteFunc(slices.Clone(v.Proofs), func(proof identity.SessionProof) bool {
		return proof.Way != identity.WayEarlier && stepsCompanyOf(v, proof) == ""
	})
	held := len(v.ControlledBy) > 0 || len(v.UnderTenant) > 0
	if held && len(New().OwnSpace(of)) == 0 {
		return "the own space opens by a proof a company controls"
	}
	return ""
}

// stepsNotHeld says where the ways of one company open the own space of an account that does not count as that
// company's: what is added in such a space would be taken for the person's own.
func stepsNotHeld(v identity.Visitor) string {
	if OwnWays(v) > 0 || len(New().OwnSpace(v)) > 0 {
		return ""
	}
	if shown := companiesShown(v, companiesOf(v), 0); len(shown) == 1 && HeldBy(v) != shown[0] {
		return fmt.Sprintf("the ways of %s open an account that %q holds", shown[0], HeldBy(v))
	}
	return ""
}

// stepsByAnother says where the company's door opens by what another company controls and the rule does not take: a
// credential, the second step of its sign-in, or an address that is not the one they belong by.
func stepsByAnother(v identity.Visitor, rule identity.DoorRule) string {
	if len(New().Company(v)) > 0 {
		return ""
	}
	without := v
	without.Proofs = nil
	for _, proof := range v.Proofs {
		owner := stepsCompanyOf(v, proof)
		if owner != "" && owner != v.Membership.TenantID && !rule.TakesOtherTenantsSteps &&
			!slices.Contains(rule.TakesStepsOfTenantIDs, owner) {
			if proof.IdentifierID != v.Membership.IdentifierID {
				continue
			}
			proof.TwoSteps = false
		}
		without.Proofs = append(without.Proofs, proof)
	}
	if left := New().Company(without); len(left) > 0 {
		return fmt.Sprintf("without what another company controls it asks for %q", stepsMissing(left))
	}
	return ""
}

// stepsPastUnnamed says where the way past the rule is anything but shut to an owner the rule does not name, or to
// somebody it names who is no owner.
func stepsPastUnnamed(v identity.Visitor) string {
	unnamed, noOwner := v, v
	unnamed.Rule.BreakGlassUserIDs = []string{"bob"}
	noOwner.Membership.Role = identity.RoleAdmin
	if !IsNever(New().BreakGlass(unnamed)) {
		return "it opens past the rule for somebody the rule does not name"
	}
	if !IsNever(New().BreakGlass(noOwner)) {
		return "it opens past the rule for an admin"
	}
	return ""
}

// stepsNamesAnother says where an answer names an address, a number or an account that is not the visitor's own to
// prove now, or says to add one that is there.
func stepsNamesAnother(v identity.Visitor) string {
	for _, door := range stepsDoors() {
		for _, step := range door.asks(v) {
			for _, option := range step {
				if option.IdentifierID == "" {
					continue
				}
				i := identifierAmong(v.Identifiers, option.IdentifierID)
				theirs := i != nil && i.State == identity.IdentifierActive
				if option.Add || (!theirs && attachedAmong(v.Attached, option.IdentifierID) == nil) {
					return fmt.Sprintf("%s names %q", door.name, stepsSay(step))
				}
			}
		}
	}
	return ""
}

func TestEveryDoorAgreesWithItself(t *testing.T) {
	t.Parallel()

	doors := stepsDoors()
	opened, shut := make([]atomic.Int64, len(doors)), make([]atomic.Int64, len(doors))
	holds := func(t *testing.T, account, held stepsPart, rule identity.DoorRule, stricter []string) {
		t.Helper()
		raw := stepsWritten(t, rule)
		for _, session := range stepsSessions() {
			for _, agoMs := range []int64{stepsMinute, stepsHour / 2, 40 * stepsDay} {
				for _, network := range []string{"192.0.2.7", "198.51.100.7"} {
					v := stepsAlice(stepsOwner("alice"), account.with, held.with, session.made(agoMs), stepsRule(raw))
					v.Network = network
					for n, door := range doors {
						if len(door.asks(v)) == 0 {
							opened[n].Add(1)
						} else {
							shut[n].Add(1)
						}
					}
					for _, broken := range []string{
						stepsShutAfterAll(v), stepsShutByMore(v), stepsOpenByLess(v, stricter), stepsOwnByACompany(v), stepsNotHeld(v),
						stepsByAnother(v, rule), stepsPastUnnamed(v), stepsNamesAnother(v),
					} {
						require.Emptyf(t, broken, "with %s, proved: %s, %d ms ago, from %s, under %s",
							held.name, session.name, agoMs, network, raw)
					}
				}
			}
		}
	}

	t.Run("every visitor", func(t *testing.T) {
		t.Parallel()
		for _, account := range stepsAccounts() {
			for n, rule := range stepsRules() {
				t.Run(fmt.Sprintf("%s, rule %d", account.name, n+1), func(t *testing.T) {
					t.Parallel()
					var stricter []string
					for _, r := range stepsStricter(rule) {
						stricter = append(stricter, stepsWritten(t, r))
					}
					for _, held := range stepsHeld() {
						holds(t, account, held, rule, stricter)
					}
				})
			}
		}
	})
	t.Cleanup(func() {
		for n, door := range doors {
			assert.Positive(t, opened[n].Load(), "%s opens for somebody", door.name)
			assert.Positive(t, shut[n].Load(), "%s is shut to somebody", door.name)
		}
	})
}
