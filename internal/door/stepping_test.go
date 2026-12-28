package door

import (
	"encoding/json"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// The moment every test of the steps is at, and how long before it things were done.
const (
	stepsNow    int64 = 1_800_000_000_000
	stepsMinute int64 = 60 * 1000
	stepsHour         = 60 * stepsMinute
	stepsDay          = 24 * stepsHour
	stepsRecent       = 15 * stepsMinute
)

// stepsWith changes one thing about a visitor.
type stepsWith func(v *identity.Visitor)

// stepsAlice is Alice at Acme's door. She is a member by the address "work", which is on Acme's domain and was proved
// after Acme verified it. She has no other way, and this session has proved nothing. Each change adds to that.
func stepsAlice(changes ...stepsWith) identity.Visitor {
	v := identity.Visitor{
		UserID: "alice",
		Kind:   identity.ClaimPerson,
		Membership: identity.TenantMembership{
			ID: "place", TenantID: "acme", UserID: "alice", IdentifierID: "work",
			Role: identity.RoleMember, Status: identity.PlaceActive,
		},
		Rule: identity.TenantRule{TenantID: "acme", GuestsElsewhere: identity.GuestsElsewhereAnywhere},
		Project: identity.ProjectWays{
			Allowed: []string{
				identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
				identity.WayProvider, identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
			},
			OwnAddresses:       "any",
			AttachedUnusedDays: 90,
			Times:              identity.Times{RecentSeconds: 900, PhoneQuietDays: 90, RecoveryHoldDays: 7},
		},
		ControlledBy:    map[string]string{},
		ControlledSince: map[string]int64{},
		ControllerRules: map[string]identity.TenantRule{},
		Connections:     map[string]string{},
		PublicMail:      map[string]bool{},
		NowMs:           stepsNow,
	}
	stepsAddress("work", "alice@acme.example")(&v)
	stepsOnDomainOf("acme", "work")(&v)
	for _, change := range changes {
		change(&v)
	}
	return v
}

// stepsPersonal is somebody who belongs to Acme by a personal address, "home", and has no other.
func stepsPersonal(changes ...stepsWith) identity.Visitor {
	return stepsAlice(append([]stepsWith{stepsMoved}, changes...)...)
}

// stepsMoved has the visitor belong by the personal address "home" in place of "work", which is gone.
func stepsMoved(v *identity.Visitor) {
	v.Identifiers = nil
	delete(v.ControlledBy, "work")
	delete(v.ControlledSince, "work")
	v.Membership.IdentifierID = "home"
	stepsAddress("home", "alice@example.com")(v)
}

// stepsRule gives the company one rule for its members and its guests.
func stepsRule(raw string) stepsWith {
	return func(v *identity.Visitor) {
		v.Rule.Members, v.Rule.Guests = json.RawMessage(raw), json.RawMessage(raw)
	}
}

// stepsAllowed sets the ways the project has.
func stepsAllowed(ways ...string) stepsWith {
	return func(v *identity.Visitor) { v.Project.Allowed = ways }
}

// stepsHas gives the account a credential. Only a passkey has an id.
func stepsHas(kind, id string) stepsWith {
	return func(v *identity.Visitor) {
		v.Credentials = append(v.Credentials, identity.Credential{Kind: kind, ID: id})
	}
}

// stepsAddress gives the account an email address on nobody's domain, proved and used yesterday.
func stepsAddress(id, address string) stepsWith {
	_, domain, _ := strings.Cut(address, "@")
	return stepsIdentifier(identity.Identifier{
		ID: id, Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
	})
}

// stepsPhone gives the account a phone, proved and used yesterday.
func stepsPhone(id, number string) stepsWith {
	return stepsIdentifier(identity.Identifier{ID: id, Kind: identity.KindPhone, Value: number})
}

// stepsAccountAt gives the account one at a provider or at a company's sign-in, which names an address.
func stepsAccountAt(id, kind, source, address string) stepsWith {
	_, domain, _ := strings.Cut(address, "@")
	return stepsIdentifier(identity.Identifier{
		ID: id, Kind: kind, Source: source, Value: "account-of-alice", Address: address, Domain: domain,
	})
}

func stepsIdentifier(i identity.Identifier) stepsWith {
	i.UserID, i.Use, i.State = "alice", identity.ForSignIn, identity.IdentifierActive
	i.ProvedAtMs, i.LastUsedAtMs = stepsNow-stepsDay, stepsNow-stepsDay
	return func(v *identity.Visitor) { v.Identifiers = append(v.Identifiers, i) }
}

// stepsChanged changes one identifier the account has.
func stepsChanged(id string, change func(i *identity.Identifier)) stepsWith {
	return func(v *identity.Visitor) {
		change(identifierAmong(v.Identifiers, id))
	}
}

// stepsIn puts an identifier into a state.
func stepsIn(id, state string) stepsWith {
	return stepsChanged(id, func(i *identity.Identifier) { i.State = state })
}

// stepsOpensHere has the mailbox of an address open with this login.
func stepsOpensHere(id string) stepsWith {
	return func(v *identity.Visitor) { v.MailboxesHere = map[string]bool{id: true} }
}

// stepsNobodyProved makes an identifier one that was typed and never proved.
func stepsNobodyProved(id string) stepsWith {
	return stepsChanged(id, func(i *identity.Identifier) { i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0 })
}

// stepsForRecovery makes an identifier one that only gets the account back.
func stepsForRecovery(id string) stepsWith {
	return stepsChanged(id, func(i *identity.Identifier) { i.Use = identity.ForRecovery })
}

// stepsGiven makes an identifier one that a company gave the account and that nobody ever proved.
func stepsGiven(id, tenantID string) stepsWith {
	return stepsChanged(id, func(i *identity.Identifier) {
		i.OfferedByTenantID, i.ProvedAtMs, i.LastUsedAtMs = tenantID, 0, 0
	})
}

// stepsUsed says how long ago an identifier was last used.
func stepsUsed(id string, agoMs int64) stepsWith {
	return stepsChanged(id, func(i *identity.Identifier) { i.LastUsedAtMs = stepsNow - agoMs })
}

// stepsOnDomainOf puts identifiers on a domain the company verified a month ago. It says nothing about how its
// addresses are proved, and lets them be used anywhere.
func stepsOnDomainOf(tenantID string, ids ...string) stepsWith {
	return func(v *identity.Visitor) {
		for _, id := range ids {
			v.ControlledBy[id], v.ControlledSince[id] = tenantID, stepsNow-30*stepsDay
		}
		if _, read := v.ControllerRules[tenantID]; !read {
			v.ControllerRules[tenantID] = identity.TenantRule{
				TenantID: tenantID, GuestsElsewhere: identity.GuestsElsewhereAnywhere,
			}
		}
	}
}

// stepsClaimed says how long ago the company verified the domain an identifier is on.
func stepsClaimed(id string, agoMs int64) stepsWith {
	return func(v *identity.Visitor) { v.ControlledSince[id] = stepsNow - agoMs }
}

// stepsRuleOf changes what a company says about the addresses on its domains.
func stepsRuleOf(tenantID string, change func(r *identity.TenantRule)) stepsWith {
	return func(v *identity.Visitor) {
		r := v.ControllerRules[tenantID]
		change(&r)
		v.ControllerRules[tenantID] = r
	}
}

// stepsConnected turns a company's own sign-in on for identifiers.
func stepsConnected(connectionID string, ids ...string) stepsWith {
	return func(v *identity.Visitor) {
		for _, id := range ids {
			v.Connections[id] = connectionID
		}
	}
}

// stepsMarked makes a way count as a company's.
func stepsMarked(tenantID, kind, id string) stepsWith {
	return func(v *identity.Visitor) {
		v.UnderTenant = append(v.UnderTenant, identity.CredentialUnderTenant{
			UserID: "alice", Kind: kind, CredentialID: id, TenantID: tenantID,
		})
	}
}

// stepsAttached attaches a phone or an address to the account at a company that allows both, used yesterday.
func stepsAttached(id, tenantID, kind, value string) stepsWith {
	return func(v *identity.Visitor) {
		v.Rule.AttachedPhonesAllowed, v.Rule.AttachedAddressesAllowed = true, true
		v.Attached = append(v.Attached, identity.AttachedLogin{
			ID: id, TenantID: tenantID, UserID: "alice", Kind: kind, Value: value,
			AddedAtMs: stepsNow - 2*stepsDay, LastUsedAtMs: stepsNow - stepsDay,
		})
	}
}

// stepsProved has the session prove a way some milliseconds ago: a passkey by its id and unlocked, anything else by the
// identifier's, and a password, an authenticator or a recovery code by none.
func stepsProved(way, madeWith string, agoMs int64) stepsWith {
	proof := identity.SessionProof{SID: "session", Way: way, ProvedAtMs: stepsNow - agoMs}
	if way == identity.WayPasskey {
		proof.CredentialID, proof.TwoSteps = madeWith, true
	} else {
		proof.IdentifierID = madeWith
	}
	return stepsProof(proof)
}

// stepsTouched has the session prove a passkey that nobody unlocked, some milliseconds ago.
func stepsTouched(id string, agoMs int64) stepsWith {
	return stepsProof(identity.SessionProof{
		SID: "session", Way: identity.WayPasskey, CredentialID: id, ProvedAtMs: stepsNow - agoMs,
	})
}

// stepsSignedInAt has the session prove an identifier by a company's sign-in just now, in one step or in two.
func stepsSignedInAt(connectionID, identifierID string, twoSteps bool) stepsWith {
	return stepsProof(identity.SessionProof{
		SID: "session", Way: identity.WayCompany, Source: connectionID, IdentifierID: identifierID, TwoSteps: twoSteps,
		ProvedAtMs: stepsNow,
	})
}

func stepsProof(proof identity.SessionProof) stepsWith {
	return func(v *identity.Visitor) { v.Proofs = append(v.Proofs, proof) }
}

// stepsPlace changes the visitor's place in the company.
func stepsPlace(change func(place *identity.TenantMembership)) stepsWith {
	return func(v *identity.Visitor) { change(&v.Membership) }
}

// stepsGuest makes the visitor a guest.
func stepsGuest(v *identity.Visitor) { v.Membership.Role = identity.RoleGuest }

// stepsAtBeta puts the visitor at Beta's door in place of Acme's.
func stepsAtBeta(v *identity.Visitor) { v.Membership.TenantID, v.Rule.TenantID = "beta", "beta" }

const (
	// stepsMet is what stepsSay says of a step that is met.
	stepsMet = "met"
	// stepsNothing is what it says of one that no way meets.
	stepsNothing = "nothing would do"
)

// stepsSay writes a step in words: its options with " or " between them, each as its way, its source and its
// identifier, "+" where it is to be added and the calling codes it has to be of.
func stepsSay(step []identity.Need) string {
	if step == nil {
		return stepsMet
	}
	if len(step) == 0 {
		return stepsNothing
	}
	options := make([]string, 0, len(step))
	for _, option := range step {
		words := []string{option.Way}
		if option.Source != "" {
			words = append(words, option.Source)
		}
		if option.IdentifierID != "" {
			words = append(words, option.IdentifierID)
		}
		if option.Add {
			words = append(words, "+")
		}
		if len(option.CallingCodes) > 0 {
			words = append(words, "of "+strings.Join(option.CallingCodes, ","))
		}
		options = append(options, strings.Join(words, " "))
	}
	return strings.Join(options, " or ")
}

// stepsMissing writes every step that is missing in words. An open door is an empty list.
func stepsMissing(missing identity.Missing) []string {
	said := []string{}
	for _, step := range missing {
		said = append(said, stepsSay(step))
	}
	return said
}
