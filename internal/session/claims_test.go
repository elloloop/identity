package session

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// openingStart is the moment the tests of opening a session begin at.
const openingStart = int64(1_800_000_000_000)

const (
	openingSecond = int64(1000)
	openingHour   = 3600 * openingSecond
	openingDay    = 24 * openingHour
)

// openingWays is a project that allows every way there is.
func openingWays() identity.ProjectWays {
	return identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
			identity.WayAuthenticator, identity.WayProvider, identity.WayCompany,
		},
		AddressInTokens:    true,
		AttachedUnusedDays: 90,
		Times: identity.Times{
			RecentSeconds: 900, TenantTokenSeconds: 300, TenantAccountTokenSeconds: 60, BreakGlassSeconds: 600,
			PhoneQuietDays: 90, RecoveryHoldDays: 7,
		},
	}
}

func openingSettings() Settings {
	return Settings{
		OwnTokenSeconds: 1200, RenewSeconds: 30 * 24 * 3600, Issuer: "https://auth.example.com", Audience: "app",
		DefaultTenantID: "default", TenantTokens: true,
	}
}

// openingAddress is a proved address of Alice that she signs in with.
func openingAddress(id, address, domain string) identity.Identifier {
	return identity.Identifier{
		ID: id, UserID: "alice", Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
		Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: openingStart - openingHour,
	}
}

// openingProof is a proof of a way made some seconds before the tests begin.
func openingProof(way, identifierID string, secondsAgo int64) identity.SessionProof {
	return identity.SessionProof{
		ProjectID: "project", SID: "session", AttemptID: way + identifierID, IdentifierID: identifierID, Way: way,
		ProvedAtMs: openingStart - secondsAgo*openingSecond,
	}
}

// openingVisitor is Alice at her own space, signed in with a code to an address of her own a minute ago.
func openingVisitor(change ...func(v *store.Visiting)) store.Visiting {
	main := openingAddress("home", "alice@home.example", "home.example")
	main.IsMain = true
	v := store.Visiting{
		Visitor: identity.Visitor{
			UserID: "alice", Kind: identity.ClaimPerson, Project: openingWays(), Network: "192.0.2.7", NowMs: openingStart,
			Identifiers: []identity.Identifier{main},
			Proofs:      []identity.SessionProof{openingProof(identity.WayEmailCode, "home", 60)},
		},
		Account: store.VisitedAccount{
			ID: "alice", Kind: identity.UserKindHuman, Status: identity.StatusActive, Name: "Alice Example",
			AvatarURL: "https://example.com/alice.png",
		},
		Session: store.SessionRow{
			ID: "row", ProjectID: "project", SID: "session", UserID: "alice", CreatedAtMs: openingStart - 60*openingSecond,
		},
	}
	for _, c := range change {
		c(&v)
	}
	return v
}

// openingAtAcme puts Alice at the door of Acme, where she is a member by an address on its domain. She proved that one
// as well, half a minute ago.
func openingAtAcme(v *store.Visiting) {
	rule := identity.TenantRule{
		ProjectID: "project", TenantID: "acme", Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`),
		GuestsAllowed: true, GuestsElsewhere: identity.GuestsElsewhereAnywhere, Version: 1,
	}
	v.Identifiers = append(v.Identifiers, openingAddress("work", "alice@acme.example", "acme.example"))
	v.Proofs = append(v.Proofs, openingProof(identity.WayEmailCode, "work", 30))
	v.ControlledBy = map[string]string{"work": "acme"}
	v.ControlledSince = map[string]int64{"work": openingStart - openingDay}
	v.ControllerRules = map[string]identity.TenantRule{"acme": rule}
	v.Rule = rule
	v.Membership = identity.TenantMembership{
		ID: "place", ProjectID: "project", TenantID: "acme", UserID: "alice", IdentifierID: "work",
		Source: identity.ByDomain, Role: identity.RoleMember, Status: identity.PlaceActive,
	}
	v.Tenant = store.VisitedTenant{ID: "acme", Name: "Acme", Status: tenantClaimed}
}

// openingByProvider makes Alice belong to Acme by an account at a sign-in provider, which names this address.
func openingByProvider(address string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		v.Identifiers = append(v.Identifiers, identity.Identifier{
			ID: "account", UserID: "alice", Kind: identity.KindProvider, Value: "subject-8", Source: "google", Address: address,
			Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: openingStart - openingHour,
		})
		v.Membership.IdentifierID = "account"
	}
}

// openingAtNoDoor takes Alice back to no company, with all that is hers.
func openingAtNoDoor(v *store.Visiting) {
	v.Rule, v.Membership, v.Tenant = identity.TenantRule{}, identity.TenantMembership{}, store.VisitedTenant{}
}

// openingRule makes this the rule of Acme for its members.
func openingRule(members string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		v.Rule.Members = json.RawMessage(members)
		v.ControllerRules["acme"] = v.Rule
	}
}

// openingProved replaces what the session proved.
func openingProved(proofs ...identity.SessionProof) func(v *store.Visiting) {
	return func(v *store.Visiting) { v.Proofs = proofs }
}

// openingHas gives the account credentials of these kinds.
func openingHas(kinds ...string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		for _, kind := range kinds {
			v.Credentials = append(v.Credentials, identity.Credential{Kind: kind})
		}
	}
}

// openingGiven makes the main address one that a company gave and nobody proved, on a domain that another or the same
// one has now. The session proved a password.
func openingGiven(by, has string) func(v *store.Visiting) {
	return func(v *store.Visiting) {
		v.Identifiers[0].OfferedByTenantID, v.Identifiers[0].ProvedAtMs = by, 0
		v.ControlledBy = map[string]string{v.Identifiers[0].ID: has}
		v.ControlledSince = map[string]int64{v.Identifiers[0].ID: openingStart - openingDay}
		v.Proofs = []identity.SessionProof{openingProof(identity.WayPassword, "", 60)}
	}
}

// openingInHold is Alice who just got her account back with an address for recovery.
func openingInHold(v *store.Visiting) {
	recovery := openingAddress("recovery", "alice@other.example", "other.example")
	recovery.Use, recovery.HoldStartedAtMs = identity.ForRecovery, openingStart-60*openingSecond
	v.Identifiers = append(v.Identifiers, recovery)
	v.Proofs = []identity.SessionProof{openingProof(identity.WayEmailCode, "recovery", 60)}
}

// openingClaims are the claims of Alice in her own space.
func openingClaims(change ...func(c *jwt.Claims)) jwt.Claims {
	c := jwt.Claims{
		Sub: "alice", Email: "alice@home.example", EmailVerified: true, Name: "Alice Example", Tenant: "default",
		Project: "project", AvatarURL: "https://example.com/alice.png", Kind: "human", Opens: "account", SID: "session",
		Audience: []string{"app"}, Issuer: "https://auth.example.com", AuthTime: openingStart/1000 - 60, AMR: []string{"email"},
	}
	for _, with := range change {
		with(&c)
	}
	return c
}

// openingClaimsAtAcme are the claims of Alice at Acme, whose own space is open beside it.
func openingClaimsAtAcme(change ...func(c *jwt.Claims)) jwt.Claims {
	return openingClaims(append([]func(c *jwt.Claims){func(c *jwt.Claims) {
		c.Email, c.Tenant, c.TenantRole, c.AuthTime = "alice@acme.example", "acme", "member", openingStart/1000-30
	}}, change...)...)
}

func TestClaimsAt(t *testing.T) {
	t.Parallel()
	member := func(v *store.Visiting) { openingAtAcme(v) }
	role := func(role string, duties ...string) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Membership.Role, v.Membership.Duties = role, duties }
	}
	bornAt := openingStart - 20*365*openingDay
	for name, c := range map[string]struct {
		at       []func(v *store.Visiting)
		pastRule bool
		want     jwt.Claims
	}{
		"in their own space": {nil, false, openingClaims()},
		"in a company": {
			[]func(v *store.Visiting){member}, false, openingClaimsAtAcme(),
		},
		"in a company, with a session that opens companies alone": {
			[]func(v *store.Visiting){member, openingProved(openingProof(identity.WayEmailCode, "work", 30))},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.Opens = "tenants" }),
		},
		"in a company, by a provider's account that names an address nobody proved": {
			[]func(v *store.Visiting){member, openingByProvider("alice@ceo.example")},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.Email, c.EmailVerified = "", false }),
		},
		"in a company, by a provider's account that names an address of theirs": {
			[]func(v *store.Visiting){member, openingByProvider("alice@acme.example")}, false, openingClaimsAtAcme(),
		},
		"an admin with some duties": {
			[]func(v *store.Visiting){member, role(identity.RoleAdmin, identity.DutyPeople, identity.DutySecurity)},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.TenantRole, c.TenantDuties = "admin", []string{"people", "security"} }),
		},
		"an admin with every duty": {
			[]func(v *store.Visiting){member, role(identity.RoleAdmin, "non_human", "security", "domains", "people")},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.TenantRole = "admin" }),
		},
		"an admin nobody gave a list": {
			[]func(v *store.Visiting){member, role(identity.RoleAdmin)},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.TenantRole = "admin" }),
		},
		"an owner": {
			[]func(v *store.Visiting){member, role(identity.RoleOwner)},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.TenantRole = "owner" }),
		},
		"a guest who was an admin": {
			[]func(v *store.Visiting){member, role(identity.RoleGuest, identity.DutyPeople)},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.TenantRole = "guest" }),
		},
		"an owner past the rule": {
			[]func(v *store.Visiting){
				member, role(identity.RoleOwner), openingHas(door.HeldAuthenticator),
				func(v *store.Visiting) { v.Proofs = append(v.Proofs, openingProof(identity.WayAuthenticator, "", 45)) },
			},
			true,
			openingClaimsAtAcme(func(c *jwt.Claims) {
				c.TenantRole, c.BreakGlass = "owner", true
				c.AMR, c.AuthTime = []string{"otp", "email", "mfa"}, openingStart/1000-45
			}),
		},
		"a child": {
			[]func(v *store.Visiting){func(v *store.Visiting) { v.Account.HasGuardian = true }},
			false,
			openingClaims(func(c *jwt.Claims) { c.Child = true }),
		},
		"somebody whose date of birth is known": {
			[]func(v *store.Visiting){func(v *store.Visiting) { v.Account.DateOfBirthMs = &bornAt }},
			false,
			openingClaims(func(c *jwt.Claims) { c.IsMinor = true }),
		},
		"an account without a name": {
			[]func(v *store.Visiting){func(v *store.Visiting) {
				v.Kind, v.Identifiers = identity.ClaimAnonymous, nil
				v.Account.IsAnonymous, v.Account.Name, v.Account.AvatarURL = true, "", ""
				v.Proofs = []identity.SessionProof{openingProof(identity.WayAnonymous, "", 60)}
			}},
			false,
			openingClaims(func(c *jwt.Claims) {
				c.Email, c.EmailVerified, c.Name, c.AvatarURL = "", false, "", ""
				c.Anonymous, c.AMR, c.AuthTime = true, nil, 0
			}),
		},
		"a ticket to pick a company": {
			[]func(v *store.Visiting){member, openingAtNoDoor, openingProved(openingProof(identity.WayEmailCode, "work", 30))},
			false,
			openingClaims(func(c *jwt.Claims) {
				c.Email, c.Name, c.AvatarURL = "alice@acme.example", "", ""
				c.Opens, c.Purpose, c.AuthTime = "", "pick_tenant", openingStart/1000-30
			}),
		},
		"an admin of the product": {
			[]func(v *store.Visiting){func(v *store.Visiting) { v.Account.Role = "admin" }},
			false,
			openingClaims(func(c *jwt.Claims) { c.Role = "admin" }),
		},
		"an admin of the product in a company": {
			[]func(v *store.Visiting){member, func(v *store.Visiting) { v.Account.Role = "admin" }},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.Role = "admin" }),
		},
		"an admin of the product, by the company's code alone": {
			[]func(v *store.Visiting){
				member, openingProved(openingProof(identity.WayEmailCode, "work", 30)),
				func(v *store.Visiting) { v.Account.Role = "admin" },
			},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.Opens = "tenants" }),
		},
		"a ticket of an admin of the product": {
			[]func(v *store.Visiting){
				member, openingAtNoDoor, openingProved(openingProof(identity.WayEmailCode, "work", 30)),
				func(v *store.Visiting) { v.Account.Role = "admin" },
			},
			false,
			openingClaims(func(c *jwt.Claims) {
				c.Email, c.Name, c.AvatarURL = "alice@acme.example", "", ""
				c.Opens, c.Purpose, c.AuthTime = "", "pick_tenant", openingStart/1000-30
			}),
		},
		"a role of the product that is no admin's": {
			[]func(v *store.Visiting){func(v *store.Visiting) { v.Account.Role = "member" }}, false, openingClaims(),
		},
		"an account a company made": {
			[]func(v *store.Visiting){func(v *store.Visiting) { v.Account.ManagedByTenantID = "acme" }},
			false,
			openingClaims(func(c *jwt.Claims) { c.Managed = true }),
		},
		"a project that keeps addresses out of its tokens": {
			[]func(v *store.Visiting){member, func(v *store.Visiting) { v.Project.AddressInTokens = false }},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.Email, c.EmailVerified = "", false }),
		},
		"a main address nobody has proved": {
			[]func(v *store.Visiting){openingHas(door.HeldPassword), func(v *store.Visiting) {
				v.Identifiers[0].State, v.Identifiers[0].ProvedAtMs = identity.IdentifierUnproved, 0
				v.Proofs = []identity.SessionProof{openingProof(identity.WayPassword, "", 60)}
			}},
			false,
			openingClaims(func(c *jwt.Claims) { c.Email, c.EmailVerified, c.AMR = "", false, []string{"pwd"} }),
		},
		"a main address their company gave, which nobody has proved": {
			[]func(v *store.Visiting){openingHas(door.HeldPassword), openingGiven("acme", "acme")},
			false,
			openingClaims(func(c *jwt.Claims) { c.Email, c.AMR = "alice@home.example", []string{"pwd"} }),
		},
		"a main address given by a company that has its domain no more": {
			[]func(v *store.Visiting){openingHas(door.HeldPassword), openingGiven("acme", "beta")},
			false,
			openingClaims(func(c *jwt.Claims) { c.Email, c.EmailVerified, c.AMR = "", false, []string{"pwd"} }),
		},
		"a session in its hold": {
			[]func(v *store.Visiting){openingInHold},
			false,
			openingClaims(func(c *jwt.Claims) {
				c.AMR, c.RecoveryEmailID = []string{"recovery_email", "credential_enrollment"}, "recovery"
			}),
		},
		"a session whose hold is over": {
			[]func(v *store.Visiting){openingInHold, func(v *store.Visiting) {
				v.Identifiers[1].HoldStartedAtMs = openingStart - 7*openingDay
			}},
			false,
			openingClaims(),
		},
		"a place that hangs on a name": {
			[]func(v *store.Visiting){member, func(v *store.Visiting) {
				v.Identifiers = append(v.Identifiers, identity.Identifier{
					ID: "name", Kind: identity.KindUsername, Value: "alice", Source: "acme", State: identity.IdentifierActive,
				})
				v.Membership.IdentifierID = "name"
			}},
			false,
			openingClaimsAtAcme(func(c *jwt.Claims) { c.Email, c.EmailVerified = "", false }),
		},
		"a second step another company controls": {
			[]func(v *store.Visiting){member, openingHas(door.HeldAuthenticator), func(v *store.Visiting) {
				v.UnderTenant = []identity.CredentialUnderTenant{{UserID: "alice", Kind: door.HeldAuthenticator, TenantID: "beta"}}
				v.Proofs = append(v.Proofs, openingProof(identity.WayAuthenticator, "", 10))
			}},
			false,
			openingClaimsAtAcme(),
		},
		"in their own space, a second after a company's code": {
			[]func(v *store.Visiting){member, openingAtNoDoor, openingProved(
				openingProof(identity.WayEmailCode, "home", 60), openingProof(identity.WayEmailCode, "work", 1),
			)},
			false,
			openingClaims(),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, claimsAt(openingVisitor(c.at...), openingSettings(), c.pastRule))
		})
	}
}

// openingRead is what ClaimsOf has to say of each kind of token.
func openingRead(change func(c *identity.Claims)) identity.Claims {
	c := identity.Claims{
		Kind: identity.ClaimPerson, Email: "alice@home.example", EmailVerified: true, Opens: identity.OpensAccount,
		AMR: []string{"email"}, AuthTime: openingStart/1000 - 60,
	}
	change(&c)
	return c
}

func TestClaimsOf(t *testing.T) {
	t.Parallel()
	program, err := identityClaims(&identity.User{ID: "builder", Name: "Builder"}, "session", identity.Claims{
		Kind: identity.ClaimNonHuman, Tenant: "acme", TenantRole: identity.RoleMember, AuthTime: openingStart / 1000,
	}, openingSettings(), "project")
	require.NoError(t, err)

	cases := map[string]struct {
		claims jwt.Claims
		want   identity.Claims
	}{
		"in their own space, with the default tenant": {
			claimsAt(openingVisitor(), openingSettings(), false), openingRead(func(*identity.Claims) {}),
		},
		"an admin of the product": {
			claimsAt(openingVisitor(func(v *store.Visiting) { v.Account.Role = "admin" }), openingSettings(), false),
			openingRead(func(c *identity.Claims) { c.Role = "admin" }),
		},
		"in a company": {
			claimsAt(openingVisitor(openingAtAcme), openingSettings(), false),
			openingRead(func(c *identity.Claims) {
				c.Email, c.AuthTime = "alice@acme.example", openingStart/1000-30
				c.Tenant, c.TenantRole = "acme", "member"
			}),
		},
		"an admin with some duties": {
			claimsAt(openingVisitor(openingAtAcme, func(v *store.Visiting) {
				v.Membership.Role, v.Membership.Duties = identity.RoleAdmin, []string{identity.DutyPeople}
			}), openingSettings(), false),
			openingRead(func(c *identity.Claims) {
				c.Email, c.AuthTime = "alice@acme.example", openingStart/1000-30
				c.Tenant, c.TenantRole, c.TenantDuties = "acme", "admin", []string{"people"}
			}),
		},
		"past the rule": {
			claimsAt(openingVisitor(openingAtAcme, func(v *store.Visiting) { v.Membership.Role = identity.RoleOwner }), openingSettings(), true),
			openingRead(func(c *identity.Claims) {
				c.Email, c.Tenant, c.TenantRole, c.BreakGlass = "alice@acme.example", "acme", "owner", true
			}),
		},
		"a child": {
			claimsAt(openingVisitor(func(v *store.Visiting) { v.Account.HasGuardian = true }), openingSettings(), false),
			openingRead(func(c *identity.Claims) { c.Kind = identity.ClaimChild }),
		},
		"an account without a name": {
			claimsAt(openingVisitor(func(v *store.Visiting) {
				v.Kind, v.Identifiers, v.Account.IsAnonymous = identity.ClaimAnonymous, nil, true
				v.Proofs = []identity.SessionProof{openingProof(identity.WayAnonymous, "", 60)}
			}), openingSettings(), false),
			identity.Claims{Kind: identity.ClaimAnonymous, Opens: identity.OpensAccount},
		},
		"a non-human identity": {
			program,
			identity.Claims{
				Kind: identity.ClaimNonHuman, Opens: identity.OpensAccount, Tenant: "acme", TenantRole: "member",
				AuthTime: openingStart / 1000,
			},
		},
		"a ticket to pick a company": {
			claimsAt(openingVisitor(openingAtAcme, openingAtNoDoor, openingProved(openingProof(identity.WayEmailCode, "work", 30))),
				openingSettings(), false),
			openingRead(func(c *identity.Claims) {
				c.Email, c.AuthTime, c.Opens, c.Purpose = "alice@acme.example", openingStart/1000-30, "", "pick_tenant"
			}),
		},
		"two kinds at once are nobody": {
			jwt.Claims{Sub: "alice", Kind: "human", Anonymous: true, Child: true}, identity.Claims{},
		},
		"a kind nobody knows is nobody": {
			jwt.Claims{Sub: "alice", Kind: "robot"}, identity.Claims{},
		},
	}
	filled := map[string]bool{}
	for name, c := range cases {
		read := ClaimsOf(&c.claims)
		assert.Equal(t, c.want, read, name)
		says := reflect.ValueOf(read)
		for i := range says.NumField() {
			if !says.Field(i).IsZero() {
				filled[says.Type().Field(i).Name] = true
			}
		}
	}
	for i := range reflect.TypeFor[identity.Claims]().NumField() {
		field := reflect.TypeFor[identity.Claims]().Field(i).Name
		assert.True(t, filled[field], "no kind of token fills %s, so nobody has checked that it is read", field)
	}
}

func TestBelongingAddress(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		by   identity.Identifier
		want string
	}{
		"an address":                    {openingAddress("place", "alice@acme.example", "acme.example"), "alice@acme.example"},
		"an address on an alias":        {identity.Identifier{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.test"}, "alice@acme.example"},
		"what was proved, with its tag": {identity.Identifier{Kind: identity.KindEmail, Value: "alice@example.com", Address: "alice+acme@example.com"}, "alice+acme@example.com"},
		"the company's own sign-in":     {identity.Identifier{Kind: identity.KindCompany, Value: "subject-7", Address: "alice@acme.example"}, "alice@acme.example"},
		"a provider's account that names an address they do not hold": {identity.Identifier{Kind: identity.KindProvider, Value: "subject-8", Address: "alice@acme.example"}, ""},
		"a provider's account that names an address of theirs":        {identity.Identifier{Kind: identity.KindProvider, Value: "subject-8", Address: "alice@home.example"}, "alice@home.example"},
		"a phone":                             {identity.Identifier{Kind: identity.KindPhone, Value: "+15550100"}, ""},
		"a name a company gave":               {identity.Identifier{Kind: identity.KindUsername, Value: "alice", Source: "acme"}, ""},
		"an address only a digest is kept of": {identity.Identifier{Kind: identity.KindEmail, Value: "digest-of-it", ValueKeyVersion: 2}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.by.ID, c.by.State = "place", identity.IdentifierActive
			v := openingVisitor(func(v *store.Visiting) {
				v.Identifiers = append(v.Identifiers, c.by)
				v.Membership = identity.TenantMembership{ID: "place", TenantID: "acme", IdentifierID: "place"}
			})
			assert.Equal(t, c.want, v.BelongingAddress())
		})
	}

	t.Run("one that is gone, or was taken back", func(t *testing.T) {
		t.Parallel()
		v := openingVisitor(openingAtAcme)
		v.Identifiers[1].State = identity.IdentifierTakenBack
		assert.Empty(t, v.BelongingAddress())
		v.Identifiers = v.Identifiers[:1]
		assert.Empty(t, v.BelongingAddress(), "never another address of the account")
	})

	t.Run("a place that hangs on nothing", func(t *testing.T) {
		t.Parallel()
		v := openingVisitor(openingAtAcme)
		v.Membership.IdentifierID = ""
		assert.Empty(t, v.BelongingAddress())
	})
}

func TestScope(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		set       Settings
		projectID string
		want      []string
	}{
		"neither":      {Settings{}, "project", nil},
		"the server's": {Settings{Audience: "app"}, "project", []string{"app"}},
		"the project's": {
			Settings{ProjectAudience: true}, "project", []string{"project"},
		},
		"both":          {Settings{Audience: "app", ProjectAudience: true}, "project", []string{"app", "project"}},
		"both the same": {Settings{Audience: "app", ProjectAudience: true}, "app", []string{"app"}},
		"no project":    {Settings{Audience: "app", ProjectAudience: true}, "", []string{"app"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.set.Issuer = "https://auth.example.com"
			issuer, audience := scope(c.set, c.projectID)
			assert.Equal(t, "https://auth.example.com", issuer)
			assert.Equal(t, c.want, audience)
		})
	}
}

func TestLifetime(t *testing.T) {
	t.Parallel()
	ends := func(at int64) func(v *store.Visiting) {
		return func(v *store.Visiting) { v.Membership.EndsAtMs = at }
	}
	madeByAcme := func(v *store.Visiting) { v.Account.ManagedByTenantID = "acme" }
	for name, c := range map[string]struct {
		at       []func(v *store.Visiting)
		pastRule bool
		want     int64
	}{
		"in their own space": {nil, false, 1200},
		"to pick a company": {
			[]func(v *store.Visiting){openingAtAcme, openingAtNoDoor, openingProved(openingProof(identity.WayEmailCode, "work", 30))}, false, 300,
		},
		"in a company":            {[]func(v *store.Visiting){openingAtAcme}, false, 300},
		"a place that ends later": {[]func(v *store.Visiting){openingAtAcme, ends(openingStart + openingDay)}, false, 300},
		"a place that ends in a minute": {
			[]func(v *store.Visiting){openingAtAcme, ends(openingStart + 60*openingSecond)}, false, 60,
		},
		"a place that ends in half a second": {
			[]func(v *store.Visiting){openingAtAcme, ends(openingStart + 500)}, false, 1,
		},
		"a rule that asks again in two minutes": {
			[]func(v *store.Visiting){openingAtAcme, openingRule(`{"again_after_seconds":150}`), openingProved(
				openingProof(identity.WayEmailCode, "work", 30),
			)}, false, 120,
		},
		"an account a company made, in it":            {[]func(v *store.Visiting){openingAtAcme, madeByAcme}, false, 60},
		"an account a company made, in its own space": {[]func(v *store.Visiting){madeByAcme}, false, 60},
		"past the rule": {[]func(v *store.Visiting){openingAtAcme}, true, 600},
		"past the rule, by an owner whose place ends sooner": {
			[]func(v *store.Visiting){openingAtAcme, ends(openingStart + 90*openingSecond)}, true, 90,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, lifetime(openingVisitor(c.at...), openingSettings(), c.pastRule))
		})
	}
}

func TestAMROf(t *testing.T) {
	t.Parallel()
	proved := func(ways ...string) []identity.SessionProof {
		proofs := make([]identity.SessionProof, 0, len(ways))
		for _, way := range ways {
			proofs = append(proofs, identity.SessionProof{Way: way})
		}
		return proofs
	}
	for name, c := range map[string]struct {
		proofs []identity.SessionProof
		inHold bool
		want   []string
	}{
		"nothing":                    {nil, false, nil},
		"nothing in a hold":          {nil, true, nil},
		"a password":                 {proved(identity.WayPassword), false, []string{"pwd"}},
		"a passkey that was touched": {proved(identity.WayPasskey), false, []string{"swk", "user"}},
		"two of them":                {proved(identity.WayPasskey, identity.WayPasskey), false, []string{"swk", "user"}},
		"one of them and a password": {proved(identity.WayPasskey, identity.WayPassword), false, []string{"pwd", "swk", "user", "mfa"}},
		"a passkey that was unlocked": {
			[]identity.SessionProof{{Way: identity.WayPasskey, TwoSteps: true}}, false, []string{"swk", "user", "mfa"},
		},
		"a code by mail":                {proved(identity.WayEmailCode), false, []string{"email"}},
		"a code by text":                {proved(identity.WayPhoneCode), false, []string{"sms"}},
		"a provider":                    {proved(identity.WayProvider), false, []string{"federated"}},
		"a company's sign-in":           {proved(identity.WayCompany), false, []string{"federated"}},
		"an account without a name":     {proved(identity.WayAnonymous), false, nil},
		"an earlier session":            {proved(identity.WayEarlier), false, []string{"unvouched"}},
		"an authenticator alone":        {proved(identity.WayAuthenticator), false, []string{"otp"}},
		"a password and authenticator":  {proved(identity.WayPassword, identity.WayAuthenticator), false, []string{"pwd", "otp", "mfa"}},
		"in the other order":            {proved(identity.WayAuthenticator, identity.WayPassword), false, []string{"pwd", "otp", "mfa"}},
		"a mail code and recovery code": {proved(identity.WayEmailCode, identity.WayRecoveryCode), false, []string{"recovery_code", "email", "mfa"}},
		"two first steps are not two steps": {
			proved(identity.WayPassword, identity.WayEmailCode, identity.WayPhoneCode), false, []string{"pwd", "email", "sms"},
		},
		"a company's sign-in that says it asked for two": {
			[]identity.SessionProof{{Way: identity.WayCompany, TwoSteps: true}}, false, []string{"federated", "mfa"},
		},
		"got back by mail": {proved(identity.WayEmailCode), true, []string{"recovery_email", "credential_enrollment"}},
		"got back by text": {proved(identity.WayPhoneCode), true, []string{"recovery_email", "credential_enrollment"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, amrOf(c.proofs, c.inHold))
			slices.Reverse(c.proofs)
			assert.Equal(t, c.want, amrOf(c.proofs, c.inHold), "the order they were proved in says nothing")
		})
	}
}

func TestAuthTimeOf(t *testing.T) {
	t.Parallel()
	at := func(ms ...int64) []identity.SessionProof {
		proofs := make([]identity.SessionProof, 0, len(ms))
		for _, one := range ms {
			proofs = append(proofs, identity.SessionProof{ProvedAtMs: one})
		}
		return proofs
	}
	assert.Zero(t, authTimeOf(nil))
	assert.EqualValues(t, 1_800_000_060, authTimeOf(at(1_800_000_000_000, 1_800_000_060_000, 1_800_000_030_000)), "the last of them")
	assert.EqualValues(t, 1_800_000_000, authTimeOf(at(1_800_000_000_999)), "never a second that has not come")
}

// openingCare says who is in a guardian's care, and fails where it is told to.
type openingCare struct {
	identity.Guardians
	managed bool
	err     error
	asked   int
}

func (g *openingCare) Managed(context.Context, string) (bool, error) {
	g.asked++
	return g.managed, g.err
}

// openingAges says who is a minor, and fails where it is told to.
type openingAges struct {
	identity.Ages
	minor bool
	err   error
	asked int
}

func (a *openingAges) Fill(_ context.Context, users ...*identity.User) error {
	a.asked++
	for _, u := range users {
		u.IsMinor = a.minor
	}
	return a.err
}

// openingHolders reads accounts from a map, by their id.
type openingHolders struct {
	People
	users map[string]*identity.User
	err   error
}

// User gives each reader an account of its own, as a store does: what one reader fills in, such as whether the
// person is a minor, is not seen by another that reads the same account at the same moment.
func (p openingHolders) User(_ context.Context, userID string) (*identity.User, error) {
	held, known := p.users[userID]
	if !known || held == nil {
		return nil, p.err
	}
	own := *held
	return &own, p.err
}

// openingBrokenSigner cannot reach its key.
type openingBrokenSigner struct{}

var errOpeningKey = errors.New("the key cannot be reached")

func (openingBrokenSigner) SignAccessToken(context.Context, jwt.Claims, time.Duration) (string, error) {
	return "", errOpeningKey
}

func TestSign(t *testing.T) {
	t.Parallel()
	signer := jwttest.NewSigner(t, "key-1")
	known := openingHolders{users: map[string]*identity.User{"alice": {ID: "alice"}}}
	read := func(t *testing.T, d Deps, claims jwt.Claims) jwt.Claims {
		t.Helper()
		d.Signer = signer
		token, err := New(d).sign(t.Context(), claims, 300)
		require.NoError(t, err)
		got, err := jwt.VerifyRequestToken(token, signer, "app", true)
		require.NoError(t, err)
		assert.EqualValues(t, 300, got.ExpiresAt-got.IssuedAt)
		got.IssuedAt, got.ExpiresAt = 0, 0
		return *got
	}

	t.Run("reads back as the claims", func(t *testing.T) {
		t.Parallel()
		care, ages := &openingCare{}, &openingAges{}
		d := Deps{People: known, Guardians: care, Ages: ages}
		assert.Equal(t, openingClaimsAtAcme(), read(t, d, openingClaimsAtAcme()))
		assert.Zero(t, care.asked, "nobody is asked of an account without a guardian")
		assert.Zero(t, ages.asked, "nor of one whose date of birth nobody knows")
	})

	t.Run("a child, and one who is of age now", func(t *testing.T) {
		t.Parallel()
		child := openingClaims(func(c *jwt.Claims) { c.Child = true })
		assert.Equal(t, child, read(t, Deps{Guardians: &openingCare{managed: true}}, child))
		assert.Equal(t, openingClaims(), read(t, Deps{Guardians: &openingCare{}}, child))
	})

	t.Run("a minor, and somebody who is of age", func(t *testing.T) {
		t.Parallel()
		minor := openingClaims(func(c *jwt.Claims) { c.IsMinor = true })
		assert.Equal(t, minor, read(t, Deps{People: known, Ages: &openingAges{minor: true}}, minor))
		assert.Equal(t, openingClaims(), read(t, Deps{People: known, Ages: &openingAges{}}, minor))
	})

	failed := errors.New("not now")
	for name, c := range map[string]struct {
		d      Deps
		claims jwt.Claims
		want   error
	}{
		"the key cannot be reached": {Deps{Signer: openingBrokenSigner{}}, openingClaims(), errOpeningKey},
		"nobody can say who is in whose care": {
			Deps{Signer: signer, Guardians: &openingCare{err: failed}}, openingClaims(func(c *jwt.Claims) { c.Child = true }), failed,
		},
		"nobody can say who is a minor": {
			Deps{Signer: signer, People: known, Ages: &openingAges{err: failed}},
			openingClaims(func(c *jwt.Claims) { c.IsMinor = true }), failed,
		},
		"the account cannot be read": {
			Deps{Signer: signer, People: openingHolders{err: failed}}, openingClaims(func(c *jwt.Claims) { c.IsMinor = true }), failed,
		},
		"the account is gone": {
			Deps{Signer: signer, People: openingHolders{}}, openingClaims(func(c *jwt.Claims) { c.IsMinor = true }), errGone,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			token, err := New(c.d).sign(t.Context(), c.claims, 300)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, reasonOf(err), "it is a fault of ours, and no refusal")
			assert.Empty(t, token)
		})
	}
}
