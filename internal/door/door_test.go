package door

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// stepsOwner makes the visitor an owner of Acme, and has its rule name these to come in past it.
func stepsOwner(named ...string) stepsWith {
	return func(v *identity.Visitor) {
		v.Membership.Role = identity.RoleOwner
		v.Rule.BreakGlassUserIDs = named
	}
}

// stepsShows gives the account a credential and has the session prove it some milliseconds ago.
func stepsShows(kind, id string, agoMs int64) stepsWith {
	return func(v *identity.Visitor) {
		stepsHas(kind, id)(v)
		stepsProved(wayOfCredential(kind), id, agoMs)(v)
	}
}

func TestNever(t *testing.T) {
	t.Parallel()

	password := []identity.Need{{Way: identity.WayPassword}}
	assert.True(t, IsNever(Never()))
	assert.True(t, IsNever(identity.Missing{password, {}}), "one step of two that no way meets")
	assert.False(t, IsNever(nil), "an open door")
	assert.False(t, IsNever(identity.Missing{password}))
}

func TestCompanyOpensWhenEveryStepIsMet(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
	}{
		{"a password where the rule names no ways", stepsAlice(stepsShows(HeldPassword, "", stepsDay))},
		{
			"a passkey alone under two steps",
			stepsAlice(stepsRule(`{"two_steps":true}`), stepsShows(HeldPasskey, "key", stepsDay)),
		},
		{
			"a code to the address they belong by",
			stepsAlice(stepsRule(`{"ways":["email_code"],"address":"the_one_they_belong_by"}`),
				stepsProved(identity.WayEmailCode, "work", stepsDay)),
		},
		{
			"the company's own sign-in that says two steps",
			stepsAlice(stepsRule(`{"ways":["company"],"two_steps":true,"address":"on_our_domains"}`),
				stepsConnected("acme-sign-in", "work"), stepsSignedInAt("acme-sign-in", "work", true)),
		},
		{
			"a code, an authenticator, a way of their own and a phone, where the rule asks for all of them",
			stepsAlice(
				stepsRule(`{"ways":["email_code","authenticator"],"two_steps":true,"own_way_too":true,`+
					`"verified_phone":true,"phone_calling_codes":["1"],"again_after_seconds":3600}`),
				stepsProved(identity.WayEmailCode, "work", stepsMinute), stepsShows(HeldAuthenticator, "", stepsMinute),
				stepsShows(HeldPassword, "", stepsDay), stepsPhone("mobile", "+15550100")),
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, New().Company(c.v))
		})
	}
}

func TestCompanyAsksForAllThatIsMissingAtOnce(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
		want []string
	}{
		{
			"one step of two and no phone",
			stepsAlice(stepsRule(`{"two_steps":true,"verified_phone":true}`), stepsShows(HeldPassword, "", 0),
				stepsHas(HeldAuthenticator, "")),
			[]string{"authenticator", "phone_code +"},
		},
		{
			"nothing proved and a phone of a named country asked for",
			stepsAlice(stepsRule(`{"verified_phone":true,"phone_calling_codes":["44"]}`)),
			[]string{"email_code work or passkey + or password +", "phone_code + of 44"},
		},
		{
			"an address proved before the domain was, two steps and a way of their own",
			stepsAlice(stepsRule(`{"two_steps":true,"own_way_too":true}`), stepsClaimed("work", stepsHour),
				stepsHas(HeldAuthenticator, ""), stepsHas(HeldPassword, "")),
			[]string{"email_code work", "authenticator", "password"},
		},
		{
			"a step that only repeats another is left out",
			stepsAlice(stepsRule(`{"two_steps":true,"own_way_too":true}`), stepsHas(HeldPasskey, "key")),
			[]string{"passkey"},
		},
		{
			"a passkey to add and a phone to add",
			stepsAlice(stepsRule(`{"ways":["passkey"],"verified_phone":true}`)),
			[]string{"passkey +", "phone_code +"},
		},
		{
			"one of them that nothing would meet",
			stepsAlice(stepsRule(`{"ways":["company"],"verified_phone":true}`)),
			[]string{stepsNothing},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(New().Company(c.v)))
		})
	}
}

func TestCompanyIsNeverOpenWhereClosed(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		change stepsWith
	}{
		{"no place", stepsPlace(func(m *identity.TenantMembership) { *m = identity.TenantMembership{} })},
		{"paused for its address", stepsPlace(func(m *identity.TenantMembership) {
			m.Status, m.PausedReason = identity.PlacePaused, identity.PausedTakenBack
		})},
		{"past its end", stepsPlace(func(m *identity.TenantMembership) { m.EndsAtMs = stepsNow })},
		{"from another network", stepsRule(`{"networks":["192.0.2.0/24"]}`)},
		{"a rule that is not JSON", stepsRule(`{"ways":`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := stepsAlice(stepsShows(HeldPasskey, "key", 0), c.change)
			assert.Equal(t, Never(), New().Company(v))
		})
	}
}

// The things a way may belong to in TestCompanyEveryWayAgainstEveryAddress.
const (
	stepsOwn       = "their own"
	stepsHere      = "controlled here"
	stepsElsewhere = "controlled elsewhere"
	stepsUnnamed   = "on a domain nobody verified, where only public mail is their own"
	stepsGone      = "taken back"
	stepsHeldBack  = "suspended"
	stepsLent      = "attached"
)

// stepsMade is a proof made just now in one way, with whatever has the id "it".
func stepsMade(way string) stepsWith {
	proof := identity.SessionProof{SID: "session", Way: way, ProvedAtMs: stepsNow}
	switch way {
	case identity.WayPasskey:
		proof.CredentialID = "it"
	case identity.WayProvider, identity.WayCompany:
		proof.Source, proof.IdentifierID = "source", "it"
	case identity.WayEmailCode, identity.WayPhoneCode:
		proof.IdentifierID = "it"
	}
	return stepsProof(proof)
}

// stepsIt gives the account, under the id "it", what a proof of a way is made with. What names an email address names
// this one.
func stepsIt(way, address string) stepsWith {
	switch way {
	case identity.WayEmailCode:
		return stepsAddress("it", address)
	case identity.WayPhoneCode:
		return stepsPhone("it", "+15550100")
	case identity.WayProvider:
		return stepsAccountAt("it", identity.KindProvider, "source", address)
	case identity.WayCompany:
		return stepsAccountAt("it", identity.KindCompany, "source", address)
	default:
		return func(v *identity.Visitor) {
			if kind, id, ofAccount := credentialOf(v.Proofs[0]); ofAccount {
				stepsHas(kind, id)(v)
			}
		}
	}
}

// stepsOf makes identifiers what a column of the table says: on a company's domain with its sign-in on, or marked as
// its own where they name no domain, or in a state.
func stepsOf(whose string, ids ...string) stepsWith {
	control := func(tenantID string) stepsWith {
		return func(v *identity.Visitor) {
			for _, id := range ids {
				if identifierAmong(v.Identifiers, id).Domain == "" {
					stepsMarked(tenantID, HeldIdentifier, id)(v)
					continue
				}
				stepsOnDomainOf(tenantID, id)(v)
				stepsConnected("source", id)(v)
			}
		}
	}
	state := func(state string) stepsWith {
		return func(v *identity.Visitor) {
			for _, id := range ids {
				stepsIn(id, state)(v)
			}
		}
	}
	switch whose {
	case stepsHere:
		return control("acme")
	case stepsElsewhere:
		return control("beta")
	case stepsUnnamed:
		return func(v *identity.Visitor) { v.Project.OwnAddresses = ownPublicMail }
	case stepsGone:
		return state(identity.IdentifierTakenBack)
	case stepsHeldBack:
		return state(identity.IdentifierSuspended)
	default:
		return func(*identity.Visitor) {}
	}
}

// stepsBeside is Alice, who belongs to Acme by an address on its domain, with one more way that is just proved.
func stepsBeside(way, whose string) identity.Visitor {
	v := stepsAlice(stepsMade(way))
	kind, id, ofAccount := credentialOf(v.Proofs[0])
	switch {
	case way == identity.WayEarlier, ofAccount && whose == stepsGone:
		// Nothing is kept of the one, and the account has the other no more.
	case whose == stepsLent && way == identity.WayPhoneCode:
		stepsAttached("it", "acme", identity.KindPhone, "+15550100")(&v)
	case whose == stepsLent:
		stepsAttached("it", "acme", identity.KindEmail, "alice@example.com")(&v)
	case ofAccount:
		stepsHas(kind, id)(&v)
		if owner := map[string]string{stepsHere: "acme", stepsElsewhere: "beta"}[whose]; owner != "" {
			stepsMarked(owner, kind, id)(&v)
		}
	default:
		stepsIt(way, "alice.b@example.com")(&v)
		stepsOf(whose, "it")(&v)
	}
	return v
}

// stepsBelonging is somebody with one address or number, by which they belong to Acme. The way that is just proved is
// that one, an account that names it, or a credential of their own.
func stepsBelonging(way, whose string) identity.Visitor {
	v := stepsPersonal(stepsMade(way), stepsIt(way, "alice@example.com"))
	switch way {
	case identity.WayEmailCode, identity.WayPhoneCode:
		v.Membership.IdentifierID, v.Identifiers = "it", v.Identifiers[1:]
		stepsOf(whose, "it")(&v)
	case identity.WayProvider, identity.WayCompany:
		stepsOf(whose, "home", "it")(&v)
	default:
		stepsOf(whose, "home")(&v)
	}
	return v
}

func TestCompanyEveryWayAgainstEveryAddress(t *testing.T) {
	t.Parallel()

	// Under which words for the address a rule takes the way. A line with fewer columns has none of the later things.
	const (
		all     = "any, the_one_they_belong_by, on_our_domains"
		notOurs = "any, the_one_they_belong_by"
		onlyAny = "any"
		none    = ""
		noSuch  = "there is no such thing"
	)
	columns := []string{
		stepsOwn, stepsHere, stepsElsewhere, stepsUnnamed, stepsGone, stepsHeldBack, stepsLent,
	}
	type line struct {
		way  string
		want []string
	}
	for _, table := range []struct {
		name  string
		made  func(way, whose string) identity.Visitor
		lines []line
	}{
		{"a way beside the address they belong by", stepsBeside, []line{
			{identity.WayEmailCode, []string{onlyAny, onlyAny, none, onlyAny, none, none, all}},
			{identity.WayPhoneCode, []string{onlyAny, onlyAny, none, onlyAny, none, none, all}},
			{identity.WayPassword, []string{all, all, none, noSuch, none}},
			{identity.WayPasskey, []string{all, all, none, noSuch, none}},
			{identity.WayProvider, []string{onlyAny, none, none, onlyAny, none, none}},
			{identity.WayCompany, []string{none, onlyAny, none, none, none, none}},
			{identity.WayAuthenticator, []string{none, none, none, noSuch, none}},
			{identity.WayRecoveryCode, []string{none, none, none, noSuch, none}},
			{identity.WayEarlier, []string{all}},
		}},
		{"by whose address they belong", stepsBelonging, []line{
			{identity.WayEmailCode, []string{notOurs, all, notOurs, notOurs, none, none}},
			{identity.WayPhoneCode, []string{notOurs, notOurs, notOurs, notOurs, none, none}},
			{identity.WayPassword, []string{notOurs, all, notOurs, notOurs, none, none}},
			{identity.WayPasskey, []string{notOurs, all, notOurs, notOurs, none, none}},
			{identity.WayProvider, []string{notOurs, none, none, notOurs, none, none}},
			{identity.WayCompany, []string{notOurs, all, notOurs, notOurs, none, none}},
			{identity.WayAuthenticator, []string{none, none, none, none, none, none}},
			{identity.WayRecoveryCode, []string{none, none, none, none, none, none}},
			{identity.WayEarlier, []string{notOurs, all, notOurs, notOurs, none, none}},
		}},
	} {
		for _, l := range table.lines {
			for n, want := range l.want {
				if want == noSuch {
					continue
				}
				t.Run(table.name+"/"+l.way+"/"+columns[n], func(t *testing.T) {
					t.Parallel()
					var opened []string
					for _, word := range []string{
						identity.AddressAny, identity.AddressTheOneTheyBelong, identity.AddressOnOurDomains,
					} {
						v := table.made(l.way, columns[n])
						stepsRule(`{"address":"` + word + `"}`)(&v)
						if len(New().Company(v)) == 0 {
							opened = append(opened, word)
						}
					}
					assert.Equal(t, want, strings.Join(opened, ", "))
				})
			}
		}
	}
}

func TestOwnSpaceOpensWithAWayOfTheirOwn(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
	}{
		{"a passkey", stepsAlice(stepsShows(HeldPasskey, "key", stepsMinute))},
		{"a password", stepsAlice(stepsShows(HeldPassword, "", stepsMinute))},
		{
			"a code to an address at a public mail provider",
			stepsPersonal(stepsProved(identity.WayEmailCode, "home", stepsMinute), func(v *identity.Visitor) {
				v.Project.OwnAddresses, v.PublicMail["home"] = ownPublicMail, true
			}),
		},
		{
			"an account at a provider that nobody controls",
			stepsAlice(stepsAccountAt("account", identity.KindProvider, "google", "alice@example.com"),
				stepsProof(identity.SessionProof{
					SID: "session", Way: identity.WayProvider, Source: "google", IdentifierID: "account", ProvedAtMs: stepsNow,
				})),
		},
		{
			"a phone used last week",
			stepsAlice(stepsPhone("mobile", "+15550100"), stepsUsed("mobile", 7*stepsDay), stepsHas(HeldPassword, ""),
				stepsProved(identity.WayPhoneCode, "mobile", stepsMinute)),
		},
		{"a proof of any age", stepsAlice(stepsShows(HeldPasskey, "key", 400*stepsDay))},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, New().OwnSpace(c.v))
		})
	}
}

func TestOwnSpaceIsShutToACompany(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
		want []string
	}{
		{
			"a code to an address the company controls",
			stepsAlice(stepsHas(HeldPassword, ""), stepsProved(identity.WayEmailCode, "work", 0)),
			[]string{"password"},
		},
		{
			"its sign-in, though it says two steps",
			stepsAlice(stepsHas(HeldPassword, ""), stepsConnected("acme-sign-in", "work"),
				stepsSignedInAt("acme-sign-in", "work", true)),
			[]string{"password"},
		},
		{
			"a passkey marked as its own",
			stepsAlice(stepsHas(HeldPassword, ""), stepsShows(HeldPasskey, "key", 0),
				stepsMarked("acme", HeldPasskey, "key")),
			[]string{"password"},
		},
		{
			"a password marked as its own",
			stepsAlice(stepsHas(HeldPasskey, "key"), stepsShows(HeldPassword, "", 0),
				stepsMarked("acme", HeldPassword, "")),
			[]string{"passkey"},
		},
		{
			"an attached phone, while the account has a way of its own",
			stepsAlice(stepsHas(HeldPassword, ""), stepsAttached("shared", "acme", identity.KindPhone, "+15550100"),
				stepsProved(identity.WayPhoneCode, "shared", 0)),
			[]string{"password"},
		},
		{
			"several of the company's at once",
			stepsAlice(stepsHas(HeldPassword, ""), stepsShows(HeldPasskey, "key", 0),
				stepsMarked("acme", HeldPasskey, "key"), stepsProved(identity.WayEmailCode, "work", 0)),
			[]string{"password"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(New().OwnSpace(c.v)))
		})
	}
}

func TestOwnSpaceOfAnAccountOneCompanyHolds(t *testing.T) {
	t.Parallel()

	keyOfAcme := func(v *identity.Visitor) {
		stepsHas(HeldPasskey, "key")(v)
		stepsMarked("acme", HeldPasskey, "key")(v)
	}
	addedLater := func(v *identity.Visitor) {
		stepsAddress("home", "alice@example.com")(v)
		stepsMarked("acme", HeldIdentifier, "home")(v)
	}
	code := stepsProved(identity.WayEmailCode, "work", stepsDay)
	for _, c := range []struct {
		name string
		v    identity.Visitor
		want []string
	}{
		{"its code opens it", stepsAlice(code), []string{}},
		{"its passkey opens it", stepsAlice(keyOfAcme, stepsProved(identity.WayPasskey, "key", stepsDay)), []string{}},
		{"its code still opens it with an address added later", stepsAlice(addedLater, code), []string{}},
		{
			"nothing proved, and an address added later",
			stepsAlice(addedLater),
			[]string{"email_code work or email_code home"},
		},
		{
			"a personal account with no proof at all",
			stepsPersonal(stepsHas(HeldPassword, "")),
			[]string{"password or email_code home"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(New().OwnSpace(c.v)))
		})
	}

	t.Run("an address added later is marked and opens nothing more", func(t *testing.T) {
		t.Parallel()
		v := stepsAlice(addedLater, stepsOwner("alice"), stepsProved(identity.WayEmailCode, "home", 0))
		assert.Equal(t, "acme", HeldBy(v))
		assert.Equal(t, Never(), New().OwnStrong(v))
		assert.Equal(t, Never(), New().BreakGlass(v))
	})
}

func TestOwnSpaceOfAnonymousAccount(t *testing.T) {
	t.Parallel()

	anonymous := func(changes ...stepsWith) identity.Visitor {
		return stepsPersonal(append([]stepsWith{func(v *identity.Visitor) {
			v.Kind, v.Identifiers = identity.ClaimAnonymous, nil
			v.Membership, v.Rule = identity.TenantMembership{}, identity.TenantRule{}
		}}, changes...)...)
	}
	for name, v := range map[string]identity.Visitor{
		"no ways":   anonymous(stepsProved(identity.WayAnonymous, "", stepsDay)),
		"no proofs": anonymous(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, New().OwnSpace(v))
			assert.Empty(t, New().OwnSpaceRecent(v))
			assert.Equal(t, Never(), New().OwnStrong(v), "it has nothing to prove two steps with")
		})
	}
}

func TestOwnSpaceRecentAsksAgain(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
		want []string
	}{
		{
			"a proof one millisecond too old",
			stepsPersonal(stepsProved(identity.WayEmailCode, "home", stepsRecent+1)),
			[]string{"email_code home"},
		},
		{"a proof exactly at the limit", stepsPersonal(stepsProved(identity.WayEmailCode, "home", stepsRecent)), []string{}},
		{
			"two proofs of which one is recent",
			stepsPersonal(stepsShows(HeldPassword, "", stepsDay), stepsProved(identity.WayEmailCode, "home", stepsMinute)),
			[]string{},
		},
		{
			"the one proof of an earlier session, whatever its time",
			stepsPersonal(stepsProved(identity.WayEarlier, "", 0)),
			[]string{"email_code home"},
		},
		{
			"an account one company holds, with an old code",
			stepsAlice(stepsProved(identity.WayEmailCode, "work", stepsHour)),
			[]string{"email_code work"},
		},
		{
			"an account one company holds, with a new one",
			stepsAlice(stepsProved(identity.WayEmailCode, "work", stepsMinute)),
			[]string{},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(New().OwnSpaceRecent(c.v)))
		})
	}
}

func TestBreakGlassTakesANamedOwnerWithTwoSteps(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
	}{
		{"an own passkey now", stepsAlice(stepsOwner("alice"), stepsShows(HeldPasskey, "key", stepsMinute))},
		{
			"an own password and an own authenticator now",
			stepsAlice(stepsOwner("bob", "alice"), stepsShows(HeldPassword, "", stepsMinute),
				stepsShows(HeldAuthenticator, "", 0)),
		},
		{
			"a rule that does not name the network of the caller",
			stepsAlice(stepsOwner("alice"), stepsRule(`{"networks":["192.0.2.0/24"]}`), func(v *identity.Visitor) {
				v.Network = "198.51.100.7"
			}, stepsShows(HeldPasskey, "key", stepsMinute)),
		},
		{
			"a rule that nobody can read",
			stepsAlice(stepsOwner("alice"), stepsRule(`{`), stepsShows(HeldPasskey, "key", stepsMinute)),
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, New().BreakGlass(c.v))
		})
	}
}

func TestBreakGlassRefusesEverybodyElse(t *testing.T) {
	t.Parallel()

	passkey := stepsShows(HeldPasskey, "key", 0)
	for _, c := range []struct {
		name string
		v    identity.Visitor
	}{
		{"an owner the rule does not name", stepsAlice(stepsOwner("bob"), passkey)},
		{"an owner where it names nobody", stepsAlice(stepsOwner(), passkey)},
		{
			"a named admin",
			stepsAlice(stepsOwner("alice"), passkey,
				stepsPlace(func(m *identity.TenantMembership) { m.Role = identity.RoleAdmin })),
		},
		{
			"a named owner who is paused",
			stepsAlice(stepsOwner("alice"), passkey,
				stepsPlace(func(m *identity.TenantMembership) { m.Status = identity.PlacePaused })),
		},
		{
			"a named owner past their end",
			stepsAlice(stepsOwner("alice"), passkey,
				stepsPlace(func(m *identity.TenantMembership) { m.EndsAtMs = stepsNow })),
		},
		{
			"a session in a hold",
			stepsAlice(stepsOwner("alice"), stepsHas(HeldPasskey, "key"), stepsAddress("recovery", "alice@example.org"),
				stepsForRecovery("recovery"), stepsProved(identity.WayEmailCode, "recovery", 0)),
		},
		{
			"an account the company holds",
			stepsAlice(stepsOwner("alice"), passkey, stepsMarked("acme", HeldPasskey, "key")),
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, Never(), New().BreakGlass(c.v))
		})
	}
}

func TestPastTheRuleAsksForWhatIsTooOld(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		v    identity.Visitor
		want []string
	}{
		{
			"a passkey 16 minutes old",
			stepsAlice(stepsOwner("alice"), stepsShows(HeldPasskey, "key", 16*stepsMinute)),
			[]string{"passkey"},
		},
		{
			"a password now and an authenticator an hour old",
			stepsAlice(stepsOwner("alice"), stepsShows(HeldPassword, "", 0), stepsShows(HeldAuthenticator, "", stepsHour)),
			[]string{"authenticator"},
		},
		{
			"only a passkey that counts as the company's",
			stepsAlice(stepsOwner("alice"), stepsShows(HeldPasskey, "key", 0), stepsMarked("acme", HeldPasskey, "key")),
			[]string{stepsNothing},
		},
		{
			"a password now, and a passkey that counts as the company's",
			stepsAlice(stepsOwner("alice"), stepsShows(HeldPassword, "", 0), stepsShows(HeldPasskey, "key", 0),
				stepsMarked("acme", HeldPasskey, "key")),
			[]string{stepsNothing},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, stepsMissing(New().BreakGlass(c.v)))
		})
	}
}
