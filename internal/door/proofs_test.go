package door

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// holdingProves puts proofs into the session, in the order given.
func holdingProves(v *identity.Visitor, proofs ...identity.SessionProof) {
	v.Proofs = append(v.Proofs, proofs...)
}

// holdingBeta gives the account a second company's address.
func holdingBeta(v *identity.Visitor) {
	holdingAdds(v, holdingEmail("beta", "alice@beta.example"))
	holdingControls(v, "beta", "beta", holdingNow-holdingDay)
}

func TestCountedAtACompany(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name    string
		members string
		change  func(v *identity.Visitor)
		want    []string
	}{
		{
			"a code to its address beside a public one under the one they belong by",
			`{"address":"the_one_they_belong_by"}`,
			func(v *identity.Visitor) {
				holdingAdds(v, holdingEmail("home", "alice@example.com"))
				holdingProves(v,
					holdingProof(identity.WayEmailCode, "home", 2*holdingMinute),
					holdingProof(identity.WayEmailCode, "work", holdingMinute))
			},
			[]string{"email_code work"},
		},
		{
			"another company's second step that is not taken",
			`{}`,
			func(v *identity.Visitor) {
				holdingHas(v, HeldPassword, "")
				holdingHas(v, HeldAuthenticator, "")
				holdingMarks(v, "beta", HeldAuthenticator, "")
				holdingProves(v,
					holdingProof(identity.WayPassword, "", 2*holdingMinute),
					holdingProof(identity.WayAuthenticator, "", holdingMinute))
			},
			[]string{"password"},
		},
		{
			"another company's second step that is taken",
			`{"takes_steps_of_tenant_ids":["beta"]}`,
			func(v *identity.Visitor) {
				holdingHas(v, HeldPassword, "")
				holdingHas(v, HeldAuthenticator, "")
				holdingMarks(v, "beta", HeldAuthenticator, "")
				holdingProves(v,
					holdingProof(identity.WayPassword, "", 2*holdingMinute),
					holdingProof(identity.WayAuthenticator, "", holdingMinute))
			},
			[]string{"password", "authenticator"},
		},
		{
			"an own passkey counted for the own way",
			`{"ways":["email_code"],"own_way_too":true,"again_after_seconds":600}`,
			func(v *identity.Visitor) {
				holdingHas(v, HeldPasskey, "key")
				holdingProves(v,
					holdingProof(identity.WayPasskey, "key", 2*holdingHour),
					holdingProof(identity.WayEmailCode, "work", holdingMinute))
			},
			[]string{"passkey key", "email_code work"},
		},
		{
			"the same passkey where no own way is asked for",
			`{"ways":["email_code"]}`,
			func(v *identity.Visitor) {
				holdingHas(v, HeldPasskey, "key")
				holdingProves(v,
					holdingProof(identity.WayPasskey, "key", 2*holdingHour),
					holdingProof(identity.WayEmailCode, "work", holdingMinute))
			},
			[]string{"email_code work"},
		},
		{
			"only the newest of two own ways is added",
			`{"ways":["email_code"],"own_way_too":true}`,
			func(v *identity.Visitor) {
				holdingHas(v, HeldPassword, "")
				holdingHas(v, HeldPasskey, "key")
				holdingProves(v,
					holdingProof(identity.WayPassword, "", 3*holdingMinute),
					holdingProof(identity.WayEmailCode, "work", 2*holdingMinute),
					holdingProof(identity.WayPasskey, "key", holdingMinute))
			},
			[]string{"email_code work", "passkey key"},
		},
		{
			"an own passkey that counts already is there once",
			`{"own_way_too":true}`,
			func(v *identity.Visitor) {
				holdingHas(v, HeldPasskey, "key")
				holdingProves(v, holdingProof(identity.WayPasskey, "key", holdingMinute))
			},
			[]string{"passkey key"},
		},
		{
			"nothing at a closed door",
			`{}`,
			func(v *identity.Visitor) {
				v.Membership.Status = identity.PlaceSuspended
				holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
			},
			[]string{},
		},
		{
			"nothing under a rule that cannot be read",
			`{"ways":7}`,
			func(v *identity.Visitor) {
				holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
			},
			[]string{},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			v.Rule.Members = json.RawMessage(c.members)
			c.change(&v)
			assert.Equal(t, c.want, holdingAttempts(Counted(v)))
		})
	}
}

func TestCountedOwn(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   []string
	}{
		{"own passkey beside a company's code", func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingProves(v,
				holdingProof(identity.WayPasskey, "key", 2*holdingMinute),
				holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}, []string{"passkey key"}},
		{"only the company's code with an own way", func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}, []string{}},
		{"own password and own authenticator, in the order they were made", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldAuthenticator, "")
			holdingProves(v,
				holdingProof(identity.WayAuthenticator, "", 2*holdingMinute),
				holdingProof(identity.WayPassword, "", holdingMinute))
		}, []string{"authenticator", "password"}},
		{"own password and a company's authenticator", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldAuthenticator, "")
			holdingMarks(v, "acme", HeldAuthenticator, "")
			holdingProves(v,
				holdingProof(identity.WayPassword, "", 2*holdingMinute),
				holdingProof(identity.WayAuthenticator, "", holdingMinute))
		}, []string{"password"}},
		{"own authenticator beside a company's code only", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldAuthenticator, "")
			holdingProves(v,
				holdingProof(identity.WayEmailCode, "work", 2*holdingMinute),
				holdingProof(identity.WayAuthenticator, "", holdingMinute))
		}, []string{}},
		{"an account one company holds", func(v *identity.Visitor) {
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}, []string{"email_code work"}},
		{"an account of two companies with proofs of one", func(v *identity.Visitor) {
			holdingBeta(v)
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}, []string{}},
		{"an account of two companies with proofs of both", func(v *identity.Visitor) {
			holdingBeta(v)
			holdingProves(v,
				holdingProof(identity.WayEmailCode, "work", 2*holdingMinute),
				holdingProof(identity.WayEmailCode, "beta", holdingMinute))
		}, []string{"email_code work", "email_code beta"}},
		{"an account without a name", func(v *identity.Visitor) {
			v.Kind = identity.ClaimAnonymous
			v.Identifiers = nil
			holdingProves(v, holdingProof(identity.WayAnonymous, "", holdingMinute))
		}, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			c.change(&v)
			assert.Equal(t, c.want, holdingAttempts(CountedOwn(v)))
		})
	}
}

func TestStandingProofs(t *testing.T) {
	t.Parallel()

	// stood is what a case expects of a proof that stands. With is the identifier it was made with.
	type stood struct {
		TenantID   string
		Own        bool
		AttachedAt string
		With       string
	}
	home := func(state string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			i := holdingEmail("home", "alice@example.com")
			i.State = state
			holdingAdds(v, i)
		}
	}
	has := func(kind, id string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) { holdingHas(v, kind, id) }
	}
	nothing := func(*identity.Visitor) {}

	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		proof  identity.SessionProof
		want   *stood
	}{
		{
			"active address", home(identity.IdentifierActive),
			holdingProof(identity.WayEmailCode, "home", 0), &stood{Own: true, With: "home"},
		},
		{"a company's address", nothing, holdingProof(identity.WayEmailCode, "work", 0), &stood{TenantID: "acme", With: "work"}},
		{"a work address nobody controls, where only public mail is one's own", func(v *identity.Visitor) {
			v.Project.OwnAddresses = "public_mail"
			holdingAdds(v, holdingEmail("beta", "alice@beta.example"))
		}, holdingProof(identity.WayEmailCode, "beta", 0), &stood{With: "beta"}},
		{"taken back", home(identity.IdentifierTakenBack), holdingProof(identity.WayEmailCode, "home", 0), nil},
		{"suspended", home(identity.IdentifierSuspended), holdingProof(identity.WayEmailCode, "home", 0), nil},
		{"only offered", home(identity.IdentifierOffered), holdingProof(identity.WayEmailCode, "home", 0), nil},
		{"unknown identifier", nothing, holdingProof(identity.WayEmailCode, "home", 0), nil},
		{"a code that names no identifier", nothing, holdingProof(identity.WayEmailCode, "", 0), nil},
		{"attached login", func(v *identity.Visitor) {
			v.Attached = []identity.AttachedLogin{holdingAttached("phone", "acme", identity.KindPhone)}
		}, holdingProof(identity.WayPhoneCode, "phone", 0), &stood{AttachedAt: "acme"}},
		{"passkey", has(HeldPasskey, "key"), holdingProof(identity.WayPasskey, "key", 0), &stood{Own: true}},
		{"removed passkey", has(HeldPasskey, "second-key"), holdingProof(identity.WayPasskey, "key", 0), nil},
		{"a marked passkey", func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingMarks(v, "beta", HeldPasskey, "key")
		}, holdingProof(identity.WayPasskey, "key", 0), &stood{TenantID: "beta"}},
		{"password", has(HeldPassword, ""), holdingProof(identity.WayPassword, "", 0), &stood{Own: true}},
		{"password removed", has(HeldPasskey, "key"), holdingProof(identity.WayPassword, "", 0), nil},
		{"password typed with an address that was taken back", func(v *identity.Visitor) {
			home(identity.IdentifierTakenBack)(v)
			holdingHas(v, HeldPassword, "")
		}, holdingProof(identity.WayPassword, "home", 0), &stood{Own: true}},
		{
			"password removed and the address it was typed with still there", home(identity.IdentifierActive),
			holdingProof(identity.WayPassword, "home", 0), nil,
		},
		{"a recovery code", func(v *identity.Visitor) {
			holdingHas(v, HeldAuthenticator, "")
			holdingHas(v, HeldRecoveryCodes, "")
		}, holdingProof(identity.WayRecoveryCode, "", 0), &stood{Own: true}},
		{
			"the last recovery code", has(HeldAuthenticator, ""),
			holdingProof(identity.WayRecoveryCode, "", 0), &stood{Own: true},
		},
		{"the last recovery code of codes that are marked", func(v *identity.Visitor) {
			holdingHas(v, HeldAuthenticator, "")
			holdingMarks(v, "acme", HeldRecoveryCodes, "")
		}, holdingProof(identity.WayRecoveryCode, "", 0), &stood{TenantID: "acme"}},
		{"a recovery code after the authenticator was removed", nothing, holdingProof(identity.WayRecoveryCode, "", 0), nil},
		{
			"recovery codes do not keep the authenticator's own proof", has(HeldRecoveryCodes, ""),
			holdingProof(identity.WayAuthenticator, "", 0), nil,
		},
		{"earlier", nothing, holdingProof(identity.WayEarlier, "", 0), &stood{}},
		{"an account without a name", func(v *identity.Visitor) {
			v.Kind = identity.ClaimAnonymous
		}, holdingProof(identity.WayAnonymous, "", 0), &stood{}},
		{"an account that got its name since", nothing, holdingProof(identity.WayAnonymous, "", 0), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			c.change(&v)
			holdingProves(&v, c.proof)
			all := stands(v)
			if c.want == nil {
				assert.Empty(t, all)
				return
			}
			require.Len(t, all, 1)
			assert.Equal(t, c.proof, all[0].SessionProof)
			got := stood{TenantID: all[0].TenantID, Own: all[0].Own, AttachedAt: all[0].AttachedAt}
			if all[0].Identifier != nil {
				got.With = all[0].Identifier.ID
			}
			assert.Equal(t, *c.want, got)
		})
	}
}

func TestProven(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   bool
	}{
		{"one standing", func(v *identity.Visitor) {
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}, true},
		{"its address taken back", func(v *identity.Visitor) {
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
			v.Identifiers[0].State = identity.IdentifierTakenBack
		}, false},
		{"its passkey removed", func(v *identity.Visitor) {
			holdingProves(v, holdingProof(identity.WayPasskey, "key", holdingMinute))
		}, false},
		{"one of two is gone", func(v *identity.Visitor) {
			holdingProves(v,
				holdingProof(identity.WayPasskey, "key", 2*holdingMinute),
				holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}, true},
		{"old but standing", func(v *identity.Visitor) {
			v.Rule.Members = json.RawMessage(`{"again_after_seconds":3600}`)
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", 300*holdingDay))
		}, true},
		{"earlier", func(v *identity.Visitor) {
			holdingProves(v, holdingProof(identity.WayEarlier, "", 300*holdingDay))
		}, true},
		{"an account without a name", func(v *identity.Visitor) {
			v.Kind = identity.ClaimAnonymous
			holdingProves(v, holdingProof(identity.WayAnonymous, "", holdingMinute))
		}, true},
		{"none", func(*identity.Visitor) {}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			c.change(&v)
			assert.Equal(t, c.want, Proven(v))
		})
	}
}

func TestUnplaced(t *testing.T) {
	t.Parallel()
	before := stepsProved(identity.WayEarlier, "", stepsDay)
	twoCompanies := func(v *identity.Visitor) {
		stepsAddress("beta", "alice@beta.example")(v)
		stepsOnDomainOf("beta", "beta")(v)
	}

	for name, c := range map[string]struct {
		v    identity.Visitor
		want bool
	}{
		"every way is the person's own":        {stepsPersonal(before), false},
		"every way is one company's":           {stepsAlice(before), false},
		"a way of their own and a company's":   {stepsAlice(before, stepsAddress("home", "alice@example.com")), true},
		"ways of two companies":                {stepsAlice(before, twoCompanies), true},
		"two companies, one of them suspended": {stepsAlice(before, twoCompanies, stepsIn("beta", identity.IdentifierSuspended)), true},
		"their own, and an address a company took back": {
			stepsAlice(before, stepsAddress("home", "alice@example.com"), stepsIn("work", identity.IdentifierTakenBack)), true,
		},
		"their own, and a passkey that counts as a company's": {
			stepsPersonal(before, stepsHas(HeldPasskey, "key"), stepsMarked("acme", HeldPasskey, "key")), true,
		},
		"a company's, and an authenticator of their own": {stepsAlice(before, stepsHas(HeldAuthenticator, "")), false},
		"both, with one of them proved since": {
			stepsAlice(before, stepsAddress("home", "alice@example.com"), stepsProved(identity.WayEmailCode, "home", stepsHour)), false,
		},
		"both, with the way proved since gone": {
			stepsAlice(before, stepsAddress("home", "alice@example.com"), stepsProved(identity.WayPasskey, "gone", stepsHour)), true,
		},
		"both, in a session that says how it was opened": {
			stepsAlice(stepsAddress("home", "alice@example.com"), stepsProved(identity.WayEmailCode, "work", stepsDay)), false,
		},
		"both, and nothing proved": {stepsAlice(stepsAddress("home", "alice@example.com")), false},
	} {
		assert.Equal(t, c.want, Unplaced(c.v), name)
	}
}

func TestOwnProofs(t *testing.T) {
	t.Parallel()

	uncontrolled := func(v *identity.Visitor) {
		v.Identifiers = nil
		delete(v.ControlledBy, "work")
	}
	for _, c := range []struct {
		name   string
		change func(v *identity.Visitor)
		want   []string
	}{
		{"own passkey", func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingProves(v, holdingProof(identity.WayPasskey, "key", holdingMinute))
		}, []string{"passkey key"}},
		{"own authenticator alone", func(v *identity.Visitor) {
			holdingHas(v, HeldAuthenticator, "")
			holdingProves(v, holdingProof(identity.WayAuthenticator, "", holdingMinute))
		}, []string{}},
		{"own password beside an authenticator and a recovery code", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingHas(v, HeldAuthenticator, "")
			holdingProves(v,
				holdingProof(identity.WayPassword, "", holdingDay),
				holdingProof(identity.WayAuthenticator, "", 2*holdingMinute),
				holdingProof(identity.WayRecoveryCode, "", holdingMinute))
		}, []string{"password"}},
		{"marked password", func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingMarks(v, "acme", HeldPassword, "")
			holdingProves(v, holdingProof(identity.WayPassword, "", holdingMinute))
		}, []string{}},
		{"a company's address", func(v *identity.Visitor) {
			holdingProves(v, holdingProof(identity.WayEmailCode, "work", holdingMinute))
		}, []string{}},
		{"an attached phone", func(v *identity.Visitor) {
			v.Attached = []identity.AttachedLogin{holdingAttached("phone", "acme", identity.KindPhone)}
			holdingProves(v, holdingProof(identity.WayPhoneCode, "phone", holdingMinute))
		}, []string{}},
		{"earlier with no company", func(v *identity.Visitor) {
			uncontrolled(v)
			holdingProves(v, holdingProof(identity.WayEarlier, "", holdingDay))
		}, []string{"earlier"}},
		{"earlier while a company controls an address", func(v *identity.Visitor) {
			holdingProves(v, holdingProof(identity.WayEarlier, "", holdingDay))
		}, []string{}},
		{"earlier while a passkey is marked", func(v *identity.Visitor) {
			uncontrolled(v)
			holdingHas(v, HeldPasskey, "key")
			holdingMarks(v, "acme", HeldPasskey, "key")
			holdingProves(v, holdingProof(identity.WayEarlier, "", holdingDay))
		}, []string{}},
		{"recovery address in a hold", func(v *identity.Visitor) {
			home := holdingEmail("home", "alice@example.com")
			home.Use, home.HoldStartedAtMs = identity.ForRecovery, holdingNow-holdingMinute
			holdingAdds(v, home)
			holdingProves(v, holdingProof(identity.WayEmailCode, "home", holdingMinute))
		}, []string{"email_code home"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			c.change(&v)
			assert.Equal(t, c.want, holdingAttempts(sessionProofs(ownProofs(v))))
		})
	}
}

func TestCountedAtDoor(t *testing.T) {
	t.Parallel()

	everyWay := slices.Concat(holdingAlice().Project.Allowed, []string{identity.WayRecoveryCode})
	anyRule := func(change func(r *identity.DoorRule)) identity.DoorRule {
		rule := identity.DoorRule{Ways: everyWay, Address: identity.AddressAny}
		if change != nil {
			change(&rule)
		}
		return rule
	}
	google := holdingProof(identity.WayProvider, "google", holdingMinute)
	google.Source = "google"
	withGoogle := func(v *identity.Visitor) {
		holdingAdds(v, holdingAccountAt("google", identity.KindProvider, "google", "alice@example.com"))
		holdingProves(v, google)
	}
	betasPasskey := func(v *identity.Visitor) {
		holdingHas(v, HeldPasskey, "key")
		holdingMarks(v, "beta", HeldPasskey, "key")
		holdingProves(v, holdingProof(identity.WayPasskey, "key", holdingMinute))
	}
	code := func(agoMs int64) func(v *identity.Visitor) {
		return func(v *identity.Visitor) { holdingProves(v, holdingProof(identity.WayEmailCode, "work", agoMs)) }
	}
	earlier := func(members string) func(v *identity.Visitor) {
		return func(v *identity.Visitor) {
			v.Rule.Members = json.RawMessage(members)
			holdingProves(v, holdingProof(identity.WayEarlier, "", holdingMinute))
		}
	}
	phone := func(v *identity.Visitor) {
		holdingAdds(v, holdingPhone("phone", "+15550100"))
		holdingProves(v, holdingProof(identity.WayPhoneCode, "phone", holdingMinute))
	}
	attached := func(v *identity.Visitor) {
		v.Rule.AttachedPhonesAllowed = true
		v.Attached = []identity.AttachedLogin{holdingAttached("phone", "acme", identity.KindPhone)}
		holdingProves(v, holdingProof(identity.WayPhoneCode, "phone", holdingMinute))
	}
	againAfterAnHour := func(r *identity.DoorRule) { r.AgainAfterSeconds = 3600 }

	for _, c := range []struct {
		name   string
		rule   identity.DoorRule
		change func(v *identity.Visitor)
		want   []string
	}{
		{"exactly too old", anyRule(againAfterAnHour), code(holdingHour), []string{}},
		{"a millisecond short of too old", anyRule(againAfterAnHour), code(holdingHour - 1), []string{"email_code work"}},
		{"any age where the rule names none", anyRule(nil), code(20 * holdingDay), []string{"email_code work"}},
		{"proved before the visit was ended", anyRule(nil), func(v *identity.Visitor) {
			v.Visit.EndedAtMs = holdingNow - holdingMinute
			code(2 * holdingMinute)(v)
		}, []string{}},
		{"proved before the company came", anyRule(nil), code(40 * holdingDay), []string{}},
		{"a way the rule leaves out", anyRule(func(r *identity.DoorRule) {
			r.Ways = []string{identity.WayPasskey}
		}), code(holdingMinute), []string{}},
		{"no way taken", anyRule(func(r *identity.DoorRule) { r.Ways = []string{} }), code(holdingMinute), []string{}},
		{"a provider where none is named", anyRule(nil), withGoogle, []string{"provider google"}},
		{"a provider it leaves out", anyRule(func(r *identity.DoorRule) {
			r.Providers = []string{"microsoft"}
		}), withGoogle, []string{}},
		{"an earlier session under a rule without ways", anyRule(nil), earlier(`{}`), []string{"earlier"}},
		{"an earlier session under a rule with ways", anyRule(nil), earlier(`{"ways":["password"]}`), []string{}},
		{"an earlier session under a rule that cannot be read", anyRule(nil), earlier(`{"ways":7}`), []string{}},
		{"an earlier session that is too old", anyRule(func(r *identity.DoorRule) {
			r.AgainAfterSeconds = 60
		}), earlier(`{"again_after_seconds":60}`), []string{}},
		{"a recovery address", anyRule(nil), func(v *identity.Visitor) {
			home := holdingEmail("home", "alice@example.com")
			home.Use = identity.ForRecovery
			holdingAdds(v, home)
			holdingProves(v, holdingProof(identity.WayEmailCode, "home", holdingMinute))
		}, []string{}},
		{"an address of another company", anyRule(nil), func(v *identity.Visitor) {
			holdingBeta(v)
			holdingProves(v, holdingProof(identity.WayEmailCode, "beta", holdingMinute))
		}, []string{}},
		{"a passkey of another company, not taken", anyRule(nil), betasPasskey, []string{}},
		{"a passkey of another company, taken", anyRule(func(r *identity.DoorRule) {
			r.TakesOtherTenantsSteps = true
		}), betasPasskey, []string{"passkey key"}},
		{"its own marked passkey", anyRule(nil), func(v *identity.Visitor) {
			holdingHas(v, HeldPasskey, "key")
			holdingMarks(v, "acme", HeldPasskey, "key")
			holdingProves(v, holdingProof(identity.WayPasskey, "key", holdingMinute))
		}, []string{"passkey key"}},
		{"a phone where phone codes are taken", anyRule(nil), phone, []string{"phone_code phone"}},
		{"a phone where they are not", anyRule(func(r *identity.DoorRule) {
			r.Ways = []string{identity.WayEmailCode}
		}), phone, []string{}},
		{"a phone where only the address they belong by counts", anyRule(func(r *identity.DoorRule) {
			r.Address = identity.AddressTheOneTheyBelong
		}), phone, []string{}},
		{"an attached phone stands for the address they belong by", anyRule(func(r *identity.DoorRule) {
			r.Address = identity.AddressOnOurDomains
		}), attached, []string{"phone_code phone"}},
		{"an attached phone of another company", anyRule(nil), func(v *identity.Visitor) {
			attached(v)
			v.Attached[0].TenantID = "beta"
		}, []string{}},
		{"an account without a name", anyRule(nil), func(v *identity.Visitor) {
			v.Kind = identity.ClaimAnonymous
			holdingProves(v, holdingProof(identity.WayAnonymous, "", holdingMinute))
		}, []string{}},
		{"two that count stay in the order they were made", anyRule(nil), func(v *identity.Visitor) {
			holdingHas(v, HeldPassword, "")
			holdingProves(v, holdingProof(identity.WayPassword, "", 3*holdingMinute))
			withGoogle(v)
			code(holdingMinute)(v)
		}, []string{"password", "provider google", "email_code work"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			v := holdingAlice()
			c.change(&v)
			assert.Equal(t, c.want, holdingAttempts(sessionProofs(countedAt(v, c.rule))))
		})
	}
}

func TestTakesStepOf(t *testing.T) {
	t.Parallel()

	every := identity.DoorRule{TakesOtherTenantsSteps: true}
	named := identity.DoorRule{TakesStepsOfTenantIDs: []string{"gamma", "beta"}}
	assert.True(t, takesStepOf(identity.DoorRule{}, "acme", ""), "their own")
	assert.True(t, takesStepOf(identity.DoorRule{}, "acme", "acme"), "the company's own")
	assert.False(t, takesStepOf(identity.DoorRule{}, "acme", "beta"), "another company's with neither")
	assert.True(t, takesStepOf(every, "acme", "beta"), "with every company taken")
	assert.True(t, takesStepOf(named, "acme", "beta"), "named")
	assert.False(t, takesStepOf(named, "acme", "delta"), "another one named")
}
