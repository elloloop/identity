package door

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

// holdingNow is the moment every test here is at.
const (
	holdingNow    int64 = 1_800_000_000_000
	holdingMinute int64 = 60 * 1000
	holdingHour         = 60 * holdingMinute
	holdingDay          = 24 * holdingHour
)

// holdingAlice is an account at Acme's door. It belongs by the address "work", which is on Acme's domain and was proved
// after Acme verified it. It has no other way, and nothing was proved in this session: a test adds what it is about.
func holdingAlice() identity.Visitor {
	work := holdingEmail("work", "alice@acme.example")
	work.ProvedAtMs = holdingNow - 29*holdingDay
	v := identity.Visitor{
		UserID: "alice",
		Kind:   identity.ClaimPerson,
		Membership: identity.TenantMembership{
			ID: "place", TenantID: "acme", UserID: "alice", IdentifierID: "work",
			Role: identity.RoleMember, Status: identity.PlaceActive,
		},
		Rule: identity.TenantRule{
			TenantID: "acme", Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`),
			GuestsElsewhere: identity.GuestsElsewhereAnywhere,
		},
		Project: identity.ProjectWays{
			Allowed: []string{
				identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey,
				identity.WayProvider, identity.WayCompany, identity.WayAuthenticator,
			},
			OwnAddresses:       "any",
			AttachedUnusedDays: 90,
			Times:              identity.Times{RecentSeconds: 900, PhoneQuietDays: 90, RecoveryHoldDays: 7},
		},
		Identifiers:     []identity.Identifier{work},
		ControlledBy:    map[string]string{},
		ControlledSince: map[string]int64{},
		ControllerRules: map[string]identity.TenantRule{},
		Connections:     map[string]string{},
		PublicMail:      map[string]bool{},
		NowMs:           holdingNow,
	}
	holdingControls(&v, "acme", "work", holdingNow-30*holdingDay)
	return v
}

// holdingControls puts an identifier on the domain a company verified at a moment.
func holdingControls(v *identity.Visitor, tenantID, identifierID string, sinceMs int64) {
	v.ControlledBy[identifierID] = tenantID
	v.ControlledSince[identifierID] = sinceMs
	if _, read := v.ControllerRules[tenantID]; !read {
		v.ControllerRules[tenantID] = identity.TenantRule{
			TenantID: tenantID, GuestsElsewhere: identity.GuestsElsewhereAnywhere,
		}
	}
}

// holdingMarks makes a way count as a company's.
func holdingMarks(v *identity.Visitor, tenantID, kind, id string) {
	v.UnderTenant = append(v.UnderTenant, identity.CredentialUnderTenant{
		UserID: v.UserID, Kind: kind, CredentialID: id, TenantID: tenantID,
	})
}

// holdingHas gives the account a credential.
func holdingHas(v *identity.Visitor, kind, id string) {
	v.Credentials = append(v.Credentials, identity.Credential{Kind: kind, ID: id})
}

// holdingAdds gives the account identifiers.
func holdingAdds(v *identity.Visitor, identifiers ...identity.Identifier) {
	v.Identifiers = append(v.Identifiers, identifiers...)
}

func holdingEmail(id, address string) identity.Identifier {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Identifier{
		ID: id, UserID: "alice", Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
		Use: identity.ForSignIn, State: identity.IdentifierActive,
		ProvedAtMs: holdingNow - holdingDay, LastUsedAtMs: holdingNow - holdingDay,
	}
}

func holdingPhone(id, number string) identity.Identifier {
	return identity.Identifier{
		ID: id, UserID: "alice", Kind: identity.KindPhone, Value: number,
		Use: identity.ForSignIn, State: identity.IdentifierActive,
		ProvedAtMs: holdingNow - holdingDay, LastUsedAtMs: holdingNow - holdingDay,
	}
}

// holdingAccountAt is an account at a provider or at a company's own sign-in, and the address it names.
func holdingAccountAt(id, kind, source, address string) identity.Identifier {
	i := holdingEmail(id, address)
	i.Kind, i.Source, i.Value = kind, source, "account-of-alice"
	return i
}

// holdingAttached is a phone or an address attached to the account at a company.
func holdingAttached(id, tenantID, kind string) identity.AttachedLogin {
	return identity.AttachedLogin{
		ID: id, TenantID: tenantID, UserID: "alice", Kind: kind, LastUsedAtMs: holdingNow - holdingDay,
	}
}

// holdingProof is a proof made some milliseconds ago: with an unlocked passkey by its id, with anything else by the
// identifier's.
// Its attempt says what it is, so a table can name the proofs it expects.
func holdingProof(way, madeWith string, agoMs int64) identity.SessionProof {
	proof := identity.SessionProof{
		SID: "session", AttemptID: strings.TrimSuffix(way+" "+madeWith, " "), Way: way, ProvedAtMs: holdingNow - agoMs,
	}
	if way == identity.WayPasskey {
		proof.CredentialID, proof.TwoSteps = madeWith, true
	} else {
		proof.IdentifierID = madeWith
	}
	return proof
}

// holdingAttempts names proofs in their order.
func holdingAttempts(proofs []identity.SessionProof) []string {
	attempts := []string{}
	for _, proof := range proofs {
		attempts = append(attempts, proof.AttemptID)
	}
	return attempts
}

// holdingAnswers is all this part says of one account at one moment.
type holdingAnswers struct {
	Ways       []string
	OwnWays    int
	MarkedWays int
	HeldBy     string
	Proven     bool
	Counted    []string
	CountedOwn []string
	Recent     []string
	Taken      []string
	Google     bool
	Quiet      bool
	Inside     bool
	Until      int64
	Reads      string
}

// holdingAsks asks every exported function of the part: at Acme's door, and with no company chosen where the question is
// about the person's own space.
func holdingAsks(v identity.Visitor) holdingAnswers {
	alone := v
	alone.Membership, alone.Rule, alone.Visit = identity.TenantMembership{}, identity.TenantRule{}, identity.TenantVisit{}
	a := holdingAnswers{
		OwnWays:    OwnWays(v),
		MarkedWays: MarkedWays(v),
		HeldBy:     HeldBy(v),
		Proven:     Proven(v),
		Counted:    holdingAttempts(Counted(v)),
		CountedOwn: holdingAttempts(CountedOwn(alone)),
		Google:     ProviderTaken(nil, "google"),
		Quiet:      Quiet(v.Identifiers[0], v.Project.Times.PhoneQuietDays, v.NowMs),
		Inside:     Inside(v),
		Until:      Until(v),
	}
	for _, way := range Ways(v) {
		whose := way.TenantID
		if way.Own {
			whose = "own"
		}
		a.Ways = append(a.Ways, way.ID+": "+whose)
	}
	for _, proof := range v.Proofs {
		if Recent(proof, v.Project.Times.RecentSeconds, v.NowMs) {
			a.Recent = append(a.Recent, proof.AttemptID)
		}
	}
	for _, word := range []string{
		identity.AddressAny, identity.AddressTheOneTheyBelong, identity.AddressOnOurDomains,
	} {
		if AddressTaken(v, identity.DoorRule{Address: word}, "work") {
			a.Taken = append(a.Taken, word)
		}
	}
	account := identity.User{ID: "alice", Email: "alice@example.com", PhoneNumber: "+1 555 0100"}
	if read := Reads(alone, account); read == account {
		a.Reads = "the whole account"
	} else {
		a.Reads = read.Email
	}
	return a
}

// The account has a passkey and the address it belongs to Acme by. The address was proved twice, one millisecond before
// and one after the moment at which Acme's domain is verified, a minute ago.
func TestWhatADomainChanges(t *testing.T) {
	t.Parallel()

	const verified = holdingNow - holdingMinute
	unverified := func() identity.Visitor {
		v := holdingAlice()
		delete(v.ControlledBy, "work")
		delete(v.ControlledSince, "work")
		delete(v.ControllerRules, "acme")
		v.Rule.Members = json.RawMessage(`{"again_after_seconds":3600}`)
		v.Identifiers[0].ProvedAtMs = verified + 1
		holdingHas(&v, HeldPasskey, "key")
		before := holdingProof(identity.WayEmailCode, "work", holdingMinute+1)
		before.AttemptID = "before"
		after := holdingProof(identity.WayEmailCode, "work", holdingMinute-1)
		after.AttemptID = "after"
		v.Proofs = []identity.SessionProof{before, after}
		v.Visit = identity.TenantVisit{TenantID: "acme", EnteredAtMs: holdingNow - 30*1000, LastUsedAtMs: holdingNow}
		return v
	}
	claimed := func() identity.Visitor {
		v := unverified()
		holdingControls(&v, "acme", "work", verified)
		return v
	}

	var (
		both       = []string{"before", "after"}
		none       = []string{}
		onlyAfter  = []string{"after"}
		anyWord    = []string{identity.AddressAny, identity.AddressTheOneTheyBelong, identity.AddressOnOurDomains}
		notOnOurs  = []string{identity.AddressAny, identity.AddressTheOneTheyBelong}
		askedAgain = verified + 1 + holdingHour
	)
	for _, c := range []struct {
		name  string
		state func() identity.Visitor
		want  holdingAnswers
	}{
		{
			name:  "before Acme verified the domain",
			state: unverified,
			want: holdingAnswers{
				Ways: []string{"key: own", "work: own"}, OwnWays: 2, MarkedWays: 0, HeldBy: "", Proven: true,
				Counted: both, CountedOwn: both, Recent: both, Taken: notOnOurs,
				Google: true, Inside: true, Until: askedAgain, Reads: "the whole account",
			},
		},
		{
			name:  "the domain verified between the two proofs",
			state: claimed,
			want: holdingAnswers{
				Ways: []string{"key: own", "work: acme"}, OwnWays: 1, MarkedWays: 1, HeldBy: "", Proven: true,
				Counted: onlyAfter, CountedOwn: none, Recent: both, Taken: anyWord,
				Google: true, Inside: true, Until: askedAgain, Reads: "alice@acme.example",
			},
		},
		{
			name: "Acme's addresses proved by its own sign-in only",
			state: func() identity.Visitor {
				v := claimed()
				v.ControllerRules["acme"] = identity.TenantRule{
					TenantID: "acme", GuestsElsewhere: identity.GuestsElsewhereAnywhere,
					AddressWays: []string{identity.WayCompany},
				}
				v.Connections["work"] = "acme-sign-in"
				return v
			},
			want: holdingAnswers{
				Ways: []string{"key: own", "work: acme"}, OwnWays: 1, MarkedWays: 1, HeldBy: "", Proven: true,
				Counted: none, CountedOwn: none, Recent: both, Taken: anyWord,
				Google: true, Inside: true, Until: 0, Reads: "alice@acme.example",
			},
		},
		{
			name: "the passkey marked as Acme's",
			state: func() identity.Visitor {
				v := claimed()
				holdingMarks(&v, "acme", HeldPasskey, "key")
				return v
			},
			want: holdingAnswers{
				Ways: []string{"key: acme", "work: acme"}, OwnWays: 0, MarkedWays: 2, HeldBy: "acme", Proven: true,
				Counted: onlyAfter, CountedOwn: both, Recent: both, Taken: anyWord,
				Google: true, Inside: true, Until: askedAgain, Reads: "the whole account",
			},
		},
		{
			name: "the domain given up again, the passkey still marked",
			state: func() identity.Visitor {
				v := unverified()
				holdingMarks(&v, "acme", HeldPasskey, "key")
				return v
			},
			want: holdingAnswers{
				Ways: []string{"key: acme", "work: own"}, OwnWays: 1, MarkedWays: 1, HeldBy: "", Proven: true,
				Counted: both, CountedOwn: both, Recent: both, Taken: notOnOurs,
				Google: true, Inside: true, Until: askedAgain, Reads: "the whole account",
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, holdingAsks(c.state()))
		})
	}
}
