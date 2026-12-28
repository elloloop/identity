package family

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/passwords"
)

// The cost is lowered before any test runs, as passwords.SetCostForTests asks.
func init() { passwords.SetCostForTests(bcrypt.MinCost) }

// childrenMany is how many calls are made at once.
const childrenMany = 30

// childrenPlaces hands the accounts the members, who are made after them and need them too.
type childrenPlaces struct{ identity.Members }

// childrenTeller keeps which messages it was asked to send.
type childrenTeller struct {
	identity.Teller
	mu   sync.Mutex
	told []string
}

func (s *childrenTeller) Tell(_ context.Context, kind string, _ identity.Told) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.told = append(s.told, kind)
	return nil
}

// childrenRules is that no company has a domain, and that each takes guests.
type childrenRules struct{ identity.Rules }

func (childrenRules) Controller(context.Context, string) (*identity.Controller, error) {
	return nil, nil
}

func (childrenRules) Hold(context.Context, string) (identity.TenantRule, error) {
	return identity.TenantRule{GuestsAllowed: true, GuestsElsewhere: identity.GuestsElsewhereAnywhere}, nil
}

// The rest is what a child of these tests has none of, so there is nothing to end: apps and visits, non-human
// identities, app passwords, open proofs, attached logins, a language, groups and questions to a company.
type (
	childrenApps         struct{ identity.Apps }
	childrenVisits       struct{}
	childrenAppLines     struct{}
	childrenNonHumans    struct{ identity.NonHumans }
	childrenAppPasswords struct{ identity.AppPasswords }
	childrenProofs       struct{ account.Proofs }
	childrenAttaching    struct{ account.Attaching }
	childrenLanguages    struct{ account.Languages }
	childrenPublicMail   struct{}
	childrenGroups       struct{}
	childrenAsks         struct{}
)

func (childrenApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

func (childrenApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

func (childrenVisits) EndPlace(context.Context, string) (int, error) { return 0, nil }

func (childrenAppLines) DropHuman(context.Context, string, string) error { return nil }

func (childrenNonHumans) Left(context.Context, string, string) (int, error) { return 0, nil }

func (childrenNonHumans) Owned(context.Context, string, string) error { return nil }

func (childrenNonHumans) TenantSuspended(context.Context, string) error { return nil }

func (childrenAppPasswords) End(context.Context, string) (int, error) { return 0, nil }

func (childrenProofs) Void(context.Context, ...identity.Name) (int, error) { return 0, nil }

func (childrenAttaching) Drop(context.Context, identity.Dropped) (int, error) { return 0, nil }

func (childrenLanguages) Forget(context.Context, string) error { return nil }

func (childrenPublicMail) IsPublicEmailDomain(string) bool { return false }

func (childrenGroups) LeaveAll(context.Context, string, string) error { return nil }

func (childrenGroups) OfUser(context.Context, string) ([]store.Group, error) { return nil, nil }

func (childrenAsks) TakeBack(context.Context, string, string) error { return nil }

// childrenWorld is the bench with the accounts, the members and the events as they are when the server runs. Sessions
// end in their table, and the passkeys of guardians and what is mailed stay the test's.
type childrenWorld struct {
	*childrenBench
	people *account.Service
	teller *childrenTeller
}

func newChildrenWorld(t *testing.T, change ...func(*pgxpool.Config)) *childrenWorld {
	t.Helper()
	b := newChildrenBench(t, change...)
	db, teller, places := b.DB, &childrenTeller{}, &childrenPlaces{}
	written := event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db), Audits: b.lines,
		Requests: store.NewClientRequests(db), Teller: teller, Now: b.clock.Load, Log: b.Log,
	})
	people := account.New(account.Deps{
		DB: db, Users: b.users, Identifiers: store.NewIdentifiers(db), Marks: store.NewCredentialsUnderTenant(db),
		Passkeys: store.NewPasskeys(db), Authenticators: store.NewTotpSecrets(db), RecoveryCodes: store.NewRecoveryCodes(db),
		Resets: store.NewPasswordResetTokens(db), Visitors: store.NewVisitors(db), Renewals: store.NewRefreshTokens(db),
		Proved: store.NewSessionProofs(db), Lines: b.lines, Places: store.NewMemberships(db), Companies: store.NewTenants(db),
		Events: written, Teller: teller, Members: places, Rules: childrenRules{}, AppPasswords: childrenAppPasswords{},
		Proofs: childrenProofs{}, Ending: b.ends, Attaching: childrenAttaching{}, Languages: childrenLanguages{},
		PublicMail: childrenPublicMail{}, Family: b.Service, NonHumans: childrenNonHumans{},
		Policies: func(context.Context) (account.Policy, error) {
			return account.Policy{PasswordMinLength: 8, WrongMost: guardGuesses, LockMs: 60_000, ByEmail: true, ByUsername: true}, nil
		},
		Now: b.clock.Load, Log: b.Log,
	})
	places.Members = member.New(member.Deps{
		DB: db, Memberships: store.NewMemberships(db), MemberRemovals: store.NewMemberRemovals(db), Companies: store.NewTenants(db),
		Domains: store.NewDomains(db), People: people, Rules: childrenRules{}, Apps: childrenApps{}, Visits: childrenVisits{},
		NonHumans: childrenNonHumans{}, AppLines: childrenAppLines{}, Groups: childrenGroups{}, Asks: childrenAsks{},
		Teller: teller, Events: written, Now: b.clock.Load, Log: b.Log,
	})
	b.Names, b.Credentials, b.Accounts, b.Members, b.Events = people, people, people, places, written
	return &childrenWorld{childrenBench: b, people: people, teller: teller}
}

// guardian adds an adult who has guardPassword, as it is kept.
func (w *childrenWorld) guardian(name string) string {
	w.t.Helper()
	hash, err := w.people.Hash(w.ctx, guardPassword)
	require.NoError(w.t, err)
	return w.adult(name, func(u *identity.User) { u.PasswordHash = hash })
}

// asks makes the call of a guardian for a new child as it comes over the network: with its name, its id and its
// request.
func (w *childrenWorld) asks(guardianID, requestID string, c NewChild) (Made, error) {
	caller := identity.CallerOf(w.as(guardianID))
	caller.Procedure = "CreateManagedChildAccount"
	return w.CreateChild(identity.WithCaller(w.ctx, caller), requestID, &identitypb.CreateManagedChildAccountRequest{
		Username: c.Username, DisplayName: c.DisplayName, DateOfBirthUnixMs: c.DateOfBirthMs, Password: c.Password,
		PasskeyEnrolment: c.PasskeyEnrolment, PolicyVersion: c.PolicyVersion, TenantId: c.TenantID,
	}, c)
}

// approved makes the child one who signs in with a passkey, and has the guardian approve it with one of their own.
func (w *childrenWorld) approved(guardianID string) func(*NewChild) {
	return func(c *NewChild) {
		childrenByPasskey(c)
		c.StepUp = w.answers.ask(guardianID, createChild, "")
	}
}

// enters signs a child in as an app does: the password is checked, and then a session opens.
func (w *childrenWorld) enters(childID, password string) error {
	w.t.Helper()
	has, err := w.people.CheckPassword(w.ctx, childID, password)
	if err != nil {
		return err
	}
	require.True(w.t, has)
	return w.signIn(w.ctx, childID)
}

// holds returns the id of the account that has a username, or nothing.
func (w *childrenWorld) holds(username string) string {
	w.t.Helper()
	held, err := w.people.Holder(w.ctx, identity.Name{Kind: identity.KindUsername, Value: username})
	require.NoError(w.t, err)
	if held == nil {
		return ""
	}
	return held.UserID
}

// wrote returns the lines about guardians and children that were written since it was called last. The accounts and the
// members write lines of their own beside them.
func (w *childrenWorld) wrote() []guardLine {
	w.t.Helper()
	return slices.DeleteFunc(w.took(), func(l guardLine) bool {
		return slices.Contains([]audit.EventType{"sign_up", "user_deleted", "member_changed"}, l.Event)
	})
}

func TestAChildIsMadeWhole(t *testing.T) {
	t.Parallel()
	enrolled := map[string]any{"credential": "passkey_enrolment"}

	t.Run("with a password, in a family", func(t *testing.T) {
		t.Parallel()
		w := newChildrenWorld(t)
		pat, family := w.guardian("pat"), w.company("family")
		before := w.rows()

		made, err := w.asks(pat, "request-1", childrenRobin(func(c *NewChild) { c.TenantID = family }))
		require.NoError(t, err)
		assert.Empty(t, made.EnrolmentTicket)
		robin := made.Child.ID
		assert.Equal(t, childrenRows{before.Accounts + 1, before.Names + 1, before.Ties + 1, before.Consents + 1, before.Places + 1}, w.rows())

		child := w.user(robin)
		require.NotNil(t, child)
		assert.Equal(t, "robin", child.Username)
		assert.Equal(t, "Robin", child.Name)
		assert.Equal(t, identity.StatusActive, child.Status)
		assert.Equal(t, guardBorn(9), child.DateOfBirthMs)
		assert.Empty(t, child.Email+child.PhoneNumber, "a child needs neither an address nor a number")
		child.AgeBand, child.IsMinor = string(agegate.BandChild), true
		assert.Equal(t, *child, made.Child)

		assert.Equal(t, robin, w.holds("robin"))
		assert.True(t, w.guards(pat, robin))
		assert.Equal(t, []store.ParentalConsent{made.Consent}, w.kept(robin))
		place := w.place(family, robin)
		require.NotNil(t, place)
		assert.Equal(t, w.username(robin).ID, place.IdentifierID, "the child belongs by the username")
		assert.Equal(t, identity.RoleMember, place.Role)
		assert.Equal(t, identity.PlaceActive, place.Status)

		assert.ElementsMatch(t, childrenLines(pat, robin, made.Consent, nil), w.wrote())
		assert.Empty(t, w.teller.told, "there is nobody to mail")

		guardRefused(t, w.enters(robin, childrenOther), connect.CodePermissionDenied, refusal.PasswordWrong)
		assert.NoError(t, w.enters(robin, childrenPassword), "the child signs in at once")
	})

	t.Run("with a passkey, in no company", func(t *testing.T) {
		t.Parallel()
		w := newChildrenWorld(t)
		pat := w.guardian("pat")
		before := w.rows()

		made, err := w.asks(pat, "request-1", childrenRobin(childrenByPasskey))
		require.NoError(t, err)
		robin := made.Child.ID
		assert.Equal(t, robin, w.opens(made.EnrolmentTicket))
		assert.Equal(t, childrenRows{before.Accounts + 1, before.Names + 1, before.Ties + 1, before.Consents + 1, before.Places}, w.rows())
		child := w.user(robin)
		require.NotNil(t, child)
		assert.Empty(t, child.PasswordHash)
		assert.Equal(t, robin, w.holds("robin"))
		assert.ElementsMatch(t, childrenLines(pat, robin, made.Consent, enrolled), w.wrote())
		assert.Empty(t, w.teller.told)
	})

	t.Run("or not at all", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		w := newChildrenWorld(t, cut.Into)
		pat, family := w.guardian("pat"), w.company("family")
		before := w.rows()
		ask := func() (Made, error) {
			return w.asks(pat, "request-1", childrenRobin(w.approved(pat), func(c *NewChild) { c.TenantID = family }))
		}

		w.key.fault = errGuard
		_, err := ask()
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.Equal(t, before, w.rows(), "without a ticket there is no child")
		assert.Empty(t, w.took())
		w.key.fault = nil

		// Each time the connection breaks one statement later, until it breaks after the one that makes it all stay.
		stays := false
		for lost := 1; !stays; lost++ {
			passed := 0
			cut.When(func(sql string) storetest.Fate {
				passed++
				if passed == lost {
					return storetest.Lost
				}
				stays = stays || sql == "commit"
				return storetest.Answered
			})
			_, err := ask()
			cut.When(nil)
			guardFault(t, err)
			if !stays {
				require.Equal(t, before, w.rows(), "something is left where statement %d was lost", lost)
				require.Empty(t, w.took(), "something is on the audit list where statement %d was lost", lost)
			}
		}
		whole := childrenRows{before.Accounts + 1, before.Names + 1, before.Ties + 1, before.Consents + 1, before.Places + 1}
		require.Equal(t, whole, w.rows(), "the child was made, only the answer did not arrive")

		made, err := ask()
		require.NoError(t, err, "the same request finds the child")
		assert.Equal(t, whole, w.rows())
		robin := made.Child.ID
		assert.Equal(t, robin, w.holds("robin"))
		assert.Equal(t, robin, w.opens(made.EnrolmentTicket))
		assert.True(t, w.guards(pat, robin))
		assert.NotNil(t, w.place(family, robin))
		assert.ElementsMatch(t, append(childrenLines(pat, robin, made.Consent, enrolled),
			childrenDid(createChild, pat, robin, map[string]any{"repeated": true})), w.wrote())
		assert.Empty(t, w.teller.told)
	})

	t.Run("once, however often one request comes", func(t *testing.T) {
		t.Parallel()
		w := newChildrenWorld(t, guardConns)
		pat := w.guardian("pat")
		before := w.rows()
		made, calls := make([]Made, childrenMany), make([]func() error, childrenMany)
		for i := range calls {
			c := childrenRobin(w.approved(pat))
			calls[i] = func() (err error) {
				made[i], err = w.asks(pat, "request-1", c)
				return err
			}
		}
		for _, err := range guardAtOnce(calls...) {
			require.NoError(t, err)
		}

		robin := made[0].Child.ID
		want := childrenLines(pat, robin, made[0].Consent, enrolled)
		for i, m := range made {
			assert.Equal(t, robin, m.Child.ID)
			assert.Equal(t, robin, w.opens(m.EnrolmentTicket))
			if i > 0 {
				want = append(want, childrenDid(createChild, pat, robin, map[string]any{"repeated": true}))
			}
		}
		assert.Equal(t, childrenRows{before.Accounts + 1, before.Names + 1, before.Ties + 1, before.Consents + 1, before.Places}, w.rows())
		assert.ElementsMatch(t, want, w.wrote())
	})

	t.Run("once, however many ask for one name", func(t *testing.T) {
		t.Parallel()
		w := newChildrenWorld(t, guardConns)
		guardians := []string{w.guardian("pat"), w.guardian("sam")}
		before := w.rows()
		made, calls := make([]Made, childrenMany), make([]func() error, childrenMany)
		for i := range calls {
			who := guardians[i%len(guardians)]
			c := childrenRobin(w.approved(who))
			calls[i] = func() (err error) {
				made[i], err = w.asks(who, "request-"+strconv.Itoa(i), c)
				return err
			}
		}
		errs := guardAtOnce(calls...)

		first := slices.Index(errs, nil)
		require.GreaterOrEqual(t, first, 0, "one of them gets the name")
		robin := made[first].Child.ID
		var want []guardLine
		for i, err := range errs {
			who := guardians[i%len(guardians)]
			if i == first {
				want = append(want, childrenLines(who, robin, made[i].Consent, enrolled)...)
				continue
			}
			guardRefused(t, err, connect.CodeAlreadyExists, refusal.UsernameTaken)
			want = append(want, guardNo(createChild, who, "", refusedAtUsername))
		}
		assert.Equal(t, robin, w.holds("robin"))
		assert.Equal(t, childrenRows{before.Accounts + 1, before.Names + 1, before.Ties + 1, before.Consents + 1, before.Places}, w.rows())
		assert.ElementsMatch(t, want, w.wrote())
	})
}

func TestAGuardianLooksAfterAChild(t *testing.T) {
	t.Parallel()
	w := newChildrenWorld(t)
	pat, sam, family := w.guardian("pat"), w.guardian("sam"), w.company("family")
	made, err := w.asks(pat, "request-1", childrenRobin(func(c *NewChild) { c.TenantID = family }))
	require.NoError(t, err)
	robin := made.Child.ID
	w.passkey(robin)
	name := w.username(robin)
	do := func(guardianID, what string) error {
		tc := childrenCalls[what]
		return tc.call(w.as(guardianID), w.Service, robin, w.answers.ask(guardianID, tc.act, robin))
	}
	belongs := func() {
		t.Helper()
		if place := w.place(family, robin); assert.NotNil(t, place) {
			assert.Equal(t, name.ID, place.IdentifierID)
			assert.Equal(t, identity.PlaceActive, place.Status)
		}
	}

	require.NoError(t, w.enters(robin, childrenPassword))
	require.NoError(t, w.enters(robin, childrenPassword))
	require.NoError(t, do(pat, "look"))
	assert.Equal(t, 2, w.live(robin), "to look changes nothing")

	require.NoError(t, do(pat, "set a password"))
	assert.Zero(t, w.live(robin), "a new password signs the child out")
	guardRefused(t, w.enters(robin, childrenPassword), connect.CodePermissionDenied, refusal.PasswordWrong)
	require.NoError(t, w.enters(robin, childrenOther))
	require.NoError(t, w.enters(robin, childrenOther))

	require.NoError(t, do(pat, "rename"))
	assert.Equal(t, 2, w.live(robin), "a new name does not")
	assert.Equal(t, "robin.park", w.username(robin).Value)
	assert.Equal(t, name.ID, w.username(robin).ID, "it is the same name, spelled another way")
	assert.Empty(t, w.holds("robin"))
	belongs()

	require.NoError(t, do(pat, "sign out"))
	assert.Zero(t, w.live(robin))
	require.NoError(t, w.enters(robin, childrenOther))

	require.NoError(t, do(pat, "switch off"))
	assert.Zero(t, w.live(robin))
	require.ErrorIs(t, w.enters(robin, childrenOther), errChildrenShut)
	belongs()

	require.NoError(t, do(pat, "switch on"))
	require.NoError(t, w.enters(robin, childrenOther), "the password is still the same")
	belongs()
	assert.Empty(t, w.teller.told)

	require.NoError(t, do(pat, "delete"))
	assert.Nil(t, w.user(robin))
	assert.Empty(t, w.holds("robin.park"))
	assert.False(t, w.guards(pat, robin))
	assert.Zero(t, w.passkeys(robin))
	assert.Zero(t, w.live(robin))
	assert.Nil(t, w.place(family, robin))
	assert.Equal(t, []store.ParentalConsent{made.Consent}, w.kept(robin), "the consent stays, as the evidence")
	assert.Equal(t, []string{"account_closed", "place_ended"}, w.teller.told)
	assert.Equal(t, []guardEnd{
		{UserID: robin, Why: "password_changed", By: pat, Sessions: 2},
		{UserID: robin, Why: "signed_out_everywhere", By: pat, Sessions: 2},
		{UserID: robin, Why: "account_suspended", By: pat, Sessions: 1},
		{UserID: robin, Why: "account_closed", By: pat, Sessions: 1},
	}, w.ends.told)
	assert.ElementsMatch(t, append(childrenLines(pat, robin, made.Consent, nil),
		childrenDid(viewChild, pat, robin, nil),
		childrenDid(setPassword, pat, robin, nil),
		childrenDid(setUsername, pat, robin, map[string]any{"previous_username": "robin", "username": "robin.park"}),
		childrenDid(revokeSessions, pat, robin, map[string]any{"sessions": 2.0}),
		childrenDid(deactivate, pat, robin, map[string]any{"reason": ""}),
		childrenDid(reactivate, pat, robin, nil),
		childrenDid(deleteChild, pat, robin, nil),
	), w.wrote(), "and so does the audit list")

	require.NoError(t, do(pat, "delete"), "sent again, it is answered")
	guardRefused(t, do(sam, "delete"), connect.CodePermissionDenied, refusal.NotGuardian)
	assert.ElementsMatch(t, []guardLine{
		childrenDid(deleteChild, pat, robin, map[string]any{"completion_replayed": true}),
		guardNo(deleteChild, sam, robin, refusedAtTie),
	}, w.wrote())

	another, err := w.asks(sam, "request-1", childrenRobin(func(c *NewChild) { c.Username = "robin.park" }))
	require.NoError(t, err, "the name is free")
	assert.NotEqual(t, robin, another.Child.ID)
	assert.Equal(t, another.Child.ID, w.holds("robin.park"))
	assert.True(t, w.guards(sam, another.Child.ID))
	assert.False(t, w.guards(pat, another.Child.ID))
}

func TestAGuardiansRightsEndWithTheBirthday(t *testing.T) {
	t.Parallel()
	w := newChildrenWorld(t)
	pat := w.guardian("pat")
	hash, err := w.people.Hash(w.ctx, childrenPassword)
	require.NoError(t, err)

	// Two children for each action, all of whom become adults at guardNow: one for the moment before, one for after.
	early, late := map[string]string{}, map[string]string{}
	var everybody []string
	child := func() string {
		name := "robin-" + strconv.Itoa(len(everybody))
		id := w.account(name, guardAges.Otherwise.AdultAge, identity.StatusActive, func(u *identity.User) { u.PasswordHash = hash })
		w.name(id, identity.KindUsername, name)
		w.consent(pat, id)
		w.session(id)
		everybody = append(everybody, id)
		return id
	}
	for what := range childrenCalls {
		early[what], late[what] = child(), child()
	}
	listed := func() []string {
		t.Helper()
		children, next, err := w.ListChildren(w.as(pat), 0, "")
		require.NoError(t, err)
		assert.Empty(t, next)
		var ids []string
		for _, c := range children {
			ids = append(ids, c.ID)
		}
		return ids
	}
	managed := func(childID string) bool {
		t.Helper()
		is, err := w.Managed(w.ctx, childID)
		require.NoError(t, err)
		return is
	}

	w.clock.Store(guardNow - 1)
	assert.ElementsMatch(t, everybody, listed())
	for _, id := range everybody {
		assert.True(t, managed(id))
	}
	for what, tc := range childrenCalls {
		assert.NoError(t, tc.call(w.as(pat), w.Service, early[what], guardRight), what)
	}
	w.took()
	ended, told := len(w.ends.told), len(w.teller.told)

	w.clock.Store(guardNow)
	assert.Empty(t, listed(), "a grown-up is on nobody's list of children")
	for what, tc := range childrenCalls {
		id := late[what]
		assert.False(t, managed(id), what)
		before, name := w.user(id), w.username(id)
		require.NotNil(t, before)

		guardRefused(t, tc.call(w.as(pat), w.Service, id, guardRight), connect.CodeFailedPrecondition, refusal.GuardianRightsOver)
		assert.Equal(t, before, w.user(id), what)
		assert.Equal(t, name, w.username(id), what)
		assert.Equal(t, 1, w.live(id), what)
		assert.Equal(t, []guardLine{guardNo(tc.act, pat, id, refusedAtAge)}, w.took(), what)
	}
	assert.Len(t, w.ends.told, ended)
	assert.Len(t, w.teller.told, told)
}

func (childrenNonHumans) Erased(context.Context, string) error { return nil }
