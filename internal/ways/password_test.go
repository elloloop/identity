package ways

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/passwords"
)

// The cost is lowered before any test runs, as passwords.SetCostForTests asks, and the dummy hash is made with it.
func init() { passwords.SetCostForTests(bcrypt.MinCost) }

const (
	passwordOfAlice = "correct horse battery staple"
	passwordOfCarol = "nine green bottles standing"
)

var passwordNow = time.Date(2026, time.March, 4, 10, 20, 0, 0, time.UTC).UnixMilli()

// passwordNames takes a name as it is typed, and knows who had an address before and the accounts.
type passwordNames struct {
	Names
	once    map[string]string
	users   map[string]*identity.User
	fault   error
	lookups *[]string
}

func (n passwordNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	name := identity.Name{Kind: kind, Value: strings.ToLower(typed)}
	if kind == identity.KindEmail {
		name.Address = name.Value
		_, name.Domain, _ = strings.Cut(name.Value, "@")
	}
	return name, nil
}

func (n passwordNames) Once(_ context.Context, name identity.Name) (string, error) {
	if n.lookups != nil {
		*n.lookups = append(*n.lookups, "once")
	}
	return n.once[name.Value], n.fault
}

func (n passwordNames) User(_ context.Context, userID string) (*identity.User, error) {
	return n.users[userID], n.fault
}

// passwordAccounts knows who holds a name.
type passwordAccounts struct {
	identity.Accounts
	holders map[string]*identity.Identifier
	fault   error
	lookups *[]string
}

func (a passwordAccounts) Holder(_ context.Context, n identity.Name) (*identity.Identifier, error) {
	if a.lookups != nil {
		*a.lookups = append(*a.lookups, "holder")
	}
	return a.holders[n.Value], a.fault
}

// passwordStill answers whether a password is still the same.
type passwordStill struct {
	Credentials
	hashes map[string]string
	fault  error
}

func (p passwordStill) PasswordStill(_ context.Context, userID, hash string) (bool, error) {
	return p.fault == nil && p.hashes[userID] == hash, p.fault
}

func passwordHash(t *testing.T, plain string) string {
	t.Helper()
	hash, err := passwords.Hash(plain)
	require.NoError(t, err)
	return hash
}

func passwordHeld(userID, state string) *identity.Identifier {
	return &identity.Identifier{ID: "identifier-of-" + userID, UserID: userID, State: state}
}

// passwordProject is a context whose project lets a former holder in for some days.
func passwordProject(t *testing.T, newAddressDays int) context.Context {
	t.Helper()
	p := identity.Project{ID: "project-1"}
	p.Ways.Times.NewAddressDays = newAddressDays
	return identity.WithProject(t.Context(), p)
}

func passwordService(d Deps) *Service {
	s := New(d)
	s.now = func() int64 { return passwordNow }
	return s
}

func passwordAttempt(t *testing.T, challenge passwordChallenge) identity.ProofAttempt {
	t.Helper()
	raw, err := keep(challenge)
	require.NoError(t, err)
	return identity.ProofAttempt{ID: "proof-1", Way: identity.WayPassword, Kind: identity.KindEmail, Challenge: raw}
}

// passwordRefusal checks that an answer was refused as a wrong one, and returns the accounts it was tried on.
func passwordRefusal(t *testing.T, err error) []string {
	t.Helper()
	return refusedWith(t, err, connect.CodeUnauthenticated, refusal.PasswordAnswerWrong).Tried
}

func TestPasswordAsk(t *testing.T) {
	t.Parallel()
	s := passwordService(Deps{
		Names: passwordNames{once: map[string]string{"alice@acme.example": "alice", "dan@acme.example": "dan"}},
		Accounts: passwordAccounts{holders: map[string]*identity.Identifier{
			"alice@acme.example": passwordHeld("carol", identity.IdentifierActive),
			"bob@example.com":    passwordHeld("bob", identity.IdentifierActive),
			"bob":                passwordHeld("bob", identity.IdentifierActive),
		}},
	})
	cases := []struct {
		name  string
		kind  string
		start identity.Start
		want  passwordChallenge
	}{
		{
			name: "by address", kind: identity.KindEmail, start: identity.Start{Address: "Bob@example.com"},
			want: passwordChallenge{Tries: []string{"bob"}},
		},
		{
			name: "by username", kind: identity.KindUsername, start: identity.Start{Address: "Bob"},
			want: passwordChallenge{Tries: []string{"bob"}, Username: "bob"},
		},
		{name: "an address nobody has", kind: identity.KindEmail, start: identity.Start{Address: "eve@example.com"}},
		{
			name: "a username nobody has", kind: identity.KindUsername, start: identity.Start{Address: "eve"},
			want: passwordChallenge{Username: "eve"},
		},
		{
			name: "one a company took back lately", kind: identity.KindEmail, start: identity.Start{Address: "dan@acme.example"},
			want: passwordChallenge{Tries: []string{"dan"}},
		},
		{
			name: "one taken back and given to somebody else", kind: identity.KindEmail,
			start: identity.Start{Address: "alice@acme.example"}, want: passwordChallenge{Tries: []string{"carol", "alice"}},
		},
		{
			name: "without a name in a session", start: identity.Start{UserID: "bob"},
			want: passwordChallenge{Tries: []string{"bob"}},
		},
		{
			name: "a name in the session of its account", kind: identity.KindEmail,
			start: identity.Start{Address: "bob@example.com", UserID: "bob"}, want: passwordChallenge{Tries: []string{"bob"}},
		},
		{
			name: "a name in the session of another account", kind: identity.KindEmail,
			start: identity.Start{Address: "bob@example.com", UserID: "dan"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			attempt := identity.ProofAttempt{ID: "proof-1", Way: identity.WayPassword, Kind: tc.kind}

			asked, err := password{s}.Ask(passwordProject(t, 30), attempt, tc.start)
			require.NoError(t, err)

			got, err := kept[passwordChallenge](asked.Attempt)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)

			// Whoever asks sees the same answer whether anybody has the name: only the attempt, with only its challenge added.
			asked.Attempt.Challenge = nil
			assert.Equal(t, identity.Asked{Attempt: attempt}, asked)
		})
	}

	t.Run("without a name or a session", func(t *testing.T) {
		t.Parallel()
		_, err := password{s}.Ask(passwordProject(t, 30), identity.ProofAttempt{ID: "proof-1"}, identity.Start{})
		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}

func TestPasswordAskLooksBothUpWhoeverHasTheName(t *testing.T) {
	t.Parallel()
	for _, address := range []string{"bob@example.com", "eve@example.com"} {
		t.Run(address, func(t *testing.T) {
			t.Parallel()
			var lookups []string
			s := passwordService(Deps{
				Names: passwordNames{lookups: &lookups},
				Accounts: passwordAccounts{lookups: &lookups, holders: map[string]*identity.Identifier{
					"bob@example.com": passwordHeld("bob", identity.IdentifierActive),
				}},
			})
			attempt := identity.ProofAttempt{ID: "proof-1", Kind: identity.KindEmail}
			_, err := password{s}.Ask(passwordProject(t, 30), attempt, identity.Start{Address: address})
			require.NoError(t, err)
			assert.Equal(t, []string{"holder", "once"}, lookups)
		})
	}
}

func TestPasswordAskFails(t *testing.T) {
	t.Parallel()
	broken := errors.New("the database is gone")
	cases := map[string]Deps{
		"the holder cannot be read":      {Names: passwordNames{}, Accounts: passwordAccounts{fault: broken}},
		"the one before cannot be read":  {Names: passwordNames{fault: broken}, Accounts: passwordAccounts{}},
		"neither of the two can be read": {Names: passwordNames{fault: broken}, Accounts: passwordAccounts{fault: broken}},
	}
	for name, deps := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			attempt := identity.ProofAttempt{ID: "proof-1", Kind: identity.KindEmail}
			_, err := password{passwordService(deps)}.Ask(passwordProject(t, 30), attempt, identity.Start{Address: "bob@example.com"})
			require.ErrorIs(t, err, broken)
			assert.NotContains(t, err.Error(), "bob@example.com")
		})
	}
}

func TestPasswordCheck(t *testing.T) {
	t.Parallel()
	alices, carols := passwordHash(t, passwordOfAlice), passwordHash(t, passwordOfCarol)
	longest := strings.Repeat("a", longestPassword)
	users := map[string]*identity.User{
		"alice":       {ID: "alice", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: alices},
		"alices-twin": {ID: "alices-twin", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: alices},
		"carol":       {ID: "carol", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: carols},
		"none":        {ID: "none", Kind: identity.UserKindHuman, Status: identity.StatusActive},
		"locked": {
			ID: "locked", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: alices,
			LockedUntil: passwordNow + 1,
		},
		"over": {
			ID: "over", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: alices,
			LockedUntil: passwordNow - 1,
		},
		"closed":  {ID: "closed", Kind: identity.UserKindHuman, Status: identity.StatusDeactivated, PasswordHash: alices},
		"longest": {ID: "longest", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: passwordHash(t, longest)},
		"nothing": {ID: "nothing", Kind: identity.UserKindHuman, Status: identity.StatusActive, PasswordHash: passwordHash(t, "")},
	}
	s := passwordService(Deps{Names: passwordNames{users: users}, Credentials: passwordStill{}})
	cases := []struct {
		name  string
		tries []string
		typed string
		days  int
		want  string
	}{
		{name: "right", tries: []string{"alice"}, typed: passwordOfAlice, days: 30, want: "alice"},
		{name: "wrong", tries: []string{"alice"}, typed: "not it at all", days: 30},
		{name: "of the holder with a former one", tries: []string{"carol", "alice"}, typed: passwordOfCarol, days: 30, want: "carol"},
		{name: "of the former holder within the days", tries: []string{"carol", "alice"}, typed: passwordOfAlice, days: 30, want: "alice"},
		{name: "of the former holder after the days were taken away", tries: []string{"carol", "alice"}, typed: passwordOfAlice},
		{name: "the same password at both", tries: []string{"alices-twin", "alice"}, typed: passwordOfAlice, days: 30, want: "alices-twin"},
		{name: "a name nobody has", typed: passwordOfAlice, days: 30},
		{name: "an account that is gone", tries: []string{"gone"}, typed: passwordOfAlice, days: 30},
		{name: "no password set", tries: []string{"none"}, typed: passwordOfAlice, days: 30},
		{name: "no password set and none typed", tries: []string{"none"}, days: 30},
		{name: "locked with the right password", tries: []string{"locked"}, typed: passwordOfAlice, days: 30},
		{name: "locked and over", tries: []string{"over"}, typed: passwordOfAlice, days: 30, want: "over"},
		{name: "closed account", tries: []string{"closed"}, typed: passwordOfAlice, days: 30, want: "closed"},
		{name: "the start of a longer password", tries: []string{"alice"}, typed: passwordOfAlice[:20], days: 30},
		{name: "72 bytes", tries: []string{"longest"}, typed: longest, days: 30, want: "longest"},
		{name: "over 72 bytes", tries: []string{"longest"}, typed: longest + "b", days: 30},
		{name: "empty", tries: []string{"alice"}, days: 30},
		{name: "empty, at a hash of nothing", tries: []string{"nothing"}, days: 30},
		{name: "a byte no password may have", tries: []string{"alice"}, typed: passwordOfAlice + "\x00", days: 30},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			attempt := passwordAttempt(t, passwordChallenge{Tries: tc.tries})
			proven, err := password{s}.Check(passwordProject(t, tc.days), attempt, identity.Answer{Password: tc.typed})
			if tc.want == "" {
				passwordRefusal(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, identity.WayPassword, proven.Way)
			assert.Equal(t, tc.want, proven.UserID)
			assert.Empty(t, proven.Names, "a password proves no address")
			assert.NotNil(t, proven.Spend)
		})
	}

	t.Run("typed with a username", func(t *testing.T) {
		t.Parallel()
		attempt := passwordAttempt(t, passwordChallenge{Tries: []string{"alice"}, Username: "alice"})
		proven, err := password{s}.Check(passwordProject(t, 30), attempt, identity.Answer{Password: passwordOfAlice})
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{{Kind: identity.KindUsername, Value: "alice"}}, proven.Names)
	})

	t.Run("an account cannot be read", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("the database is gone")
		failing := passwordService(Deps{Names: passwordNames{fault: broken}})
		attempt := passwordAttempt(t, passwordChallenge{Tries: []string{"alice"}})
		_, err := password{failing}.Check(passwordProject(t, 30), attempt, identity.Answer{Password: passwordOfAlice})
		require.ErrorIs(t, err, broken)
	})
}

func TestPasswordCheckAlwaysDoesTheSameWork(t *testing.T) {
	t.Parallel()
	users := map[string]*identity.User{
		"alice": {ID: "alice", Kind: identity.UserKindHuman, PasswordHash: passwordHash(t, passwordOfAlice)},
		"carol": {ID: "carol", Kind: identity.UserKindHuman, PasswordHash: passwordHash(t, passwordOfCarol)},
		"none":  {ID: "none", Kind: identity.UserKindHuman},
	}
	cases := []struct {
		name    string
		tries   []string
		days    int
		dummies int
	}{
		{name: "no account", days: 30, dummies: 2},
		{name: "one", tries: []string{"alice"}, days: 30, dummies: 1},
		{name: "one without a password", tries: []string{"none"}, days: 30, dummies: 2},
		{name: "two", tries: []string{"alice", "carol"}, days: 30, dummies: 0},
		{name: "no account without days", dummies: 1},
		{name: "one without days", tries: []string{"alice"}, dummies: 0},
	}
	for _, tc := range cases {
		for _, typed := range []string{passwordOfAlice, "not it at all", ""} {
			t.Run(tc.name+", "+strconv.Itoa(len(typed))+" characters typed", func(t *testing.T) {
				t.Parallel()
				s := passwordService(Deps{Names: passwordNames{users: users}, Credentials: passwordStill{}})
				dummies := 0
				s.dummy = func() string {
					dummies++
					return dummyHash()
				}
				// What was typed changes the answer and not the work. Only the number of comparisons is looked at here.
				_, err := password{s}.Check(passwordProject(t, tc.days), passwordAttempt(t, passwordChallenge{Tries: tc.tries}),
					identity.Answer{Password: typed})
				if err != nil {
					passwordRefusal(t, err)
				}
				assert.Equal(t, tc.dummies, dummies)
			})
		}
	}
}

func TestPasswordCheckSaysWhomItTried(t *testing.T) {
	t.Parallel()
	users := map[string]*identity.User{
		"account-of-alice": {ID: "account-of-alice", Kind: identity.UserKindHuman, PasswordHash: passwordHash(t, passwordOfAlice)},
		"account-of-carol": {ID: "account-of-carol", Kind: identity.UserKindHuman, PasswordHash: passwordHash(t, passwordOfCarol)},
	}
	s := passwordService(Deps{Names: passwordNames{users: users}})
	cases := map[string][]string{
		"one":  {"account-of-alice"},
		"two":  {"account-of-carol", "account-of-alice"},
		"none": nil,
	}
	for name, tries := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := password{s}.Check(passwordProject(t, 30), passwordAttempt(t, passwordChallenge{Tries: tries}),
				identity.Answer{Password: "not it at all"})
			refused := refusedWith(t, err, connect.CodeUnauthenticated, refusal.PasswordAnswerWrong)
			assert.ElementsMatch(t, tries, refused.Tried)

			assert.NotContains(t, refused.Error(), "account-of-")
			assert.Nil(t, refused.Detail)
		})
	}
}

func TestPasswordSpend(t *testing.T) {
	t.Parallel()
	broken := errors.New("the database is gone")
	hash := passwordHash(t, passwordOfAlice)
	users := map[string]*identity.User{"alice": {ID: "alice", Kind: identity.UserKindHuman, PasswordHash: hash}}
	spend := func(t *testing.T, still passwordStill) error {
		t.Helper()
		s := passwordService(Deps{Names: passwordNames{users: users}, Credentials: still})
		proven, err := password{s}.Check(passwordProject(t, 30), passwordAttempt(t, passwordChallenge{Tries: []string{"alice"}}),
			identity.Answer{Password: passwordOfAlice})
		require.NoError(t, err)
		return proven.Spend(t.Context())
	}

	t.Run("still the same", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, spend(t, passwordStill{hashes: map[string]string{"alice": hash}}))
	})
	t.Run("changed meanwhile", func(t *testing.T) {
		t.Parallel()
		passwordRefusal(t, spend(t, passwordStill{hashes: map[string]string{"alice": "another"}}))
	})
	t.Run("locked meanwhile", func(t *testing.T) {
		t.Parallel()
		passwordRefusal(t, spend(t, passwordStill{}))
	})
	t.Run("a fault is no refusal", func(t *testing.T) {
		t.Parallel()
		err := spend(t, passwordStill{fault: broken})
		require.ErrorIs(t, err, broken)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}

func TestTried(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		holder   *identity.Identifier
		once, of string
		want     []string
	}{
		{name: "a holder", holder: passwordHeld("carol", identity.IdentifierActive), want: []string{"carol"}},
		{name: "claimed and unproved", holder: passwordHeld("carol", identity.IdentifierUnproved), want: []string{"carol"}},
		{name: "offered", holder: passwordHeld("carol", identity.IdentifierOffered)},
		{name: "suspended", holder: passwordHeld("carol", identity.IdentifierSuspended)},
		{name: "suspended with a former one", holder: passwordHeld("carol", identity.IdentifierSuspended), once: "alice", want: []string{"alice"}},
		{name: "nobody"},
		{name: "a former one", once: "alice", want: []string{"alice"}},
		{name: "both", holder: passwordHeld("carol", identity.IdentifierActive), once: "alice", want: []string{"carol", "alice"}},
		{name: "both the same", holder: passwordHeld("alice", identity.IdentifierActive), once: "alice", want: []string{"alice"}},
		{name: "a session's own", holder: passwordHeld("carol", identity.IdentifierActive), once: "alice", of: "carol", want: []string{"carol"}},
		{name: "a session of the former one", holder: passwordHeld("carol", identity.IdentifierActive), once: "alice", of: "alice", want: []string{"alice"}},
		{name: "a session and the name of another account", holder: passwordHeld("carol", identity.IdentifierActive), once: "alice", of: "bob"},
		{name: "a session and a name nobody has", of: "bob"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, tried(tc.holder, tc.once, tc.of))
		})
	}
}

func TestPlaces(t *testing.T) {
	t.Parallel()
	s := passwordService(Deps{})
	assert.Equal(t, 2, s.places(passwordProject(t, 30)), "with days")
	assert.Equal(t, 1, s.places(passwordProject(t, 0)), "without")
}

func TestUsable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		user *identity.User
		want bool
	}{
		{name: "a person", user: &identity.User{Kind: identity.UserKindHuman, PasswordHash: "hash"}, want: true},
		{name: "nil"},
		{name: "non-human", user: &identity.User{Kind: identity.UserKindNonHuman, PasswordHash: "hash"}},
		{name: "no hash", user: &identity.User{Kind: identity.UserKindHuman}},
		{name: "locked", user: &identity.User{Kind: identity.UserKindHuman, PasswordHash: "hash", LockedUntil: passwordNow + 1}},
		{name: "locked until just now", user: &identity.User{Kind: identity.UserKindHuman, PasswordHash: "hash", LockedUntil: passwordNow}, want: true},
		{
			name: "closed", want: true,
			user: &identity.User{Kind: identity.UserKindHuman, PasswordHash: "hash", Status: identity.StatusDeactivated},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, usable(tc.user, passwordNow))
		})
	}
}

func TestDummyHash(t *testing.T) {
	t.Parallel()
	assert.Equal(t, dummyHash(), dummyHash())
	for _, typed := range []string{"", passwordOfAlice, dummyHash()} {
		assert.False(t, passwords.Verify(typed, dummyHash()))
	}
	dummy, err := bcrypt.Cost([]byte(dummyHash()))
	require.NoError(t, err)
	usual, err := bcrypt.Cost([]byte(passwordHash(t, passwordOfAlice)))
	require.NoError(t, err)
	assert.Equal(t, usual, dummy)
}
