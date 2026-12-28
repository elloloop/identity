package proof

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	signupAddress  = "alice@acme.example"
	signupAnother  = "bob@beta.example"
	signupUsername = "alice_1"
)

// signupNew is somebody who signs up with an address, as a test changes them.
func signupNew(change ...func(n *Newcomer)) Newcomer {
	n := Newcomer{Typed: signupAddress, Name: "Alice", Password: olderPassword, Market: "de", ReturnTo: olderPage}
	for _, c := range change {
		c(&n)
	}
	return n
}

// signupBorn is the date of birth of somebody who is so many years old.
func signupBorn(years int64) *int64 {
	ms := olderNow - years*olderYear
	return &ms
}

// signupShape is an answer without what is another one each time. What stays of an id and a token is how long it is,
// and the kind a token says it is of.
func signupShape(out SignedUp) SignedUp {
	hide := func(word string) string {
		if kind, rest, ok := strings.Cut(word, "."); ok {
			return kind + "." + strings.Repeat("x", len(rest))
		}
		return strings.Repeat("x", len(word))
	}
	u := *out.User
	u.ID = hide(u.ID)
	shape := SignedUp{User: &u, Child: out.Child}
	if out.Session != nil {
		in := *out.Session
		in.UserID, in.SID = hide(in.UserID), hide(in.SID)
		in.AccessToken, in.RefreshToken = hide(in.AccessToken), hide(in.RefreshToken)
		shape.Session = &in
	}
	return shape
}

// signupLogged checks the last line a call that makes an account wrote of itself.
func signupLogged(t *testing.T, w *olderWorld, way, outcome, userID string) {
	t.Helper()
	lines := w.logs.FilterMessage("proof_finished").All()
	require.NotEmpty(t, lines)
	assert.Equal(t, map[string]any{"way": way, "outcome": outcome, "user_id": userID}, lines[len(lines)-1].ContextMap())
}

func TestPasswordSignup(t *testing.T) {
	t.Parallel()

	t.Run("a new address, with a session", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		out, err := s.PasswordSignup(olderFrom(ctx, "network"), signupNew(func(n *Newcomer) {
			n.Typed, n.DateOfBirthMs = "  Alice@Acme.Example ", signupBorn(30)
		}))
		require.NoError(t, err)

		now, id := time.UnixMilli(olderNow).UTC(), out.User.ID
		assert.Equal(t, &identity.User{
			ID: id, Email: signupAddress, Name: "Alice", Role: identity.RoleMember, CreatedAt: now, UpdatedAt: now,
			Status: identity.StatusActive, DateOfBirthMs: signupBorn(30), Market: "DE", Kind: identity.UserKindHuman,
		}, out.User)
		assert.False(t, out.Child)
		assert.Equal(t, []string{"email alice@acme.example unproved"}, w.names(ctx, t, id))

		require.NotNil(t, out.Session)
		opened, ok := w.session(out.Session.SID)
		require.True(t, ok)
		assert.Equal(t, id, opened.UserID)
		assert.True(t, opened.NewAccount)
		require.Len(t, opened.Proved, 1)
		assert.Equal(t, identity.WayPassword, opened.Proved[0].Way)

		assert.Equal(t, []string{"verify for " + id + " in " + out.Session.SID + " then " + olderPage}, w.sent())
		assert.Empty(t, w.lines())
		signupLogged(t, w, identity.WayPassword, outcomeSignedUp, id)
	})

	t.Run("a new address, where it is proved before anybody gets in", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.limits.ProvedAddress = true
		out, err := s.PasswordSignup(ctx, signupNew(func(n *Newcomer) { n.ReturnTo = "" }))
		require.NoError(t, err)
		assert.Nil(t, out.Session)
		assert.Equal(t, out.User.ID, w.holder(ctx, t, olderAddress(signupAddress)))
		assert.Equal(t, []string{"verify for " + out.User.ID + " in no session then nowhere"}, w.sent())
		assert.Zero(t, w.attempts(ctx, t, identity.WayPassword), "nothing was proved that a session could hang on")
	})

	t.Run("a child waits, and gets no mail", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		out, err := s.PasswordSignup(ctx, signupNew(func(n *Newcomer) {
			n.DateOfBirthMs, n.Recovery = signupBorn(10), signupAnother
		}))
		require.NoError(t, err)
		assert.True(t, out.Child)
		assert.Nil(t, out.Session)
		assert.Equal(t, identity.StatusPendingParentalConsent, out.User.Status)
		assert.Equal(t, identity.StatusPendingParentalConsent, w.user(ctx, t, out.User.ID).Status)
		assert.Equal(t, []string{"email alice@acme.example unproved"}, w.names(ctx, t, out.User.ID),
			"a second address of a child is not kept")
		assert.Empty(t, w.sent())
	})

	t.Run("an address to get back in by", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		out, err := s.PasswordSignup(ctx, signupNew(func(n *Newcomer) { n.Recovery = signupAnother }))
		require.NoError(t, err)
		assert.Equal(t, out.User.ID, w.holder(ctx, t, olderAddress(signupAnother)))
	})

	t.Run("an address to get back in by that somebody has", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		n := signupNew(func(n *Newcomer) { n.Recovery = signupAnother })
		free, err := s.PasswordSignup(olderBeside(t, w), n)
		require.NoError(t, err)
		bob := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAnother)}})
		out, err := s.PasswordSignup(ctx, n)
		require.NoError(t, err)
		assert.Equal(t, signupShape(free), signupShape(out), "nothing is said of it")
		assert.Equal(t, []string{"email alice@acme.example unproved"}, w.names(ctx, t, out.User.ID))
		assert.Equal(t, bob, w.holder(ctx, t, olderAddress(signupAnother)))
	})

	t.Run("a project without mail that asks for no proof", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.noMail, w.mailFails = true, true
		out, err := s.PasswordSignup(ctx, signupNew())
		require.NoError(t, err)
		assert.NotNil(t, out.Session)
		assert.Equal(t, 1, w.users(ctx, t))
		assert.Len(t, w.logs.FilterMessage("sign_up_mail_failed").All(), 1)
	})

	t.Run("a project that keeps no address", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.digests = true
		out, err := s.PasswordSignup(ctx, signupNew())
		require.NoError(t, err)
		assert.Equal(t, signupAddress, out.User.Email, "who typed it sees it")
		kept := w.forms(olderAddress(signupAddress))[0].Value
		assert.Equal(t, []string{"email " + kept + " unproved"}, w.names(ctx, t, out.User.ID))
	})
}

func TestPasswordSignupRefuses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		world  func(w *olderWorld)
		ways   func(ctx context.Context) context.Context
		change func(n *Newcomer)
		code   connect.Code
		reason refusal.Reason
	}{
		"a weak password": {
			change: func(n *Newcomer) { n.Password = "short" },
			code:   connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak,
		},
		"a market that is not set up": {
			change: func(n *Newcomer) { n.Market = "nowhere" },
			code:   connect.CodeInvalidArgument, reason: refusal.MarketUnknown,
		},
		"a date of birth that is missing": {
			world: func(w *olderWorld) { w.bornNeeded = true },
			code:  connect.CodeInvalidArgument, reason: refusal.DOBRequired,
		},
		"sign-ups with a password switched off": {
			world: func(w *olderWorld) { w.limits.PasswordSignUp = false },
			code:  connect.CodeFailedPrecondition, reason: refusal.SignUpByPasswordOff,
		},
		"passwords not allowed at all": {
			ways: func(ctx context.Context) context.Context { return olderWithout(ctx, identity.WayPassword) },
			code: connect.CodeFailedPrecondition, reason: refusal.SignUpByPasswordOff,
		},
		"an address to be proved, and no mail set up": {
			world: func(w *olderWorld) { w.limits.ProvedAddress, w.noMail = true, true },
			code:  connect.CodeUnavailable, reason: refusal.ProofMailNotSetUp,
		},
		"a domain the project does not list": {
			world: func(w *olderWorld) { w.listed = []string{"beta.example"} },
			code:  connect.CodePermissionDenied, reason: refusal.ProjectAccessDenied,
		},
		"an address whose mailbox opens with this login": {
			world: func(w *olderWorld) { w.controller = &identity.Controller{TenantID: "acme", MailboxesHere: true} },
			code:  connect.CodeFailedPrecondition, reason: refusal.MailboxBehindLogin,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			n := signupNew()
			if c.world != nil {
				c.world(w)
			}
			if c.ways != nil {
				ctx = c.ways(ctx)
			}
			if c.change != nil {
				c.change(&n)
			}
			_, err := s.PasswordSignup(ctx, n)
			olderRefused(t, err, c.code, c.reason)
			assert.Zero(t, w.users(ctx, t))
			assert.Empty(t, w.sent())
		})
	}

	t.Run("a call without the app's word for the person", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.limits.PasswordSignUp = false
		_, err := s.PasswordSignup(ctx, signupNew(func(n *Newcomer) { n.Assurance = "robot" }))
		require.ErrorIs(t, err, errOlderUnassured, "and it is told nothing else")
	})

	t.Run("whose domain it is cannot be read", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.rulesDown = errors.New("no connection")
		_, err := s.PasswordSignup(ctx, signupNew())
		require.ErrorIs(t, err, w.rulesDown)
		assert.Zero(t, w.users(ctx, t))
	})
}

func TestPasswordSignupForAHeldAddress(t *testing.T) {
	t.Parallel()
	alice, bob := olderAddress(signupAddress), olderAddress(signupAnother)
	for name, c := range map[string]struct {
		holder identity.NewAccount
		proved bool
		born   *int64
	}{
		"held": {holder: identity.NewAccount{Names: []identity.Name{alice}}},
		"held, where the address is proved before anybody gets in": {
			holder: identity.NewAccount{Names: []identity.Name{alice}}, proved: true,
		},
		"held, and a child asks":   {holder: identity.NewAccount{Names: []identity.Name{alice}}, born: signupBorn(10)},
		"held for recovery":        {holder: identity.NewAccount{Names: []identity.Name{bob}, Recovery: &alice}},
		"claimed and never proved": {holder: identity.NewAccount{Names: []identity.Name{alice}, Unproved: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.limits.ProvedAddress = c.proved
			holder := w.makes(ctx, t, c.holder)
			if c.holder.Unproved {
				w.nowMs.Add(w.limits.EmailAgainMs) // Until then it is taken for the button pressed twice.
			}
			names := w.names(ctx, t, holder)
			n := signupNew(func(n *Newcomer) { n.DateOfBirthMs = c.born })

			beside := olderBeside(t, w)
			fresh, err := s.PasswordSignup(olderFrom(beside, "network"), n)
			require.NoError(t, err)
			require.Equal(t, 1, w.hashed)
			w.sent()
			held, err := s.PasswordSignup(olderFrom(ctx, "network"), n)
			require.NoError(t, err)

			assert.Equal(t, signupShape(fresh), signupShape(held))
			assert.Equal(t, 2, w.hashed, "the slow part is done for both")
			assert.NotEqual(t, holder, held.User.ID)
			assert.Equal(t, 1, w.users(ctx, t))
			assert.Equal(t, names, w.names(ctx, t, holder))
			if c.born != nil {
				assert.Equal(t, w.attempts(beside, t, identity.WayEmailCode), w.attempts(ctx, t, identity.WayEmailCode),
					"a code for either address has to wait as long")
			}

			assert.Equal(t, []string{"existing_account to " + signupAddress + " for " + holder + " in de"}, w.sent())
			lines := w.lines()
			require.Len(t, lines, 1)
			assert.Equal(t, holder, lines[0].Target)
			assert.Equal(t, auditRefused, lines[0].EventType)
			assert.False(t, lines[0].Success)
			assert.JSONEq(t, `{"way":"password","reason":"`+string(refusal.ProofNameHeld)+`"}`, string(lines[0].Details))
			signupLogged(t, w, identity.WayPassword, outcomeHeld, holder)
		})
	}
}

// A company that keeps an address for nobody is not told apart from anybody else: the answer is that of a new account, and
// the mail says that the address is shared.
func TestPasswordSignupForAnAddressKeptForNobody(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	fresh, err := s.PasswordSignup(olderFrom(olderBeside(t, w), "network"), signupNew())
	require.NoError(t, err)
	w.sent()

	w.shared = []string{signupAddress}
	out, err := s.PasswordSignup(olderFrom(ctx, "network"), signupNew())
	require.NoError(t, err)
	assert.Equal(t, signupShape(fresh), signupShape(out))
	assert.Equal(t, 2, w.hashed, "the slow part is done for both")
	assert.Zero(t, w.users(ctx, t), "no account is made")
	_, opens := w.session(out.Session.SID)
	assert.False(t, opens)
	assert.Equal(t, []string{"address_kept to " + signupAddress + " for  in de of keeper"}, w.sent())
	assert.Empty(t, w.lines(), "there is no account it could be written on")
	signupLogged(t, w, identity.WayPassword, outcomeShared, "")

	_, err = s.PasswordSignup(olderFrom(ctx, "network"), signupNew())
	require.NoError(t, err)
	assert.Empty(t, w.sent(), "within the wait between two codes there is no second mail")
}

// A recovery address that a company keeps for nobody is left out without a word, as one that somebody has.
func TestPasswordSignupWithARecoveryAddressKeptForNobody(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	w.shared = []string{signupAnother}
	out, err := s.PasswordSignup(ctx, signupNew(func(n *Newcomer) { n.Recovery = signupAnother }))
	require.NoError(t, err)
	assert.Equal(t, []string{"email " + signupAddress + " unproved"}, w.names(ctx, t, out.User.ID))
}

// signupUnmailed is the kind of a new account that got no mail, as none may go to its address just now.
var signupUnmailed = turn{kind: paceSignUp}.unmailed().kind

// An answer that made no account takes as long as one of a new account: one whose mail the relay had, or one that got no
// mail, where none may go to the address just now.
func TestPasswordSignupTakesAsLongWhereNoMailIsSent(t *testing.T) {
	t.Parallel()
	const aSignUp, tooLong = 40, 5000
	another := func(n *Newcomer) { n.Typed = signupAnother }
	for name, c := range map[string]struct {
		before int
		took   map[string]int64
		change func(n *Newcomer)
		world  func(w *olderWorld)
	}{
		"an address somebody has":                 {took: map[string]int64{paceSignUp: aSignUp}},
		"one where no new account was mailed yet": {took: map[string]int64{signupUnmailed: aSignUp}},
		"one that a mail went to a moment ago": {
			before: 1, took: map[string]int64{signupUnmailed: aSignUp, paceSignUp: tooLong},
		},
		"one that a sign-up made an account with a moment ago": {
			before: 1, took: map[string]int64{signupUnmailed: aSignUp, paceSignUp: tooLong}, change: another,
		},
		"an address a company keeps for nobody": {
			took: map[string]int64{paceSignUp: aSignUp}, change: another,
			world: func(w *olderWorld) { w.shared = []string{signupAnother} },
		},
		"a new address that mail came back from": {
			took: map[string]int64{paceSignUp: aSignUp}, change: another,
			world: func(w *olderWorld) {
				w.verifyRefuses = identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAddressUnreachable, "It came back.")
			},
		},
		"an address somebody has, with a child's date of birth": {
			took: map[string]int64{paceChild: aSignUp}, change: func(n *Newcomer) { n.DateOfBirthMs = signupBorn(10) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
			if c.world != nil {
				c.world(w)
			}
			n := signupNew()
			if c.change != nil {
				c.change(&n)
			}
			for range c.before {
				_, err := s.PasswordSignup(ctx, n)
				require.NoError(t, err)
			}
			for kind, ms := range c.took {
				s.pace.saw(identity.ProjectOf(ctx).ID, kind, ms)
			}
			began := time.Now()
			_, err := s.PasswordSignup(ctx, n)
			require.NoError(t, err)
			took := time.Since(began).Milliseconds()
			assert.GreaterOrEqual(t, took, int64(aSignUp))
			assert.Less(t, took, int64(tooLong))
		})
	}
}

// Where a code went to an address a moment ago, or too many wrong ones were typed for it, no mail goes there. That holds
// for a new account's address and for one that somebody has, and neither answer goes by one with a mail.
func TestASignUpMailsNobodyJustNow(t *testing.T) {
	t.Parallel()
	const aSignUp, tooLong = 40, 5000
	for name, c := range map[string]struct{ waited, wrong bool }{
		"after a code a moment ago":                 {},
		"after too many wrong ones":                 {waited: true, wrong: true},
		"after too many wrong ones, a moment later": {wrong: true},
	} {
		for who, held := range map[string]bool{"a new account": false, "an address somebody has": true} {
			t.Run(who+" "+name, func(t *testing.T) {
				t.Parallel()
				s, w, ctx := olderService(t)
				projectID := identity.ProjectOf(ctx).ID
				if held {
					w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
				}
				require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
					may, err := s.asIfMailed(ctx, olderAddress(signupAddress), w.limits)
					assert.True(t, may)
					return err
				}))
				if c.wrong {
					_, err := w.db.Exec(ctx, `UPDATE proof_attempts SET wrong_answers = $2 WHERE project_id = $1`,
						projectID, w.limits.NameTries)
					require.NoError(t, err)
				}
				if c.waited {
					w.nowMs.Add(w.limits.EmailAgainMs)
				}
				s.pace.saw(projectID, paceSignUp, tooLong)
				s.pace.saw(projectID, signupUnmailed, aSignUp)

				began := time.Now()
				_, err := s.PasswordSignup(ctx, signupNew())
				require.NoError(t, err)
				took := time.Since(began).Milliseconds()
				assert.Less(t, took, int64(tooLong))
				if held {
					assert.GreaterOrEqual(t, took, int64(aSignUp))
				}
				assert.Empty(t, w.sent())
				assert.Zero(t, w.leftForLater)
				assert.Empty(t, w.logs.FilterMessage("sign_up_mail_failed").All())
			})
		}
	}
}

// The word to whoever holds an address leaves after the answer, which takes as long as a new account's all the same. It
// goes first where no answer of a new account is known to go by, or nothing more fits.
func TestTheNoticeOfASignUpLeavesAfterTheAnswer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		known  bool
		noRoom bool
		born   *int64
		later  int
	}{
		"with a time to go by":                    {known: true, later: 1},
		"with no room left":                       {known: true, noRoom: true},
		"with no time to go by yet":               {},
		"a child, whose own sign-up mails nobody": {born: signupBorn(10), later: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			holder := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
			w.noRoom = c.noRoom
			if c.known {
				s.pace.saw(identity.ProjectOf(ctx).ID, paceSignUp, 1)
			}
			_, err := s.PasswordSignup(ctx, signupNew(func(n *Newcomer) { n.DateOfBirthMs = c.born }))
			require.NoError(t, err)
			assert.Equal(t, []string{"existing_account to " + signupAddress + " for " + holder + " in "}, w.sent())
			assert.Equal(t, c.later, w.leftForLater)
		})
	}
}

// Only the answers of new accounts are what others go by: until the account stood, and until the relay had its mail.
func TestASignUpTeachesHowLongItTakes(t *testing.T) {
	t.Parallel()
	both := []string{paceSignUp, signupUnmailed}
	for name, c := range map[string]struct {
		held, coded bool
		refuses     error
		born        *int64
		kinds       []string
	}{
		"a new account": {kinds: both},
		"one whose mail found no relay": {
			refuses: identity.Refuse(connect.CodeUnavailable, refusal.ProofMailNotSetUp, "Try again."), kinds: both,
		},
		"one whose address mail came back from": {
			refuses: identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofAddressUnreachable, "It came back."),
			kinds:   []string{signupUnmailed},
		},
		"one whose address got a code a moment ago": {coded: true, kinds: []string{signupUnmailed}},
		"a child, who gets no mail":                 {born: signupBorn(10), kinds: []string{paceChild}},
		"an address somebody has":                   {held: true},
		"a child with such an address":              {held: true, born: signupBorn(10)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			s.now = func() int64 { return w.nowMs.Add(1) }
			w.verifyRefuses = c.refuses
			if c.held {
				w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
			}
			if c.coded {
				require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
					_, err := s.asIfMailed(ctx, olderAddress(signupAddress), w.limits)
					return err
				}))
			}
			_, err := s.PasswordSignup(ctx, signupNew(func(n *Newcomer) { n.DateOfBirthMs = c.born }))
			require.NoError(t, err)
			assert.Equal(t, c.kinds, signupKnows(ctx, s))
		})
	}
}

// signupKnows is the kinds of sign-ups whose time a service knows for a project.
func signupKnows(ctx context.Context, s *Service) []string {
	var knows []string
	for _, kind := range []string{paceSignUp, signupUnmailed, paceChild, paceUpgrade, turn{kind: paceUpgrade}.unmailed().kind} {
		if s.pace.knows(identity.ProjectOf(ctx).ID, kind) {
			knows = append(knows, kind)
		}
	}
	return knows
}

func TestPasswordSignupTwiceAtOnce(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	var outs [2]SignedUp
	for _, err := range olderTwice(func(i int) error {
		var err error
		outs[i], err = s.PasswordSignup(olderFrom(ctx, "network"), signupNew())
		return err
	}) {
		require.NoError(t, err)
	}

	assert.Equal(t, 1, w.users(ctx, t))
	assert.Equal(t, signupShape(outs[0]), signupShape(outs[1]))
	first, second := outs[0], outs[1]
	if second.User.ID == w.holder(ctx, t, olderAddress(signupAddress)) {
		first, second = second, first
	}
	assert.Equal(t, first.User.ID, w.holder(ctx, t, olderAddress(signupAddress)))
	_, opens := w.session(first.Session.SID)
	assert.True(t, opens)
	_, opens = w.session(second.Session.SID)
	assert.False(t, opens)
	assert.Equal(t, []string{"verify for " + first.User.ID + " in " + first.Session.SID + " then " + olderPage}, w.sent(),
		"the one mail has the code, and none says that there is an account")
}

func TestPasswordSignupPressedTwice(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	there := olderFrom(ctx, "network")
	first, err := s.PasswordSignup(there, signupNew())
	require.NoError(t, err)
	assert.Equal(t, []string{"verify for " + first.User.ID + " in " + first.Session.SID + " then " + olderPage}, w.sent())

	for _, afterMs := range []int64{0, w.limits.EmailAgainMs - 1} {
		w.nowMs.Add(afterMs)
		again, err := s.PasswordSignup(there, signupNew())
		require.NoError(t, err)
		assert.NotEqual(t, first.User.ID, again.User.ID)
		assert.Empty(t, w.sent(), "nothing goes out in the place of the code")
		assert.Empty(t, w.lines())
		signupLogged(t, w, identity.WayPassword, outcomeHeld, first.User.ID)
	}
	assert.Equal(t, 1, w.users(ctx, t))

	w.nowMs.Add(1) // The wait is over.
	_, err = s.PasswordSignup(there, signupNew())
	require.NoError(t, err)
	assert.Equal(t, []string{"existing_account to " + signupAddress + " for " + first.User.ID + " in de"}, w.sent())
	lines := w.lines()
	require.Len(t, lines, 1)
	assert.Equal(t, first.User.ID, lines[0].Target)
}

func TestUsernameSignup(t *testing.T) {
	t.Parallel()

	t.Run("a free one", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		out, err := s.UsernameSignup(olderFrom(ctx, "network"), Newcomer{Typed: " Alice_1 ", Password: olderPassword})
		require.NoError(t, err)
		assert.Equal(t, signupUsername, out.User.Username)
		assert.Equal(t, signupUsername, out.User.Name, "an account without a name is shown by its username")
		assert.Equal(t, []string{"username alice_1 active"}, w.names(ctx, t, out.User.ID))
		require.NotNil(t, out.Session)
		opened, ok := w.session(out.Session.SID)
		require.True(t, ok)
		assert.True(t, opened.NewAccount)
		assert.Empty(t, w.sent())
		assert.Zero(t, w.probed["network"])
		signupLogged(t, w, identity.WayPassword, outcomeSignedUp, out.User.ID)
	})

	for name, typed := range map[string]string{"taken": "alice_1", "taken in capitals": "ALICE_1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{{Kind: identity.KindUsername, Value: signupUsername}}})
			_, err := s.UsernameSignup(olderFrom(ctx, "network"), Newcomer{Typed: typed, Password: olderPassword})
			olderRefused(t, err, connect.CodeAlreadyExists, refusal.SignUpUsernameTaken)
			assert.Equal(t, 1, w.users(ctx, t))
			assert.Equal(t, 1, w.probed["network"], "it told the network something")
		})
	}

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		errs := olderTwice(func(int) error {
			_, err := s.UsernameSignup(olderFrom(ctx, "network"), Newcomer{Typed: signupUsername, Password: olderPassword})
			return err
		})
		require.NoError(t, errs[0])
		olderRefused(t, errs[1], connect.CodeAlreadyExists, refusal.SignUpUsernameTaken)
		assert.Equal(t, 1, w.users(ctx, t))
		assert.Equal(t, 1, w.probed["network"])
	})

	for name, c := range map[string]struct {
		world  func(w *olderWorld)
		ways   func(ctx context.Context) context.Context
		change func(n *Newcomer)
		code   connect.Code
		reason refusal.Reason
	}{
		"a child": {
			change: func(n *Newcomer) { n.DateOfBirthMs = signupBorn(10) },
			code:   connect.CodeInvalidArgument, reason: refusal.SignUpChild,
		},
		"switched off": {
			world: func(w *olderWorld) { w.limits.UsernameSignUp = false },
			code:  connect.CodeFailedPrecondition, reason: refusal.SignUpByUsernameOff,
		},
		"passwords not allowed at all": {
			ways: func(ctx context.Context) context.Context { return olderWithout(ctx, identity.WayPassword) },
			code: connect.CodeFailedPrecondition, reason: refusal.SignUpByUsernameOff,
		},
		"a project that admits by address": {
			world: func(w *olderWorld) { w.addressOnly = true },
			code:  connect.CodePermissionDenied, reason: refusal.ProjectAccessDenied,
		},
		"malformed": {
			change: func(n *Newcomer) { n.Typed = "alice at acme" },
			code:   connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid,
		},
		"a password that holds the username": {
			change: func(n *Newcomer) { n.Password = "it is Alice_1 again" },
			code:   connect.CodeInvalidArgument, reason: refusal.PasswordTooWeak,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			n := Newcomer{Typed: signupUsername, Password: olderPassword}
			if c.world != nil {
				c.world(w)
			}
			if c.ways != nil {
				ctx = c.ways(ctx)
			}
			if c.change != nil {
				c.change(&n)
			}
			_, err := s.UsernameSignup(olderFrom(ctx, "network"), n)
			olderRefused(t, err, c.code, c.reason)
			assert.Zero(t, w.users(ctx, t))
			assert.Zero(t, w.probed["network"], "nobody was looked up")
		})
	}
}

func TestUsernameSignupProbesRunOut(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	asks := func(network, username string) error {
		_, err := s.UsernameSignup(olderFrom(ctx, network), Newcomer{Typed: username, Password: olderPassword})
		return err
	}
	// More free ones than a network may be told of taken ones cost it nothing.
	for _, username := range []string{"alice_1", "alice_2", "alice_3", "alice_4", "alice_5"} {
		require.NoError(t, asks("network", username))
	}
	for range olderProbes {
		olderRefused(t, asks("network", "alice_1"), connect.CodeAlreadyExists, refusal.SignUpUsernameTaken)
	}
	olderRefused(t, asks("network", "alice_1"), connect.CodeResourceExhausted, refusal.RateLimited)
	olderRefused(t, asks("network", "alice_6"), connect.CodeResourceExhausted, refusal.RateLimited)
	olderRefused(t, asks("another network", "alice_1"), connect.CodeAlreadyExists, refusal.SignUpUsernameTaken)
	assert.Equal(t, 5, w.users(ctx, t))
}

func TestNewcomer(t *testing.T) {
	t.Parallel()

	t.Run("what is wrong is said in one order", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.bornNeeded, w.listed = true, []string{"beta.example"}
		// Everything about this person is wrong, and one thing after the other is put right.
		n := Newcomer{
			Typed: "nothing", Recovery: "nothing either", Name: "Alice\nExample", Market: "nowhere",
			ReturnTo: "https://other.example/",
		}
		for _, c := range []struct {
			wrong  string
			code   connect.Code
			reason refusal.Reason
			right  func()
		}{
			{"the market", connect.CodeInvalidArgument, refusal.MarketUnknown, func() { n.Market = "de" }},
			{"the date of birth", connect.CodeInvalidArgument, refusal.DOBRequired, func() { n.DateOfBirthMs = signupBorn(30) }},
			{"the address", connect.CodeInvalidArgument, refusal.IdentifierInvalid, func() { n.Typed = "Alice@Acme.example" }},
			{"the address for recovery", connect.CodeInvalidArgument, refusal.IdentifierInvalid, func() { n.Recovery = "ALICE@acme.example" }},
			{"the same address twice", connect.CodeInvalidArgument, refusal.ProofRequestInvalid, func() { n.Recovery = signupAnother }},
			{"the domain", connect.CodePermissionDenied, refusal.ProjectAccessDenied, func() { w.invited = []string{signupAddress} }},
			{"the page to return to", connect.CodeInvalidArgument, refusal.ProofRequestInvalid, func() { n.ReturnTo = olderPage }},
			{"the name", connect.CodeInvalidArgument, refusal.AccountFieldInvalid, func() { n.Name = " Alice  Example " }},
		} {
			_, _, err := s.newcomer(ctx, n, identity.KindEmail)
			require.Error(t, err, c.wrong)
			olderRefused(t, err, c.code, c.reason)
			c.right()
		}

		na, child, err := s.newcomer(olderFrom(ctx, "network"), n, identity.KindEmail)
		require.NoError(t, err)
		assert.False(t, child)
		recovery := olderAddress(signupAnother)
		assert.Equal(t, identity.NewAccount{
			Names: []identity.Name{olderAddress(signupAddress)}, Recovery: &recovery,
			Profile: identity.Profile{Name: "Alice Example"}, Language: "de", DateOfBirthMs: signupBorn(30), Market: "DE",
			Unproved: true,
		}, na)
	})

	t.Run("a child, and a name of spaces", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := olderService(t)
		na, child, err := s.newcomer(ctx, signupNew(func(n *Newcomer) {
			n.Name, n.Recovery, n.DateOfBirthMs = "   ", signupAnother, signupBorn(10)
		}), identity.KindEmail)
		require.NoError(t, err)
		assert.True(t, child)
		assert.Nil(t, na.Recovery)
		assert.Empty(t, na.Profile.Name)
	})

	t.Run("a username is nobody else's to prove", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := olderService(t)
		na, _, err := s.newcomer(ctx, Newcomer{Typed: signupUsername}, identity.KindUsername)
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{{Kind: identity.KindUsername, Value: signupUsername}}, na.Names)
		assert.False(t, na.Unproved)
	})
}

func TestAsIfNew(t *testing.T) {
	t.Parallel()

	t.Run("shows what was typed, and opens nothing", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.makes(ctx, t, identity.NewAccount{
			Names: []identity.Name{olderAddress(signupAddress)}, Profile: identity.Profile{Name: "Somebody else"},
		})
		na := identity.NewAccount{
			Names: []identity.Name{olderAddress(signupAddress)}, Profile: identity.Profile{Name: "Alice"}, Language: "de",
			DateOfBirthMs: signupBorn(30), Market: "DE", Unproved: true,
		}
		var out SignedUp
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
			var err error
			out, err = s.asIfNew(ctx, na, false, w.limits, turn{kind: paceSignUp, beganMs: olderNow}, func(context.Context) bool { return true })
			return err
		}))

		now := time.UnixMilli(olderNow).UTC()
		assert.Equal(t, &identity.User{
			ID: out.User.ID, Email: signupAddress, Name: "Alice", Role: identity.RoleMember, CreatedAt: now, UpdatedAt: now,
			Status: identity.StatusActive, DateOfBirthMs: signupBorn(30), Market: "DE", Kind: identity.UserKindHuman,
		}, out.User)
		require.NotNil(t, out.Session)
		assert.Equal(t, out.User.ID, out.Session.UserID)
		assert.True(t, out.Session.NewAccount)
		assert.Equal(t, 1, w.users(ctx, t), "the id is nobody's")
		_, opens := w.session(out.Session.SID)
		assert.False(t, opens)
	})

	t.Run("mails the holder once within the wait", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
		for _, c := range []struct {
			afterMs int64
			mails   int
		}{{0, 1}, {w.limits.EmailAgainMs - 1, 0}, {1, 1}} {
			w.nowMs.Add(c.afterMs)
			_, err := s.PasswordSignup(ctx, signupNew())
			require.NoError(t, err)
			assert.Len(t, w.sent(), c.mails)
			assert.Len(t, w.lines(), 1, "it is written each time")
		}
	})

	t.Run("of a holder who may not sign in", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		holder := w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
		_, err := w.db.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, holder, identity.StatusDeactivated)
		require.NoError(t, err)
		fresh, err := s.PasswordSignup(olderBeside(t, w), signupNew())
		require.NoError(t, err)
		out, err := s.PasswordSignup(ctx, signupNew())
		require.NoError(t, err)
		assert.Equal(t, signupShape(fresh), signupShape(out))
	})

	t.Run("when the mail does not go out", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAddress)}})
		w.mailFails = true
		out, err := s.PasswordSignup(ctx, signupNew())
		require.NoError(t, err)
		assert.NotNil(t, out.Session)
		assert.Len(t, w.logs.FilterMessage("sign_up_notice_failed").All(), 1)
	})
}

func TestFirstSession(t *testing.T) {
	t.Parallel()
	alice := olderAddress(signupAddress)
	for name, c := range map[string]struct {
		account identity.NewAccount
		proven  identity.Proven
		byCode  bool
		ways    []string
	}{
		"password": {
			account: identity.NewAccount{Names: []identity.Name{alice}, Unproved: true},
			proven:  identity.Proven{Way: identity.WayPassword},
			ways:    []string{identity.WayPassword},
		},
		"username": {
			account: identity.NewAccount{Names: []identity.Name{{Kind: identity.KindUsername, Value: signupUsername}}},
			proven:  identity.Proven{Way: identity.WayPassword},
			ways:    []string{identity.WayPassword},
		},
		"passkey with its proved address": {
			account: identity.NewAccount{Names: []identity.Name{alice}},
			proven:  identity.Proven{Way: identity.WayPasskey, CredentialID: "credential-1", TwoSteps: true},
			byCode:  true,
			ways:    []string{identity.WayEmailCode, identity.WayPasskey},
		},
		"anonymous": {
			account: identity.NewAccount{Anonymous: true},
			proven:  identity.Proven{Way: identity.WayAnonymous},
			ways:    []string{identity.WayAnonymous},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			userID := w.makes(ctx, t, c.account)
			c.proven.UserID = userID
			var before []step
			if c.byCode {
				before = []step{{
					attempt: identity.ProofAttempt{ID: "code", Way: identity.WayEmailCode, ProvedAtMs: olderNow - 1000},
					proven:  identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{alice}},
				}}
			}
			var in identity.SignedIn
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
				var err error
				in, err = s.firstSession(ctx, &identity.User{ID: userID}, c.proven, before...)
				return err
			}))

			opened, ok := w.session(in.SID)
			require.True(t, ok)
			assert.Equal(t, userID, opened.UserID)
			assert.True(t, opened.NewAccount)
			require.Equal(t, c.ways, olderWaysOf(opened.Proved))
			if c.byCode {
				held, err := olderNames{w: w}.Of(ctx, userID)
				require.NoError(t, err)
				assert.Equal(t, held[0].ID, opened.Proved[0].IdentifierID)
				assert.Equal(t, olderNow-1000, opened.Proved[0].ProvedAtMs)
			}

			last := opened.Proved[len(opened.Proved)-1]
			assert.Equal(t, c.proven.CredentialID, last.CredentialID)
			a := w.attempt(ctx, t, last.AttemptID)
			assert.Equal(t, userID, a.UserID)
			assert.Equal(t, c.proven.TwoSteps, a.TwoSteps)
			assert.Equal(t, []int64{olderNow, olderNow, olderNow}, []int64{a.ProvedAtMs, a.UsedAtMs, a.ExpiresAtMs})
		})
	}
}

// An account that waits for something its person can still give is there, and the refusal says what. Any other fault
// leaves nothing.
func TestASessionThatDoesNotOpenYet(t *testing.T) {
	t.Parallel()
	refuses := func(reason refusal.Reason) error {
		return identity.Refuse(connect.CodeFailedPrecondition, reason, "Not yet.")
	}
	for name, c := range map[string]struct {
		err  error
		left int
	}{
		"a date of birth is needed":   {refuses(refusal.DOBRequired), 1},
		"a parent has to consent":     {refuses(refusal.ParentalConsentRequired), 1},
		"an identity has to be shown": {refuses(refusal.IdentityVerificationRequired), 1},
		"the account is not active":   {refuses(refusal.AccountNotActive), 0},
		"the part is down":            {errOlderDown, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.openRefuses = c.err
			_, err := s.PasswordSignup(ctx, signupNew())
			require.ErrorIs(t, err, c.err)
			assert.Equal(t, c.left, w.users(ctx, t))
			assert.Len(t, w.sent(), c.left, "whose account is there gets the mail")
			_, err = s.UsernameSignup(ctx, Newcomer{Typed: signupUsername, Password: olderPassword})
			require.ErrorIs(t, err, c.err)
			assert.Equal(t, 2*c.left, w.users(ctx, t))

			w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{olderAddress(signupAnother)}})
			w.sent()
			_, err = s.PasswordSignup(ctx, signupNew(func(n *Newcomer) { n.Typed = signupAnother }))
			require.ErrorIs(t, err, c.err, "an address somebody has is refused in the same words")
			assert.Len(t, w.sent(), c.left, "and whoever has it is told as often")
		})
	}
}

// Whoever may not come in at all is told so before anybody is looked up, so also while another sign-up holds the address.
func TestWhoMayNotComeInIsToldFirst(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	w.openRefuses = identity.Refuse(connect.CodePermissionDenied, refusal.ProductAgeRestricted, "This is for grown-ups.")
	require.NoError(t, w.db.InTx(ctx, func(holds context.Context) error {
		require.NoError(t, s.holdNewName(holds, olderAddress(signupAddress)))
		soon, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, err := s.PasswordSignup(soon, signupNew())
		require.ErrorIs(t, err, w.openRefuses)
		return nil
	}))
	assert.Zero(t, w.users(ctx, t))
	assert.Empty(t, w.sent())
}

func TestUnlessHeld(t *testing.T) {
	t.Parallel()
	alice := olderAddress(signupAddress)
	held := identity.Refuse(connect.CodeAlreadyExists, refusal.IdentifierHeld, "Somebody has it.")
	for name, c := range map[string]struct {
		holder *identity.NewAccount
		proved bool
		// refuses is what the first calls of do end with. A later one works.
		refuses []error
		// made says that do worked, and runs how often it was called.
		made   bool
		runs   int
		failed bool
	}{
		"nobody has it": {made: true, runs: 1},
		"somebody has it": {
			holder: &identity.NewAccount{Names: []identity.Name{alice}},
		},
		"somebody only typed it": {
			holder: &identity.NewAccount{Names: []identity.Name{alice}, Unproved: true},
		},
		"somebody only typed it, and it is proved now": {
			holder: &identity.NewAccount{Names: []identity.Name{alice}, Unproved: true}, proved: true, made: true, runs: 1,
		},
		"somebody has it, though it is proved now": {
			holder: &identity.NewAccount{Names: []identity.Name{alice}}, proved: true,
		},
		"taken and let go once":       {refuses: []error{held}, made: true, runs: 2},
		"taken and let go every time": {refuses: []error{held, held, held}, runs: mostLookups, failed: true},
		"another fault":               {refuses: []error{errOlderDown}, runs: 1, failed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			before, holderID := 0, ""
			if c.holder != nil {
				before, holderID = 1, w.makes(ctx, t, *c.holder)
			}
			runs := 0
			holder, err := s.unlessHeld(ctx, []identity.Name{alice}, c.proved, func(ctx context.Context) error {
				runs++
				if _, err := s.Accounts.Make(ctx, identity.NewAccount{Anonymous: true}); err != nil {
					return err
				}
				if runs <= len(c.refuses) {
					return c.refuses[runs-1]
				}
				return nil
			})
			assert.Equal(t, c.failed, err != nil, "%v", err)
			assert.Equal(t, c.runs, runs)
			if c.made || c.failed {
				assert.Nil(t, holder)
			} else {
				require.NotNil(t, holder)
				assert.Equal(t, holderID, holder.UserID)
			}
			if c.made {
				before++
			}
			assert.Equal(t, before, w.users(ctx, t), "what did not work left nothing")
		})
	}
}

// TestASecondPressLeavesTheFirstMailAlone presses the button again before the mail of the first press is out, which goes
// once its account stands. A mark of the second that a code was asked for would hold that mail back for good.
func TestASecondPressLeavesTheFirstMailAlone(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	first, err := s.PasswordSignup(olderFrom(ctx, "network"), signupNew())
	require.NoError(t, err)
	require.Zero(t, w.attempts(ctx, t, identity.WayEmailCode), "the mail of the first press is on its way")
	w.sent()

	second, err := s.PasswordSignup(olderFrom(ctx, "network"), signupNew())
	require.NoError(t, err)

	assert.Equal(t, signupShape(first), signupShape(second))
	assert.NotEqual(t, first.User.ID, second.User.ID, "an answer of its own, that opens nothing")
	assert.Zero(t, w.attempts(ctx, t, identity.WayEmailCode), "the first mail has nothing to wait for")
	assert.Empty(t, w.sent(), "and none goes out in its place")
}

func TestPressedTwice(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	alice := olderAddress(signupAddress)
	w.makes(ctx, t, identity.NewAccount{Names: []identity.Name{alice}, Unproved: true})
	made, err := s.Accounts.Holder(ctx, alice)
	require.NoError(t, err)
	require.NotNil(t, made)
	limits := Limits{EmailAgainMs: w.limits.EmailAgainMs}
	for name, tt := range map[string]struct {
		change func(*identity.Identifier)
		want   bool
	}{
		"made this moment":                       {func(*identity.Identifier) {}, true},
		"made longer ago than a code waits":      {func(i *identity.Identifier) { i.AddedAtMs -= limits.EmailAgainMs }, false},
		"proved since":                           {func(i *identity.Identifier) { i.ProvedAtMs = i.AddedAtMs }, false},
		"typed for recovery":                     {func(i *identity.Identifier) { i.Use = identity.ForRecovery }, false},
		"typed later than the account was made":  {func(i *identity.Identifier) { i.AddedAtMs++ }, false},
		"of an account that has gone in between": {func(i *identity.Identifier) { i.UserID = "nobody" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			holder := *made
			tt.change(&holder)
			twice, err := s.pressedTwice(ctx, holder, limits)
			require.NoError(t, err)
			assert.Equal(t, tt.want, twice)
		})
	}
}
