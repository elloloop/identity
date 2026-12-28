package older

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	signinAddress = "alice@acme.example"
	signinCode    = "482913"
	signinLasts   = 10 * time.Minute
)

var errSigninDown = errors.New("the part is down")

// signinWorld is what the older sign-ins find around them. The proofs are rows of the test database, as which of them
// an answer belongs to is what these calls decide. Whether an answer is right a test says itself.
type signinWorld struct {
	Names
	Hosted
	identity.Projects

	s     *Service
	db    *store.DB
	ctx   context.Context
	nowMs atomic.Int64
	lines *observer.ObservedLogs

	// What a test sets before it calls.
	refuses   func(st identity.Start) error
	finishes  func(f Finish) (Finished, error)
	page      string
	own       []identity.Identifier
	digests   bool
	namesErr  error
	todayErr  error
	unassured error

	mu        sync.Mutex
	asked     []identity.Start
	finished  []Finish
	endpoints []string
}

func newSigninWorld(t *testing.T) *signinWorld {
	t.Helper()
	db, ctx := storetest.New(t)
	core, lines := observer.New(zap.DebugLevel)
	w := &signinWorld{
		db: db, ctx: ctx, lines: lines,
		page:     "https://provider.example.com/authorize?client_id=app&state=state-1",
		finishes: func(Finish) (Finished, error) { return signinOpens("alice"), nil },
	}
	w.nowMs.Store(1_800_000_000_000)
	w.s = New(Deps{
		Log: zap.New(core), DB: db, Proofs: store.NewOlderProofs(db), Attempts: store.NewProofAttempts(db),
		Proving: w, Names: w, Hosted: w, Today: signinToday{w: w}, Projects: w, Now: w.nowMs.Load,
	})
	return w
}

// StartProof begins a proof a moment after the one before, so the newest of two is always known.
func (w *signinWorld) StartProof(ctx context.Context, st identity.Start) (identity.Asked, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, st)
	if w.refuses != nil {
		if err := w.refuses(st); err != nil {
			return identity.Asked{}, err
		}
	}
	now := w.nowMs.Add(1)
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: st.Use, Way: st.Way,
		AfterAttemptID: st.AfterProofID, Challenge: json.RawMessage(`{}`), Language: st.Language,
		CreatedAtMs: now, ExpiresAtMs: now + signinLasts.Milliseconds(),
	}
	switch {
	case st.Provider != "":
		a.Kind, a.Source = identity.KindProvider, st.Provider
	case st.Address != "" && goesTo[st.Way] != "":
		a.Kind, a.Value = goesTo[st.Way], w.forms(strings.ToLower(st.Address))[0]
	}
	if err := w.s.Attempts.Insert(ctx, a); err != nil {
		return identity.Asked{}, err
	}
	asked := identity.Asked{Attempt: a, RedirectURL: w.page}
	if st.Way == identity.WayPasskey {
		asked.PasskeyOptionsJSON = `{"challenge":"` + a.ID + `"}`
	}
	return asked, nil
}

func (w *signinWorld) FinishProof(_ context.Context, f Finish) (Finished, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.finished = append(w.finished, f)
	return w.finishes(f)
}

func (w *signinWorld) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	if w.namesErr != nil {
		return identity.Name{}, w.namesErr
	}
	value := strings.ToLower(strings.TrimSpace(typed))
	if kind == identity.KindEmail && !strings.Contains(value, "@") {
		return identity.Name{}, signinNo(connect.CodeInvalidArgument, refusal.IdentifierInvalid)
	}
	return identity.Name{Kind: kind, Value: value, Address: value}, nil
}

func (w *signinWorld) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	kept := []identity.Name{}
	for _, value := range w.forms(n.Value) {
		kept = append(kept, identity.Name{Kind: n.Kind, Value: value, Source: n.Source})
	}
	return kept, nil
}

// forms is how a value is kept: as it is, or as a digest under each of two keys.
func (w *signinWorld) forms(value string) []string {
	if w.digests {
		return []string{"digest of " + value, "older digest of " + value}
	}
	return []string{value}
}

func (w *signinWorld) Of(context.Context, string) ([]identity.Identifier, error) {
	return w.own, w.namesErr
}

// signinToday is what the project of a signinWorld has set.
type signinToday struct {
	Today
	w *signinWorld
}

func (d signinToday) Assured(_ context.Context, endpoint, _ string) error {
	d.w.endpoints = append(d.w.endpoints, endpoint)
	return d.w.unassured
}

func (d signinToday) CodeTries(context.Context) (int32, error) { return 3, d.w.todayErr }

// later lets some time pass.
func (w *signinWorld) later(by time.Duration) { w.nowMs.Add(by.Milliseconds()) }

// proof returns a proof as it is stored.
func (w *signinWorld) proof(t *testing.T, id string) identity.ProofAttempt {
	t.Helper()
	a, err := w.s.Attempts.Get(w.ctx, identity.ProjectOf(w.ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, a)
	return *a
}

// uses marks a proof as proved and used, as the one who finished it does.
func (w *signinWorld) uses(t *testing.T, id string) {
	t.Helper()
	a := w.proof(t, id)
	a.ProvedAtMs, a.Challenge = w.nowMs.Load(), json.RawMessage(`{}`)
	proved, err := w.s.Attempts.Prove(w.ctx, a, w.nowMs.Load())
	require.NoError(t, err)
	require.True(t, proved)
	used, err := w.s.Attempts.Use(w.ctx, a.ProjectID, []string{id}, "alice", "sid", w.nowMs.Load())
	require.NoError(t, err)
	require.Equal(t, 1, used)
}

// codeSent begins a sign-in by a mailed code as an older call does, and returns its id.
func (w *signinWorld) codeSent(t *testing.T, address string) string {
	t.Helper()
	asked, err := w.s.begin(w.ctx, "RequestEmailLoginCode", identity.Start{
		Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address,
	})
	require.NoError(t, err)
	return asked.Attempt.ID
}

// fails makes every finish end with this error.
func (w *signinWorld) fails(err error) {
	w.finishes = func(Finish) (Finished, error) { return Finished{}, err }
}

// signinOpens is a finished sign-in of an account.
func signinOpens(userID string) Finished {
	return Finished{
		SignedIn: &identity.SignedIn{UserID: userID, SID: "sid", AccessToken: "access", RefreshToken: "refresh"},
		User:     &identity.User{ID: userID},
	}
}

// signinNo is a refusal of the newer parts, with a sentence that no older app may see where it has its own.
func signinNo(code connect.Code, reason refusal.Reason) *identity.Refusal {
	return identity.Refuse(code, reason, "a sentence of the newer calls")
}

func signinRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason, say string) {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, code, no.Code)
	assert.Equal(t, reason, no.Reason)
	assert.Equal(t, say, no.Say)
}

// signinFault checks that an error is a fault, which the edge logs and tells nobody.
func signinFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var no *identity.Refusal
	assert.NotErrorAs(t, err, &no)
}

// signinSession checks that a sign-in opened a session of an account and asks for nothing more.
func signinSession(t *testing.T, got Signed, userID string) {
	t.Helper()
	require.NotNil(t, got.SignedIn)
	require.NotNil(t, got.User)
	assert.Equal(t, userID, got.SignedIn.UserID)
	assert.Equal(t, userID, got.User.ID)
	assert.Empty(t, got.ChallengeID)
}

func TestBegin(t *testing.T) {
	t.Parallel()
	start := identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress}

	t.Run("noted under its call", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		asked, err := w.s.begin(w.ctx, "RequestEmailLoginCode", start)
		require.NoError(t, err)
		which := Which{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Call: "RequestEmailLoginCode",
			Names: []identity.Name{{Kind: identity.KindEmail, Value: signinAddress}},
		}
		a, err := w.s.Proofs.Latest(w.ctx, which, w.nowMs.Load())
		require.NoError(t, err)
		require.NotNil(t, a)
		assert.Equal(t, asked.Attempt.ID, a.ID)
		which.Call = "SendEmailVerification"
		a, err = w.s.Proofs.Latest(w.ctx, which, w.nowMs.Load())
		require.NoError(t, err)
		assert.Nil(t, a)
	})
	t.Run("a refusal goes back as it is and notes nothing", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		no := signinNo(connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
		w.refuses = func(identity.Start) error { return no }
		asked, err := w.s.begin(w.ctx, "RequestEmailLoginCode", start)
		assert.Same(t, no, err)
		assert.Empty(t, asked.Attempt.ID)
		var rows int
		require.NoError(t, w.db.QueryRow(w.ctx, `SELECT count(*) FROM older_proofs WHERE project_id = $1`,
			identity.ProjectOf(w.ctx).ID).Scan(&rows))
		assert.Zero(t, rows)
	})
	t.Run("in the language of the app", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		_, err := w.s.begin(identity.WithCaller(w.ctx, identity.Caller{Language: "fr"}), "RequestEmailLoginCode", start)
		require.NoError(t, err)
		assert.Equal(t, "fr", w.asked[0].Language)
	})
	t.Run("a language that is given stays", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		german := start
		german.Language = "de"
		_, err := w.s.begin(identity.WithCaller(w.ctx, identity.Caller{Language: "fr"}), "RequestEmailLoginCode", german)
		require.NoError(t, err)
		assert.Equal(t, "de", w.asked[0].Language)
	})
}

func TestAnswer(t *testing.T) {
	t.Parallel()
	which := Which{
		Use: identity.ProofSignIn, Way: identity.WayEmailCode,
		Names: []identity.Name{{Kind: identity.KindEmail, Value: signinAddress}},
	}
	right := identity.Answer{Code: signinCode}

	t.Run("the newest of two", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.codeSent(t, signinAddress)
		newest := w.codeSent(t, signinAddress)
		id, f, err := w.s.answer(w.ctx, which, nil, right)
		require.NoError(t, err)
		assert.Equal(t, newest, id)
		assert.Equal(t, signinOpens("alice"), f)
		assert.Equal(t, []Finish{{ProofID: newest, Answer: right}}, w.finished)
	})
	t.Run("begun by the newer call only", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		_, err := w.StartProof(w.ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress})
		require.NoError(t, err)
		_, _, err = w.s.answer(w.ctx, which, nil, right)
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, "That did not work. Check it, or start again.")
		assert.Empty(t, w.finished)
	})
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		id, _, err := w.s.answer(w.ctx, which, nil, right)
		assert.True(t, refusedFor(err, refusal.ProofNotFound))
		assert.Empty(t, id)
		assert.Empty(t, w.finished)
	})
	t.Run("over", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.codeSent(t, signinAddress)
		w.later(signinLasts)
		_, _, err := w.s.answer(w.ctx, which, nil, right)
		assert.True(t, refusedFor(err, refusal.ProofNotFound))
		assert.Empty(t, w.finished)
	})
	t.Run("the caller's session takes it over", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		to := &Adopted{Use: identity.ProofSession, UserID: "alice", SID: "sid-now"}
		id, _, err := w.s.answer(w.ctx, which, to, right)
		require.NoError(t, err)
		assert.Equal(t, sent, id)
		a := w.proof(t, sent)
		assert.Equal(t, Adopted{Use: a.Use, UserID: a.UserID, SID: a.SID}, *to)
	})
	t.Run("it is another account's to take over", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		bobs, err := w.s.Proofs.Adopt(w.ctx, sent, Adopted{Use: identity.ProofSignIn, UserID: "bob"}, w.nowMs.Load())
		require.NoError(t, err)
		require.True(t, bobs)
		_, _, err = w.s.answer(w.ctx, which, &Adopted{Use: identity.ProofSession, UserID: "alice", SID: "sid-now"}, right)
		assert.True(t, refusedFor(err, refusal.ProofNotFound))
		assert.Empty(t, w.finished)
	})
	t.Run("finished meanwhile", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		used := signinNo(connect.CodeUnauthenticated, refusal.ProofUsed)
		w.fails(used)
		id, _, err := w.s.answer(w.ctx, which, nil, right)
		assert.Same(t, used, err)
		assert.Equal(t, sent, id)
	})
	t.Run("a wrong one is counted where the newer call counts it", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		wrong := signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		w.fails(wrong)
		_, _, err := w.s.answer(w.ctx, which, nil, identity.Answer{Code: "000000"})
		assert.Same(t, wrong, err)
		assert.Len(t, w.finished, 1)
		assert.Zero(t, w.proof(t, sent).WrongAnswers, "nothing here counts it a second time")
	})
}

func TestPasswordLogin(t *testing.T) {
	t.Parallel()

	for _, name := range []string{signinAddress, "Alice+news@ACME.example", "alice"} {
		t.Run("right for "+name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			ctx := identity.WithCaller(w.ctx, identity.Caller{Language: "fr"})
			got, err := w.s.PasswordLogin(ctx, name, "a long enough sentence", "app's word")
			require.NoError(t, err)
			signinSession(t, got, "alice")
			assert.Equal(t, []string{"password_login"}, w.endpoints)
			assert.Equal(t, []Finish{{
				Start: &identity.Start{
					Use: identity.ProofSignIn, Way: identity.WayPassword, Address: name, Language: "fr",
				},
				Answer: identity.Answer{Password: "a long enough sentence"},
			}}, w.finished)
			assert.Empty(t, w.asked, "one call asks and answers")
		})
	}

	ticket := &identity.Refusal{Code: connect.CodeFailedPrecondition, Reason: refusal.ProofPasswordToChange}
	for _, tc := range []struct {
		name   string
		no     *identity.Refusal
		code   connect.Code
		reason refusal.Reason
		say    string
	}{
		{"wrong", signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong), connect.CodeUnauthenticated, refusal.ProofAnswerWrong, saySignIn},
		{"nobody has the name", signinNo(connect.CodeUnauthenticated, refusal.PasswordAnswerWrong), connect.CodeUnauthenticated, refusal.PasswordAnswerWrong, saySignIn},
		{"no address can be this", signinNo(connect.CodeInvalidArgument, refusal.IdentifierInvalid), connect.CodeUnauthenticated, refusal.ProofNotFound, saySignIn},
		{"no username can be this", signinNo(connect.CodeInvalidArgument, refusal.UsernameInvalid), connect.CodeUnauthenticated, refusal.ProofNotFound, saySignIn},
		{"too many guesses at the name", signinNo(connect.CodeResourceExhausted, refusal.ProofTooManyGuesses), connect.CodeUnauthenticated, refusal.ProofTooManyGuesses, saySignIn},
		{"locked", signinNo(connect.CodePermissionDenied, refusal.AccountLocked), connect.CodePermissionDenied, refusal.AccountLocked, sayLocked},
		{"a password to change", ticket, connect.CodeFailedPrecondition, refusal.ProofPasswordToChange, sayPasswordOld},
		{"the company takes no password", signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotTaken), connect.CodeFailedPrecondition, refusal.ProofWayNotTaken, sayOtherWay},
		{"passwords are off", signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed), connect.CodeUnavailable, refusal.ProofWayNotAllowed, "local auth disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			w.fails(tc.no)
			got, err := w.s.PasswordLogin(w.ctx, signinAddress, "a long enough sentence", "")
			signinRefused(t, err, tc.code, tc.reason, tc.say)
			assert.Zero(t, got)
		})
	}

	t.Run("an authenticator is next", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.finishes = func(Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: "password", AnyOf: identity.Step{{Need: identity.Need{Way: identity.WayAuthenticator}}}}}, nil
		}
		got, err := w.s.PasswordLogin(w.ctx, signinAddress, "a long enough sentence", "")
		require.NoError(t, err)
		assert.Nil(t, got.SignedIn)
		assert.Nil(t, got.User)
		a := w.proof(t, got.ChallengeID)
		assert.Equal(t, identity.WayAuthenticator, a.Way)
		assert.Equal(t, "password", a.AfterAttemptID)
	})
	t.Run("the address is to be proved first", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.own = []identity.Identifier{{ID: "main", Kind: identity.KindEmail, Value: signinAddress}}
		w.finishes = func(Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: "password", AnyOf: identity.Step{
				{Need: identity.Need{Way: identity.WayEmailCode}},
			}}}, nil
		}
		got, err := w.s.PasswordLogin(w.ctx, signinAddress, "a long enough sentence", "")
		require.NoError(t, err)
		a := w.proof(t, got.ChallengeID)
		assert.Equal(t, identity.WayEmailCode, a.Way)
		assert.Equal(t, signinAddress, a.Value)
	})
	t.Run("the app's word is missing", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		no := identity.Refuse(connect.CodePermissionDenied, refusal.ProjectAccessDenied, "assurance token required")
		w.unassured = no
		_, err := w.s.PasswordLogin(w.ctx, signinAddress, "a long enough sentence", "")
		assert.Same(t, no, err)
		assert.Empty(t, w.finished)
	})
	t.Run("empty fields", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		for _, name := range []string{"", "  "} {
			_, err := w.s.PasswordLogin(w.ctx, name, "a long enough sentence", "")
			signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "email or username is required")
		}
		_, err := w.s.PasswordLogin(w.ctx, signinAddress, "", "")
		signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "password is required")
		assert.Empty(t, w.endpoints)
		assert.Empty(t, w.finished)
	})
	t.Run("a fault stays one", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.fails(errSigninDown)
		_, err := w.s.PasswordLogin(w.ctx, signinAddress, "a long enough sentence", "")
		signinFault(t, err)
		require.ErrorIs(t, err, errSigninDown)
	})
}

func TestSendCode(t *testing.T) {
	t.Parallel()

	t.Run("sent, whoever has the address", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		require.NoError(t, w.s.SendCode(w.ctx, signinAddress, "app's word"))
		assert.Equal(t, []string{"email_login_code"}, w.endpoints)
		assert.Equal(t, []identity.Start{{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress,
		}}, w.asked)
		assert.Zero(t, w.lines.Len())
	})
	for _, reason := range []refusal.Reason{
		refusal.IdentifierInvalid, refusal.ProofRequestInvalid, refusal.ProofAskedTooSoon, refusal.ProofTooManyGuesses,
		refusal.ProofAddressUnreachable, refusal.ProofAddressNotOwn,
	} {
		t.Run("says nothing of "+string(reason), func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			w.refuses = func(identity.Start) error { return signinNo(connect.CodeFailedPrecondition, reason) }
			require.NoError(t, w.s.SendCode(w.ctx, signinAddress, ""))
			lines := w.lines.FilterMessage("older_code_not_sent").All()
			require.Len(t, lines, 1)
			assert.Equal(t, map[string]any{"reason": string(reason)}, lines[0].ContextMap())
		})
	}
	for _, tc := range []struct {
		name   string
		no     *identity.Refusal
		code   connect.Code
		say    string
		reason refusal.Reason
	}{
		{"the company takes only its own sign-in", signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotTaken).
			Until(identity.Missing{{{Way: identity.WayCompany, Source: "connection"}}}), connect.CodeFailedPrecondition, sayOtherWay, refusal.ProofWayNotTaken},
		{"codes are off", signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed), connect.CodePermissionDenied, sayAccess, refusal.ProofWayNotAllowed},
		{"the project has no mail", signinNo(connect.CodeUnavailable, refusal.ProofMailNotSetUp), connect.CodeFailedPrecondition, sayNoMail, refusal.ProofMailNotSetUp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			w.refuses = func(identity.Start) error { return tc.no }
			err := w.s.SendCode(w.ctx, signinAddress, "")
			signinRefused(t, err, tc.code, tc.reason, tc.say)
			assert.Zero(t, w.lines.Len())
		})
	}
	t.Run("twice within the wait, and the first code still works", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		require.NoError(t, w.s.SendCode(w.ctx, signinAddress, ""))
		w.refuses = func(identity.Start) error { return signinNo(connect.CodeResourceExhausted, refusal.ProofAskedTooSoon) }
		require.NoError(t, w.s.SendCode(w.ctx, signinAddress, ""))
		got, err := w.s.Code(w.ctx, signinAddress, signinCode)
		require.NoError(t, err)
		signinSession(t, got, "alice")
	})
	t.Run("the app's word is missing", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		no := identity.Refuse(connect.CodePermissionDenied, refusal.ProjectAccessDenied, "assurance token required")
		w.unassured = no
		assert.Same(t, no, w.s.SendCode(w.ctx, signinAddress, ""))
		assert.Empty(t, w.asked)
	})
	t.Run("the relay is down", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.refuses = func(identity.Start) error { return errSigninDown }
		err := w.s.SendCode(w.ctx, signinAddress, "")
		signinFault(t, err)
		require.ErrorIs(t, err, errSigninDown)
	})
}

func TestCode(t *testing.T) {
	t.Parallel()

	t.Run("an account that is there", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		got, err := w.s.Code(w.ctx, " Alice@ACME.example", signinCode)
		require.NoError(t, err)
		signinSession(t, got, "alice")
		assert.Equal(t, []Finish{{ProofID: sent, Answer: identity.Answer{Code: signinCode}}}, w.finished)
	})
	t.Run("a new one", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		w.finishes = func(f Finish) (Finished, error) {
			if f.MakeAccount {
				return signinOpens("new"), nil
			}
			return Finished{Unheld: &Unheld{ProofID: f.ProofID}}, nil
		}
		got, err := w.s.Code(w.ctx, signinAddress, signinCode)
		require.NoError(t, err)
		signinSession(t, got, "new")
		require.Len(t, w.finished, 2)
		assert.Equal(t, Finish{ProofID: sent, MakeAccount: true}, w.finished[1])
	})
	t.Run("an address that gets an account back opens it", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.codeSent(t, "alice@home.example")
		w.finishes = func(Finish) (Finished, error) { return signinOpens("alice"), nil }
		got, err := w.s.Code(w.ctx, "alice@home.example", signinCode)
		require.NoError(t, err)
		signinSession(t, got, "alice")
	})
	t.Run("in a project that keeps digests", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.digests = true
		sent := w.codeSent(t, signinAddress)
		_, err := w.s.Code(w.ctx, signinAddress, signinCode)
		require.NoError(t, err)
		require.Len(t, w.finished, 1)
		assert.Equal(t, sent, w.finished[0].ProofID)
	})
	t.Run("a further step", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		w.finishes = func(f Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: f.ProofID, AnyOf: identity.Step{{Need: identity.Need{Way: identity.WayAuthenticator}}}}}, nil
		}
		got, err := w.s.Code(w.ctx, signinAddress, signinCode)
		require.NoError(t, err)
		assert.Nil(t, got.SignedIn)
		assert.Equal(t, sent, w.proof(t, got.ChallengeID).AfterAttemptID)
	})
	t.Run("the address is held from before its company came", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.codeSent(t, signinAddress)
		w.finishes = func(f Finish) (Finished, error) {
			return Finished{Unheld: &Unheld{ProofID: f.ProofID, HeldFromBefore: true}}, nil
		}
		_, err := w.s.Code(w.ctx, signinAddress, signinCode)
		signinRefused(t, err, connect.CodePermissionDenied, refusal.AccountNotActive, sayNotActive)
		assert.Len(t, w.finished, 1, "no account is made")
	})

	t.Run("somebody else's sign-in with the same address waits for a code too", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		sent := w.codeSent(t, signinAddress)
		theirs, err := w.s.begin(w.ctx, "PasswordLogin", identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress, AfterProofID: "a password",
		})
		require.NoError(t, err)
		_, err = w.s.Code(w.ctx, signinAddress, signinCode)
		require.NoError(t, err)
		require.Len(t, w.finished, 1)
		assert.Equal(t, sent, w.finished[0].ProofID, "the one that was asked for with the address alone")
		assert.NotEqual(t, theirs.Attempt.ID, w.finished[0].ProofID)
	})

	for _, tc := range []struct {
		name string
		// before prepares the world and returns the address and the code that are sent.
		before func(t *testing.T, w *signinWorld) (address, code string)
	}{
		{"wrong", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			w.codeSent(t, signinAddress)
			w.fails(signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong))
			return signinAddress, "000000"
		}},
		{"used", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			w.uses(t, w.codeSent(t, signinAddress))
			return signinAddress, signinCode
		}},
		{"over", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			w.codeSent(t, signinAddress)
			w.later(signinLasts)
			return signinAddress, signinCode
		}},
		{"no code was asked for", func(*testing.T, *signinWorld) (string, string) { return signinAddress, signinCode }},
		{"the newer call asked for it", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			_, err := w.StartProof(w.ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress})
			require.NoError(t, err)
			return signinAddress, signinCode
		}},
		{"it is the second step of a sign-in", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			_, err := w.s.begin(w.ctx, "PasswordLogin", identity.Start{
				Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress, AfterProofID: "a password",
			})
			require.NoError(t, err)
			return signinAddress, signinCode
		}},
		{"it went to another address", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			w.codeSent(t, "bob@acme.example")
			return signinAddress, signinCode
		}},
		{"what was typed is no address", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			w.codeSent(t, signinAddress)
			return "alice", signinCode
		}},
		{"no address", func(*testing.T, *signinWorld) (string, string) { return "", signinCode }},
		{"no code", func(t *testing.T, w *signinWorld) (string, string) {
			t.Helper()
			w.codeSent(t, signinAddress)
			return signinAddress, ""
		}},
	} {
		t.Run(tc.name+" is one answer", func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			address, code := tc.before(t, w)
			got, err := w.s.Code(w.ctx, address, code)
			var no *identity.Refusal
			require.ErrorAs(t, err, &no)
			assert.Equal(t, connect.CodeUnauthenticated, no.Code)
			assert.Equal(t, sayCode, no.Say)
			assert.Zero(t, got)
		})
	}
	t.Run("the names are down", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.codeSent(t, signinAddress)
		w.namesErr = errSigninDown
		_, err := w.s.Code(w.ctx, signinAddress, signinCode)
		signinFault(t, err)
		assert.Empty(t, w.finished)
	})
}

func TestBeginPasskey(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, typed, want string }{
		{"no address", "", ""},
		{"an address with passkeys", signinAddress, signinAddress},
		{"an address nobody has", "nobody@acme.example", "nobody@acme.example"},
		{"what is no address is left out", "alice", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			options, id, err := w.s.BeginPasskey(w.ctx, tc.typed)
			require.NoError(t, err)
			assert.Equal(t, `{"challenge":"`+id+`"}`, options)
			assert.Equal(t, []identity.Start{{Use: identity.ProofSignIn, Way: identity.WayPasskey, Address: tc.want}}, w.asked)
			assert.Equal(t, identity.WayPasskey, w.proof(t, id).Way)
		})
	}
	t.Run("no passkeys here", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.refuses = func(identity.Start) error { return signinNo(connect.CodeUnavailable, refusal.PasskeysUnavailable) }
		_, _, err := w.s.BeginPasskey(w.ctx, "")
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.PasskeysUnavailable, sayNoPasskeys)
	})
	t.Run("passkeys are off", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.refuses = func(identity.Start) error {
			return signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed)
		}
		_, _, err := w.s.BeginPasskey(w.ctx, "")
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed, sayNoPasskeys)
	})
	t.Run("the names are down", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.namesErr = errSigninDown
		_, _, err := w.s.BeginPasskey(w.ctx, signinAddress)
		signinFault(t, err)
		assert.Empty(t, w.asked)
	})
}

func TestPasskey(t *testing.T) {
	t.Parallel()
	const credential = `{"id":"passkey"}`
	begun := func(t *testing.T, w *signinWorld) string {
		t.Helper()
		_, id, err := w.s.BeginPasskey(w.ctx, "")
		require.NoError(t, err)
		return id
	}

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		id := begun(t, w)
		got, err := w.s.Passkey(w.ctx, id, credential)
		require.NoError(t, err)
		signinSession(t, got, "alice")
		assert.Equal(t, []Finish{{ProofID: id, Answer: identity.Answer{PasskeyJSON: credential}}}, w.finished)
	})
	for _, tc := range []struct {
		name string
		// id returns the challenge that is answered.
		id func(t *testing.T, w *signinWorld) string
	}{
		{"the signature is wrong", func(t *testing.T, w *signinWorld) string {
			t.Helper()
			w.fails(signinNo(connect.CodeUnauthenticated, refusal.PasskeyWrong))
			return begun(t, w)
		}},
		{"it answers another challenge", func(t *testing.T, w *signinWorld) string {
			t.Helper()
			w.fails(signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong))
			begun(t, w)
			return begun(t, w)
		}},
		{"used", func(t *testing.T, w *signinWorld) string {
			t.Helper()
			id := begun(t, w)
			w.uses(t, id)
			return id
		}},
		{"over", func(t *testing.T, w *signinWorld) string {
			t.Helper()
			id := begun(t, w)
			w.later(signinLasts)
			return id
		}},
		{"the newer call began it", func(t *testing.T, w *signinWorld) string {
			t.Helper()
			asked, err := w.StartProof(w.ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayPasskey})
			require.NoError(t, err)
			return asked.Attempt.ID
		}},
		{"it is a proof of another way", func(t *testing.T, w *signinWorld) string {
			t.Helper()
			return w.codeSent(t, signinAddress)
		}},
		{"unknown", func(*testing.T, *signinWorld) string { return identity.NewID() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			_, err := w.s.Passkey(w.ctx, tc.id(t, w), credential)
			var no *identity.Refusal
			require.ErrorAs(t, err, &no)
			assert.Equal(t, connect.CodeUnauthenticated, no.Code)
			assert.Equal(t, sayPasskey, no.Say)
		})
	}
	t.Run("a company that takes no passkey", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		id := begun(t, w)
		w.finishes = func(f Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: f.ProofID, AnyOf: identity.Step{{Need: identity.Need{Way: identity.WayAuthenticator}}}}}, nil
		}
		_, err := w.s.Passkey(w.ctx, id, credential)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantLoginPolicy, sayOtherWay)
	})
	t.Run("empty fields", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		id := begun(t, w)
		for _, sent := range [][2]string{{"", credential}, {id, ""}, {"", ""}} {
			_, err := w.s.Passkey(w.ctx, sent[0], sent[1])
			signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "challenge_id and credential_json are required")
		}
		assert.Empty(t, w.finished)
	})
}
