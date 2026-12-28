package proof

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	guessNow = int64(1_800_000_000_000)
	// guessBegan is when a proof of guessAdd was begun, long enough ago that the next code may go out.
	guessBegan = guessNow - 5*60_000
)

var (
	guessAlice = identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example"}
	guessBob   = identity.Name{Kind: identity.KindEmail, Value: "bob@acme.example"}
	guessPhone = identity.Name{Kind: identity.KindPhone, Value: "+15550100"}

	errGuessDown = errors.New("the part is down")
)

// guessLimits are the limits of these tests: three tries of a proof, two of a text, and five of a name within an hour.
func guessLimits() Limits {
	return Limits{
		CodeTries: 3, PhoneCodeTries: 2, NameTries: 5, WindowMs: time.Hour.Milliseconds(),
		EmailAgainMs: time.Minute.Milliseconds(), PhoneAgainMs: 2 * time.Minute.Milliseconds(),
	}
}

// guessWorld is what the accounts and the audit list are told while answers are counted.
type guessWorld struct {
	nowMs atomic.Int64
	// forms are the forms a name is kept in, by its value, where there are more than the name itself.
	forms map[string][]identity.Name
	// broken is a call that fails.
	broken string

	mu    sync.Mutex
	wrong map[string]int
	lines []identity.AuditEvent
}

type guessNames struct {
	Names
	w *guessWorld
}

func (f guessNames) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	if f.w.broken == "Kept" {
		return nil, errGuessDown
	}
	if forms := f.w.forms[n.Value]; forms != nil {
		return forms, nil
	}
	return []identity.Name{n}, nil
}

func (f guessNames) Wrong(ctx context.Context, userID string) error {
	if f.w.broken == "Wrong" {
		return errGuessDown
	}
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	f.w.wrong[userID]++
	return ctx.Err()
}

type guessEvents struct {
	identity.Events
	w *guessWorld
}

func (f guessEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if f.w.broken == "Audit" {
		return errGuessDown
	}
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	f.w.lines = append(f.w.lines, lines...)
	return ctx.Err()
}

// guessService returns a service that can only count: it has nobody to ask who holds a name.
func guessService(t *testing.T, change ...func(*pgxpool.Config)) (*Service, *guessWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	w := &guessWorld{forms: map[string][]identity.Name{}, wrong: map[string]int{}}
	w.nowMs.Store(guessNow)
	s := New(Deps{DB: db, Attempts: store.NewProofAttempts(db), Names: guessNames{w: w}, Events: guessEvents{w: w}})
	s.now = w.nowMs.Load
	return s, w, ctx
}

// guessAdd writes a sign-in by a code to Alice's address that was begun a while ago and is still open.
func guessAdd(ctx context.Context, t *testing.T, s *Service, change ...func(*identity.ProofAttempt)) identity.ProofAttempt {
	t.Helper()
	a := identity.ProofAttempt{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofSignIn, Way: identity.WayEmailCode,
		Kind: guessAlice.Kind, Value: guessAlice.Value, SecretSHA256: []byte("digest"), Challenge: json.RawMessage(`{}`),
		CreatedAtMs: guessBegan, ExpiresAtMs: guessNow + 5*60_000,
	}
	for _, c := range change {
		c(&a)
	}
	require.NoError(t, s.Attempts.Insert(ctx, a))
	return a
}

func guessOf(way string, n identity.Name) func(*identity.ProofAttempt) {
	return func(a *identity.ProofAttempt) { a.Way, a.Kind, a.Value, a.Source = way, n.Kind, n.Value, n.Source }
}

func guessWrong(answers int32) func(*identity.ProofAttempt) {
	return func(a *identity.ProofAttempt) { a.WrongAnswers = answers }
}

func guessBegun(atMs int64) func(*identity.ProofAttempt) {
	return func(a *identity.ProofAttempt) { a.CreatedAtMs = atMs }
}

// guessCut loses the connection at the statements that have a text in them.
func guessCut(cut *storetest.Cut, text string) {
	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, text) {
			return storetest.Lost
		}
		return storetest.Answered
	})
}

// guessedWrong is what a prover says of a wrong code.
func guessedWrong() error {
	return identity.Refuse(connect.CodeUnauthenticated, refusal.ProofAnswerWrong, "The code is wrong.")
}

func TestMayAsk(t *testing.T) {
	t.Parallel()
	type row []func(*identity.ProofAttempt)
	const tooSoon, tooMany = refusal.ProofAskedTooSoon, refusal.ProofTooManyGuesses
	proved := func(a *identity.ProofAttempt) { a.ProvedAtMs = guessNow - 1 }

	for name, tt := range map[string]struct {
		rows    []row
		way     string
		of      identity.Name
		forms   []identity.Name
		refused refusal.Reason
		again   time.Duration
	}{
		"first":           {way: identity.WayEmailCode, of: guessAlice},
		"within the wait": {rows: []row{{guessBegun(guessNow - 20_000)}}, way: identity.WayEmailCode, of: guessAlice, refused: tooSoon, again: 40 * time.Second},
		"after it":        {rows: []row{{guessBegun(guessNow - 60_000)}}, way: identity.WayEmailCode, of: guessAlice},
		"the last one counts for the wait": {
			rows: []row{{}, {guessBegun(guessNow - 59_000)}, {guessBegun(guessNow - 120_000)}},
			way:  identity.WayEmailCode, of: guessAlice, refused: tooSoon, again: time.Second,
		},
		"one that was right holds the next code back too": {
			rows: []row{{guessBegun(guessNow - 30_000), proved}}, way: identity.WayEmailCode, of: guessAlice, refused: tooSoon, again: 30 * time.Second,
		},
		"a phone waits longer": {
			rows: []row{{guessOf(identity.WayPhoneCode, guessPhone), guessBegun(guessNow - 60_000)}},
			way:  identity.WayPhoneCode, of: guessPhone, refused: tooSoon, again: time.Minute,
		},
		"a password right after a code": {rows: []row{{guessBegun(guessNow)}}, way: identity.WayPassword, of: guessAlice},
		"a password right after a password": {
			rows: []row{{guessOf(identity.WayPassword, guessAlice), guessBegun(guessNow)}}, way: identity.WayPassword, of: guessAlice,
		},
		"another address": {rows: []row{{guessBegun(guessNow), guessWrong(5)}}, way: identity.WayEmailCode, of: guessBob},

		"one below the last wrong one": {rows: []row{{guessWrong(4)}}, way: identity.WayEmailCode, of: guessAlice},
		"one wrong too many":           {rows: []row{{guessWrong(5)}}, way: identity.WayEmailCode, of: guessAlice, refused: tooMany},
		"over several proofs": {
			rows: []row{{guessWrong(3)}, {guessWrong(2)}}, way: identity.WayEmailCode, of: guessAlice, refused: tooMany,
		},
		"too many and too soon says too many": {
			rows: []row{{guessWrong(5), guessBegun(guessNow)}}, way: identity.WayEmailCode, of: guessAlice, refused: tooMany,
		},
		"too many passwords": {
			rows: []row{{guessOf(identity.WayPassword, guessAlice), guessWrong(5)}}, way: identity.WayPassword, of: guessAlice, refused: tooMany,
		},
		"too many passwords keep no code from going out": {
			rows: []row{{guessOf(identity.WayPassword, guessAlice), guessWrong(5)}}, way: identity.WayEmailCode, of: guessAlice,
		},
		"wrong ones from before the window": {
			rows: []row{{guessWrong(5), guessBegun(guessNow - time.Hour.Milliseconds())}}, way: identity.WayEmailCode, of: guessAlice,
		},
		"wrong ones before the right one": {rows: []row{{guessWrong(5), proved}}, way: identity.WayEmailCode, of: guessAlice},
		"a name that is kept under two keys": {
			rows: []row{
				{guessOf(identity.WayEmailCode, identity.Name{Kind: identity.KindEmail, Value: "older"}), guessWrong(3)},
				{guessOf(identity.WayEmailCode, identity.Name{Kind: identity.KindEmail, Value: "newer"}), guessWrong(2)},
			},
			way: identity.WayEmailCode, of: guessAlice, refused: tooMany,
			forms: []identity.Name{{Kind: identity.KindEmail, Value: "newer"}, {Kind: identity.KindEmail, Value: "older"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := guessService(t)
			w.forms[tt.of.Value] = tt.forms
			for _, r := range tt.rows {
				guessAdd(ctx, t, s, r...)
			}
			err := s.mayAsk(ctx, tt.way, tt.of, guessLimits())
			if tt.refused == "" {
				require.NoError(t, err)
				return
			}
			no := startRefused(t, err, connect.CodeResourceExhausted, tt.refused)
			assert.NotContains(t, no.Say, tt.of.Value)
			if tt.again == 0 {
				assert.Nil(t, no.Detail)
				return
			}
			info, ok := no.Detail.(*errdetails.RetryInfo)
			require.True(t, ok)
			assert.Equal(t, tt.again, info.GetRetryDelay().AsDuration())
		})
	}

	t.Run("as many for a name nobody holds", func(t *testing.T) {
		t.Parallel()
		// The service has nothing to ask who holds a name, so all it can go by is what was tried.
		s, _, ctx := guessService(t)
		nobody := identity.Name{Kind: identity.KindEmail, Value: "nobody@acme.example"}
		guessAdd(ctx, t, s, guessWrong(5))
		guessAdd(ctx, t, s, guessOf(identity.WayEmailCode, nobody), guessWrong(5))
		held := s.mayAsk(ctx, identity.WayEmailCode, guessAlice, guessLimits())
		require.Error(t, held)
		assert.Equal(t, held, s.mayAsk(ctx, identity.WayEmailCode, nobody, guessLimits()))
	})

	t.Run("a start without a name", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := guessService(t)
		w.broken = "Kept"
		require.NoError(t, s.mayAsk(ctx, identity.WayPasskey, identity.Name{}, guessLimits()))
	})

	t.Run("the forms of a name cannot be read", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := guessService(t)
		w.broken = "Kept"
		require.ErrorIs(t, s.mayAsk(ctx, identity.WayEmailCode, guessAlice, guessLimits()), errGuessDown)
	})

	t.Run("the count cannot be read", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		s, _, ctx := guessService(t, cut.Into)
		guessCut(cut, "sum(wrong_answers)")
		err := s.mayAsk(ctx, identity.WayEmailCode, guessAlice, guessLimits())
		require.Error(t, err)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no)
		assert.NotContains(t, err.Error(), guessAlice.Value)
	})

	t.Run("two starts at once send one code", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := guessService(t)
		var began [2]error
		ready := make(chan struct{})
		var wg sync.WaitGroup
		for i := range began {
			wg.Go(func() {
				<-ready
				began[i] = s.DB.InTx(ctx, func(ctx context.Context) error {
					projectID := identity.ProjectOf(ctx).ID
					if err := s.Attempts.HoldName(ctx, projectID, guessAlice); err != nil {
						return err
					}
					if err := s.mayAsk(ctx, identity.WayEmailCode, guessAlice, guessLimits()); err != nil {
						return err
					}
					return s.Attempts.Insert(ctx, identity.ProofAttempt{
						ID: identity.NewID(), ProjectID: projectID, Use: identity.ProofSignIn, Way: identity.WayEmailCode,
						Kind: guessAlice.Kind, Value: guessAlice.Value, CreatedAtMs: guessNow, ExpiresAtMs: guessNow + 60_000,
					})
				})
			})
		}
		close(ready)
		wg.Wait()

		no := slices.IndexFunc(began[:], func(err error) bool { return err != nil })
		require.GreaterOrEqual(t, no, 0, "both went out")
		startRefused(t, began[no], connect.CodeResourceExhausted, tooSoon)
		require.NoError(t, began[1-no])
	})
}

func TestMayAnswer(t *testing.T) {
	t.Parallel()
	const outOfTries, tooMany = refusal.ProofOutOfTries, refusal.ProofTooManyGuesses
	google := func(subject string) func(*identity.ProofAttempt) {
		return guessOf(identity.WayProvider, identity.Name{Kind: identity.KindProvider, Source: "google", Value: subject})
	}
	type change = func(*identity.ProofAttempt)

	for name, tt := range map[string]struct {
		it      []change
		others  [][]change
		limits  func(*Limits)
		refused refusal.Reason
	}{
		"fresh":         {},
		"last try left": {it: []change{guessWrong(2)}},
		"none left":     {it: []change{guessWrong(3)}, refused: outOfTries},
		"a text has fewer tries": {
			it: []change{guessOf(identity.WayPhoneCode, guessPhone), guessWrong(2)}, refused: outOfTries,
		},
		"a text has as many where the project says nothing else": {
			it:     []change{guessOf(identity.WayPhoneCode, guessPhone), guessWrong(2)},
			limits: func(l *Limits) { l.PhoneCodeTries = 0 },
		},
		"name spent by other proofs":   {others: [][]change{{guessWrong(3)}, {guessWrong(2)}}, refused: tooMany},
		"name spent with its own ones": {it: []change{guessWrong(2)}, others: [][]change{{guessWrong(3)}}, refused: tooMany},
		"name not quite spent":         {it: []change{guessWrong(1)}, others: [][]change{{guessWrong(3)}}},
		"name spent by another way":    {others: [][]change{{guessOf(identity.WayPassword, guessAlice), guessWrong(5)}}},
		"another name spent":           {others: [][]change{{guessOf(identity.WayEmailCode, guessBob), guessWrong(5)}}},
		"name spent long ago": {
			others: [][]change{{guessWrong(5), guessBegun(guessNow - time.Hour.Milliseconds())}},
		},
		// Whoever fails at the provider names nobody, and must not shut the provider for everybody.
		"a provider that has named nobody yet": {it: []change{google("")}, others: [][]change{{google(""), guessWrong(5)}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _, ctx := guessService(t)
			for _, other := range tt.others {
				guessAdd(ctx, t, s, other...)
			}
			a := guessAdd(ctx, t, s, tt.it...)
			limits := guessLimits()
			if tt.limits != nil {
				tt.limits(&limits)
			}
			err := s.mayAnswer(ctx, a, limits)
			if tt.refused == "" {
				require.NoError(t, err)
				return
			}
			startRefused(t, err, connect.CodeUnauthenticated, tt.refused)
		})
	}

	t.Run("the read fails", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		s, _, ctx := guessService(t, cut.Into)
		a := guessAdd(ctx, t, s)
		guessCut(cut, "sum(wrong_answers)")
		err := s.mayAnswer(ctx, a, guessLimits())
		require.Error(t, err)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no)
	})
}

// guessLine is the audit line of an answer that did not work.
func guessLine(t *testing.T, a identity.ProofAttempt, userID string, reason refusal.Reason) identity.AuditEvent {
	t.Helper()
	details, err := json.Marshal(map[string]any{"way": a.Way, "proof_id": a.ID, "reason": reason})
	require.NoError(t, err)
	return identity.AuditEvent{EventType: "refused", Target: userID, Details: details}
}

// guessSameLines compares audit lines, whatever order their details have their fields in.
func guessSameLines(t *testing.T, want, got []identity.AuditEvent) {
	t.Helper()
	require.Len(t, got, len(want))
	for i := range want {
		assert.JSONEq(t, string(want[i].Details), string(got[i].Details))
		bare := got[i]
		bare.Details = want[i].Details
		assert.Equal(t, want[i], bare)
	}
}

func TestWrongCountsEverywhere(t *testing.T) {
	t.Parallel()
	type change = func(*identity.ProofAttempt)
	const alice, bob = "alice", "bob"
	password := guessOf(identity.WayPassword, guessAlice)
	signedIn := func(a *identity.ProofAttempt) { a.UserID = alice }
	provider := func(a *identity.ProofAttempt) {
		a.Way, a.Kind, a.Source, a.Value = identity.WayProvider, identity.KindProvider, "google", ""
	}

	for name, tt := range map[string]struct {
		it     []change
		others []change
		tried  []string
		took   int32
		of     map[string]int
		whose  []string
		reason refusal.Reason
		ended  bool
	}{
		"code":                             {took: 1, whose: []string{""}, reason: refusal.ProofAnswerWrong},
		"code of somebody signed in":       {it: []change{signedIn}, took: 1, whose: []string{alice}, reason: refusal.ProofAnswerWrong},
		"password of an account":           {it: []change{password}, tried: []string{alice}, took: 1, of: map[string]int{alice: 1}, whose: []string{alice}, reason: refusal.ProofAnswerWrong},
		"password tried on two accounts":   {it: []change{password}, tried: []string{alice, bob}, took: 1, of: map[string]int{alice: 1, bob: 1}, whose: []string{alice, bob}, reason: refusal.ProofAnswerWrong},
		"password for a name nobody holds": {it: []change{password}, took: 1, whose: []string{""}, reason: refusal.ProofAnswerWrong},
		"the last one a proof takes": {
			it: []change{guessWrong(2)}, took: 3, whose: []string{""}, reason: refusal.ProofOutOfTries, ended: true,
		},
		"the last one a text takes": {
			it:   []change{guessOf(identity.WayPhoneCode, guessPhone), guessWrong(1)},
			took: 2, whose: []string{""}, reason: refusal.ProofOutOfTries, ended: true,
		},
		"the last one a name takes": {others: []change{guessWrong(4)}, took: 1, whose: []string{""}, reason: refusal.ProofTooManyGuesses},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := guessService(t)
			if tt.others != nil {
				guessAdd(ctx, t, s, tt.others...)
			}
			a := guessAdd(ctx, t, s, tt.it...)

			err := s.wrong(ctx, a, tt.tried, guessedWrong(), guessLimits())
			startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)

			row := startRow(ctx, t, s, a.ID)
			assert.Equal(t, tt.took, row.WrongAnswers)
			assert.Equal(t, tt.ended, row.ExpiresAtMs <= guessNow)
			if tt.of == nil {
				assert.Empty(t, w.wrong)
			} else {
				assert.Equal(t, tt.of, w.wrong)
			}
			var lines []identity.AuditEvent
			for _, userID := range tt.whose {
				lines = append(lines, guessLine(t, a, userID, tt.reason))
			}
			guessSameLines(t, lines, w.lines)
			for _, line := range w.lines {
				assert.NotContains(t, string(line.Details), a.Value)
			}
		})
	}

	for name, cause := range map[string]error{
		"provider that is down": identity.Refuse(connect.CodeUnavailable, refusal.ProofAnswerWrong, "The provider does not answer."),
		"cancelled":             identity.Refuse(connect.CodeCanceled, refusal.ProofAnswerWrong, "The page was closed."),
		"a fault of ours":       errGuessDown,
		"the caller hung up while it was checked": context.Canceled,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := guessService(t)
			a := guessAdd(ctx, t, s, provider)
			assert.Equal(t, cause, s.wrong(ctx, a, []string{alice}, cause, guessLimits()))
			assert.Zero(t, startRow(ctx, t, s, a.ID).WrongAnswers)
			assert.Empty(t, w.wrong)
			assert.Empty(t, w.lines)
		})
	}

	t.Run("a provider's answer that is wrong", func(t *testing.T) {
		t.Parallel()
		// It tells the app what to put right, and says nothing of who has an account.
		s, w, ctx := guessService(t)
		a := guessAdd(ctx, t, s, provider)
		cause := identity.Refuse(connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "The provider refused the code.")
		assert.Equal(t, error(cause), s.wrong(ctx, a, nil, cause, guessLimits()))
		assert.Equal(t, int32(1), startRow(ctx, t, s, a.ID).WrongAnswers)
		guessSameLines(t, []identity.AuditEvent{guessLine(t, a, "", refusal.ProofRequestInvalid)}, w.lines)
	})

	t.Run("the caller hangs up before it is counted", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := guessService(t)
		a := guessAdd(ctx, t, s, password)
		gone, cancel := context.WithCancel(ctx)
		cancel()
		err := s.wrong(gone, a, []string{alice}, guessedWrong(), guessLimits())
		startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
		assert.Equal(t, int32(1), startRow(ctx, t, s, a.ID).WrongAnswers)
		assert.Equal(t, map[string]int{alice: 1}, w.wrong)
		assert.Len(t, w.lines, 1)
	})

	// Whoever is answered without a count could go on guessing, so each of these is a fault and no refusal.
	for name, text := range map[string]string{
		"the count fails":                 "SET wrong_answers",
		"the count of the name is unread": "sum(wrong_answers)",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			s, w, ctx := guessService(t, cut.Into)
			a := guessAdd(ctx, t, s, password)
			guessCut(cut, text)
			err := s.wrong(ctx, a, []string{alice}, guessedWrong(), guessLimits())
			require.Error(t, err)
			var no *identity.Refusal
			assert.NotErrorAs(t, err, &no)
			assert.NotContains(t, err.Error(), guessAlice.Value)
			assert.Empty(t, w.lines)
		})
	}
	for name, broken := range map[string]string{
		"the count of the account fails": "Wrong",
		"the audit list fails":           "Audit",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := guessService(t)
			w.broken = broken
			a := guessAdd(ctx, t, s, password)
			require.ErrorIs(t, s.wrong(ctx, a, []string{alice}, guessedWrong(), guessLimits()), errGuessDown)
			assert.Equal(t, int32(1), startRow(ctx, t, s, a.ID).WrongAnswers, "it is counted all the same")
		})
	}
}

func TestWrongSaysOneThing(t *testing.T) {
	t.Parallel()
	said := func(t *testing.T, way string, cause *identity.Refusal, tried ...string) identity.Refusal {
		t.Helper()
		s, _, ctx := guessService(t)
		a := guessAdd(ctx, t, s, guessOf(way, guessAlice))
		return startRefused(t, s.wrong(ctx, a, tried, cause, guessLimits()), connect.CodeUnauthenticated, cause.Reason)
	}
	one := said(t, identity.WayEmailCode, identity.Refuse(connect.CodeUnauthenticated, refusal.ProofAnswerWrong, "The code is wrong."))

	for name, tt := range map[string]struct {
		way   string
		cause *identity.Refusal
		tried []string
	}{
		"wrong code": {
			way:   identity.WayEmailCode,
			cause: identity.Refuse(connect.CodeUnauthenticated, refusal.ProofAnswerWrong, "This is not the code."),
		},
		"expired": {
			way:   identity.WayEmailCode,
			cause: identity.Refuse(connect.CodeFailedPrecondition, refusal.ProofExpired, "The code is too old."),
		},
		"locked account": {
			way:   identity.WayPassword,
			cause: identity.Refuse(connect.CodePermissionDenied, refusal.AccountLocked, "Alice's account is locked."),
			tried: []string{"alice"},
		},
		"unknown address": {
			way:   identity.WayPassword,
			cause: identity.Refuse(connect.CodeNotFound, refusal.ProofOpensNothing, "Nobody has this address."),
		},
		"no password set": {
			way: identity.WayPassword,
			cause: identity.Refuse(connect.CodeFailedPrecondition, refusal.PasswordAnswerWrong, "Alice has no password.").
				Until(identity.Missing{{{Way: identity.WayPasskey}}}),
			tried: []string{"alice"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			no := said(t, tt.way, tt.cause, tt.tried...)
			assert.Equal(t, one.Say, no.Say)
			assert.Equal(t, one.Code, no.Code)
			assert.Empty(t, no.Missing)
			assert.Nil(t, no.Detail)
			assert.Empty(t, no.OfUserID)
			assert.Empty(t, no.Tried)
		})
	}
}

func TestWrongAnswersAtOnceAreAllCounted(t *testing.T) {
	t.Parallel()
	const answers = 20
	s, w, ctx := guessService(t)
	a := guessAdd(ctx, t, s, guessOf(identity.WayPassword, guessAlice))

	var got [answers]error
	ready := make(chan struct{})
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() {
			<-ready
			got[i] = s.wrong(ctx, a, []string{"alice"}, guessedWrong(), guessLimits())
		})
	}
	close(ready)
	wg.Wait()

	for _, err := range got {
		startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
	}
	row := startRow(ctx, t, s, a.ID)
	assert.Equal(t, int32(answers), row.WrongAnswers)
	assert.LessOrEqual(t, row.ExpiresAtMs, guessNow)
	assert.Equal(t, map[string]int{"alice": answers}, w.wrong)
	assert.Len(t, w.lines, answers)
	startRefused(t, s.mayAnswer(ctx, row, guessLimits()), connect.CodeUnauthenticated, refusal.ProofOutOfTries)
}

func TestRefusedSaysOneSentence(t *testing.T) {
	t.Parallel()
	one := startRefused(t, refused(refusal.ProofAnswerWrong), connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
	require.NotEmpty(t, one.Say)
	assert.NotRegexp(t, `[@+0-9]`, one.Say)

	reasons := 0
	for _, entry := range refusal.Catalog() {
		if !strings.HasPrefix(string(entry.Reason), "proof_") {
			continue
		}
		reasons++
		no := startRefused(t, refused(entry.Reason), connect.CodeUnauthenticated, entry.Reason)
		assert.Equal(t, one.Say, no.Say)
		assert.Empty(t, no.Missing)
		assert.Nil(t, no.Detail)
	}
	assert.Positive(t, reasons)
}

func TestTriesOfAWay(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		limits Limits
		way    string
		want   int32
	}{
		"a text has its own":               {Limits{CodeTries: 5, PhoneCodeTries: 3}, identity.WayPhoneCode, 3},
		"a text where none is set":         {Limits{CodeTries: 5}, identity.WayPhoneCode, 5},
		"a mailed code":                    {Limits{CodeTries: 5, PhoneCodeTries: 3}, identity.WayEmailCode, 5},
		"a password with a phone's number": {Limits{CodeTries: 5, PhoneCodeTries: 3}, identity.WayPassword, 5},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.limits.tries(tt.way))
		})
	}
}

// A password tried on nobody costs the write that one tried on an account does, or the time would tell them apart.
func TestAWrongPasswordForNobodyIsWrittenToo(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		way   string
		tried []string
		again bool
	}{
		"a password for nobody":     {way: identity.WayPassword, again: true},
		"a password for an account": {way: identity.WayPassword, tried: []string{"alice"}},
		"a code for nobody":         {way: identity.WayEmailCode},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cut := &storetest.Cut{}
			s, w, ctx := guessService(t, cut.Into)
			a := guessAdd(ctx, t, s, guessOf(c.way, guessAlice))
			guessCut(cut, "SET wrong_answers = wrong_answers\n")
			err := s.wrong(ctx, a, c.tried, guessedWrong(), guessLimits())
			var no *identity.Refusal
			if c.again {
				require.Error(t, err)
				assert.NotErrorAs(t, err, &no, "the write was cut, so it was tried")
				assert.Empty(t, w.lines)
				return
			}
			startRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong)
			assert.Len(t, w.lines, 1)
		})
	}
}
