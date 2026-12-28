package family

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/idv"
)

// checksNow is the time these tests take it to be, and checksYear about how long a year is.
const (
	checksNow  = int64(1_800_000_000_000)
	checksYear = int64(365 * 24 * 60 * 60 * 1000)
)

// checksProvider is a provider that answers as a test tells it to, and keeps what it was asked.
type checksProvider struct {
	name string
	// fails is what goes wrong at it, and lost says that it knows none of its checks.
	fails error
	lost  bool

	mu     sync.Mutex
	said   idv.StatusResult
	begun  []idv.Request
	asked  []string
	inside bool
}

func (p *checksProvider) Name() string { return p.name }

func (p *checksProvider) BeginVerification(ctx context.Context, r idv.Request) (*idv.Session, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.begun, p.inside = append(p.begun, r), p.inside || store.Inside(ctx)
	if p.fails != nil {
		return nil, p.fails
	}
	n := strconv.Itoa(len(p.begun))
	return &idv.Session{
		ProviderSessionID: p.name + "-session-" + n, SessionToken: p.name + "-token-" + n,
		ExpiresAt: time.UnixMilli(checksNow + 900_000),
	}, nil
}

func (p *checksProvider) GetVerification(ctx context.Context, id string) (*idv.StatusResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked, p.inside = append(p.asked, id), p.inside || store.Inside(ctx)
	switch {
	case p.fails != nil:
		return nil, p.fails
	case p.lost:
		return nil, idv.ErrSessionNotFound
	default:
		said := p.said
		return &said, nil
	}
}

// checksCheckers finds the provider a test gives a project, or fails to.
type checksCheckers struct {
	provider idv.Provider
	err      error
}

func (c *checksCheckers) Checker(context.Context) (idv.Provider, error) { return c.provider, c.err }

// checksSettings are the age rules of every project.
type checksSettings struct{ rules AgeRules }

func (s *checksSettings) Ages(context.Context) (AgeRules, error) { return s.rules, nil }

// checksWorld is a Service that checks identities in the real database, with a provider the test answers for.
type checksWorld struct {
	*Service
	provider *checksProvider
	checkers *checksCheckers
	settings *checksSettings
	logs     *observer.ObservedLogs
	at       int64
}

func newChecksWorld(t *testing.T, change ...func(*pgxpool.Config)) (*checksWorld, context.Context) {
	t.Helper()
	db, ctx := guardDB(t, change...)
	core, logs := observer.New(zapcore.DebugLevel)
	provider := &checksProvider{name: "faces", said: idv.StatusResult{Status: idv.StatusPending}}
	w := &checksWorld{
		provider: provider, checkers: &checksCheckers{provider: provider}, logs: logs, at: checksNow,
		settings: &checksSettings{rules: AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 12, AdultAge: 18}}},
	}
	w.Service = New(Deps{
		DB: db, Checks: store.NewIdentityVerifications(db), Users: store.NewUsers(db),
		Checkers: w.checkers, Settings: w.settings, Log: zap.New(core),
	})
	w.now = func() int64 { return w.at }
	return w, ctx
}

// person adds an account, and returns a context for its calls.
func (w *checksWorld) person(ctx context.Context, t *testing.T, name string, change ...func(*identity.User)) context.Context {
	t.Helper()
	made := time.UnixMilli(checksNow - checksYear).UTC()
	u := identity.User{
		ID: identity.ProjectOf(ctx).ID + "/" + name, Name: name, Role: identity.RoleMember,
		Status: identity.StatusActive, Kind: identity.UserKindHuman, CreatedAt: made, UpdatedAt: made,
	}
	for _, c := range change {
		c(&u)
	}
	require.NoError(t, store.NewUsers(w.DB).Insert(ctx, u))
	return identity.WithCaller(ctx, identity.Caller{UserID: u.ID, ProjectID: identity.ProjectOf(ctx).ID})
}

// open adds a check of the caller's that waits, with what change does to it.
func (w *checksWorld) open(ctx context.Context, t *testing.T, change ...func(*store.IdentityVerification)) store.IdentityVerification {
	t.Helper()
	v := store.IdentityVerification{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, VerificationID: "idv_" + identity.NewID(),
		UserID: identity.CallerOf(ctx).UserID, Provider: w.provider.name, ProviderSessionID: "faces-session",
		Status: idv.StatusPending, CreatedAtMs: checksNow - 60_000, UpdatedAtMs: checksNow - 60_000,
	}
	for _, c := range change {
		c(&v)
	}
	require.NoError(t, w.Checks.Insert(ctx, v))
	return v
}

// kept returns a check as it is in its row now.
func (w *checksWorld) kept(ctx context.Context, t *testing.T, v store.IdentityVerification) store.IdentityVerification {
	t.Helper()
	row, err := w.Checks.OfUser(ctx, v.UserID, v.VerificationID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

// rows says how many checks of the project have what in any column.
func (w *checksWorld) rows(ctx context.Context, t *testing.T, what string) int {
	t.Helper()
	var n int
	require.NoError(t, w.DB.QueryRow(ctx, `
		SELECT count(*) FROM identity_verifications v WHERE project_id = $1 AND strpos(v::text, $2) > 0`,
		identity.ProjectOf(ctx).ID, what).Scan(&n))
	return n
}

// checked says whether the caller's account counts as checked, and since when.
func (w *checksWorld) checked(ctx context.Context, t *testing.T) (bool, int64) {
	t.Helper()
	u, err := w.Users.Get(ctx, identity.CallerOf(ctx).UserID)
	require.NoError(t, err)
	require.NotNil(t, u)
	return u.IDVVerified, u.IDVVerifiedAt
}

// logged is everything the log says.
func (w *checksWorld) logged() string {
	var all strings.Builder
	for _, line := range w.logs.All() {
		fmt.Fprintln(&all, line.Level, line.Message, line.ContextMap())
	}
	return all.String()
}

func checksRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, code, no.Code)
	assert.Equal(t, reason, no.Reason)
}

// checksFault says that err is a fault, of which a caller is told nothing.
func checksFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var no *identity.Refusal
	assert.False(t, errors.As(err, &no), "a fault is no refusal: %v", err)
}

func checksBorn(yearsAgo int64) func(*identity.User) {
	return func(u *identity.User) {
		born := checksNow - yearsAgo*checksYear
		u.DateOfBirthMs = &born
	}
}

func TestBeginCheck(t *testing.T) {
	t.Parallel()
	w, ctx := newChecksWorld(t)
	alice := w.person(ctx, t, "alice", checksBorn(40))
	userID, projectID := identity.CallerOf(alice).UserID, identity.ProjectOf(ctx).ID

	begun, err := w.BeginCheck(alice)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(begun.ID, "idv_"), begun.ID)
	assert.Equal(t, Begun{ID: begun.ID, Provider: "faces", SessionToken: "faces-token-1", ExpiresAtMs: checksNow + 900_000}, begun)
	assert.Equal(t, []idv.Request{{UserID: userID, TenantID: projectID, DisplayName: "alice"}}, w.provider.begun)
	assert.False(t, w.provider.inside, "the provider is asked outside of every transaction")

	row := w.kept(alice, t, store.IdentityVerification{UserID: userID, VerificationID: begun.ID})
	assert.NotEmpty(t, row.ID)
	assert.NotContains(t, begun.ID, row.ID, "nothing says the id of the row")
	assert.Equal(t, store.IdentityVerification{
		ID: row.ID, ProjectID: projectID, VerificationID: begun.ID, UserID: userID, Provider: "faces",
		ProviderSessionID: "faces-session-1", Status: idv.StatusPending, CreatedAtMs: checksNow, UpdatedAtMs: checksNow,
	}, row)
	assert.Zero(t, w.rows(ctx, t, begun.SessionToken), "the provider's token is kept nowhere")

	again, err := w.BeginCheck(alice)
	require.NoError(t, err)
	assert.NotEqual(t, begun.ID, again.ID)
	assert.Equal(t, "faces-token-2", again.SessionToken)
	assert.Equal(t, 2, w.rows(ctx, t, userID))
	for _, secret := range []string{"faces-token", "faces-session"} {
		assert.NotContains(t, w.logged(), secret)
	}
}

func TestBeginCheckRefuses(t *testing.T) {
	t.Parallel()
	down := fmt.Errorf("%w: HTTP 503", idv.ErrProviderUnavailable)
	locked := errors.New("the key cannot be opened")

	for _, tc := range []struct {
		name  string
		who   func(*identity.User)
		gone  bool
		setup func(*checksWorld)
		code  connect.Code
		// reason is empty for a fault, which is wrapped.
		reason refusal.Reason
		wraps  error
		asked  int
		log    string
		goesOn bool
	}{
		{
			name: "anonymous", who: func(u *identity.User) { u.IsAnonymous = true },
			code: connect.CodeFailedPrecondition, reason: refusal.IdentityCheckAnonymous,
		},
		{
			name: "no person", who: func(u *identity.User) { u.Kind, u.OwnerUserID = identity.UserKindNonHuman, "alice" },
			code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
		},
		{name: "gone", gone: true, code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive},
		{
			name: "a child, where less is kept", who: checksBorn(9),
			setup: func(w *checksWorld) { w.settings.rules.KeepLess = true },
			code:  connect.CodePermissionDenied, reason: refusal.MinorDataMinimized, log: "idv_begin_blocked_minor",
		},
		{name: "a child, where no less is kept", who: checksBorn(9), asked: 1, goesOn: true},
		{
			name: "a teenager, where less is kept", who: checksBorn(15),
			setup: func(w *checksWorld) { w.settings.rules.KeepLess = true }, asked: 1, goesOn: true,
		},
		{
			name: "no provider", setup: func(w *checksWorld) { w.checkers.provider = nil },
			code: connect.CodeUnavailable, reason: refusal.IdentityCheckUnavailable,
		},
		{
			name:  "its key cannot be opened",
			setup: func(w *checksWorld) { w.checkers.provider, w.checkers.err = nil, locked }, wraps: locked,
		},
		{
			name: "the provider is down", setup: func(w *checksWorld) { w.provider.fails = down },
			wraps: idv.ErrProviderUnavailable, asked: 1, log: "idv_begin_provider_failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newChecksWorld(t)
			call := identity.WithCaller(ctx, identity.Caller{UserID: "nobody", ProjectID: identity.ProjectOf(ctx).ID})
			if !tc.gone {
				var change []func(*identity.User)
				if tc.who != nil {
					change = append(change, tc.who)
				}
				call = w.person(ctx, t, "robin", change...)
			}
			if tc.setup != nil {
				tc.setup(w)
			}

			begun, err := w.BeginCheck(call)
			assert.Len(t, w.provider.begun, tc.asked)
			if tc.goesOn {
				require.NoError(t, err)
				assert.Equal(t, 1, w.rows(ctx, t, begun.ID))
				return
			}
			assert.Zero(t, begun)
			assert.Zero(t, w.rows(ctx, t, ""), "no row is left")
			if tc.wraps != nil {
				checksFault(t, err)
				require.ErrorIs(t, err, tc.wraps)
			} else {
				checksRefused(t, err, tc.code, tc.reason)
			}
			if tc.log == "" {
				assert.Zero(t, w.logs.Len())
				return
			}
			require.Equal(t, 1, w.logs.Len())
			line := w.logs.All()[0]
			assert.Equal(t, tc.log, line.Message)
			assert.Equal(t, identity.CallerOf(call).UserID, line.ContextMap()["user_id"])
		})
	}
}

func TestBeginCheckWithoutItsRow(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newChecksWorld(t, cut.Into)
	alice := w.person(ctx, t, "alice")
	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, "INSERT INTO identity_verifications") {
			return storetest.Lost
		}
		return storetest.Answered
	})
	begun, err := w.BeginCheck(alice)
	checksFault(t, err)
	assert.Zero(t, begun, "a token that no row stands for is not given out")

	cut.When(nil)
	assert.Zero(t, w.rows(ctx, t, ""))
	_, err = w.BeginCheck(alice)
	require.NoError(t, err, "the person begins again")
}

func TestCheckStatus(t *testing.T) {
	t.Parallel()
	const took = checksNow - 5_000
	at := time.UnixMilli(took)

	for _, tc := range []struct {
		name  string
		row   func(*store.IdentityVerification)
		said  idv.StatusResult
		setup func(*checksWorld)
		// want is what the row is after, and nil where it stays as it was.
		want    func(*store.IdentityVerification)
		unasked bool
		// checkedAt is since when the account counts as checked, 0 for not.
		checkedAt int64
		logged    bool
	}{
		{
			name: "approved asks nobody", unasked: true,
			row:  func(v *store.IdentityVerification) { v.Status, v.CompletedAtMs = idv.StatusApproved, took },
			said: idv.StatusResult{Status: idv.StatusRejected},
		},
		{
			name: "rejected asks nobody", unasked: true,
			row:  func(v *store.IdentityVerification) { v.Status, v.CompletedAtMs = idv.StatusRejected, took },
			said: idv.StatusResult{Status: idv.StatusApproved},
		},
		{name: "still waiting", said: idv.StatusResult{Status: idv.StatusPending}},
		{
			name: "in review", said: idv.StatusResult{Status: idv.StatusInReview},
			want: func(v *store.IdentityVerification) { v.Status, v.UpdatedAtMs = idv.StatusInReview, checksNow },
		},
		{
			name: "approved now", said: idv.StatusResult{Status: idv.StatusApproved, CompletedAt: at},
			want: func(v *store.IdentityVerification) {
				v.Status, v.UpdatedAtMs, v.CompletedAtMs = idv.StatusApproved, checksNow, took
			},
			checkedAt: took,
		},
		{
			name: "rejected with the reason",
			said: idv.StatusResult{Status: idv.StatusRejected, CompletedAt: at, RejectionReason: "a blurred picture"},
			want: func(v *store.IdentityVerification) {
				v.Status, v.UpdatedAtMs, v.CompletedAtMs, v.RejectionReason = idv.StatusRejected, checksNow, took, "a blurred picture"
			},
		},
		{
			name: "lost at the provider", setup: func(w *checksWorld) { w.provider.lost = true },
			want: func(v *store.IdentityVerification) {
				v.Status, v.UpdatedAtMs, v.CompletedAtMs = idv.StatusExpired, checksNow, checksNow
			},
		},
		{
			name: "begun at a provider the project has left", unasked: true,
			row: func(v *store.IdentityVerification) { v.Provider = "passports" },
			want: func(v *store.IdentityVerification) {
				v.Status, v.UpdatedAtMs, v.CompletedAtMs = idv.StatusExpired, checksNow, checksNow
			},
		},
		{
			name: "the provider fails", logged: true,
			setup: func(w *checksWorld) {
				w.provider.fails = errors.New(`get "https://faces.example.com/checks/faces-session": connection refused`)
			},
		},
		{name: "the provider says what nobody knows", said: idv.StatusResult{Status: "perhaps"}, logged: true},
		{
			name: "no provider any more", unasked: true, logged: true,
			setup: func(w *checksWorld) { w.checkers.provider = nil },
		},
		{
			name: "its key cannot be opened", unasked: true, logged: true,
			setup: func(w *checksWorld) {
				w.checkers.provider, w.checkers.err = nil, errors.New("the key cannot be opened")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newChecksWorld(t)
			alice := w.person(ctx, t, "alice")
			var change []func(*store.IdentityVerification)
			if tc.row != nil {
				change = append(change, tc.row)
			}
			want := w.open(alice, t, change...)
			w.provider.said = tc.said
			if tc.setup != nil {
				tc.setup(w)
			}
			if tc.want != nil {
				tc.want(&want)
			}

			got, err := w.CheckStatus(alice, want.VerificationID)
			require.NoError(t, err)
			assert.Equal(t, want, got)
			assert.Equal(t, want, w.kept(alice, t, want), "what is answered is what is kept")
			if tc.unasked {
				assert.Empty(t, w.provider.asked)
			} else {
				assert.Equal(t, []string{"faces-session"}, w.provider.asked)
			}
			assert.False(t, w.provider.inside, "the provider is asked outside of every transaction")
			is, since := w.checked(alice, t)
			assert.Equal(t, tc.checkedAt != 0, is)
			assert.Equal(t, tc.checkedAt, since)

			if !tc.logged {
				assert.Zero(t, w.logs.Len())
				return
			}
			require.Equal(t, 1, w.logs.Len())
			said := w.logs.All()[0].ContextMap()
			assert.Equal(t, want.VerificationID, said["verification_id"])
			assert.NotEmpty(t, said["error"])
			assert.NotContains(t, w.logged(), "faces-session", "the provider's own id is in no log")
		})
	}
}

func TestCheckStatusFindsTheCallersOwn(t *testing.T) {
	t.Parallel()
	w, ctx := newChecksWorld(t)
	alice, bob, carol := w.person(ctx, t, "alice"), w.person(ctx, t, "bob"), w.person(ctx, t, "carol")
	older := w.open(alice, t)
	newest := w.open(alice, t, func(v *store.IdentityVerification) { v.CreatedAtMs++ })
	w.open(bob, t, func(v *store.IdentityVerification) { v.CreatedAtMs += 2 })

	for _, tc := range []struct {
		name string
		call context.Context
		id   string
		want store.IdentityVerification
	}{
		{name: "the newest", call: alice, want: newest},
		{name: "only spaces is no id", call: alice, id: "  ", want: newest},
		{name: "by its id", call: alice, id: older.VerificationID, want: older},
		{name: "spaces around it", call: alice, id: " " + older.VerificationID + "\n", want: older},
		{name: "another person's", call: bob, id: older.VerificationID},
		{name: "one that never was", call: alice, id: "idv_unknown"},
		{name: "no id at all", call: alice, id: "idv_\x00"},
		{name: "somebody who has none", call: carol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := w.CheckStatus(tc.call, tc.id)
			if tc.want.ID == "" {
				checksRefused(t, err, connect.CodeNotFound, refusal.IdentityCheckNotFound)
				assert.Zero(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestWithoutSession(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, err, id, want string }{
		{name: "in an address", err: "get https://faces.example.com/abc?x=1: refused", id: "abc", want: "get https://faces.example.com/(the check)?x=1: refused"},
		{name: "written as an address writes it", err: "get /a%2Fb: no a/b", id: "a/b", want: "get /(the check): no (the check)"},
		{name: "not in it", err: "refused", id: "abc", want: "refused"},
		{name: "no id", err: "refused", want: "refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, withoutSession(errors.New(tc.err), tc.id))
		})
	}
}

func TestKeepCheck(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	w, ctx := newChecksWorld(t, func(c *pgxpool.Config) { c.MaxConns = 6 }, cut.Into)
	// says is a check as it is once the provider has said something of it.
	says := func(v store.IdentityVerification, status string, atMs int64) store.IdentityVerification {
		v.Status, v.UpdatedAtMs, v.CompletedAtMs = status, checksNow, atMs
		return v
	}

	t.Run("approved sets the account", func(t *testing.T) {
		alice := w.person(ctx, t, "alice")
		want := says(w.open(alice, t), idv.StatusApproved, checksNow-1)
		got, err := w.keepCheck(alice, want)
		require.NoError(t, err)
		assert.Equal(t, want, got)
		assert.Equal(t, want, w.kept(alice, t, want))
		is, since := w.checked(alice, t)
		assert.True(t, is)
		assert.Equal(t, checksNow-1, since)

		late, err := w.keepCheck(alice, says(want, idv.StatusExpired, checksNow))
		require.NoError(t, err)
		assert.Equal(t, want, late, "an answer that comes after the decision changes nothing")
		is, _ = w.checked(alice, t)
		assert.True(t, is)
	})
	for _, status := range []string{idv.StatusInReview, idv.StatusRejected, idv.StatusExpired} {
		t.Run(status+" does not", func(t *testing.T) {
			bob := w.person(ctx, t, "bob-"+status)
			want := says(w.open(bob, t), status, checksNow)
			got, err := w.keepCheck(bob, want)
			require.NoError(t, err)
			assert.Equal(t, want, got)
			is, _ := w.checked(bob, t)
			assert.False(t, is)
		})
	}
	t.Run("two at once", func(t *testing.T) {
		for n := range 10 {
			carol := w.person(ctx, t, "carol-"+strconv.Itoa(n))
			v := w.open(carol, t)
			statuses := []string{idv.StatusApproved, idv.StatusRejected}
			got, errs := make([]store.IdentityVerification, 2), make([]error, 2)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i, status := range statuses {
				wg.Go(func() {
					<-start
					got[i], errs[i] = w.keepCheck(carol, says(v, status, checksNow+int64(i)))
				})
			}
			close(start)
			wg.Wait()
			require.NoError(t, errors.Join(errs...))
			kept := w.kept(carol, t, v)
			assert.Equal(t, []store.IdentityVerification{kept, kept}, got, "both are told what was decided first")
			is, _ := w.checked(carol, t)
			assert.Equal(t, kept.Status == idv.StatusApproved, is, "the account agrees with the check")
		}
	})
	t.Run("both or neither", func(t *testing.T) {
		dana := w.person(ctx, t, "dana")
		v := w.open(dana, t)
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "idv_verified = true") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		_, err := w.keepCheck(dana, says(v, idv.StatusApproved, checksNow))
		cut.When(nil)
		checksFault(t, err)
		assert.Equal(t, v, w.kept(dana, t, v))
	})
	t.Run("the account was deleted meanwhile", func(t *testing.T) {
		erin := w.person(ctx, t, "erin")
		v := w.open(erin, t)
		_, err := w.DB.Exec(ctx, `DELETE FROM users WHERE project_id = $1 AND id = $2`, v.ProjectID, v.UserID)
		require.NoError(t, err)
		_, err = w.keepCheck(erin, says(v, idv.StatusApproved, checksNow))
		checksRefused(t, err, connect.CodeNotFound, refusal.IdentityCheckNotFound)
	})
}

func TestChecker(t *testing.T) {
	t.Parallel()
	own, locked := &checksProvider{name: "faces"}, errors.New("the key cannot be opened")
	s := New(Deps{Checkers: &checksCheckers{provider: own}})
	got, err := s.checker(t.Context())
	require.NoError(t, err)
	assert.Same(t, own, got)

	s = New(Deps{Checkers: &checksCheckers{}})
	_, err = s.checker(t.Context())
	checksRefused(t, err, connect.CodeUnavailable, refusal.IdentityCheckUnavailable)

	s = New(Deps{Checkers: &checksCheckers{provider: own, err: locked}})
	got, err = s.checker(t.Context())
	checksFault(t, err)
	require.ErrorIs(t, err, locked)
	assert.Nil(t, got)
}

// checksStatuses are the statuses the source of pkg/idv has.
func checksStatuses(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "../../pkg/idv/provider.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var statuses []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || len(spec.Values) != 1 || !strings.HasPrefix(spec.Names[0].Name, "Status") {
			return true
		}
		if value, ok := spec.Values[0].(*ast.BasicLit); ok && value.Kind == token.STRING {
			status, err := strconv.Unquote(value.Value)
			require.NoError(t, err)
			statuses = append(statuses, status)
		}
		return true
	})
	return statuses
}

func TestDecided(t *testing.T) {
	t.Parallel()
	is := map[string]bool{
		idv.StatusPending: false, idv.StatusInReview: false,
		idv.StatusApproved: true, idv.StatusRejected: true, idv.StatusExpired: true,
	}
	listed := make([]string, 0, len(is))
	for status, want := range is {
		listed = append(listed, status)
		assert.Equal(t, want, decided(status), status)
	}
	assert.ElementsMatch(t, checksStatuses(t), listed, "a status of pkg/idv this test does not know")
	for _, unknown := range []string{"", "Approved", " approved", "perhaps"} {
		assert.False(t, decided(unknown), "%q", unknown)
	}
}

func TestAnswered(t *testing.T) {
	t.Parallel()
	const before, took = checksNow - 60_000, checksNow - 5_000
	at := time.UnixMilli(took)
	waits := store.IdentityVerification{
		ID: "row", ProjectID: "project", VerificationID: "idv_1", UserID: "alice", Provider: "faces", ProviderSessionID: "faces-session",
		Status: idv.StatusPending, CreatedAtMs: before, UpdatedAtMs: before,
	}
	reviewed := waits
	reviewed.Status = idv.StatusInReview

	for _, tc := range []struct {
		name string
		from store.IdentityVerification
		said idv.StatusResult
		// status is empty where nothing changes.
		status      string
		completedMs int64
		reason      string
	}{
		{name: "the same", from: waits, said: idv.StatusResult{Status: idv.StatusPending}},
		{name: "the same review, with a time", from: reviewed, said: idv.StatusResult{Status: idv.StatusInReview, CompletedAt: at}},
		{name: "in review", from: waits, said: idv.StatusResult{Status: idv.StatusInReview}, status: idv.StatusInReview},
		{name: "in review has no time", from: waits, said: idv.StatusResult{Status: idv.StatusInReview, CompletedAt: at, RejectionReason: "early"}, status: idv.StatusInReview},
		{name: "back to waiting", from: reviewed, said: idv.StatusResult{Status: idv.StatusPending}, status: idv.StatusPending},
		{name: "approved", from: reviewed, said: idv.StatusResult{Status: idv.StatusApproved, CompletedAt: at}, status: idv.StatusApproved, completedMs: took},
		{name: "approved without a time", from: waits, said: idv.StatusResult{Status: idv.StatusApproved}, status: idv.StatusApproved, completedMs: checksNow},
		{name: "approved with a reason", from: waits, said: idv.StatusResult{Status: idv.StatusApproved, CompletedAt: at, RejectionReason: "none"}, status: idv.StatusApproved, completedMs: took},
		{name: "rejected", from: waits, said: idv.StatusResult{Status: idv.StatusRejected, CompletedAt: at, RejectionReason: "a blurred picture"}, status: idv.StatusRejected, completedMs: took, reason: "a blurred picture"},
		{name: "rejected without a time", from: waits, said: idv.StatusResult{Status: idv.StatusRejected}, status: idv.StatusRejected, completedMs: checksNow},
		{name: "expired", from: reviewed, said: idv.StatusResult{Status: idv.StatusExpired, CompletedAt: at}, status: idv.StatusExpired, completedMs: took},
		{name: "expired without a time", from: waits, said: idv.StatusResult{Status: idv.StatusExpired}, status: idv.StatusExpired, completedMs: checksNow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := answered(tc.from, tc.said, checksNow)
			require.NoError(t, err)
			assert.Equal(t, tc.status != "", changed)
			want := tc.from
			if tc.status != "" {
				want.Status, want.UpdatedAtMs, want.CompletedAtMs, want.RejectionReason = tc.status, checksNow, tc.completedMs, tc.reason
			}
			assert.Equal(t, want, got)
		})
	}
	for _, unknown := range []string{"", "perhaps", "APPROVED"} {
		got, changed, err := answered(waits, idv.StatusResult{Status: unknown, CompletedAt: at}, checksNow)
		checksFault(t, err)
		require.ErrorContains(t, err, "faces")
		assert.False(t, changed)
		assert.Equal(t, waits, got, "nothing of it is kept")
	}
}
