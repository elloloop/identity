package nonhuman

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// identitiesConns gives a test a pool of its own with room for a few transactions at once, so that it never waits for a
// connection that another test holds.
func identitiesConns(c *pgxpool.Config) { c.MaxConns = 6 }

// identitiesBench is a makingBench on a database of the test's own. Its events are kept for the project's listeners, as
// they are where a server sends them.
func identitiesBench(t *testing.T, db *store.DB) *makingBench {
	t.Helper()
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	b := &makingBench{db: db, places: store.NewMemberships(db), sessions: store.NewSessions(db)}
	b.members = &makingMembers{db: db, places: b.places, left: map[string][]makingLeft{}}
	b.ending = &makingEnding{db: db, ended: map[string]string{}}
	b.tokens = &makingTokens{sessions: b.sessions, claims: map[string]identity.Claims{}}
	b.events = &makingEvents{Events: event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: makingTeller{},
		Sending: event.Sending{On: true}, Meters: meters, Log: zap.NewNop(),
	})}
	b.Service = New(Deps{
		DB: db, Accounts: store.NewNonHumanAccounts(db), Keys: store.NewNonHumanKeys(db), Sessions: store.NewNonHumanSessions(db),
		Assertions: store.NewNonHumanAssertions(db), Receipts: store.NewNonHumanReceipts(db), Doors: store.NewNonHumanDoors(db),
		Events: b.events, Teller: makingTeller{}, Rules: makingRules{}, Members: b.members, Ending: b.ending,
		Guardians: makingGuardians{ties: store.NewGuardians(db)}, Places: makingPlaces{db: db}, Policies: makingPolicies{},
		Limiter: makingLimiter{}, Tokens: b.tokens, Issuer: makingIssuer,
	})
	b.now = func() int64 { return makingNow }
	return b
}

// identitiesTurns runs first, which calls waited at the end of its change, and then second while first still holds what
// it locked. It returns the error of second, and fails unless second waited for the end of first.
func identitiesTurns(ctx context.Context, t *testing.T, b *makingBench, first func(waited func(ctx context.Context) error) error, second func() error) error {
	t.Helper()
	after := make(chan error, 1)
	require.NoError(t, first(func(inside context.Context) error {
		var pid int32
		if err := b.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { after <- second() }()
		for len(after) == 0 {
			var waits bool
			err := b.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil {
				return err
			}
			if waits {
				return nil
			}
		}
		assert.Fail(t, "the second did not wait for the first")
		return nil
	}))
	return <-after
}

// identitiesNever is a change that must not run.
func identitiesNever(t *testing.T) func(ctx context.Context, c change) error {
	t.Helper()
	return func(context.Context, change) error {
		assert.Fail(t, "the change ran")
		return nil
	}
}

func identitiesNothing(context.Context, change) error { return nil }

// identitiesOffered offers an identity to somebody.
func identitiesOffered(ctx context.Context, t *testing.T, b *makingBench, id, userID string) {
	t.Helper()
	require.NoError(t, b.d.Accounts.SetOffer(ctx, identity.ProjectOf(ctx).ID, id, userID, makingNow))
}

func TestChanging(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)

	t.Run("what a change is given", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		id := b.existing(ctx, t, alice, "reports")
		var given change

		err := b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, []string{bob, "nobody", ""}, func(ctx context.Context, c change) error {
			assert.True(t, store.Inside(ctx))
			given = c
			return nil
		})

		require.NoError(t, err)
		assert.Equal(t, SurfaceOwn, given.surface)
		assert.True(t, given.policy.On)
		assert.Equal(t, alice, given.caller.UserID)
		assert.Equal(t, identity.NonHumanIdentityAuthorityOwner, given.by)
		assert.Equal(t, *b.row(ctx, t, id), given.who)
		assert.Equal(t, map[string]store.NonHumanAccount{bob: *b.row(ctx, t, bob)}, given.people, "whoever is not there is missing")
		assert.Equal(t, makingNow, given.atMs)
	})

	t.Run("switched off", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t, makingOff)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "reports")
		for _, id := range []string{id, "nobody", ""} {
			err := b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, nil, identitiesNever(t))
			makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOff)
		}
	})

	t.Run("no policy to be read", func(t *testing.T) {
		t.Parallel()
		err := b.changing(storetest.Project(t, b.db), SurfaceOperator, ActionUpdate, "reports", nil, identitiesNever(t))
		require.ErrorContains(t, err, "the test gave this project no policy")
	})

	t.Run("no id", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		err := b.changing(makingCaller(ctx, b.person(ctx, t, "alice")), SurfaceOwn, ActionUpdate, "", nil, identitiesNever(t))
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
	})

	t.Run("an id that is none the caller may know of", func(t *testing.T) {
		t.Parallel()
		ctx, other := b.fresh(t), b.fresh(t)
		alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
		elsewhere := b.existing(other, t, b.person(other, t, "alice"), "reports")
		bobs := b.existing(ctx, t, bob, "backup")

		for name, test := range map[string]struct {
			ctx     context.Context
			surface Surface
			ids     []string
		}{
			"their own":               {makingCaller(ctx, alice), SurfaceOwn, []string{"nobody", alice, bob, elsewhere, bobs}},
			"an admin's own":          {makingCaller(ctx, alice, makingAdmin), SurfaceOwn, []string{"nobody", alice, bob, elsewhere}},
			"the console":             {makingConsole(ctx, "dana"), SurfaceProject, []string{"nobody", alice, elsewhere}},
			"an operator":             {makingOperator(ctx, "olga"), SurfaceOperator, []string{"nobody", alice, elsewhere}},
			"the server's own secret": {makingOperator(ctx, ""), SurfaceOperator, []string{"nobody", alice, elsewhere}},
		} {
			for _, id := range test.ids {
				err := b.changing(test.ctx, test.surface, ActionUpdate, id, nil, identitiesNever(t))
				assert.Equal(t, unknown(test.surface), err, "%s: %s", name, id)
			}
		}
	})

	t.Run("an offer is answered by whom it was made to alone", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice, bob, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
		id, unoffered := b.existing(ctx, t, alice, "reports"), b.existing(ctx, t, alice, "backup")
		identitiesOffered(ctx, t, b, id, bob)
		answers := func(ctx context.Context, id string, do func(context.Context, change) error) error {
			return b.changing(ctx, SurfaceOwn, ActionAnswerOffer, id, nil, do)
		}

		require.NoError(t, answers(makingCaller(ctx, bob), id, identitiesNothing))
		for _, caller := range []context.Context{makingCaller(ctx, alice), makingCaller(ctx, carol, makingAdmin), identity.WithCaller(ctx, identity.Caller{})} {
			assert.Equal(t, unknown(SurfaceOwn), answers(caller, id, identitiesNever(t)))
			assert.Equal(t, unknown(SurfaceOwn), answers(caller, unoffered, identitiesNever(t)))
		}
		assert.Equal(t, unknown(SurfaceOwn),
			b.changing(makingCaller(ctx, bob), SurfaceOwn, ActionUpdate, id, nil, identitiesNever(t)), "it is not theirs before they took it")
	})

	t.Run("what staff may not do with a company's own", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		id := b.existing(ctx, t, "", "helper", makingOwnOf(b.company(ctx, t, "acme")))
		require.NoError(t, b.changing(makingConsole(ctx, "dana"), SurfaceProject, ActionDeactivate, id, nil, identitiesNothing))
		err := b.changing(makingConsole(ctx, "dana"), SurfaceProject, ActionUpdate, id, nil, identitiesNever(t))
		makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn)
	})

	t.Run("a refusal inside leaves nothing written", func(t *testing.T) {
		t.Parallel()
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "reports")
		before := b.row(ctx, t, id)
		no := identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanNotActive, "not now")

		err := b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, nil, func(ctx context.Context, c change) error {
			require.NoError(t, b.d.Accounts.SetProfile(ctx, identity.ProjectOf(ctx).ID, id, "Night reports", "", c.atMs))
			require.NoError(t, b.announce(ctx, c.who, c.atMs, events.EventUserUpdated))
			require.NoError(t, b.keepLine(ctx, audit.EventNonHumanIdentityUpdated, c.who, nil))
			return no
		})

		assert.Equal(t, no, err)
		assert.Equal(t, before, b.row(ctx, t, id))
		assert.Empty(t, b.heard(ctx, id))
		assert.Empty(t, b.lines(ctx, t, audit.EventNonHumanIdentityUpdated))
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.New(t, identitiesConns)
		b := identitiesBench(t, db)
		var clock atomic.Int64
		clock.Store(makingNow)
		b.now = clock.Load

		t.Run("the second sees what the first left, and the clock is read after the wait", func(t *testing.T) {
			ctx := b.fresh(t)
			alice := b.person(ctx, t, "alice")
			id := b.existing(ctx, t, alice, "reports")
			var second change

			err := identitiesTurns(ctx, t, b, func(waited func(ctx context.Context) error) error {
				return b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, nil, func(ctx context.Context, c change) error {
					if err := b.d.Accounts.SetProfile(ctx, identity.ProjectOf(ctx).ID, id, "Night reports", "", c.atMs); err != nil {
						return err
					}
					err := waited(ctx)
					clock.Add(5_000)
					return err
				})
			}, func() error {
				return b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, nil, func(_ context.Context, c change) error {
					second = c
					return nil
				})
			})

			require.NoError(t, err)
			assert.Equal(t, "Night reports", second.who.Name)
			assert.Equal(t, makingNow, second.who.UpdatedAtMs)
			assert.Equal(t, makingNow+5_000, second.atMs)
		})

		t.Run("somebody who gave it away a moment ago is refused", func(t *testing.T) {
			ctx := b.fresh(t)
			alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
			id := b.existing(ctx, t, alice, "reports")

			err := identitiesTurns(ctx, t, b, func(waited func(ctx context.Context) error) error {
				return b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionTransfer, id, []string{bob}, func(ctx context.Context, c change) error {
					if err := b.d.Accounts.SetOwner(ctx, identity.ProjectOf(ctx).ID, id, bob, c.atMs); err != nil {
						return err
					}
					return waited(ctx)
				})
			}, func() error {
				return b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionUpdate, id, nil, identitiesNever(t))
			})

			assert.Equal(t, unknown(SurfaceOwn), err)
		})

		t.Run("a merge that has the new owner and goes on to the identity", func(t *testing.T) {
			ctx := b.fresh(t)
			alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
			projectID := identity.ProjectOf(ctx).ID
			// Its id comes before Bob's: by their ids it would be locked first, and each would wait for the other.
			id := b.existing(ctx, t, alice, "reports", func(who *store.NonHumanAccount) { who.ID = projectID + "-a" })

			err := identitiesTurns(ctx, t, b, func(waited func(ctx context.Context) error) error {
				return b.db.InTx(ctx, func(ctx context.Context) error {
					if _, err := b.d.Accounts.Lock(ctx, projectID, []string{bob}); err != nil {
						return err
					}
					if err := waited(ctx); err != nil {
						return err
					}
					_, err := b.d.Accounts.Lock(ctx, projectID, []string{id})
					return err
				})
			}, func() error {
				return b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionTransfer, id, []string{bob}, identitiesNothing)
			})

			require.NoError(t, err)
		})

		t.Run("an identity named as the new owner is not locked before the one it is about", func(t *testing.T) {
			ctx := b.fresh(t)
			alice := b.person(ctx, t, "alice")
			reports, backup := b.existing(ctx, t, alice, "reports"), b.existing(ctx, t, alice, "backup")
			change := func(id, newOwnerID string) func() error {
				return func() error {
					return b.changing(makingCaller(ctx, alice), SurfaceOwn, ActionTransfer, id, []string{newOwnerID}, func(_ context.Context, c change) error {
						assert.Empty(t, c.people)
						return nil
					})
				}
			}
			for range 50 {
				for _, err := range makingAtOnce(change(reports, backup), change(backup, reports)) {
					require.NoError(t, err)
				}
			}
		})
	})
}

func TestSeen(t *testing.T) {
	t.Parallel()
	b := newMakingBench(t)
	ctx, other, off := b.fresh(t), b.fresh(t), b.fresh(t, makingOff)
	alice := b.person(ctx, t, "alice")
	reports := b.existing(ctx, t, alice, "reports", makingSuspended)
	helper := b.existing(ctx, t, "", "helper", makingOwnOf(b.company(ctx, t, "acme")))
	elsewhere := b.existing(other, t, b.person(other, t, "alice"), "reports")
	surfaces := map[Surface]context.Context{
		SurfaceOwn: makingCaller(ctx, alice), SurfaceProject: makingConsole(ctx, "dana"), SurfaceOperator: makingOperator(ctx, ""),
	}

	for surface, ctx := range surfaces {
		for _, id := range []string{reports, helper} {
			who, policy, err := b.seen(ctx, surface, id)
			require.NoError(t, err)
			assert.Equal(t, *b.row(ctx, t, id), who)
			assert.True(t, policy.On)
		}
		for _, id := range []string{"nobody", alice, elsewhere} {
			who, _, err := b.seen(ctx, surface, id)
			assert.Equal(t, unknown(surface), err, id)
			assert.Empty(t, who)
		}
		_, _, err := b.seen(ctx, surface, "")
		makingRefused(t, err, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
	}

	_, _, err := b.seen(makingOperator(off, ""), SurfaceOperator, reports)
	makingRefused(t, err, connect.CodeFailedPrecondition, refusal.NonHumanOff)
}

func TestAudited(t *testing.T) {
	t.Parallel()
	alices := store.NonHumanAccount{ID: "reports", OwnerUserID: "alice"}
	acmes := store.NonHumanAccount{ID: "helper", OwnerTenantID: "acme"}

	for name, test := range map[string]struct {
		who      store.NonHumanAccount
		details  map[string]any
		tenantID string
		want     string
	}{
		"a person's has no company":       {alices, map[string]any{"authority": "owner"}, "", `{"authority": "owner", "owner_user_id": "alice"}`},
		"a company's own has it":          {acmes, map[string]any{"authority": "tenant_admin"}, "acme", `{"authority": "tenant_admin"}`},
		"details are kept":                {acmes, map[string]any{"role": "admin", "unchanged": true, "sessions": 2}, "acme", `{"role": "admin", "unchanged": true, "sessions": 2}`},
		"details say who owned it before": {alices, map[string]any{"owner_user_id": "bob"}, "", `{"owner_user_id": "bob"}`},
		"none given for a company's own":  {acmes, nil, "acme", `{}`},
		"none given":                      {alices, nil, "", `{"owner_user_id": "alice"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given := maps.Clone(test.details)

			line, err := audited("non_human_identity_updated", "project", test.who, test.details)

			require.NoError(t, err)
			assert.JSONEq(t, test.want, string(line.Details))
			assert.Equal(t, given, test.details, "what was given is not written to")
			line.Details = nil
			assert.Equal(t, identity.AuditEvent{
				ProjectID: "project", TenantID: test.tenantID, EventType: "non_human_identity_updated", Target: test.who.ID, Success: true,
			}, line, "who did it and from where is left to be filled in")
		})
	}

	_, err := audited("non_human_identity_updated", "project", alices, map[string]any{"wrong": func() {}})
	require.ErrorContains(t, err, "non_human_identity_updated")
}

// identitiesEnding ends sessions as makingEnding does, and remembers in what order and as whom. With a fault it fails.
type identitiesEnding struct {
	*makingEnding
	sids  []string
	ends  []identity.End
	fault error
}

func (e *identitiesEnding) Session(ctx context.Context, sid string, end identity.End) error {
	if e.fault != nil {
		return e.fault
	}
	e.sids, e.ends = append(e.sids, sid), append(e.ends, end)
	return e.makingEnding.Session(ctx, sid, end)
}

func TestEnded(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		open, over int
		staff      bool
	}{
		"two":                             {open: 2},
		"none":                            {},
		"one, and one that is over":       {open: 1, over: 1},
		"only one that is over":           {over: 1},
		"three, by the server's own call": {open: 3, staff: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newMakingBench(t)
			ends := &identitiesEnding{makingEnding: b.ending}
			b.d.Ending = ends
			ctx := b.fresh(t)
			alice := b.person(ctx, t, "alice")
			id, other := b.existing(ctx, t, alice, "reports"), b.existing(ctx, t, alice, "backup")
			key := b.key(ctx, t, id, alice)
			untouched := b.session(ctx, t, b.key(ctx, t, other, alice), "")
			var open []string
			for range test.open {
				open = append(open, b.session(ctx, t, key, ""))
			}
			for range test.over {
				require.NoError(t, b.ending.Session(ctx, b.session(ctx, t, key, ""), identity.End{Why: "signed_out"}))
			}
			calls, by := makingCaller(ctx, alice), alice
			if test.staff {
				calls, by = makingOperator(ctx, ""), "credential:server"
			}

			n, err := b.ended(calls, store.NonHumanSessionsOf{IdentityIDs: []string{id}}, endKeyStopped, makingNow)

			require.NoError(t, err)
			assert.Equal(t, test.open, n)
			slices.Sort(open)
			assert.Equal(t, open, ends.sids, "in the order of their ids")
			for _, end := range ends.ends {
				assert.Equal(t, identity.End{Why: "key_stopped", By: by}, end)
			}
			assert.Zero(t, b.open(ctx, t, id))
			assert.Equal(t, 1, b.open(ctx, t, other), "another identity keeps %s", untouched)

			n, err = b.ended(calls, store.NonHumanSessionsOf{IdentityIDs: []string{id}}, endKeyStopped, makingNow)
			require.NoError(t, err)
			assert.Zero(t, n, "none is ended or counted twice")
		})
	}

	t.Run("one that cannot be ended", func(t *testing.T) {
		t.Parallel()
		b := newMakingBench(t)
		gone := errors.New("the database went away")
		b.d.Ending = &identitiesEnding{makingEnding: b.ending, fault: gone}
		ctx := b.fresh(t)
		alice := b.person(ctx, t, "alice")
		id := b.existing(ctx, t, alice, "reports")
		b.session(ctx, t, b.key(ctx, t, id, alice), "")

		_, err := b.ended(makingCaller(ctx, alice), store.NonHumanSessionsOf{IdentityIDs: []string{id}}, endKeyStopped, makingNow)
		require.ErrorIs(t, err, gone)
	})

	t.Run("nobody's", func(t *testing.T) {
		t.Parallel()
		b := newMakingBench(t)
		_, err := b.ended(b.fresh(t), store.NonHumanSessionsOf{}, endKeyStopped, makingNow)
		require.Error(t, err)
	})
}
