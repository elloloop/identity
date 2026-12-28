package grant

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// standingWorld is Alice, a member of Acme, with a program that she uses at a service of the project. serviceID is the row
// of that service.
type standingWorld struct{ alice, acme, program, resource, serviceID string }

// newStandingWorld returns the bench with a standingWorld in it. In its context Alice is signed in and has Acme open.
func newStandingWorld(t *testing.T, change ...func(*pgxpool.Config)) (*bench, context.Context, standingWorld) {
	t.Helper()
	b, ctx := newBench(t, change...)
	w := standingAdds(ctx, t, b, "")
	return b, b.signedIn(ctx, t, w.alice, w.acme), w
}

// standingAdds adds one more world to a bench. number tells its names from those of the others.
func standingAdds(ctx context.Context, t *testing.T, b *bench, number string) standingWorld {
	t.Helper()
	tasks, _ := b.serves(ctx, t, "tasks"+number, "tasks:read", "tasks:write")
	w := standingWorld{
		alice: b.person(ctx, t, "alice"+number), acme: b.company(ctx, t, "Acme"+number, nil),
		program: b.known(ctx, t, "editor"+number, identity.ProgramByAddress), resource: tasks.Resource, serviceID: tasks.ID,
	}
	b.place(ctx, t, w.acme, w.alice, identity.RoleMember, identity.PlaceActive)
	return w
}

// inAcme is Alice in Acme, and atHome is Alice in her own space.
func (w standingWorld) inAcme() at { return at{UserID: w.alice, TenantID: w.acme} }
func (w standingWorld) atHome() at { return at{UserID: w.alice} }

// standingAsks asks about the program of the world for whoever is signed in, as change leaves them at the door.
func standingAsks(
	ctx context.Context, t *testing.T, b *bench, w standingWorld, where at, change ...func(v *identity.Visitor),
) (query, error) {
	t.Helper()
	p, err := b.program(ctx, w.program)
	require.NoError(t, err)
	require.NotNil(t, p)
	svc, err := b.serviceAt(ctx, w.resource)
	require.NoError(t, err)
	require.NotNil(t, svc)
	who, err := b.whoIs(ctx, where.UserID)
	require.NoError(t, err)
	caller := identity.CallerOf(ctx)
	v, err := b.d.Visitors.Visitor(ctx, caller.SID, where.TenantID, caller.Network)
	require.NoError(t, err)
	for _, apply := range change {
		apply(&v)
	}
	return b.asks(ctx, *p, *svc, where, who, v)
}

// standingSays writes what a company says of a program, or the project's staff where tenantID is empty.
func standingSays(ctx context.Context, t *testing.T, b *bench, tenantID, clientID, word string) {
	t.Helper()
	words := store.NewProgramWords(b.db)
	said, err := words.Of(ctx, clientID, tenantID)
	require.NoError(t, err)
	written, err := words.Put(ctx, identity.ProgramWord{
		ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ClientID: clientID, Word: word, SetBy: "admin", SetAtMs: b.now(),
	}, said[tenantID].Revision)
	require.NoError(t, err)
	require.True(t, written)
}

// standingGroup adds a group of the project, or of a company, with somebody in it, and returns its id.
func standingGroup(ctx context.Context, t *testing.T, b *bench, tenantID, userID string) string {
	t.Helper()
	groups, id := store.NewGroups(b.db), identity.NewID()
	added, err := groups.Add(ctx, store.Group{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: "Group " + id,
		CreatedAtMs: b.now(), UpdatedAtMs: b.now(),
	})
	require.NoError(t, err)
	require.True(t, added)
	put, err := groups.Put(ctx, id, userID, b.now())
	require.NoError(t, err)
	require.True(t, put)
	return id
}

// standingSuspends suspends a company.
func standingSuspends(ctx context.Context, t *testing.T, b *bench, tenantID string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, tenantID)
}

// standingAccount gives an account another status.
func standingAccount(ctx context.Context, t *testing.T, b *bench, userID, status string) {
	t.Helper()
	b.exec(ctx, t, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID, status)
}

// standingEnding takes away something that the program of a world hangs on, as whoever owns that thing does it: what it
// changes is held, and End is called, in one transaction. builder is the identity of Alice that the program acts as.
type standingEnding func(ctx context.Context, b *bench, w standingWorld, builder string) error

// standingStops turns an account off, as whoever suspends or closes one does.
func standingStops(ctx context.Context, b *bench, userID, why string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		_, err := b.db.Exec(ctx, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, userID)
		if err != nil {
			return err
		}
		_, err = b.End(ctx, identity.Which{UserID: userID}, why)
		return err
	})
}

// signedOutEverywhere is why the sessions of somebody end who asked for it, and what programs were given with them.
const signedOutEverywhere = "signed_out_everywhere"

// standingEndings are all things that end a yes from outside, by what happens.
func standingEndings() map[string]standingEnding {
	return map[string]standingEnding{
		"the place ends": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				if _, err := b.d.Holds.HoldAccount(ctx, w.alice); err != nil {
					return err
				}
				if _, err := b.d.Rules.Hold(ctx, w.acme); err != nil {
					return err
				}
				_, err := b.db.Exec(ctx, `
					UPDATE tenant_memberships SET status = 'inactive' WHERE project_id = $1 AND tenant_id = $2 AND user_id = $3`,
					identity.ProjectOf(ctx).ID, w.acme, w.alice)
				if err != nil {
					return err
				}
				_, err = b.End(ctx, identity.Which{TenantID: w.acme, UserID: w.alice}, "left")
				return err
			})
		},
		"the company is suspended": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				if _, err := store.NewTenants(b.db).Move(ctx, w.acme, "claimed", "suspended", b.now()); err != nil {
					return err
				}
				_, err := b.End(ctx, identity.Which{TenantID: w.acme}, "tenant_suspended")
				return err
			})
		},
		"its rule closes": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				rule, err := b.d.Rules.Hold(ctx, w.acme)
				if err != nil {
					return err
				}
				was := rule.Version
				rule.Programs, rule.Version = questionMerged(rule.Programs, "allowed", identity.ProgramsNobody), was+1
				if _, err := store.NewTenantRules(b.db).Save(ctx, rule, was); err != nil {
					return err
				}
				_, err = b.End(ctx, identity.Which{TenantID: w.acme}, "rule_changed")
				return err
			})
		},
		"its word becomes a refusal": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			_, err := b.SetForCompany(ctx, SaidByCompany{TenantID: w.acme, ClientID: w.program, Word: identity.ProgramRefused})
			return err
		},
		"the staff refuse the program": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			_, err := b.SetForProject(ctx, identity.ProjectOf(ctx).ID, SaidByProject{
				ClientID: w.program, Word: identity.ProgramRefused, Reason: "It keeps what people write.",
			})
			return err
		},
		"the service is removed": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			return b.RemoveService(ctx, identity.ProjectOf(ctx).ID, w.serviceID)
		},
		"the account is closed": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			return standingStops(ctx, b, w.alice, "account_closed")
		},
		"the identity is stopped": func(ctx context.Context, b *bench, _ standingWorld, builder string) error {
			return standingStops(ctx, b, builder, "account_suspended")
		},
		"she signs out everywhere": func(ctx context.Context, b *bench, w standingWorld, _ string) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				if _, err := store.NewSessions(b.db).EndOf(ctx, w.alice, signedOutEverywhere, b.now()); err != nil {
					return err
				}
				_, err := b.End(ctx, identity.Which{UserID: w.alice}, signedOutEverywhere)
				return err
			})
		},
	}
}

var errStanding = errors.New("the table is away")

// standingBroken is the areas beside this one when they cannot be read.
type standingBroken struct {
	identity.Looks
	NonHumans
}

func (standingBroken) Shown(context.Context, ...string) (map[string]identity.ShownTenant, error) {
	return nil, errStanding
}

func (standingBroken) Fit(context.Context, string, identity.Visitor, []string) (bool, error) {
	return false, errStanding
}

func (standingBroken) ByOwner(context.Context, string, string) ([]store.NonHumanAccount, error) {
	return nil, errStanding
}

func TestWhoIs(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	ours, theirs := standingGroup(ctx, t, b, "", w.alice), standingGroup(ctx, t, b, w.acme, w.alice)
	standingGroup(ctx, t, b, "", b.person(ctx, t, "bob"))

	who, err := b.whoIs(ctx, w.alice)
	require.NoError(t, err)
	assert.Equal(t, w.alice, who.Account.ID)
	assert.Equal(t, "alice", who.Account.Name)
	assert.ElementsMatch(t, []string{ours, theirs}, who.Groups)

	who, err = b.whoIs(ctx, identity.NewID())
	require.NoError(t, err)
	assert.Equal(t, about{}, who, "nobody is there")
}

func TestAsks(t *testing.T) {
	t.Parallel()

	t.Run("the own space reads no company", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		standingSays(ctx, t, b, "", w.program, identity.ProgramVouched)
		standingSays(ctx, t, b, w.acme, w.program, identity.ProgramRefused)
		b.d.Looks, b.d.AppLines = standingBroken{}, standingBroken{}

		q, err := standingAsks(ctx, t, b, w, w.atHome())
		require.NoError(t, err)
		assert.Equal(t, w.program, q.Program.ClientID)
		assert.Equal(t, w.resource, q.Service.Resource)
		assert.Equal(t, w.alice, q.Account.ID)
		assert.Empty(t, q.TenantID)
		assert.True(t, q.Live)
		assert.False(t, q.PastRule)
		assert.Equal(t, identity.ProgramVouched, q.ByStaff.Word)
		assert.Empty(t, q.ByCompany, "what a company says counts in that company alone")
		assert.Nil(t, q.Actor)
		assert.Equal(t, benchAt, q.NowMs)
		assert.Len(t, q.Visitor.Proofs, 1)
	})

	t.Run("a company", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		q, err := standingAsks(ctx, t, b, w, w.inAcme())
		require.NoError(t, err)
		assert.Equal(t, w.acme, q.TenantID)
		assert.True(t, q.Live)
		assert.Empty(t, q.ByCompany, "it said nothing yet")
		assert.Empty(t, q.ByStaff)
		assert.Equal(t, w.acme, q.Visitor.Membership.TenantID)

		standingSays(ctx, t, b, w.acme, w.program, identity.ProgramAllowed)
		q, err = standingAsks(ctx, t, b, w, w.inAcme())
		require.NoError(t, err)
		assert.Equal(t, identity.ProgramAllowed, q.ByCompany.Word)
		assert.Empty(t, q.ByStaff)

		standingSuspends(ctx, t, b, w.acme)
		q, err = standingAsks(ctx, t, b, w, w.inAcme())
		require.NoError(t, err)
		assert.False(t, q.Live, "it is suspended")

		q, err = standingAsks(ctx, t, b, w, at{UserID: w.alice, TenantID: identity.NewID()})
		require.NoError(t, err)
		assert.False(t, q.Live, "there is no such company")
	})

	t.Run("an app and its lines", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		w.program = knownApp(ctx, t, b, "Board", func(_ *store.OIDCClient, app *identity.App) { app.TenantID = w.acme })
		q, err := standingAsks(ctx, t, b, w, w.inAcme())
		require.NoError(t, err)
		assert.True(t, q.AppFits)

		b.apps.shut[w.program] = true
		q, err = standingAsks(ctx, t, b, w, w.inAcme())
		require.NoError(t, err)
		assert.False(t, q.AppFits)
	})

	t.Run("a non-human identity", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		where := w.inAcme()
		where.ActorID = b.nonHuman(ctx, t, w.alice, w.acme)
		q, err := standingAsks(ctx, t, b, w, where)
		require.NoError(t, err)
		require.NotNil(t, q.Actor)
		assert.Equal(t, where.ActorID, q.Actor.ID)
		assert.True(t, q.Actor.Works)
		assert.Equal(t, w.alice, q.Account.ID, "the account asked about is the person's")
	})

	t.Run("somebody who came in past the rule", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		q, err := standingAsks(ctx, t, b, w, w.inAcme(), func(v *identity.Visitor) { v.Visit.GlassBrokenAtMs = benchAt })
		require.NoError(t, err)
		assert.True(t, q.PastRule)
	})

	t.Run("what cannot be read is no query", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		looks := b.d.Looks
		b.d.Looks = standingBroken{}
		q, err := standingAsks(ctx, t, b, w, w.inAcme())
		require.ErrorIs(t, err, errStanding)
		assert.Equal(t, query{}, q)

		b.d.Looks, b.d.AppLines = looks, standingBroken{}
		app := w
		app.program = knownApp(ctx, t, b, "Board", func(_ *store.OIDCClient, app *identity.App) { app.TenantID = w.acme })
		q, err = standingAsks(ctx, t, b, app, w.inAcme())
		require.ErrorIs(t, err, errStanding)
		assert.Equal(t, query{}, q)

		where := w.inAcme()
		where.ActorID = b.nonHuman(ctx, t, w.alice, w.acme)
		q, err = standingAsks(ctx, t, b, w, where, func(v *identity.Visitor) { v.Rule.NonHuman = json.RawMessage(`{"networks":`) })
		require.Error(t, err, "the rule for identities is cut short")
		assert.Equal(t, query{}, q)
	})
}

func TestHere(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	beta := b.company(ctx, t, "Beta", nil)
	p, err := b.program(ctx, w.program)
	require.NoError(t, err)
	svc, err := b.serviceAt(ctx, w.resource)
	require.NoError(t, err)
	who, err := b.whoIs(ctx, w.alice)
	require.NoError(t, err)

	j, err := b.here(ctx, *p, *svc, w.inAcme(), who, []string{"tasks:write"}, false, false)
	require.NoError(t, err)
	assert.Equal(t, Open, j.State)
	assert.Equal(t, []string{"tasks:write"}, j.verdict.Scopes)
	assert.Equal(t, benchNetwork, j.Visitor.Network)

	b.company(ctx, t, "Acme", func(rule *identity.TenantRule) {
		rule.Members = questionMerged(rule.Members, "two_steps", true)
	})
	j, err = b.here(ctx, *p, *svc, w.inAcme(), who, []string{"tasks:write"}, false, false)
	require.NoError(t, err)
	assert.Equal(t, MoreProof, j.State)
	assert.NotEmpty(t, j.Missing)
	assert.Equal(t, door.New().Company(j.Visitor), j.Missing)

	j, err = b.here(ctx, *p, *svc, at{UserID: w.alice, TenantID: beta}, who, []string{"tasks:write"}, false, false)
	require.NoError(t, err)
	assert.Equal(t, Refused, j.State)
	assert.Equal(t, whyNotAMember, j.Why)

	j, err = b.here(ctx, *p, *svc, w.atHome(), who, []string{"tasks:write"}, true, false)
	require.NoError(t, err)
	assert.Equal(t, whyByCode, j.Why, "a code that is typed is asked about as one")

	settings := b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.TokensByHand = false })
	j, err = b.here(settings, known{}, *svc, w.atHome(), who, []string{"tasks:write"}, false, true)
	require.NoError(t, err)
	assert.Equal(t, whyByHand, j.Why, "and a token by hand too")

	b.exec(ctx, t, `UPDATE sessions SET revoked_at_ms = $2 WHERE project_id = $1`, identity.ProjectOf(ctx).ID, benchAt)
	_, err = b.here(ctx, *p, *svc, w.atHome(), who, []string{"tasks:write"}, false, false)
	require.Error(t, err, "nobody is signed in any more")
}

func TestKept(t *testing.T) {
	t.Parallel()
	type change = func(ctx context.Context, t *testing.T, b *bench, w standingWorld)
	rule := func(change func(rule *identity.TenantRule)) change {
		return func(ctx context.Context, t *testing.T, b *bench, _ standingWorld) {
			t.Helper()
			b.company(ctx, t, "Acme", change)
		}
	}
	members := func(field string, value any) change {
		return rule(func(rule *identity.TenantRule) { rule.Members = questionMerged(rule.Members, field, value) })
	}
	nothing := func(context.Context, *testing.T, *bench, standingWorld) {}
	elsewhere := []string{"198.51.100.0/24"}

	for name, c := range map[string]struct {
		// clientID adds another program than the one of the world.
		clientID func(ctx context.Context, t *testing.T, b *bench, w standingWorld) string
		// grant changes the grant as it is made.
		grant   func(ctx context.Context, t *testing.T, b *bench, w standingWorld, g *identity.ProgramGrant)
		after   change
		network string
		state   State
		why     string
	}{
		"nothing changed": {after: nothing, state: Open},
		"the account is locked for wrong passwords, which ends by itself": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				b.exec(ctx, t, `UPDATE users SET locked_until_ms = $3 WHERE project_id = $1 AND id = $2`,
					identity.ProjectOf(ctx).ID, w.alice, benchAt+dayMs)
			},
			state: Open,
		},
		"the account is turned off": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				standingAccount(ctx, t, b, w.alice, identity.StatusDeactivated)
			},
			why: whyAccount,
		},
		"the account is gone": {
			grant: func(_ context.Context, _ *testing.T, _ *bench, _ standingWorld, g *identity.ProgramGrant) {
				g.UserID = identity.NewID()
			},
			after: nothing, why: whyAccount,
		},
		"the place ended": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				b.place(ctx, t, w.acme, w.alice, "", identity.PlaceInactive)
			},
			why: whyNotAMember,
		},
		"the company is suspended": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				standingSuspends(ctx, t, b, w.acme)
			},
			why: whyCompany,
		},
		"the rule asks for more": {after: members("two_steps", true), state: MoreProof, why: whyProof},
		"the rule takes no programs": {
			after: rule(func(rule *identity.TenantRule) {
				rule.Programs = questionMerged(rule.Programs, "allowed", identity.ProgramsNobody)
			}),
			why: whyNobody,
		},
		"the company refuses the program": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				standingSays(ctx, t, b, w.acme, w.program, identity.ProgramRefused)
			},
			why: whyRefused,
		},
		"the staff refuse it": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				standingSays(ctx, t, b, "", w.program, identity.ProgramRefused)
			},
			why: whyStaff,
		},
		"the program is gone": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				b.exec(ctx, t, `DELETE FROM programs WHERE project_id = $1 AND client_id = $2`, identity.ProjectOf(ctx).ID, w.program)
			},
			why: whyGoneProgram,
		},
		"the service has none of its scopes any more": {
			after: func(ctx context.Context, t *testing.T, b *bench, _ standingWorld) {
				t.Helper()
				b.serves(ctx, t, "tasks", "lists:read")
			},
			why: whyScopes,
		},
		"the service is gone": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				b.exec(ctx, t, `DELETE FROM project_resource_servers WHERE project_id = $1 AND resource = $2`,
					identity.ProjectOf(ctx).ID, w.resource)
			},
			why: whyGoneService,
		},
		"no line of the app lets them in": {
			clientID: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) string {
				t.Helper()
				id := knownApp(ctx, t, b, "Board", func(_ *store.OIDCClient, app *identity.App) { app.TenantID = w.acme })
				b.apps.shut[id] = true
				return id
			},
			after: nothing, why: whyNoLine,
		},
		"the identity has another owner": {
			grant: func(ctx context.Context, t *testing.T, b *bench, w standingWorld, g *identity.ProgramGrant) {
				t.Helper()
				g.ActsAsUserID = b.nonHuman(ctx, t, w.alice, w.acme)
			},
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				b.exec(ctx, t, `UPDATE users SET owner_user_id = $3 WHERE project_id = $1 AND owner_user_id = $2`,
					identity.ProjectOf(ctx).ID, w.alice, b.person(ctx, t, "bob"))
			},
			why: whyActor,
		},
		"it came to its end": {
			grant: func(_ context.Context, _ *testing.T, _ *bench, _ standingWorld, g *identity.ProgramGrant) {
				g.EndsAtMs = benchAt + dayMs
			},
			after: func(_ context.Context, _ *testing.T, b *bench, _ standingWorld) { b.clock.Add(dayMs) },
			why:   whyOverdue,
		},
		"a rule that asks people to sign in each eight hours ends nothing a day later": {
			after: func(ctx context.Context, t *testing.T, b *bench, w standingWorld) {
				t.Helper()
				members("again_after_seconds", 8*60*60)(ctx, t, b, w)
				b.clock.Add(dayMs)
			},
			state: Open,
		},
		"the call comes from none of the company's networks": {after: members("networks", elsewhere), why: whyNetwork},
		"the call comes from one of them": {
			after: members("networks", elsewhere), network: "198.51.100.4", state: Open,
		},
		"nobody calls": {after: members("networks", elsewhere), network: anywhere, state: Open},
		"the company lets programs call from anywhere": {
			after: rule(func(rule *identity.TenantRule) {
				rule.Members = questionMerged(rule.Members, "networks", elsewhere)
				rule.Programs = questionMerged(rule.Programs, "any_network", true)
			}),
			state: Open,
		},
		"an identity calls from none of its networks": {
			grant: func(ctx context.Context, t *testing.T, b *bench, w standingWorld, g *identity.ProgramGrant) {
				t.Helper()
				g.ActsAsUserID = b.nonHuman(ctx, t, w.alice, w.acme)
				require.NoError(t, store.NewNonHumanAccounts(b.db).SetNetworks(ctx, g.ProjectID, g.ActsAsUserID, elsewhere))
			},
			after: nothing, why: whyNetwork,
		},
		"an identity with networks, and nobody calls": {
			grant: func(ctx context.Context, t *testing.T, b *bench, w standingWorld, g *identity.ProgramGrant) {
				t.Helper()
				g.ActsAsUserID = b.nonHuman(ctx, t, w.alice, w.acme)
				require.NoError(t, store.NewNonHumanAccounts(b.db).SetNetworks(ctx, g.ProjectID, g.ActsAsUserID, elsewhere))
			},
			after: nothing, network: anywhere, state: Open,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, w := newStandingWorld(t)
			if c.clientID != nil {
				w.program = c.clientID(ctx, t, b, w)
			}
			g := identity.ProgramGrant{
				ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: w.alice, TenantID: w.acme,
				ClientID: w.program, Resource: w.resource, Scopes: []string{"tasks:read", "tasks:write"},
				Proofs: b.proofs(ctx, t, identity.CallerOf(ctx).SID), MadeAtMs: b.now(),
			}
			if c.grant != nil {
				c.grant(ctx, t, b, w, &g)
			}
			c.after(ctx, t, b, w)
			network := c.network
			if network == "" {
				network = benchNetwork
			}
			j, err := b.kept(ctx, g, network)
			require.NoError(t, err)
			assert.Equal(t, c.state, j.State)
			assert.Equal(t, c.why, j.Why)
			assert.Equal(t, g.UserID, j.Account.ID, "whoever writes a refusal down knows whose it is")
			assert.Equal(t, g.ClientID, j.Program.ClientID)
			assert.Equal(t, g.TenantID, j.TenantID)
			if c.state == Open {
				assert.Equal(t, g.Scopes, j.verdict.Scopes)
			}
		})
	}

	t.Run("a token by hand is asked about as one, and names no program", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.TokensByHand = true })
		g, _ := b.acts(ctx, t, "", w.resource)
		j, err := b.kept(ctx, g, benchNetwork)
		require.NoError(t, err)
		assert.Equal(t, Open, j.State)
		assert.True(t, j.ByHand)
		b.company(ctx, t, "Acme", func(rule *identity.TenantRule) {
			rule.Programs = questionMerged(rule.Programs, "tokens_by_hand_allowed", false)
		})
		j, err = b.kept(ctx, g, benchNetwork)
		require.NoError(t, err)
		assert.Equal(t, whyByHand, j.Why)
	})

	t.Run("proofs that cannot be read are an error", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		g, _ := b.acts(ctx, t, w.program, w.resource)
		g.Proofs = json.RawMessage(`[{"way":`)
		_, err := b.kept(ctx, g, benchNetwork)
		require.Error(t, err)
	})
}

func TestKeptProofs(t *testing.T) {
	t.Parallel()
	v := identity.Visitor{
		Identifiers: []identity.Identifier{{ID: "address"}},
		Attached:    []identity.AttachedLogin{{ID: "attached"}},
		Credentials: []identity.Credential{{ID: "passkey"}},
	}
	password := identity.SessionProof{Way: identity.WayPassword, ProvedAtMs: 1}
	byAddress := identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "address", ProvedAtMs: 2}
	byAttached := identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "attached", ProvedAtMs: 3}
	byPasskey := identity.SessionProof{Way: identity.WayPasskey, CredentialID: "passkey", TwoSteps: true, ProvedAtMs: 4}
	all := []identity.SessionProof{password, byAddress, byAttached, byPasskey}
	raw, err := writeProofs(all)
	require.NoError(t, err)

	for name, c := range map[string]struct {
		change func(v *identity.Visitor)
		want   []identity.SessionProof
	}{
		"all are there":          {func(*identity.Visitor) {}, all},
		"an address was removed": {func(v *identity.Visitor) { v.Identifiers = nil }, []identity.SessionProof{password, byAttached, byPasskey}},
		"an attached one was":    {func(v *identity.Visitor) { v.Attached = nil }, []identity.SessionProof{password, byAddress, byPasskey}},
		"a passkey was deleted":  {func(v *identity.Visitor) { v.Credentials = nil }, []identity.SessionProof{password, byAddress, byAttached}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := v
			c.change(&v)
			left, err := keptProofs(identity.ProgramGrant{Proofs: raw}, v)
			require.NoError(t, err)
			assert.Equal(t, c.want, left)
		})
	}

	t.Run("none is left", func(t *testing.T) {
		t.Parallel()
		raw, err := writeProofs([]identity.SessionProof{byAddress, byPasskey})
		require.NoError(t, err)
		left, err := keptProofs(identity.ProgramGrant{Proofs: raw}, identity.Visitor{})
		require.NoError(t, err)
		assert.Empty(t, left)
	})
	t.Run("what does not parse is an error", func(t *testing.T) {
		t.Parallel()
		_, err := keptProofs(identity.ProgramGrant{Proofs: json.RawMessage(`{"way"`)}, v)
		require.Error(t, err)
	})
}

func TestWriteProofs(t *testing.T) {
	t.Parallel()
	made := identity.SessionProof{
		ProjectID: "project", SID: "session", AttemptID: "try", IdentifierID: "address", CredentialID: "passkey",
		Way: identity.WayProvider, Source: "google", TwoSteps: true, ProvedAtMs: benchAt,
	}
	raw, err := writeProofs([]identity.SessionProof{made})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "session")
	assert.NotContains(t, string(raw), "try")

	read, err := readProofs(raw)
	require.NoError(t, err)
	made.ProjectID, made.SID, made.AttemptID = "", "", ""
	assert.Equal(t, []identity.SessionProof{made}, read)

	_, err = writeProofs(nil)
	require.Error(t, err, "nobody says yes who proved nothing")
}

func TestReadProofs(t *testing.T) {
	t.Parallel()
	read, err := readProofs(json.RawMessage(`[{"way":"password","source":"","proved_at_ms":7}]`))
	require.NoError(t, err)
	assert.Equal(t, []identity.SessionProof{{Way: identity.WayPassword, ProvedAtMs: 7}}, read)

	read, err = readProofs(json.RawMessage(`[]`))
	require.NoError(t, err, "every way that was proved was taken away")
	assert.Empty(t, read)

	for name, raw := range map[string]string{
		"a field nobody knows": `[{"way":"password","source":"","proved_at_ms":7,"trusted":true}]`,
		"cut short":            `[{"way":"password"`,
		"something after it":   `[] []`,
		"no list":              `{"way":"password"}`,
		"nothing":              ``,
		"null":                 `null`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := readProofs(json.RawMessage(raw))
			require.Error(t, err)
		})
	}
}

func TestActorOf(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	b.place(ctx, t, w.acme, w.alice, identity.RoleAdmin, identity.PlaceActive)
	projectID, bob := identity.ProjectOf(ctx).ID, b.person(ctx, t, "bob")
	b.place(ctx, t, w.acme, bob, identity.RoleMember, identity.PlaceActive)
	of := func(t *testing.T, where at, rule identity.TenantRule) actor {
		t.Helper()
		as, err := b.actorOf(ctx, where, rule, false)
		require.NoError(t, err)
		require.NotNil(t, as)
		assert.Equal(t, where.ActorID, as.ID)
		return *as
	}
	inAcme := func(actorID string) at { return at{UserID: w.alice, TenantID: w.acme, ActorID: actorID} }

	t.Run("it works in a company, by its own place there", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		as := of(t, inAcme(builder), identity.TenantRule{})
		assert.True(t, as.Works)
		assert.Equal(t, "Builder "+builder[:6], as.Name)
		assert.Equal(t, identity.RoleMember, as.Role, "Alice is an admin, and it is not")
		assert.Zero(t, as.EndsAtMs)
		assert.False(t, as.OwnerAway)

		b.exec(ctx, t, `UPDATE tenant_memberships SET ends_at_ms = $3 WHERE project_id = $1 AND user_id = $2`, projectID, builder, benchAt+benchMinute)
		as = of(t, inAcme(builder), identity.TenantRule{})
		assert.True(t, as.Works)
		assert.Equal(t, benchAt+benchMinute, as.EndsAtMs)
		b.exec(ctx, t, `UPDATE tenant_memberships SET ends_at_ms = $3 WHERE project_id = $1 AND user_id = $2`, projectID, builder, benchAt)
		assert.False(t, of(t, inAcme(builder), identity.TenantRule{}).Works, "its place came to its end")
	})
	t.Run("it works in the own space, with no role", func(t *testing.T) {
		as := of(t, at{UserID: w.alice, ActorID: b.nonHuman(ctx, t, w.alice, "")}, identity.TenantRule{})
		assert.True(t, as.Works)
		assert.Empty(t, as.Role)
		assert.Empty(t, as.Duties)
	})
	t.Run("it has no place in the company", func(t *testing.T) {
		assert.False(t, of(t, inAcme(b.nonHuman(ctx, t, w.alice, "")), identity.TenantRule{}).Works)
	})
	t.Run("another person's", func(t *testing.T) {
		as := of(t, inAcme(b.nonHuman(ctx, t, bob, w.acme)), identity.TenantRule{})
		assert.False(t, as.Works)
		assert.Empty(t, as.Name, "nothing is said of it")
	})
	t.Run("a company's own, which has no person", func(t *testing.T) {
		id := identity.NewID()
		require.NoError(t, store.NewNonHumanAccounts(b.db).Insert(ctx, projectID, store.NonHumanAccount{
			ID: id, Name: "Nightly", Role: identity.RoleMember, Status: identity.StatusActive, OwnerTenantID: w.acme,
			CreatedAtMs: benchAt, UpdatedAtMs: benchAt,
		}))
		assert.False(t, of(t, inAcme(id), identity.TenantRule{}).Works)
		assert.False(t, of(t, at{TenantID: w.acme, ActorID: id}, identity.TenantRule{}).Works, "nor for nobody")
	})
	t.Run("one there is none of, and a person", func(t *testing.T) {
		assert.False(t, of(t, inAcme(identity.NewID()), identity.TenantRule{}).Works)
		assert.False(t, of(t, inAcme(bob), identity.TenantRule{}).Works)
		assert.False(t, of(t, inAcme(w.alice), identity.TenantRule{}).Works)
	})
	t.Run("it is stopped", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		standingAccount(ctx, t, b, builder, identity.StatusDeactivated)
		assert.False(t, of(t, inAcme(builder), identity.TenantRule{}).Works)
	})
	t.Run("its place is paused", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		b.place(ctx, t, w.acme, builder, "", identity.PlacePaused)
		assert.False(t, of(t, inAcme(builder), identity.TenantRule{}).Works)
	})
	t.Run("both kinds of networks, each list by itself", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		require.NoError(t, store.NewNonHumanAccounts(b.db).SetNetworks(ctx, projectID, builder, []string{"192.0.2.0/24"}))
		as := of(t, inAcme(builder), identity.TenantRule{NonHuman: json.RawMessage(`{"networks":["198.51.100.0/24"]}`)})
		assert.Equal(t, [][]string{{"192.0.2.0/24"}, {"198.51.100.0/24"}}, as.Networks)
	})
	t.Run("a rule that cannot be read", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		for _, raw := range []string{`{"networks":`, `{"hours":3}`, `{} {}`} {
			_, err := b.actorOf(ctx, inAcme(builder), identity.TenantRule{NonHuman: json.RawMessage(raw)}, false)
			require.Error(t, err, raw)
		}
	})
	t.Run("the places are held", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		_, err := b.actorOf(ctx, inAcme(builder), identity.TenantRule{}, true)
		require.Error(t, err, "outside a transaction nothing is")
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			as, err := b.actorOf(ctx, inAcme(builder), identity.TenantRule{}, true)
			if err == nil {
				assert.True(t, as.Works)
			}
			return err
		}))
	})
	t.Run("the owner is away for longer than the company takes", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, w.alice, w.acme)
		hour := identity.TenantRule{NonHuman: json.RawMessage(`{"owner_within_seconds":3600}`)}
		assert.False(t, of(t, inAcme(builder), hour).OwnerAway, "Alice was there a moment ago")
		b.clock.Add(dayMs)
		defer b.clock.Add(-dayMs)
		as := of(t, inAcme(builder), hour)
		assert.True(t, as.OwnerAway)
		assert.True(t, as.Works, "that is told apart from an identity that does not work")
		assert.False(t, of(t, inAcme(builder), identity.TenantRule{}).OwnerAway, "a company that asks for nothing")
	})
	t.Run("its person is gone from the company", func(t *testing.T) {
		builder := b.nonHuman(ctx, t, bob, w.acme)
		where := at{UserID: bob, TenantID: w.acme, ActorID: builder}
		assert.True(t, of(t, where, identity.TenantRule{}).Works)
		b.place(ctx, t, w.acme, bob, "", identity.PlaceInactive)
		assert.False(t, of(t, where, identity.TenantRule{}).Works)
	})
}

func TestActors(t *testing.T) {
	t.Parallel()
	b, ctx, w := newStandingWorld(t)
	first, second := b.nonHuman(ctx, t, w.alice, w.acme), b.nonHuman(ctx, t, w.alice, w.acme)
	b.nonHuman(ctx, t, w.alice, "")
	q, err := standingAsks(ctx, t, b, w, w.inAcme())
	require.NoError(t, err)

	found, err := b.actors(ctx, q)
	require.NoError(t, err)
	want := []Actor{{UserID: first, Name: "Builder " + first[:6]}, {UserID: second, Name: "Builder " + second[:6]}}
	assert.ElementsMatch(t, want, found, "two of the three have a place there")
	assert.True(t, slices.IsSortedFunc(found, func(a, b Actor) int { return strings.Compare(a.Name, b.Name) }))

	bob := b.person(ctx, t, "bob")
	none := q
	none.Account.ID = bob
	found, err = b.actors(ctx, none)
	require.NoError(t, err)
	assert.Empty(t, found, "Bob owns none")

	b.d.NonHumans = standingBroken{}
	_, err = b.actors(ctx, q)
	require.ErrorIs(t, err, errStanding)

	closed := q
	closed.Visitor.Rule.Programs = questionMerged(q.Visitor.Rule.Programs, "non_human_allowed", false)
	found, err = b.actors(ctx, closed)
	require.NoError(t, err, "nothing is read where the company takes none")
	assert.Empty(t, found)

	persons := q
	persons.Service.NonHuman = false
	found, err = b.actors(ctx, persons)
	require.NoError(t, err, "nor where the service takes none")
	assert.Empty(t, found)

	broken := q
	broken.Visitor.Rule.Programs = json.RawMessage(`{"allowed":`)
	_, err = b.actors(ctx, broken)
	require.Error(t, err)
}

// standingLocks keeps, for every statement that locks rows, its table and the last of its values, in the order they were
// sent.
type standingLocks struct {
	mu   sync.Mutex
	sent []string
}

func (s *standingLocks) into(config *pgxpool.Config) { config.ConnConfig.Tracer = s }

func (s *standingLocks) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.Contains(data.SQL, "FOR SHARE") && !strings.Contains(data.SQL, "FOR UPDATE") {
		return ctx
	}
	_, after, _ := strings.Cut(data.SQL, "FROM ")
	table := strings.Fields(after)[0]
	if table == "users" {
		id, _ := data.Args[len(data.Args)-1].(string)
		table += " " + id
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, table)
	return ctx
}

func (*standingLocks) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestHold(t *testing.T) {
	t.Parallel()

	t.Run("the locks are taken in one order", func(t *testing.T) {
		t.Parallel()
		locks := &standingLocks{}
		b, ctx, w := newStandingWorld(t, locks.into)
		where := w.inAcme()
		where.ActorID = b.nonHuman(ctx, t, w.alice, w.acme)
		locks.sent = nil
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			p, svc, err := b.hold(ctx, where, w.program, w.resource)
			assert.Equal(t, w.program, p.ClientID)
			assert.Equal(t, w.resource, svc.Resource)
			return err
		}))
		assert.Equal(t, []string{
			"users " + w.alice, "users " + where.ActorID, "tenants", "tenant_memberships",
			"tenants", "tenant_memberships", // the identity's place, with the company that is held already
			"programs", "project_resource_servers",
		}, locks.sent)

		locks.sent = nil
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			_, _, err := b.hold(ctx, w.atHome(), "", w.resource)
			return err
		}))
		assert.Equal(t, []string{"users " + w.alice, "project_resource_servers"}, locks.sent,
			"a token by hand in the own space hangs on no company and no program")
	})

	t.Run("outside a transaction nothing is held", func(t *testing.T) {
		t.Parallel()
		b, ctx, w := newStandingWorld(t)
		_, _, err := b.hold(ctx, w.atHome(), w.program, w.resource)
		require.Error(t, err)
	})

	for name, c := range map[string]struct {
		change func(ctx context.Context, t *testing.T, b *bench, w *standingWorld)
		why    string
	}{
		"an account that may not sign in": {func(ctx context.Context, t *testing.T, b *bench, w *standingWorld) {
			t.Helper()
			standingAccount(ctx, t, b, w.alice, identity.StatusDeactivated)
		}, whyAccount},
		"an account that is not there": {func(_ context.Context, _ *testing.T, _ *bench, w *standingWorld) { w.alice = identity.NewID() }, whyAccount},
		"a program that is gone": {func(ctx context.Context, t *testing.T, b *bench, _ *standingWorld) {
			t.Helper()
			b.exec(ctx, t, `DELETE FROM programs WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
		}, whyGoneProgram},
		"a service that is gone": {func(ctx context.Context, t *testing.T, b *bench, _ *standingWorld) {
			t.Helper()
			b.exec(ctx, t, `DELETE FROM project_resource_servers WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
		}, whyGoneService},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, w := newStandingWorld(t)
			c.change(ctx, t, b, &w)
			err := b.db.InTx(ctx, func(ctx context.Context) error {
				_, _, err := b.hold(ctx, w.atHome(), w.program, w.resource)
				return err
			})
			benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramNotLet)
			lines := endingLogged(b, "program_refused")
			require.Len(t, lines, 1)
			assert.Equal(t, c.why, lines[0]["reason"])
		})
	}

	// Each is taken away by a transaction that is not committed yet when hold comes to its row.
	for name, c := range map[string]struct{ taken, waits string }{
		"a program that is being refused":  {`UPDATE programs SET name = name WHERE project_id = $1`, "SELECT"},
		"a service that is being removed":  {`DELETE FROM project_resource_servers WHERE project_id = $1`, "SELECT"},
		"an account that is being stopped": {`UPDATE users SET status = 'deactivated' WHERE project_id = $1`, "SELECT status FROM users"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, w := newStandingWorld(t)
			held, let := make(chan struct{}), make(chan struct{})
			taken := make(chan error, 1)
			go func() {
				taken <- b.db.InTx(ctx, func(ctx context.Context) error {
					defer close(held)
					if _, err := b.db.Exec(ctx, c.taken, identity.ProjectOf(ctx).ID); err != nil {
						return err
					}
					if strings.Contains(c.taken, "programs SET") {
						_, err := store.NewProgramWords(b.db).Put(ctx, identity.ProgramWord{
							ProjectID: identity.ProjectOf(ctx).ID, ClientID: w.program, Word: identity.ProgramRefused, SetBy: "staff", SetAtMs: benchAt,
						}, 0)
						if err != nil {
							return err
						}
					}
					held <- struct{}{}
					<-let
					return nil
				})
			}()
			<-held

			answers := make(chan judged, 1)
			failed := make(chan error, 1)
			go func() {
				failed <- b.db.InTx(ctx, func(ctx context.Context) error {
					p, svc, err := b.hold(ctx, w.atHome(), w.program, w.resource)
					if err != nil {
						return err
					}
					who, err := b.whoIs(ctx, w.alice)
					if err != nil {
						return err
					}
					j, err := b.here(ctx, p, svc, w.atHome(), who, []string{"tasks:read"}, false, false)
					answers <- j
					return err
				})
			}()
			knownWaits(ctx, t, b, c.waits)
			close(let)
			require.NoError(t, <-taken)
			err := <-failed
			if err == nil {
				j := <-answers
				assert.Equal(t, Refused, j.State)
				assert.Equal(t, whyStaff, j.Why)
				return
			}
			benchRefused(t, err, connect.CodePermissionDenied, refusal.ProgramNotLet)
		})
	}
}

// standingInTurn does the first thing, and the second while the first is not committed yet. It fails the test unless the
// second waits for the first.
func standingInTurn(ctx context.Context, t *testing.T, b *bench, first, second func(ctx context.Context) error) (one, other error) {
	t.Helper()
	did, let := make(chan struct{}), make(chan struct{})
	done, commit := sync.OnceFunc(func() { close(did) }), sync.OnceFunc(func() { close(let) })
	defer commit()
	ones, others := make(chan error, 1), make(chan error, 1)
	go func() {
		ones <- b.db.InTx(ctx, func(ctx context.Context) error {
			defer done()
			if err := first(ctx); err != nil {
				return err
			}
			done()
			<-let
			return nil
		})
	}()
	<-did
	go func() { others <- second(ctx) }()
	knownWaits(ctx, t, b, "")
	commit()
	return <-ones, <-others
}

// letsIn is a way to let a program in. It returns the call, and what has to hold where she signs out after it.
type letsIn func(in context.Context, t *testing.T, b *bench, w standingWorld) (lets func(ctx context.Context) error, over func(t *testing.T))

// letsInByYes says yes to a request that she opened before, or that she opens only then.
func letsInByYes(isOpen bool) letsIn {
	return func(in context.Context, t *testing.T, b *bench, w standingWorld) (func(ctx context.Context) error, func(t *testing.T)) {
		t.Helper()
		asked := b.begins(in, t, w.program, w.resource, "tasks:read")
		if isOpen {
			answerOpens(in, t, b, asked.RequestID)
		}
		var back string
		lets := func(ctx context.Context) error {
			r, err := b.d.Requests.Take(ctx, asked.RequestID, w.alice)
			if err != nil {
				return err
			}
			back, err = b.Answer(ctx, Answer{
				RequestID: r.ID, ExpectedRevision: r.Revision, Yes: true, TenantID: w.acme, Scopes: r.Scopes,
			})
			return err
		}
		return lets, func(t *testing.T) {
			t.Helper()
			_, err := endingTrades(in, b, asked, answerCode(t, asked, back))
			require.Error(t, err, "its code is worth nothing")
		}
	}
}

// letsInByHand makes a token by hand.
func letsInByHand(in context.Context, _ *testing.T, b *bench, w standingWorld) (func(ctx context.Context) error, func(t *testing.T)) {
	asked := mineAsks(w.resource, func(m *HandMade) { m.TenantID, m.Scopes = w.acme, []string{"tasks:read"} })
	var token string
	lets := func(ctx context.Context) (err error) { _, token, err = b.Make(ctx, asked); return err }
	return lets, func(t *testing.T) {
		t.Helper()
		h, err := b.find(in, token)
		require.NoError(t, err)
		require.NotNil(t, h)
		require.Equal(t, signedOutEverywhere, h.Grant.EndedWhy)
	}
}

// TestHoldSession has somebody sign out everywhere at the moment they let a program in. The two meet in their session.
// The one that comes second waits for the first and finds what it wrote, so nothing is left that acts.
func TestHoldSession(t *testing.T) {
	t.Parallel()
	signsOut := standingEndings()["she signs out everywhere"]
	scene := func(t *testing.T) (*bench, context.Context, standingWorld) {
		t.Helper()
		b, ctx := newBench(t)
		ctx = mineByHand(ctx, b)
		w := standingAdds(ctx, t, b, "")
		return b, mineStrong(ctx, t, b, w.alice, w.acme), w
	}
	for name, c := range map[string]struct {
		begin letsIn
		// code and reason refuse it where she was being signed out before.
		code   connect.Code
		reason refusal.Reason
	}{
		"a yes":                           {letsInByYes(true), connect.CodeNotFound, refusal.ProgramRequestUnknown},
		"a yes to what is opened with it": {letsInByYes(false), connect.CodeUnauthenticated, refusal.SessionOver},
		"a token made by hand":            {letsInByHand, connect.CodeUnauthenticated, refusal.SessionOver},
	} {
		t.Run(name+" while she is being signed out", func(t *testing.T) {
			t.Parallel()
			b, in, w := scene(t)
			lets, _ := c.begin(in, t, b, w)
			out, err := standingInTurn(in, t, b, func(ctx context.Context) error { return signsOut(ctx, b, w, "") }, lets)
			require.NoError(t, out)
			benchRefused(t, err, c.code, c.reason)
			require.Zero(t, answerActing(in, t, b, w.alice))
		})
		t.Run(name+" and a sign-out before it is written", func(t *testing.T) {
			t.Parallel()
			b, in, w := scene(t)
			lets, over := c.begin(in, t, b, w)
			err, out := standingInTurn(in, t, b, lets, func(ctx context.Context) error { return signsOut(ctx, b, w, "") })
			require.NoError(t, err)
			require.NoError(t, out)
			over(t)
			require.Zero(t, answerActing(in, t, b, w.alice))
		})
	}
}

func TestNotLet(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	steps := identity.Missing{{identity.Need{Way: identity.WayPasskey}}}
	asked := query{
		Program: known{ClientID: "https://editor.example.com/program.json"}, Account: identity.User{ID: "alice"}, TenantID: "acme",
	}
	require.NoError(t, b.notLet(ctx, judged{query: asked, verdict: verdict{State: Open}}))
	assert.Empty(t, endingLogged(b, "program_refused"), "nobody was refused")

	for name, c := range map[string]struct {
		verdict verdict
		code    connect.Code
		reason  refusal.Reason
	}{
		"a proof is missing": {
			verdict{State: MoreProof, Missing: steps, Why: whyProof}, connect.CodeFailedPrecondition, refusal.ProgramNeedsProof,
		},
		"an admin has to allow it": {
			verdict{State: AskAdmin, Why: whyNotListed}, connect.CodeFailedPrecondition, refusal.ProgramNeedsAdmin,
		},
		"an admin was asked": {
			verdict{State: AskedAdmin, Why: whyNotListed}, connect.CodeFailedPrecondition, refusal.ProgramNeedsAdmin,
		},
		"it may not": {refusedFor(whyStaff), connect.CodePermissionDenied, refusal.ProgramNotLet},
	} {
		t.Run(name, func(t *testing.T) {
			refused := benchRefused(t, b.notLet(ctx, judged{query: asked, verdict: c.verdict}), c.code, c.reason)
			assert.Equal(t, c.verdict.Missing, refused.Missing)
			assert.NotContains(t, refused.Error(), c.verdict.Why, "whoever asks does not learn why")

			lines := endingLogged(b, "program_refused")
			require.Len(t, lines, 1)
			assert.Equal(t, c.verdict.Why, lines[0]["reason"])
			assert.Equal(t, asked.Program.ClientID, lines[0]["client_id"])
		})
	}
}
