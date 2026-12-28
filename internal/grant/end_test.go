package grant

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// endingScene is two people who let programs act for them, in their own spaces and in two companies.
//
// Alice has the editor in her own space ("own"), at Acme ("acme") and at Beta ("beta"), the app at Acme ("app"), and the
// editor as her non-human identity at Acme ("builder"). Bob has the editor in his own space ("bob own") and at Acme
// ("bob acme").
type endingScene struct {
	alice, bob, builder string
	acme, beta          string
	editor, app, notes  string
	grants              map[string]identity.ProgramGrant
}

// newEndingScene writes a scene. number tells the scenes of one bench apart.
func newEndingScene(ctx context.Context, t *testing.T, b *bench, number int) endingScene {
	t.Helper()
	called := func(name string) string { return name + strconv.Itoa(number) }
	service, _ := b.serves(ctx, t, called("notes"), "notes:read", "notes:write")
	s := endingScene{
		alice: b.person(ctx, t, called("alice")), bob: b.person(ctx, t, called("bob")),
		acme: b.company(ctx, t, called("Acme"), nil), beta: b.company(ctx, t, called("Beta"), nil),
		editor: b.known(ctx, t, called("editor"), identity.ProgramByAddress),
		app:    b.known(ctx, t, called("board"), identity.ProgramByApp),
		notes:  service.Resource, grants: map[string]identity.ProgramGrant{},
	}
	b.place(ctx, t, s.acme, s.alice, identity.RoleMember, identity.PlaceActive)
	b.place(ctx, t, s.acme, s.bob, identity.RoleMember, identity.PlaceActive)
	b.place(ctx, t, s.beta, s.alice, identity.RoleMember, identity.PlaceActive)
	s.builder = b.nonHuman(ctx, t, s.alice, s.acme)

	aliceAtAcme := b.signedIn(ctx, t, s.alice, s.acme)
	for name, g := range map[string]struct {
		who              context.Context
		clientID, actsAs string
	}{
		"own":      {who: b.signedIn(ctx, t, s.alice, ""), clientID: s.editor},
		"acme":     {who: aliceAtAcme, clientID: s.editor},
		"app":      {who: aliceAtAcme, clientID: s.app},
		"builder":  {who: aliceAtAcme, clientID: s.editor, actsAs: s.builder},
		"beta":     {who: b.signedIn(ctx, t, s.alice, s.beta), clientID: s.editor},
		"bob own":  {who: b.signedIn(ctx, t, s.bob, ""), clientID: s.editor},
		"bob acme": {who: b.signedIn(ctx, t, s.bob, s.acme), clientID: s.editor},
	} {
		s.grants[name], _ = b.acts(g.who, t, g.clientID, s.notes, func(grant *identity.ProgramGrant) { grant.ActsAsUserID = g.actsAs })
	}
	return s
}

// alive returns the names of the grants that are still live.
func (s endingScene) alive(ctx context.Context, t *testing.T, b *bench) []string {
	t.Helper()
	ids := append(b.alive(ctx, t, s.alice), b.alive(ctx, t, s.bob)...)
	left := []string{}
	for name, g := range s.grants {
		if slices.Contains(ids, g.ID) {
			left = append(left, name)
		}
	}
	return left
}

// all returns the names of all grants.
func (s endingScene) all() []string { return slices.Collect(maps.Keys(s.grants)) }

// endingRead reads a grant, which may have ended.
func endingRead(ctx context.Context, t *testing.T, b *bench, id string) identity.ProgramGrant {
	t.Helper()
	g, err := b.d.Grants.Get(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, g)
	return *g
}

// endingAnswered has the caller of ctx say yes to a program in the place they have open. It returns what was asked and
// the code that goes back to the program.
func endingAnswered(ctx context.Context, t *testing.T, b *bench, clientID, resource string) (asked benchAsked, code string) {
	t.Helper()
	asked = b.begins(ctx, t, clientID, resource, "notes:read")
	shown, err := b.Look(ctx, asked.RequestID, "")
	require.NoError(t, err)
	back, err := b.Answer(ctx, Answer{
		RequestID: asked.RequestID, ExpectedRevision: shown.Revision, Yes: true,
		TenantID: identity.CallerOf(ctx).Claims.Tenant, Scopes: []string{"notes:read"},
	})
	require.NoError(t, err)
	at, err := url.Parse(back)
	require.NoError(t, err)
	code = at.Query().Get("code")
	require.NotEmpty(t, code)
	return asked, code
}

// endingTrades trades a code as the program does that asked.
func endingTrades(ctx context.Context, b *bench, asked benchAsked, code string) (Tokens, error) {
	return b.Trade(ctx, Credentials{ClientID: asked.ClientID, Network: benchNetwork},
		code, asked.Redirect, asked.Verifier, []string{asked.Resource})
}

// endingGroup adds a group of a company with one person in it, and returns its id.
func endingGroup(ctx context.Context, t *testing.T, b *bench, tenantID, userID string) string {
	t.Helper()
	groups, id := store.NewGroups(b.db), identity.NewID()
	added, err := groups.Add(ctx, store.Group{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Name: "Painters",
		CreatedAtMs: b.now(), UpdatedAtMs: b.now(),
	})
	require.NoError(t, err)
	require.True(t, added)
	put, err := groups.Put(ctx, id, userID, b.now())
	require.NoError(t, err)
	require.True(t, put)
	return id
}

// endingPasskey gives an account a passkey and returns the id that a proof with it has.
func endingPasskey(ctx context.Context, t *testing.T, b *bench, userID string) string {
	t.Helper()
	id := "credential-" + identity.NewID()
	added, err := store.NewPasskeys(b.db).Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, CredentialID: id,
		PublicKey: "key", CreatedAtMs: benchAt - dayMs,
	})
	require.NoError(t, err)
	require.True(t, added)
	return id
}

func TestEnd(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	admin := identity.NewID()
	for i, c := range []struct {
		name  string
		which func(s endingScene) identity.Which
		why   string
		ends  []string
		as    string // The word that is written, where it is another one.
	}{
		{
			name: "a person", why: "password_changed",
			which: func(s endingScene) identity.Which { return identity.Which{UserID: s.alice} },
			ends:  []string{"own", "acme", "app", "builder", "beta"},
		},
		{
			name: "a person in a company", why: accessChanged,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme, UserID: s.alice} },
			ends:  []string{"acme", "app", "builder"},
		},
		{
			name: "a non-human identity that programs act as", why: "account_suspended",
			which: func(s endingScene) identity.Which { return identity.Which{UserID: s.builder} },
			ends:  []string{"builder"},
		},
		{
			name: "a company", why: "tenant_suspended",
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme} },
			ends:  []string{"acme", "app", "builder", "bob acme"},
		},
		{
			name: "a person, of a project that is named", why: "account_closed",
			which: func(s endingScene) identity.Which {
				return identity.Which{ProjectID: identity.ProjectOf(ctx).ID, UserID: s.bob}
			},
			ends: []string{"bob own", "bob acme"},
		},
		{
			name: "a place that was left", why: "left", as: accessChanged,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme, UserID: s.bob} },
			ends:  []string{"bob acme"},
		},
		{
			name: "a place that was paused", why: "paused", as: accessChanged,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme, UserID: s.bob} },
			ends:  []string{"bob acme"},
		},
		{
			name: "a place that was suspended", why: "suspended", as: accessChanged,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme, UserID: s.bob} },
			ends:  []string{"bob acme"},
		},
		{
			name: "somebody who has none there", why: accessChanged,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.beta, UserID: s.bob} },
		},
		{
			name: "one session", why: "signed_out",
			which: func(endingScene) identity.Which { return identity.Which{SID: "a-session"} },
		},
		{
			name: "one session of a person", why: "signed_out_elsewhere",
			which: func(s endingScene) identity.Which { return identity.Which{UserID: s.alice, SID: "a-session"} },
		},
		{
			name: "the visits of a person to a company", why: visitsEnded,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme, UserID: s.alice} },
		},
		{
			name: "a company whose rule changed", why: ruleChanged,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme} },
		},
		{
			name: "a company whose groups changed", why: accessChanged,
			which: func(s endingScene) identity.Which { return identity.Which{TenantID: s.acme} },
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newEndingScene(ctx, t, b, i)
			endingTaken(t, b)
			ended := -1
			require.NoError(t, b.db.InTx(identity.WithCaller(ctx, identity.Caller{UserID: admin}), func(ctx context.Context) error {
				var err error
				ended, err = b.End(ctx, c.which(s), c.why)
				return err
			}))
			assert.Equal(t, len(c.ends), ended)
			assert.ElementsMatch(t, without(s.all(), c.ends), s.alive(ctx, t, b))
			for _, name := range c.ends {
				g := endingRead(ctx, t, b, s.grants[name].ID)
				assert.Equal(t, cmp.Or(c.as, c.why), g.EndedWhy, name)
				assert.Equal(t, admin, g.EndedBy, name)
				assert.Equal(t, benchAt, g.EndedAtMs, name)
			}
			told := endingTaken(t, b)
			assert.Len(t, told.events, len(c.ends))
			assert.Len(t, told.lines, len(c.ends))
		})
	}
}

func TestEndByNobody(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 0)
	for _, c := range []struct {
		name   string
		caller identity.Caller
		grant  string
		userID string
		tenant string
		by     string
	}{
		{name: "work that nobody asked for", grant: "bob own", userID: s.bob, tenant: "", by: ""},
		{
			name: "a credential of the product", caller: identity.Caller{Credential: "billing"},
			grant: "acme", userID: s.alice, tenant: s.acme, by: "credential:billing",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			require.NoError(t, b.db.InTx(identity.WithCaller(ctx, c.caller), func(ctx context.Context) error {
				_, err := b.End(ctx, identity.Which{UserID: c.userID, TenantID: c.tenant}, "by_staff")
				return err
			}))
			assert.Equal(t, c.by, endingRead(ctx, t, b, s.grants[c.grant].ID).EndedBy)
		})
	}
}

func TestEndIsRefused(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 0)
	other, alice := knownOther(ctx, t, b), identity.Which{UserID: s.alice}
	inside := func(ctx context.Context, which identity.Which, why string) error {
		return b.db.InTx(ctx, func(ctx context.Context) error {
			_, err := b.End(ctx, which, why)
			return err
		})
	}

	require.ErrorIs(t, inside(ctx, identity.Which{}, "account_closed"), errNothingNamed)
	require.ErrorIs(t, inside(ctx, identity.Which{ProjectID: identity.ProjectOf(ctx).ID}, "account_closed"), errNothingNamed)
	require.ErrorContains(t, inside(ctx, alice, "tidied"), `"tidied" is no reason`)
	require.ErrorContains(t, inside(ctx, alice, ""), "is no reason")

	_, err := b.End(ctx, alice, "account_closed")
	require.ErrorIs(t, err, errNotInside)

	elsewhere := identity.Which{ProjectID: identity.ProjectOf(ctx).ID, UserID: s.alice}
	require.ErrorIs(t, inside(other, elsewhere, "account_closed"), store.ErrOtherProject)
	require.NoError(t, inside(other, alice, "account_closed"), "there is no such person in that project")

	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b))
	assert.Empty(t, endingTaken(t, b).events)
}

func TestEndOfWhatWasAnswered(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 0)
	atHome, codeAtHome := endingAnswered(b.signedIn(ctx, t, s.alice, ""), t, b, s.editor, s.notes)
	atAcme, codeAtAcme := endingAnswered(b.signedIn(ctx, t, s.alice, s.acme), t, b, s.editor, s.notes)
	bobs, codeOfBob := endingAnswered(b.signedIn(ctx, t, s.bob, s.acme), t, b, s.editor, s.notes)

	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		_, err := b.End(ctx, identity.Which{TenantID: s.acme, UserID: s.alice}, "left")
		return err
	}))
	_, err := endingTrades(ctx, b, atAcme, codeAtAcme)
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, refusal.ProgramCodeDead, refused.Reason)
	for _, c := range []struct {
		asked benchAsked
		code  string
	}{{atHome, codeAtHome}, {bobs, codeOfBob}} {
		_, err := endingTrades(ctx, b, c.asked, c.code)
		require.NoError(t, err, "a yes of another place and of another person stays")
	}
}

// endingLeaves is the change that takes somebody's place away, as whoever owns the places makes it.
func endingLeaves(ctx context.Context, b *bench, tenantID, userID string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := b.d.Holds.HoldAccount(ctx, userID); err != nil {
			return err
		}
		_, err := b.End(ctx, identity.Which{TenantID: tenantID, UserID: userID}, "left")
		return err
	})
}

func TestEndRaces(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice, acme := b.person(ctx, t, "alice"), b.company(ctx, t, "Acme", nil)
	b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
	in := b.signedIn(ctx, t, alice, acme)

	for name, prepared := range map[string]func(t *testing.T) func() error{
		"a trade": func(t *testing.T) func() error {
			t.Helper()
			asked, code := endingAnswered(in, t, b, editor, service.Resource)
			return func() error {
				_, err := endingTrades(ctx, b, asked, code)
				return err
			}
		},
		"a renewal": func(t *testing.T) func() error {
			t.Helper()
			_, tokens := b.acts(in, t, editor, service.Resource)
			return func() error {
				_, err := b.Renew(ctx, Credentials{ClientID: editor, Network: benchNetwork}, tokens.Refresh, "", nil)
				return err
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			first := prepared(t)
			require.NoError(t, first())
			require.NoError(t, endingLeaves(ctx, b, acme, alice))
			assert.Empty(t, b.alive(ctx, t, alice), "it came first, and the end finds what it wrote")

			last := prepared(t)
			require.NoError(t, endingLeaves(ctx, b, acme, alice))
			var refused *identity.Refusal
			require.ErrorAs(t, last(), &refused)
			assert.Empty(t, b.alive(ctx, t, alice), "it came last, and finds nothing to go on with")

			for range 8 {
				sent := prepared(t)
				errs := together(t, 2, func(i int) error {
					if i == 0 {
						return sent()
					}
					return endingLeaves(ctx, b, acme, alice)
				})
				require.NoError(t, errs[1])
				if errs[0] != nil {
					require.ErrorAs(t, errs[0], &refused)
				}
				require.Empty(t, b.alive(ctx, t, alice), "whoever came first, nothing goes on")
			}
		})
	}
}

func TestRecheck(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	says := func(field string, value any) func(rule *identity.TenantRule) {
		return func(rule *identity.TenantRule) { rule.Programs = questionMerged(rule.Programs, field, value) }
	}
	company := func(ctx context.Context, t *testing.T, i int, change func(rule *identity.TenantRule)) {
		t.Helper()
		b.company(ctx, t, "Acme"+strconv.Itoa(i), change)
	}
	atAcme := []string{"acme", "app", "builder"}
	for i, c := range []struct {
		name   string
		change func(ctx context.Context, t *testing.T, s endingScene, i int)
		whom   func(s endingScene) string // Alice, where nothing says another.
		ends   []string
	}{
		{
			name: "nothing changed", change: func(context.Context, *testing.T, endingScene, int) {},
		},
		{
			name: "a place that became a guest's, where guests have no programs",
			change: func(ctx context.Context, t *testing.T, s endingScene, _ int) {
				t.Helper()
				b.place(ctx, t, s.acme, s.alice, identity.RoleGuest, identity.PlaceActive)
			},
			ends: atAcme,
		},
		{
			name: "a place that became a guest's, where guests have programs",
			change: func(ctx context.Context, t *testing.T, s endingScene, i int) {
				t.Helper()
				company(ctx, t, i, says("guests_allowed", true))
				b.place(ctx, t, s.acme, s.alice, identity.RoleGuest, identity.PlaceActive)
			},
		},
		{
			name: "a role that says nothing of programs",
			change: func(ctx context.Context, t *testing.T, s endingScene, _ int) {
				t.Helper()
				b.place(ctx, t, s.acme, s.alice, identity.RoleAdmin, identity.PlaceActive)
			},
		},
		{
			name: "a group that was left",
			change: func(ctx context.Context, t *testing.T, s endingScene, i int) {
				t.Helper()
				group := endingGroup(ctx, t, b, s.acme, s.alice)
				company(ctx, t, i, says("group_ids", []string{group}))
				dropped, err := store.NewGroups(b.db).Drop(ctx, group, s.alice)
				require.NoError(t, err)
				require.True(t, dropped)
			},
			ends: atAcme,
		},
		{
			name: "a group that somebody is in still",
			change: func(ctx context.Context, t *testing.T, s endingScene, i int) {
				t.Helper()
				company(ctx, t, i, says("group_ids", []string{endingGroup(ctx, t, b, s.acme, s.alice)}))
			},
		},
		{
			name: "a rule that asks for one proof more",
			change: func(ctx context.Context, t *testing.T, _ endingScene, i int) {
				t.Helper()
				company(ctx, t, i, func(rule *identity.TenantRule) {
					rule.Members = questionMerged(rule.Members, "two_steps", true)
				})
			},
		},
		{
			name: "a rule that nobody can read",
			change: func(ctx context.Context, t *testing.T, _ endingScene, i int) {
				t.Helper()
				company(ctx, t, i, says("allowed", "some"))
			},
		},
		{
			name: "a rule that takes no identities",
			change: func(ctx context.Context, t *testing.T, _ endingScene, i int) {
				t.Helper()
				company(ctx, t, i, says("non_human_allowed", false))
			},
			ends: []string{"builder"},
		},
		{
			name: "a place that ended",
			change: func(ctx context.Context, t *testing.T, s endingScene, _ int) {
				t.Helper()
				b.place(ctx, t, s.acme, s.alice, "", identity.PlacePaused)
			},
			ends: atAcme,
		},
		{
			name: "an identity whose place ended",
			change: func(ctx context.Context, t *testing.T, s endingScene, _ int) {
				t.Helper()
				b.place(ctx, t, s.acme, s.builder, "", identity.PlacePaused)
			},
			whom: func(s endingScene) string { return s.builder },
			ends: []string{"builder"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newEndingScene(ctx, t, b, i)
			c.change(ctx, t, s, i)
			endingTaken(t, b)
			whom := s.alice
			if c.whom != nil {
				whom = c.whom(s)
			}
			ended := -1
			require.NoError(t, b.db.InTx(identity.WithCaller(ctx, identity.Caller{UserID: s.bob}), func(ctx context.Context) error {
				var err error
				ended, err = b.Recheck(ctx, "", whom, accessChanged)
				return err
			}))
			assert.Equal(t, len(c.ends), ended)
			assert.ElementsMatch(t, without(s.all(), c.ends), s.alive(ctx, t, b))
			for _, name := range c.ends {
				g := endingRead(ctx, t, b, s.grants[name].ID)
				assert.Equal(t, accessChanged, g.EndedWhy, name)
				assert.Equal(t, s.bob, g.EndedBy, name)
			}
			assert.Len(t, endingTaken(t, b).events, len(c.ends))
		})
	}
}

func TestRecheckWhileProgramsAreOff(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 0)
	b.place(ctx, t, s.acme, s.alice, "", identity.PlacePaused)
	off := b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false })
	require.NoError(t, b.db.InTx(off, func(ctx context.Context) error {
		ended, err := b.Recheck(ctx, "", s.alice, accessChanged)
		assert.Zero(t, ended)
		return err
	}))
	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b), "they answer nothing, and are there when programs are on again")
}

func TestRecheckOfWhatRanOut(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	alice := b.person(ctx, t, "alice")
	g, _ := b.acts(b.signedIn(ctx, t, alice, ""), t, b.known(ctx, t, "editor", identity.ProgramByAddress), service.Resource,
		func(grant *identity.ProgramGrant) { grant.EndsAtMs = benchAt + benchMinute })
	b.clock.Add(benchMinute)

	require.NoError(t, b.db.InTx(identity.WithCaller(ctx, identity.Caller{UserID: alice}), func(ctx context.Context) error {
		ended, err := b.Recheck(ctx, "", alice, accessChanged)
		assert.Equal(t, 1, ended)
		return err
	}))
	g = endingRead(ctx, t, b, g.ID)
	assert.Equal(t, endedExpired, g.EndedWhy, "its time had run out before anybody changed anything")
	assert.Empty(t, g.EndedBy)
}

func TestRecheckIsRefused(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 0)
	b.place(ctx, t, s.acme, s.alice, "", identity.PlacePaused)
	other := knownOther(ctx, t, b)

	_, err := b.Recheck(ctx, "", s.alice, accessChanged)
	require.ErrorIs(t, err, errNotInside)
	require.ErrorContains(t, b.db.InTx(ctx, func(ctx context.Context) error {
		_, err := b.Recheck(ctx, "", s.alice, "tidied")
		return err
	}), `"tidied" is no reason`)
	require.ErrorIs(t, b.db.InTx(other, func(other context.Context) error {
		_, err := b.Recheck(other, identity.ProjectOf(ctx).ID, s.alice, accessChanged)
		return err
	}), store.ErrOtherProject)
	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b))
}

func TestRecheckReads(t *testing.T) {
	t.Parallel()
	statements := &knownStatements{}
	b, ctx := newBench(t, statements.into)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	sent := func(name string, grants int) int64 {
		in := b.signedIn(ctx, t, b.person(ctx, t, name), "")
		for range grants {
			b.acts(in, t, editor, service.Resource)
		}
		return statements.of(func() {
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
				ended, err := b.Recheck(ctx, "", identity.CallerOf(in).UserID, accessChanged)
				assert.Zero(t, ended)
				return err
			}))
		})
	}
	one, ten := sent("alice", 1), sent("bob", 10)
	assert.LessOrEqual(t, ten, 10*one, "each grant is read for once")
}

func TestUnproved(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	password, mail := identity.SessionProof{Way: identity.WayPassword}, identity.SessionProof{Way: identity.WayEmailCode}
	touched := func(key string) identity.SessionProof {
		return identity.SessionProof{Way: identity.WayPasskey, CredentialID: key, TwoSteps: true}
	}
	byMail := func(rule *identity.TenantRule) {
		rule.Members = questionMerged(rule.Members, "ways", []string{identity.WayEmailCode})
	}
	for i, c := range []struct {
		name   string
		proofs func(key string) []identity.SessionProof
		rule   func(rule *identity.TenantRule)
		gone   func(address, key string) []string
		ends   bool
		left   []string
	}{
		{
			name:   "the only proof",
			proofs: func(string) []identity.SessionProof { return []identity.SessionProof{mail} },
			gone:   func(address, _ string) []string { return []string{address} },
			ends:   true,
		},
		{
			name:   "one of two, where the other is enough",
			proofs: func(string) []identity.SessionProof { return []identity.SessionProof{password, mail} },
			gone:   func(address, _ string) []string { return []string{address} },
			left:   []string{identity.WayPassword},
		},
		{
			name:   "one of two, where the company does not take the other",
			proofs: func(string) []identity.SessionProof { return []identity.SessionProof{password, mail} },
			rule:   byMail,
			gone:   func(address, _ string) []string { return []string{address} },
			ends:   true,
		},
		{
			name:   "a passkey and nothing else",
			proofs: func(key string) []identity.SessionProof { return []identity.SessionProof{touched(key)} },
			gone:   func(_, key string) []string { return []string{key} },
			ends:   true,
		},
		{
			name:   "a passkey beside a password",
			proofs: func(key string) []identity.SessionProof { return []identity.SessionProof{password, touched(key)} },
			gone:   func(_, key string) []string { return []string{key} },
			left:   []string{identity.WayPassword},
		},
		{
			name:   "two at once",
			proofs: func(key string) []identity.SessionProof { return []identity.SessionProof{mail, touched(key)} },
			gone:   func(address, key string) []string { return []string{address, key} },
			ends:   true,
		},
		{
			name:   "one that proved something else",
			proofs: func(string) []identity.SessionProof { return []identity.SessionProof{password} },
			gone:   func(address, key string) []string { return []string{address, key} },
			left:   []string{identity.WayPassword},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			number := strconv.Itoa(i)
			alice, acme := b.person(ctx, t, "alice"+number), b.company(ctx, t, "Acme"+number, c.rule)
			b.place(ctx, t, acme, alice, identity.RoleMember, identity.PlaceActive)
			key, address := endingPasskey(ctx, t, b, alice), b.address(ctx, t, alice)
			in := b.signedIn(ctx, t, alice, acme, c.proofs(key)...)
			g, _ := b.acts(in, t, editor, service.Resource)

			ended := -1
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
				var err error
				ended, err = b.Unproved(ctx, "", c.gone(address, key), identity.End{Why: "ways_changed", By: alice})
				return err
			}))
			g = endingRead(ctx, t, b, g.ID)
			if c.ends {
				assert.Equal(t, 1, ended)
				assert.Equal(t, "ways_changed", g.EndedWhy)
				assert.Equal(t, alice, g.EndedBy)
				return
			}
			assert.Zero(t, ended)
			assert.Zero(t, g.EndedAtMs)
			proofs, err := readProofs(g.Proofs)
			require.NoError(t, err)
			ways := make([]string, 0, len(proofs))
			for _, p := range proofs {
				ways = append(ways, p.Way)
			}
			assert.Equal(t, c.left, ways)
		})
	}
}

func TestJoined(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice, bob := b.person(ctx, t, "alice"), b.person(ctx, t, "bob")
	password, mail := identity.SessionProof{Way: identity.WayPassword}, identity.SessionProof{Way: identity.WayEmailCode}
	hers, _ := b.acts(b.signedIn(ctx, t, alice, "", password, mail), t, editor, service.Resource)
	his, _ := b.acts(b.signedIn(ctx, t, bob, "", mail), t, editor, service.Resource)
	goes := b.address(ctx, t, alice)

	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.Joined(ctx, "", goes, "the-one-that-stays") }))

	provedBy := func(id string) map[string]string {
		g := endingRead(ctx, t, b, id)
		assert.Zero(t, g.EndedAtMs, "nothing ends for it")
		proofs, err := readProofs(g.Proofs)
		require.NoError(t, err)
		by := map[string]string{}
		for _, p := range proofs {
			by[p.Way] = p.IdentifierID
		}
		return by
	}
	assert.Equal(t, map[string]string{identity.WayPassword: "", identity.WayEmailCode: "the-one-that-stays"}, provedBy(hers.ID))
	assert.Equal(t, map[string]string{identity.WayEmailCode: b.address(ctx, t, bob)}, provedBy(his.ID))
	require.ErrorIs(t, b.Joined(ctx, "", goes, "the-one-that-stays"), errNotInside)
}

func TestUnprovedOfTwoPeople(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice, bob, carol := b.person(ctx, t, "alice"), b.person(ctx, t, "bob"), b.person(ctx, t, "carol")
	mail := identity.SessionProof{Way: identity.WayEmailCode}
	for _, userID := range []string{alice, bob, carol} {
		b.acts(b.signedIn(ctx, t, userID, "", mail), t, editor, service.Resource)
	}
	both := []string{b.address(ctx, t, alice), b.address(ctx, t, bob)}
	unproved := func(ctx context.Context, ids []string, why string) (ended int, err error) {
		err = b.db.InTx(ctx, func(ctx context.Context) error {
			var err error
			ended, err = b.Unproved(ctx, "", ids, identity.End{Why: why})
			return err
		})
		return ended, err
	}

	_, err := b.Unproved(ctx, "", both, identity.End{Why: "way_taken_back"})
	require.ErrorIs(t, err, errNotInside)
	_, err = unproved(ctx, both, "tidied")
	require.ErrorContains(t, err, `"tidied" is no reason`)
	ended, err := b.Unproved(ctx, "", nil, identity.End{})
	require.NoError(t, err, "nothing is asked, so nothing is needed")
	assert.Zero(t, ended)
	ended, err = unproved(ctx, []string{identity.NewID()}, "way_taken_back")
	require.NoError(t, err)
	assert.Zero(t, ended, "nobody proved anything with it")
	assert.Empty(t, endingTaken(t, b).events)

	ended, err = unproved(ctx, both, "way_taken_back")
	require.NoError(t, err)
	assert.Equal(t, 2, ended)
	assert.Empty(t, b.alive(ctx, t, alice))
	assert.Empty(t, b.alive(ctx, t, bob))
	assert.NotEmpty(t, b.alive(ctx, t, carol))
	var told []string
	for _, event := range endingTaken(t, b).events {
		told = append(told, event.UserID)
	}
	assert.ElementsMatch(t, []string{alice, bob}, told)
}

func TestShutOut(t *testing.T) {
	t.Parallel()
	for state, ends := range map[State]bool{Refused: true, AskAdmin: true, AskedAdmin: true, MoreProof: false, Open: false} {
		assert.Equal(t, ends, shutOut(verdict{State: state}), "the state %v", state)
	}
	whys := []string{whyByHand, whyNotListed, whyOverdue, whyGoneProgram, whyGoneService}
	for _, reason := range questionReasons() {
		whys = append(whys, reason.why)
	}
	for _, why := range whys {
		assert.Equal(t, why != whyOff && why != whyRuleBroken, shutOut(refusedFor(why)), why)
	}
}

func TestEndThese(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b, ctx := newBench(t, cut.Into)
	s := newEndingScene(ctx, t, b, 0)
	endingAnswered(b.signedIn(ctx, t, s.alice, s.acme), t, b, s.editor, s.notes)
	endingTaken(t, b)

	var written []string
	cut.When(func(sql string) storetest.Fate {
		for _, table := range []string{"program_requests", "program_grants"} {
			if strings.Contains(sql, "UPDATE "+table) {
				written = append(written, table)
			}
		}
		return storetest.Answered
	})
	took := func() []string {
		tables := written
		written = nil
		return tables
	}
	end := identity.End{Why: endedByCompany, By: s.bob}

	t.Run("a line that cannot be written undoes all", func(t *testing.T) {
		before := b.alive(ctx, t, s.alice)
		b.wrote.fault = errors.New("the audit list is away")
		_, err := b.endThese(ctx, store.ProgramGrantsOf{TenantID: s.acme}, end, "")
		require.ErrorContains(t, err, "the audit list is away")
		assert.Equal(t, before, b.alive(ctx, t, s.alice), "the request, too")
		assert.Equal(t, endingTold{}, endingTaken(t, b))
		took()
	})

	t.Run("one by its id", func(t *testing.T) {
		ended, err := b.endThese(ctx, store.ProgramGrantsOf{ID: s.grants["app"].ID}, end, "")
		require.NoError(t, err)
		require.Len(t, ended, 1)
		assert.Equal(t, s.grants["app"].ID, ended[0].ID)
		assert.Equal(t, []string{"program_grants"}, took(), "nothing that was asked hangs on it alone")
		endingTaken(t, b)
	})

	t.Run("a program in a company, with what somebody wrote", func(t *testing.T) {
		ended, err := b.endThese(ctx, store.ProgramGrantsOf{TenantID: s.acme, ClientID: s.editor}, end, "Use the other one.")
		require.NoError(t, err)
		assert.Len(t, ended, 3)
		assert.Equal(t, []string{"program_requests", "program_grants"}, took(), "a yes that is traded now waits, or is seen")
		assert.ElementsMatch(t, []string{"own", "beta", "bob own"}, s.alive(ctx, t, b))

		told := endingTaken(t, b)
		assert.Len(t, told.events, 3)
		require.Len(t, told.mails, 2, "Alice has two of them, and one mail")
		for _, mail := range told.mails {
			assert.Equal(t, "Use the other one.", mail.About.Fields["reason"])
		}
		for _, line := range told.lines {
			assert.Equal(t, "Use the other one.", endingDetails(t, line)["reason"])
		}
	})

	t.Run("nothing is there any more", func(t *testing.T) {
		ended, err := b.endThese(ctx, store.ProgramGrantsOf{TenantID: s.acme, ClientID: s.editor}, end, "")
		require.NoError(t, err)
		assert.Empty(t, ended)
		assert.Equal(t, endingTold{}, endingTaken(t, b))
	})

	t.Run("nothing is named", func(t *testing.T) {
		_, err := b.endThese(ctx, store.ProgramGrantsOf{}, end, "")
		require.Error(t, err)
		assert.ElementsMatch(t, []string{"own", "beta", "bob own"}, s.alive(ctx, t, b))
	})
}

func TestEndEach(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 0)
	endingTaken(t, b)
	end := identity.End{Why: endedByCompany, By: s.bob}
	named := []string{s.grants["own"].ID, s.grants["app"].ID, s.grants["acme"].ID}

	b.wrote.fault = errors.New("the audit list is away")
	_, err := b.endEach(ctx, named, end, "")
	require.ErrorContains(t, err, "the audit list is away")
	assert.ElementsMatch(t, s.all(), s.alive(ctx, t, b), "one that is not written down undoes all")
	assert.Equal(t, endingTold{}, endingTaken(t, b))

	ended, err := b.endEach(ctx, append(named, identity.NewID()), end, "Use the other one.")
	require.NoError(t, err)
	assert.Len(t, ended, 3, "one that is not there is none")
	assert.ElementsMatch(t, []string{"builder", "beta", "bob own", "bob acme"}, s.alive(ctx, t, b))
	told := endingTaken(t, b)
	assert.Len(t, told.events, 3)
	assert.Len(t, told.lines, 3)
	require.Len(t, told.mails, 2, "one for each program")
	for _, mail := range told.mails {
		assert.Equal(t, s.alice, mail.About.UserID)
		assert.Equal(t, "Use the other one.", mail.About.Fields["reason"])
	}

	ended, err = b.endEach(ctx, named, end, "")
	require.NoError(t, err)
	assert.Empty(t, ended)
	assert.Equal(t, endingTold{}, endingTaken(t, b))
}

func TestRevoke(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, serviceSecret := b.serves(ctx, t, "notes", "notes:read")
	const secret = "the secret of the app"
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	other := b.known(ctx, t, "painter", identity.ProgramByAddress)
	app := clientWithSecret(ctx, t, b, "board", secret)
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")
	as := func(clientID string) Credentials { return Credentials{ClientID: clientID, Network: benchNetwork} }
	access, refresh := func(t Tokens) string { return t.Access }, func(t Tokens) string { return t.Refresh }

	for _, c := range []struct {
		name  string
		of    string // Whose grant it is. Empty is a token made by hand.
		token func(t Tokens) string
		by    Credentials
		ends  bool
	}{
		{name: "an access token", of: editor, token: access, by: as(editor), ends: true},
		{name: "a refresh token", of: editor, token: refresh, by: as(editor), ends: true},
		{name: "one made by hand, by whoever has it", token: access, by: Credentials{Network: benchNetwork}, ends: true},
		{
			name: "one of an app that shows its secret", of: app, token: refresh, ends: true,
			by: Credentials{ClientID: app, Secret: secret, Network: benchNetwork},
		},
		{name: "one of another program", of: editor, token: refresh, by: as(other)},
		{name: "nonsense", of: editor, token: func(Tokens) string { return "nonsense" }, by: as(editor)},
		{name: "a token there never was", of: editor, by: as(editor), token: func(Tokens) string {
			return identity.ProgramRefreshPrefix + benchSecret()
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, tokens := b.acts(in, t, c.of, service.Resource)
			endingTaken(t, b)
			require.NoError(t, b.Revoke(ctx, c.by, c.token(tokens)))
			g, told := endingRead(ctx, t, b, g.ID), endingTaken(t, b)
			if !c.ends {
				assert.Zero(t, g.EndedAtMs)
				assert.Equal(t, endingTold{}, told)
				return
			}
			assert.Equal(t, endedByProgram, g.EndedWhy)
			assert.Empty(t, g.EndedBy, "no account did it")
			assert.Len(t, told.events, 1)
			assert.Len(t, told.lines, 1)
			assert.Empty(t, told.mails, "a program that says goodbye is nothing to worry anybody with")

			worth, err := b.Introspect(ctx, service.ID, serviceSecret, tokens.Access, "")
			require.NoError(t, err)
			assert.False(t, worth.Active)

			require.NoError(t, b.Revoke(ctx, c.by, c.token(tokens)), "a second time is no error")
			assert.Equal(t, endingTold{}, endingTaken(t, b))
		})
	}

	t.Run("a wrong secret", func(t *testing.T) {
		g, tokens := b.acts(in, t, app, service.Resource)
		wrong := Credentials{ClientID: app, Secret: "another secret", Network: benchNetwork}
		for _, token := range []string{tokens.Refresh, "nonsense"} {
			benchRefused(t, b.Revoke(ctx, wrong, token), connect.CodeUnauthenticated, refusal.ProgramProofWrong)
		}
		assert.Zero(t, endingRead(ctx, t, b, g.ID).EndedAtMs)
	})
}
