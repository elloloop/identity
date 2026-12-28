package apps

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const (
	// raceRounds is how often somebody opens an app while something they open it by is taken away.
	raceRounds = 1000
	// raceWait is how long one round may take. A deadlock is one that never ends by itself.
	raceWait = 5 * time.Second
)

// raceBench is Alice before an app of Acme's that opens to its editors, with a passkey that nothing asks for yet.
type raceBench struct {
	*decideBench
	cut *storetest.Cut
	app Registered
	// again is the registration that the app has, with a name of its own for each time that somebody saves it: a save
	// that changes nothing puts nobody out.
	again  Registration
	place  identity.TenantMembership
	users  *store.Users
	groups *store.Groups
	rules  *store.TenantRules
}

func newRaceBench(t *testing.T) (*raceBench, context.Context) {
	t.Helper()
	cut := &storetest.Cut{}
	d, ctx := newDecideBench(t, cut.Into, insideMost(4))
	d.d.Signer, d.d.People = jwttest.NewSigner(t, "key-1"), &ownersPeople{users: store.NewUsers(d.db)}
	b := &raceBench{
		decideBench: d, cut: cut,
		users: store.NewUsers(d.db), groups: store.NewGroups(d.db), rules: store.NewTenantRules(d.db),
	}
	b.app = b.decideBench.app(ctx, t, b.acme, insideFor(identity.AppAccess{WhoKind: WhoGroup, Who: b.editors, AppRole: "Editor"}))
	b.reads(ctx, t)
	b.passkey(ctx, t, b.alice.id)
	b.rule(ctx, t, b.acme, `{}`)
	place, err := b.memberships().Get(ctx, b.project(ctx), b.acme, b.alice.id)
	require.NoError(t, err)
	require.NotNil(t, place)
	b.place = *place
	return b, ctx
}

func (b *raceBench) project(ctx context.Context) string { return identity.ProjectOf(ctx).ID }

// here is whatever Alice has at Acme.
func (b *raceBench) here(ctx context.Context) identity.Which {
	return identity.Which{ProjectID: b.project(ctx), TenantID: b.acme, UserID: b.alice.id}
}

// asksFor saves a rule of Acme's in place of the one that is there.
func (b *raceBench) asksFor(ctx context.Context, members string) error {
	rule, err := b.rules.Of(ctx, b.acme)
	if err != nil {
		return err
	}
	was := rule.Version
	rule.Members, rule.Version = []byte(members), was+1
	return raceDid(b.rules.Save(ctx, *rule, was))
}

// raceRemoval is one way in which an opening loses what it hangs on: its writer takes the locks in the order that this
// package names, writes, and ends or asks again. undo gives it back.
type raceRemoval struct {
	name   string
	remove func(ctx context.Context) error
	undo   func(ctx context.Context) error
}

// raceDid is an error where a write that has to change something changed nothing.
func raceDid(did bool, err error) error {
	if err == nil && !did {
		return errors.New("nothing was there to be written")
	}
	return err
}

func (b *raceBench) removals(t *testing.T) []raceRemoval {
	t.Helper()
	asksAgain := func(ctx context.Context, why string) error {
		_, err := b.Recheck(ctx, b.project(ctx), b.alice.id, why)
		return err
	}
	ends := func(ctx context.Context, which identity.Which, why string) error {
		_, err := b.End(ctx, which, why)
		return err
	}
	return []raceRemoval{
		{
			name: "the place ends",
			remove: func(ctx context.Context) error {
				_, held := b.d.Rules.Hold(ctx, b.acme)
				_, locked := b.memberships().Lock(ctx, b.project(ctx), identity.Places{TenantID: b.acme, UserID: b.alice.id})
				gone := raceDid(b.memberships().Delete(ctx, b.project(ctx), b.place.ID))
				return errors.Join(held, locked, gone, ends(ctx, b.here(ctx), EndedLeft))
			},
			undo: func(ctx context.Context) error { return raceDid(b.memberships().Insert(ctx, b.place)) },
		},
		{
			name: "the session ends",
			remove: func(ctx context.Context) error {
				_, over := store.NewSessions(b.db).End(ctx, []string{b.sid}, EndedSignedOut, b.now())
				return errors.Join(over, ends(ctx, identity.Which{ProjectID: b.project(ctx), SID: b.sid}, EndedSignedOut))
			},
			undo: func(ctx context.Context) error {
				b.sid = b.session(ctx, t, b.alice, b.decideBench.place.address, b.alice.home)
				return nil
			},
		},
		{
			name: "the group is left",
			remove: func(ctx context.Context) error {
				_, held := b.groups.Lock(ctx, b.editors)
				left := raceDid(b.groups.Drop(ctx, b.editors, b.alice.id))
				return errors.Join(held, left, asksAgain(ctx, EndedAccessChanged))
			},
			undo: func(ctx context.Context) error {
				return raceDid(b.groups.Put(ctx, b.editors, b.alice.id, b.now()))
			},
		},
		{
			name: "the rule asks for more",
			remove: func(ctx context.Context) error {
				_, held := b.d.Rules.Hold(ctx, b.acme)
				return errors.Join(held, b.asksFor(ctx, `{"two_steps":true}`), asksAgain(ctx, EndedRuleChanged))
			},
			undo: func(ctx context.Context) error { return b.asksFor(ctx, `{}`) },
		},
		{
			name: "the account is closed",
			remove: func(ctx context.Context) error {
				_, held := b.users.Lock(ctx, b.alice.id)
				closed := raceDid(b.users.SetStatus(ctx, b.alice.id, identity.StatusActive, identity.StatusDeactivated, b.now()))
				of := identity.Which{ProjectID: b.project(ctx), UserID: b.alice.id}
				return errors.Join(held, closed, ends(ctx, of, EndedAccountClosed))
			},
			undo: func(ctx context.Context) error {
				return raceDid(b.users.SetStatus(ctx, b.alice.id, identity.StatusDeactivated, identity.StatusActive, b.now()))
			},
		},
		{
			name: "the app is changed",
			remove: func(ctx context.Context) error {
				_, err := b.change(ctx, b.acme, b.app.Client.ID, b.app.Client.Revision, b.again)
				return err
			},
			undo: func(ctx context.Context) error {
				b.reads(ctx, t)
				return nil
			},
		},
	}
}

// reads reads the app as it is now.
func (b *raceBench) reads(ctx context.Context, t *testing.T) {
	t.Helper()
	app, err := b.registered(ctx, b.app.Client.ID)
	require.NoError(t, err)
	require.NotNil(t, app)
	b.app, b.again = *app, registrationBack(t, *app)
	b.again.Name = "Wiki " + strconv.FormatInt(app.Client.Revision, 10)
}

// meets runs the opening, and the removal from the moment the opening sends its statement after the nth. So each step of
// the one is met by the other. With an n past the last statement the opening is first.
func (b *raceBench) meets(n int, open, remove func() error) (opened, removed error) {
	begins := make(chan struct{})
	begin := sync.OnceFunc(func() { close(begins) })
	sent := 0
	b.cut.When(func(string) storetest.Fate {
		if sent++; sent > n {
			begin()
		}
		return storetest.Answered
	})
	defer b.cut.When(nil)
	var both sync.WaitGroup
	both.Go(func() {
		<-begins
		removed = remove()
	})
	both.Go(func() {
		defer begin()
		opened = open()
	})
	both.Wait()
	return opened, removed
}

// round has Alice open the app while a removal meets it at one step, and says whether it opened. Whichever came first,
// nobody is inside afterwards, and a code that was given out trades for nothing.
func (b *raceBench) round(ctx context.Context, t *testing.T, removal raceRemoval, n int) bool {
	t.Helper()
	ctx, done := context.WithTimeout(b.calls(ctx, b.alice, b.sid), raceWait)
	defer done()
	row := b.asks(ctx, t, b.app)
	var next string
	refused, removed := b.meets(n,
		func() (err error) { next, err = b.Decide(ctx, row.ID, 1, true); return err },
		func() error { return b.db.InTx(ctx, removal.remove) },
	)
	require.NoError(t, removed)
	require.Zero(t, b.live(ctx, t, b.app), "%s, from statement %d: they are inside, and nothing lets them", removal.name, n)
	if refused != nil {
		var said *identity.Refusal
		require.ErrorAs(t, refused, &said)
		require.Empty(t, next)
	} else {
		_, query := requestGoes(t, next)
		issued, err := b.Redeem(ctx, &b.app, query.Get("code"), requestBack, tokensVerifier)
		insideRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		require.Empty(t, issued)
	}
	require.NoError(t, removal.undo(ctx))
	b.exec(ctx, t, `DELETE FROM oidc_authorizations WHERE project_id = $1`, b.project(ctx))
	return refused == nil
}

// Whatever an opening hangs on is taken away while it is opened. Either the opening is refused, or its app session ends.
func TestARemovalAndAnOpeningAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newRaceBench(t)

	// steps are the statements of an opening that nobody meets.
	steps := 0
	b.cut.When(func(string) storetest.Fate { steps++; return storetest.Answered })
	_, err := b.Decide(ctx, b.asks(ctx, t, b.app).ID, 1, true)
	b.cut.When(nil)
	require.NoError(t, err)
	require.Equal(t, 1, b.live(ctx, t, b.app))

	removals := b.removals(t)
	opened := map[string]int{}
	for i := range raceRounds {
		removal, n := removals[i%len(removals)], i/len(removals)%(steps+1)
		if b.round(ctx, t, removal, n) {
			opened[removal.name]++
		}
		require.False(t, t.Failed(), "%s, from statement %d", removal.name, n)
	}
	for _, removal := range removals {
		assert.NotZero(t, opened[removal.name], "%s: the opening was never first", removal.name)
		assert.Less(t, opened[removal.name], raceRounds/len(removals), "%s: the opening was always first", removal.name)
	}
}
