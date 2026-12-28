package apps

import (
	"context"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// mineTwoSteps is the rule of a company that asks for two steps.
const mineTwoSteps = `{"two_steps":true}`

// minePlaces says that every session opens these places, or fails with fault.
type minePlaces struct {
	identity.Sessions
	places []identity.Place
	fault  error
}

func (p *minePlaces) Places(context.Context, string) ([]identity.Place, identity.Missing, error) {
	return p.places, nil, p.fault
}

// minePeople says that everybody is of one kind.
type minePeople struct {
	People
	kind string
}

func (p minePeople) Standing(context.Context, string) (identity.Claims, error) {
	return identity.Claims{Kind: p.kind, Role: identity.RoleMember}, nil
}

// mineBench is Alice, a member of Acme and of Beta, signed in with a code to each address of theirs.
type mineBench struct {
	*insideBench
	places     *minePlaces
	alice      insideHuman
	sid        string
	acme, beta string
}

// newMineBench returns the service, and the context of a call of Alice's.
func newMineBench(t *testing.T, change ...func(*pgxpool.Config)) (*mineBench, context.Context) {
	t.Helper()
	inside, ctx := newInsideBench(t, change...)
	b := &mineBench{insideBench: inside, places: &minePlaces{}}
	b.d.Sessions = b.places
	b.alice = b.person(ctx, t, "alice")
	b.acme, b.beta = b.company(ctx, t, "Acme", "acme.example"), b.company(ctx, t, "Beta", "beta.example")
	atAcme := b.joins(ctx, t, b.alice, b.acme, identity.RoleAdmin, "alice@acme.example")
	atBeta := b.joins(ctx, t, b.alice, b.beta, identity.RoleMember, "alice@beta.example")
	b.sid = b.session(ctx, t, b.alice, b.alice.home, atAcme.address, atBeta.address)
	b.places.places = []identity.Place{{TenantID: b.acme, Name: "Acme"}, {TenantID: b.beta, Name: "Beta"}}
	return b, mineMarks(b.calls(ctx, b.alice, b.sid), "marks.example.com")
}

// mineMarks is a call in the project once it takes marks from these hosts and no other.
func mineMarks(ctx context.Context, hosts ...string) context.Context {
	project := identity.ProjectOf(ctx)
	project.Look.LogoHosts = hosts
	return identity.WithProject(ctx, project)
}

// mineNamed gives an app a name and a place to start.
func mineNamed(name string) func(*Registered) {
	return func(app *Registered) {
		app.Client.Name = name
		app.App.LaunchURL = "https://apps.example.com/" + url.PathEscape(name)
		app.App.LogoURL = "https://marks.example.com/" + url.PathEscape(name) + ".png"
	}
}

// mineNames are the names of apps, in their order.
func mineNames(apps []MyApp) []string {
	names := make([]string, len(apps))
	for i, app := range apps {
		names[i] = app.Name
	}
	return names
}

func TestMine(t *testing.T) {
	t.Parallel()

	t.Run("the project's and two companies'", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		ledger := b.app(ctx, t, b.beta, mineNamed("Ledger"))
		board := b.app(ctx, t, b.acme, mineNamed("Board"), insideFor(
			identity.AppAccess{WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Editor"},
			identity.AppAccess{WhoKind: WhoEveryone, AppRole: "Viewer"},
		))
		wiki := b.app(ctx, t, "", mineNamed("Wiki"))

		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		shown := func(app Registered, company, role string) MyApp {
			return MyApp{
				ClientID: app.Client.ID, Name: app.Client.Name, LogoURL: app.App.LogoURL, LaunchURL: app.App.LaunchURL,
				TenantID: app.App.TenantID, TenantName: company, AppRole: role,
			}
		}
		assert.Equal(t, []MyApp{shown(wiki, "", "Viewer"), shown(board, "Acme", "Editor"), shown(ledger, "Beta", "Viewer")}, mine)
	})

	t.Run("a mark on a host that the project names no longer", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, "", mineNamed("Wiki"))
		b.app(ctx, t, b.acme, mineNamed("Board"), func(app *Registered) { app.App.LogoURL = "https://pictures.example.com/board.png" })

		for name, c := range map[string]struct {
			hosts []string
			marks []string
		}{
			"both":    {[]string{"marks.example.com", "pictures.example.com"}, []string{"https://marks.example.com/Wiki.png", "https://pictures.example.com/board.png"}},
			"one":     {[]string{"pictures.example.com"}, []string{"", "https://pictures.example.com/board.png"}},
			"another": {[]string{"example.com"}, []string{"", ""}},
			"none":    {nil, []string{"", ""}},
		} {
			mine, err := b.Mine(mineMarks(ctx, c.hosts...))
			require.NoError(t, err)
			require.Equal(t, []string{"Wiki", "Board"}, mineNames(mine), "the app is listed all the same")
			assert.Equal(t, c.marks, []string{mine[0].LogoURL, mine[1].LogoURL}, name)
		}
	})

	t.Run("one that needs a step says which", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.passkey(ctx, t, b.alice.id)
		b.rule(ctx, t, b.beta, mineTwoSteps)
		ledger := b.app(ctx, t, b.beta, mineNamed("Ledger"))

		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		require.Len(t, mine, 1)
		assert.Equal(t, door.MoreProofNeeded, mine[0].Door)
		assert.Equal(t, "Viewer", mine[0].AppRole)
		require.Len(t, mine[0].Missing, 1)
		assert.Contains(t, mine[0].Missing[0], identity.Need{Way: identity.WayPasskey})
		assert.Equal(t, b.shown(ctx, t, ledger, b.alice, b.sid).Missing, mine[0].Missing)
	})

	t.Run("an app that asks for more than its owner's door says so too", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, "", mineNamed("Payroll"), func(app *Registered) { app.App.TwoSteps = true })

		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		require.Len(t, mine, 1)
		assert.Empty(t, mine[0].Door, "the door of the project is open")
		assert.NotEmpty(t, mine[0].Missing)
	})

	t.Run("what is not listed", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, "", mineNamed("Wiki"))
		b.app(ctx, t, b.acme, mineNamed("No line that fits"), insideFor(
			identity.AppAccess{WhoKind: WhoGroup, Who: b.group(ctx, t, b.acme, "writers"), AppRole: "Editor"}))
		b.app(ctx, t, b.acme, mineNamed("No line"), insideFor())
		b.app(ctx, t, b.acme, func(app *Registered) { app.Client.Name = "No place to start" })
		b.app(ctx, t, b.acme, mineNamed("Switched off"), func(app *Registered) { app.Client.Disabled = true })
		b.app(ctx, t, b.company(ctx, t, "Gamma", "gamma.example"), mineNamed("Somebody else's"))

		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		assert.Equal(t, []string{"Wiki"}, mineNames(mine))
	})

	t.Run("a place that is paused or suspended", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, "", mineNamed("Wiki"))
		b.app(ctx, t, b.acme, mineNamed("Board"))
		b.app(ctx, t, b.beta, mineNamed("Ledger"))
		b.places.places[0].Paused, b.places.places[1].Suspended = true, true

		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		assert.Equal(t, []string{"Wiki"}, mineNames(mine))
	})

	t.Run("a place that was paused after the list of places was read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, b.acme, mineNamed("Board"))
		b.exec(ctx, t, `UPDATE tenant_memberships SET status = 'paused', paused_reason = 'address_suspended'
			WHERE project_id = $1 AND tenant_id = $2`, identity.ProjectOf(ctx).ID, b.acme)

		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		assert.Empty(t, mine)
	})

	t.Run("a session of one company sees that one's only", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, "", mineNamed("Wiki"))
		b.app(ctx, t, b.acme, mineNamed("Board"))
		b.app(ctx, t, b.beta, mineNamed("Ledger"))
		b.places.places = b.places.places[:1]
		caller := identity.CallerOf(ctx)
		caller.Claims.Opens = identity.OpensTenants

		mine, err := b.Mine(identity.WithCaller(ctx, caller))
		require.NoError(t, err)
		assert.Equal(t, []string{"Board"}, mineNames(mine))
	})

	t.Run("a child sees none", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, "", mineNamed("Wiki"))
		b.d.People = minePeople{kind: identity.ClaimChild}

		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		assert.Empty(t, mine)
	})

	t.Run("nobody has an app yet", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		mine, err := b.Mine(ctx)
		require.NoError(t, err)
		assert.Empty(t, mine)
	})

	t.Run("as many reads for thirty apps as for three", func(t *testing.T) {
		t.Parallel()
		var sent atomic.Int64
		cut := &storetest.Cut{}
		cut.When(func(string) storetest.Fate {
			sent.Add(1)
			return storetest.Answered
		})
		b, ctx := newMineBench(t, cut.Into)
		reads := func(apps int) int64 {
			before := sent.Load()
			mine, err := b.Mine(ctx)
			require.NoError(t, err)
			require.Len(t, mine, apps)
			return sent.Load() - before
		}
		owners := []string{"", b.acme, b.beta}
		add := func(from, to int) {
			for n := from; n < to; n++ {
				b.app(ctx, t, owners[n%len(owners)], mineNamed("App "+strconv.Itoa(n)))
			}
		}
		add(0, 3)
		three := reads(3)
		add(3, 30)
		assert.Equal(t, three, reads(30))
	})

	t.Run("places or companies that cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newMineBench(t)
		b.app(ctx, t, b.acme, mineNamed("Board"))
		b.looks.fault = errInside
		_, err := b.Mine(ctx)
		require.ErrorIs(t, err, errInside, "a list with a gap would say that an app is gone")

		b.places.fault = errInside
		_, err = b.Mine(ctx)
		require.ErrorIs(t, err, errInside)
	})
}

func TestInOrder(t *testing.T) {
	t.Parallel()
	app := func(tenantID, company, name, id string) MyApp {
		return MyApp{TenantID: tenantID, TenantName: company, Name: name, ClientID: id}
	}
	for _, c := range []struct {
		name string
		want []MyApp
	}{
		{"the project's first", []MyApp{app("", "", "Wiki", "1"), app("t1", "Acme", "Board", "2")}},
		{"a company with no name after the project", []MyApp{app("", "", "Wiki", "1"), app("t1", "", "Board", "2")}},
		{"two companies", []MyApp{app("t2", "Acme", "Wiki", "1"), app("t1", "Beta", "Board", "2")}},
		{"two companies of one name do not mix", []MyApp{
			app("t1", "Acme", "Board", "1"), app("t1", "Acme", "Wiki", "2"), app("t2", "Acme", "Ledger", "3"),
		}},
		{"one name in two cases", []MyApp{app("t1", "Acme", "board", "1"), app("t1", "Acme", "Board", "2"), app("t1", "Acme", "Ledger", "3")}},
		{"two apps with one name", []MyApp{app("", "", "Wiki", "1"), app("", "", "Wiki", "2")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for turn := range c.want {
				// Whatever order they come in, they leave in one.
				mixed := append(append([]MyApp{}, c.want[turn:]...), c.want[:turn]...)
				inOrder(mixed)
				assert.Equal(t, c.want, mixed)
			}
		})
	}
}
