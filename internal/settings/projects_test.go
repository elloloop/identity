package settings

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	contextStart = int64(1_000_000)
	contextKeep  = int64(60_000)

	hostColor = "#1a73e8"
	// contextPublicMail is the one domain that is a public mail provider's here.
	contextPublicMail = "webmail.example"
	// unreadable is a stored configuration that is no object.
	unreadable = `[]`
)

var errOthers = errors.New("the other sections do not read")

type contextMark struct{}

// contextScopes stands for the sections of a project this package does not read: it marks the context with the project
// they are of. Those of the project in broken do not read.
type contextScopes struct{ broken string }

func (*contextScopes) Forget(string) {}

func (s *contextScopes) Into(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == s.broken {
		return nil, errOthers
	}
	return context.WithValue(ctx, contextMark{}, projectID), nil
}

// contextWorld is a Service on a real database, whose server shows a colour and gives new projects two addresses more
// than the default. The clock is the test's.
type contextWorld struct {
	*Service
	db     *store.DB
	events *keysEvents
	others *contextScopes
	clock  *atomic.Int64
}

func newContextWorld(db *store.DB) *contextWorld {
	w := &contextWorld{db: db, events: &keysEvents{}, others: &contextScopes{}, clock: &atomic.Int64{}}
	w.clock.Store(contextStart)
	host := Defaults()
	host.Ways.MaxEmails = 7
	host.Look.Color = hostColor
	w.Service = New(Deps{
		DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: w.events, Seals: keysSeals{},
		Scopes: w.others, Host: host, KeepMs: contextKeep,
		LookFits:   func(identity.ProjectLook) error { return nil },
		PublicMail: func(domain string) bool { return domain == contextPublicMail },
		Record:     func(projectID, domain string) string { return "record of " + projectID + " for " + domain },
	})
	w.now = w.clock.Load
	return w
}

// configure stores a configuration for the project of ctx as another server would: this one is not told.
func (w *contextWorld) configure(ctx context.Context, t *testing.T, config string) {
	t.Helper()
	_, err := w.db.Exec(ctx, `UPDATE projects SET config_json = $2::jsonb, config_version = config_version + 1 WHERE id = $1`,
		identity.ProjectOf(ctx).ID, config)
	require.NoError(t, err)
}

func (w *contextWorld) suspend(ctx context.Context, t *testing.T) {
	t.Helper()
	_, err := w.db.Exec(ctx, `UPDATE projects SET status = 'suspended' WHERE id = $1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
}

// project adds a project with a configuration, and returns its context and its id.
func (w *contextWorld) project(t *testing.T, config string) (context.Context, string) {
	t.Helper()
	ctx := storetest.Project(t, w.db)
	w.configure(ctx, t, config)
	return ctx, identity.ProjectOf(ctx).ID
}

func asOperator(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Staff: true, Operator: true})
}

func TestEach(t *testing.T) {
	t.Parallel()
	errDo := errors.New("the work failed")
	// Each case has a database of its own: Each goes through every project there is.
	world := func(t *testing.T) *contextWorld {
		t.Helper()
		return newContextWorld(KeysDatabase(t))
	}

	t.Run("two projects, each with its own settings", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		_, first := w.project(t, `{"ways":{"max_emails":2}}`)
		ctx, second := w.project(t, `{"ways":{"max_emails":3}}`)
		// What this server remembers of the second is old by the time of the sweep.
		_, err := w.With(t.Context(), second)
		require.NoError(t, err)
		w.configure(ctx, t, `{"ways":{"max_emails":4}}`)

		got := map[string]int{}
		require.NoError(t, w.Each(t.Context(), func(ctx context.Context) error {
			project := identity.ProjectOf(ctx)
			got[project.ID] = project.Ways.MaxEmails
			assert.Equal(t, project.ID, ctx.Value(contextMark{}), "the other sections are the same project's")
			return nil
		}))
		assert.Equal(t, map[string]int{first: 2, second: 4}, got)
	})
	t.Run("the first fails and the second runs", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		w.project(t, `{}`)
		w.project(t, `{}`)
		var ran []string
		err := w.Each(t.Context(), func(ctx context.Context) error {
			ran = append(ran, identity.ProjectOf(ctx).ID)
			if len(ran) == 1 {
				return errDo
			}
			return nil
		})
		require.ErrorIs(t, err, errDo)
		require.Len(t, ran, 2)
		assert.Contains(t, err.Error(), ran[0])
		assert.NotContains(t, err.Error(), ran[1])
	})
	t.Run("settings that cannot be read", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		_, broken := w.project(t, unreadable)
		_, other := w.project(t, `{}`)
		_, half := w.project(t, `{}`)
		w.others.broken = half
		var ran []string
		err := w.Each(t.Context(), func(ctx context.Context) error {
			ran = append(ran, identity.ProjectOf(ctx).ID)
			return nil
		})
		require.ErrorIs(t, err, errOthers)
		assert.Contains(t, err.Error(), broken)
		assert.Contains(t, err.Error(), half)
		assert.Equal(t, []string{other}, ran)
	})
	t.Run("a suspended one is passed over", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx, _ := w.project(t, `{}`)
		w.suspend(ctx, t)
		_, live := w.project(t, `{}`)
		var ran []string
		require.NoError(t, w.Each(t.Context(), func(ctx context.Context) error {
			ran = append(ran, identity.ProjectOf(ctx).ID)
			return nil
		}))
		assert.Equal(t, []string{live}, ran)
	})
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, world(t).Each(t.Context(), func(context.Context) error { return errDo }))
	})
	t.Run("the context ends after the first", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		w.project(t, `{}`)
		w.project(t, `{}`)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ran := 0
		err := w.Each(ctx, func(context.Context) error {
			ran++
			cancel()
			return errDo
		})
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, errDo, "what failed before is told too")
		assert.Equal(t, 1, ran)

		err = w.Each(ctx, func(context.Context) error { return errDo })
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, errDo, "one that ended before runs nothing")
	})
}

func TestWith(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newContextWorld(db)
	other, _ := w.project(t, `{"ways":{"max_emails":9},"look":{"name":"Acme"}}`)

	t.Run("there", func(t *testing.T) {
		t.Parallel()
		_, id := w.project(t, `{"ways":{"max_emails":2},"look":{"source":"host_default","name":"Beta"}}`)
		caller := identity.Caller{UserID: "alice", Language: "de"}
		ctx, err := w.With(identity.WithCaller(t.Context(), caller), id)
		require.NoError(t, err)
		project := identity.ProjectOf(ctx)
		assert.Equal(t, id, project.ID)
		assert.Equal(t, 2, project.Ways.MaxEmails)
		assert.Equal(t, "Beta", project.Look.Name)
		assert.Equal(t, hostColor, project.Look.Color, "the look is the one people see")
		assert.Equal(t, id, ctx.Value(contextMark{}), "the other sections are the same project's")
		assert.Equal(t, caller, identity.CallerOf(ctx))
	})
	t.Run("in the place of another project", func(t *testing.T) {
		t.Parallel()
		_, id := w.project(t, `{"ways":{"max_emails":2}}`)
		ctx, err := w.With(other, identity.ProjectOf(other).ID)
		require.NoError(t, err)
		require.Equal(t, 9, identity.ProjectOf(ctx).Ways.MaxEmails)
		ctx, err = w.With(ctx, id)
		require.NoError(t, err)
		project := identity.ProjectOf(ctx)
		assert.Equal(t, id, project.ID)
		assert.Equal(t, 2, project.Ways.MaxEmails)
		assert.Empty(t, project.Look.Name)
		assert.Equal(t, id, ctx.Value(contextMark{}))
	})
	t.Run("one answer for not there, no id and suspended", func(t *testing.T) {
		t.Parallel()
		suspended, id := w.project(t, `{}`)
		w.suspend(suspended, t)
		_, want := w.With(t.Context(), "nobody")
		requireKeysRefusal(t, want, refusal.ProjectUnknown)
		for _, unknown := range []string{"", id} {
			ctx, err := w.With(t.Context(), unknown)
			assert.Equal(t, want, err)
			assert.Nil(t, ctx)
		}
		_, err := w.With(identity.WithCaller(t.Context(), identity.Caller{UserID: "alice", Staff: true}), id)
		assert.Equal(t, want, err, "staff who are no operator are not let in")
	})
	t.Run("suspended, for the operator", func(t *testing.T) {
		t.Parallel()
		suspended, id := w.project(t, `{"ways":{"max_emails":2}}`)
		w.suspend(suspended, t)
		ctx, err := w.With(asOperator(t.Context()), id)
		require.NoError(t, err)
		assert.Equal(t, 2, identity.ProjectOf(ctx).Ways.MaxEmails)
		_, err = w.With(t.Context(), id)
		requireKeysRefusal(t, err, refusal.ProjectUnknown)

		_, err = w.With(asOperator(t.Context()), "nobody")
		requireKeysRefusal(t, err, refusal.ProjectUnknown)
	})
	t.Run("settings that cannot be read are a fault and no refusal", func(t *testing.T) {
		t.Parallel()
		_, id := w.project(t, unreadable)
		_, err := w.With(t.Context(), id)
		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
		assert.Contains(t, err.Error(), id)
	})
	t.Run("the other sections cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		_, id := w.project(t, `{}`)
		w.others.broken = id
		ctx, err := w.With(t.Context(), id)
		require.ErrorIs(t, err, errOthers)
		assert.Nil(t, ctx)
	})
}

// countedWorld is a contextWorld that counts how often a project is read. At each read it calls while, if there is
// one, between the look at what is remembered and the answer of the database.
type countedWorld struct {
	*contextWorld
	reads atomic.Int64
	while func()
}

func newCountedWorld(t *testing.T) *countedWorld {
	t.Helper()
	cut := &storetest.Cut{}
	db, _ := storetest.New(t, cut.Into)
	w := &countedWorld{contextWorld: newContextWorld(db)}
	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, "FROM projects WHERE id") {
			w.reads.Add(1)
			if w.while != nil {
				w.while()
			}
		}
		return storetest.Answered
	})
	return w
}

func (w *countedWorld) maxEmails(ctx context.Context, t *testing.T, id string) int {
	t.Helper()
	k, err := w.find(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, k)
	return k.project.Ways.MaxEmails
}

func TestFind(t *testing.T) {
	t.Parallel()
	const before, after = `{"ways":{"max_emails":2}}`, `{"ways":{"max_emails":3}}`

	t.Run("read once within the time, and again after it", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		ctx, id := w.project(t, before)
		assert.Equal(t, 2, w.maxEmails(ctx, t, id))
		w.configure(ctx, t, after)
		w.clock.Add(contextKeep - 1)
		assert.Equal(t, 2, w.maxEmails(ctx, t, id))
		assert.EqualValues(t, 1, w.reads.Load())
		w.clock.Add(1)
		assert.Equal(t, 3, w.maxEmails(ctx, t, id))
		assert.EqualValues(t, 2, w.reads.Load())
	})
	t.Run("forgotten in between", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		ctx, id := w.project(t, before)
		assert.Equal(t, 2, w.maxEmails(ctx, t, id))
		w.configure(ctx, t, after)
		w.forget(id)
		assert.Equal(t, 3, w.maxEmails(ctx, t, id))
		assert.Equal(t, 3, w.maxEmails(ctx, t, id))
		assert.EqualValues(t, 2, w.reads.Load())
	})
	t.Run("forgotten while it is being read", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		ctx, id := w.project(t, before)
		w.while = func() { w.forget(id) }
		w.maxEmails(ctx, t, id)
		w.while = nil
		assert.Empty(t, w.remembered, "what was read may be from before the write")
		w.maxEmails(ctx, t, id)
		w.maxEmails(ctx, t, id)
		assert.EqualValues(t, 2, w.reads.Load())
	})
	t.Run("no such project asks each time", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		for range 3 {
			k, err := w.find(t.Context(), "nobody")
			require.NoError(t, err)
			assert.Nil(t, k)
		}
		assert.EqualValues(t, 3, w.reads.Load())
		assert.Empty(t, w.remembered)
	})
	t.Run("nothing is remembered with 0", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		w.keepMs = 0
		ctx, id := w.project(t, before)
		assert.Equal(t, 2, w.maxEmails(ctx, t, id))
		w.configure(ctx, t, after)
		assert.Equal(t, 3, w.maxEmails(ctx, t, id))
		assert.Empty(t, w.remembered)
	})
	t.Run("what a transaction reads is not remembered", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		ctx, id := w.project(t, before)
		undone := errors.New("undone")
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			w.configure(ctx, t, after)
			assert.Equal(t, 3, w.maxEmails(ctx, t, id))
			return undone
		})
		require.ErrorIs(t, err, undone)
		assert.Equal(t, 2, w.maxEmails(ctx, t, id))
	})
	t.Run("one whose time is over goes when another comes", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		ctx, old := w.project(t, before)
		_, id := w.project(t, before)
		w.maxEmails(ctx, t, old)
		w.clock.Add(contextKeep)
		w.maxEmails(ctx, t, id)
		assert.Len(t, w.remembered, 1)
		assert.Contains(t, w.remembered, id)
	})
	t.Run("the database does not answer", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		_, id := w.project(t, before)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		k, err := w.find(ctx, id)
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, k)
	})
	t.Run("many at once", func(t *testing.T) {
		t.Parallel()
		w := newCountedWorld(t)
		_, first := w.project(t, before)
		_, second := w.project(t, after)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 60 {
			wg.Go(func() {
				<-start
				id, want := first, 2
				if i%2 == 1 {
					id, want = second, 3
				}
				if i%10 == 0 {
					w.forget(id)
				}
				k, err := w.find(t.Context(), id)
				if assert.NoError(t, err) && assert.NotNil(t, k) {
					assert.Equal(t, id, k.project.ID)
					assert.Equal(t, want, k.project.Ways.MaxEmails)
				}
			})
		}
		close(start)
		wg.Wait()
	})
}

func TestKnownOf(t *testing.T) {
	t.Parallel()
	host := Defaults()
	host.Look.Color = hostColor
	s := &Service{host: host, keepMs: contextKeep, now: func() int64 { return contextStart }}

	t.Run("its own values", func(t *testing.T) {
		t.Parallel()
		k, err := s.knownOf(store.ProjectRow{ID: "project-1", Status: "active", ConfigJSON: `{"ways":{"max_emails":2},"look":{"name":"Beta"}}`})
		require.NoError(t, err)
		assert.Equal(t, "project-1", k.project.ID)
		assert.Equal(t, 2, k.project.Ways.MaxEmails)
		assert.Equal(t, "Beta", k.project.Look.Name)
		assert.Empty(t, k.project.Look.Color, "nothing of the server's")
		assert.Equal(t, k.own, k.project.Look)
		assert.True(t, k.live)
		assert.Equal(t, contextStart+contextKeep, k.untilMs)
	})
	t.Run("the server's look where the source says so", func(t *testing.T) {
		t.Parallel()
		k, err := s.knownOf(store.ProjectRow{ID: "project-1", Status: "active", ConfigJSON: `{"look":{"source":"host_default","name":"Beta"}}`})
		require.NoError(t, err)
		assert.Equal(t, "Beta", k.project.Look.Name)
		assert.Equal(t, hostColor, k.project.Look.Color)
		assert.Empty(t, k.own.Color)
	})
	t.Run("passwords, on a server that takes none", func(t *testing.T) {
		t.Parallel()
		row := store.ProjectRow{
			ID: "project-1", Status: "active",
			ConfigJSON: `{"ways":{"allowed":["email_code","password","passkey"],"basic_auth":"tenant_password_too"}}`,
		}
		k, err := s.knownOf(row)
		require.NoError(t, err)
		assert.Equal(t, []string{"email_code", "password", "passkey"}, k.project.Ways.Allowed)
		assert.Equal(t, "tenant_password_too", k.project.Ways.BasicAuth)

		without := &Service{host: host, keepMs: contextKeep, now: s.now, noPasswords: true}
		k, err = without.knownOf(row)
		require.NoError(t, err)
		assert.Equal(t, []string{"email_code", "passkey"}, k.project.Ways.Allowed)
		assert.Equal(t, "app_passwords", k.project.Ways.BasicAuth, "nor does one serve a mail program")
	})
	t.Run("suspended", func(t *testing.T) {
		t.Parallel()
		k, err := s.knownOf(store.ProjectRow{ID: "project-1", Status: "suspended", ConfigJSON: `{}`})
		require.NoError(t, err)
		assert.False(t, k.live)
	})
	t.Run("settings that cannot be read", func(t *testing.T) {
		t.Parallel()
		k, err := s.knownOf(store.ProjectRow{ID: "project-1", Status: "active", ConfigJSON: unreadable})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "project-1")
		assert.Nil(t, k)
	})
}

func TestForget(t *testing.T) {
	t.Parallel()
	w := newCountedWorld(t)
	ctx, id := w.project(t, `{"ways":{"max_emails":2}}`)
	_, other := w.project(t, `{"ways":{"max_emails":5}}`)
	w.maxEmails(ctx, t, id)
	w.maxEmails(ctx, t, other)
	w.configure(ctx, t, `{"ways":{"max_emails":3}}`)

	w.forget("nobody")
	assert.Equal(t, 2, w.maxEmails(ctx, t, id), "one that is not there takes nothing else away")
	w.forget(id)
	assert.Equal(t, 3, w.maxEmails(ctx, t, id))
	assert.Equal(t, 5, w.maxEmails(ctx, t, other))
	assert.EqualValues(t, 3, w.reads.Load(), "the other one is still remembered")
}

func TestHold(t *testing.T) {
	t.Parallel()
	// The transactions below are open within each other, so they need connections nobody else waits for.
	db, _ := storetest.New(t, func(config *pgxpool.Config) { config.MaxConns = 8 })

	t.Run("a write of a moment ago, although others are remembered", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{"ways":{"max_emails":2}}`)
		_, err := w.With(ctx, id)
		require.NoError(t, err)
		w.configure(ctx, t, `{"ways":{"max_emails":3}}`)

		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			held, err := w.Hold(ctx)
			require.NoError(t, err)
			assert.Equal(t, id, identity.ProjectOf(held).ID)
			assert.Equal(t, 3, identity.ProjectOf(held).Ways.MaxEmails)
			assert.True(t, store.Inside(held))
			return nil
		}))
		now, err := w.With(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, 2, identity.ProjectOf(now).Ways.MaxEmails, "what is remembered is neither asked nor changed")
	})
	t.Run("two hold at once, and a write waits for both", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, `{}`)
		// writeWaits tries the lock of a write in a transaction of its own, without waiting for it.
		writeWaits := func() bool {
			err := db.InTx(ctx, func(ctx context.Context) error {
				_, err := db.Exec(ctx, `SELECT 1 FROM projects WHERE id = $1 FOR NO KEY UPDATE NOWAIT`, id)
				return err
			})
			var failed *pgconn.PgError
			if errors.As(err, &failed) && failed.Code == "55P03" {
				return true
			}
			require.NoError(t, err)
			return false
		}
		assert.False(t, writeWaits())
		require.NoError(t, db.InTx(ctx, func(first context.Context) error {
			_, err := w.Hold(first)
			require.NoError(t, err)
			// It begins outside the first, on another connection, and gives up rather than wait for it.
			limited, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			require.NoError(t, db.InTx(limited, func(second context.Context) error {
				_, err := w.Hold(second)
				require.NoError(t, err)
				assert.True(t, writeWaits())
				return nil
			}))
			assert.True(t, writeWaits(), "the first still holds them")
			return nil
		}))
		assert.False(t, writeWaits())
	})
	t.Run("outside a transaction", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, _ := w.project(t, `{}`)
		held, err := w.Hold(ctx)
		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused, "it is a fault of ours")
		assert.Nil(t, held)
	})
	t.Run("suspended", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, _ := w.project(t, `{"ways":{"max_emails":2}}`)
		w.suspend(ctx, t)
		err := db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.Hold(ctx)
			return err
		})
		requireKeysRefusal(t, err, refusal.ProjectUnknown)
		require.NoError(t, db.InTx(asOperator(ctx), func(ctx context.Context) error {
			held, err := w.Hold(ctx)
			require.NoError(t, err)
			assert.Equal(t, 2, identity.ProjectOf(held).Ways.MaxEmails)
			return nil
		}), "the operator still works in it")
	})
	t.Run("not there", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx := identity.WithProject(t.Context(), identity.Project{ID: "nobody"})
		err := db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.Hold(ctx)
			return err
		})
		requireKeysRefusal(t, err, refusal.ProjectUnknown)
	})
	t.Run("settings that cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newContextWorld(db)
		ctx, id := w.project(t, unreadable)
		err := db.InTx(ctx, func(ctx context.Context) error {
			_, err := w.Hold(ctx)
			return err
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), id)
	})
}

func TestOwnLook(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newContextWorld(db)

	t.Run("nothing of the server's in it", func(t *testing.T) {
		t.Parallel()
		_, id := w.project(t, `{"look":{"source":"host_default","name":"Beta"}}`)
		ctx, err := w.With(t.Context(), id)
		require.NoError(t, err)
		require.Equal(t, hostColor, identity.ProjectOf(ctx).Look.Color)
		own, err := w.OwnLook(ctx)
		require.NoError(t, err)
		assert.Equal(t, SourceHost, own.Source)
		assert.Equal(t, "Beta", own.Name)
		assert.Empty(t, own.Color)
	})
	t.Run("not there", func(t *testing.T) {
		t.Parallel()
		_, err := w.OwnLook(identity.WithProject(t.Context(), identity.Project{ID: "nobody"}))
		requireKeysRefusal(t, err, refusal.ProjectUnknown)
	})
	t.Run("settings that cannot be read", func(t *testing.T) {
		t.Parallel()
		ctx, id := w.project(t, unreadable)
		_, err := w.OwnLook(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), id)
	})
}

func TestProves(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	w := newContextWorld(db)
	ctx, id := w.project(t, `{}`)
	other, otherID := w.project(t, `{}`)
	// A name belongs to one project of the whole server, and other tests share the database.
	domain := id + ".example"
	for name, verifiedAt := range map[string]int64{strings.ToUpper(domain): contextStart, "new-" + domain: 0} {
		_, err := db.Exec(ctx, `INSERT INTO project_auth_domains (id, project_id, hostname, verified_at_ms, created_at_ms) VALUES ($1, $2, $1, $3, $4)`,
			name, id, verifiedAt, contextStart)
		require.NoError(t, err)
	}

	for _, tc := range []struct {
		name, domain string
		want         bool
	}{
		{name: "verified", domain: domain, want: true},
		{name: "in capitals", domain: strings.ToUpper(domain), want: true},
		{name: "below one", domain: "mail.eu." + domain, want: true},
		{name: "above one", domain: "example"},
		{name: "one that ends in the same letters", domain: "not" + domain},
		{name: "there and not verified", domain: "new-" + domain},
		{name: "not there", domain: "beta.example"},
		{name: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ok, record, err := w.Proves(ctx, tc.domain)
			require.NoError(t, err)
			assert.Equal(t, tc.want, ok)
			assert.Equal(t, w.record(id, strings.ToLower(tc.domain)), record, "it is there whether or not the domain is the project's")
		})
	}
	t.Run("another project", func(t *testing.T) {
		t.Parallel()
		ok, record, err := w.Proves(other, domain)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Equal(t, w.record(otherID, domain), record)
		assert.NotEqual(t, w.record(id, domain), record)
	})
	t.Run("the database does not answer", func(t *testing.T) {
		t.Parallel()
		ended, cancel := context.WithCancel(ctx)
		cancel()
		ok, _, err := w.Proves(ended, domain)
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, ok)
	})
}
