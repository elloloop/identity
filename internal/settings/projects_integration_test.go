package settings_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const contextKeepMs = 60_000

type scopeMark struct{}

// markedScopes stands for the sections of a project the settings package does not read: it marks the context with the
// project they are of.
type markedScopes struct{}

func (markedScopes) Forget(string) {}

func (markedScopes) Into(ctx context.Context, projectID string) (context.Context, error) {
	return context.WithValue(ctx, scopeMark{}, projectID), nil
}

// contextServer is one server of a host: its settings, and the clock they go by.
type contextServer struct {
	*settings.Service
	nowMs atomic.Int64
}

func newContextServer(db *store.DB) *contextServer {
	server := &contextServer{Service: settings.New(settings.Deps{
		DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: auditedKeys{},
		Scopes: markedScopes{}, Host: settings.Defaults(), KeepMs: contextKeepMs,
		LookFits: func(identity.ProjectLook) error { return nil },
		Record:   func(string, string) string { return "" },
	})}
	server.nowMs.Store(identity.NowMs())
	settings.KeysClock(server.Service, server.nowMs.Load)
	return server
}

// oneConnection returns a database of t's own over a single connection: whoever keeps it while something else wants
// one waits for ever.
func oneConnection(t *testing.T) *store.DB {
	t.Helper()
	config, err := pgxpool.ParseConfig(storetest.DSN(t))
	require.NoError(t, err)
	config.PrepareConn = store.PrepareConn
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return store.New(pool)
}

func TestEachGoesThroughEveryProject(t *testing.T) {
	t.Parallel()
	const projects, suspended, unreadable, failing = 250, "project-007", "project-100", "project-003"
	db := oneConnection(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	_, err := db.Exec(identity.WithProject(ctx, identity.Project{ID: "project-001"}), `
		INSERT INTO projects (id, storage_scope_id, name, status, config_json, created_at_ms, updated_at_ms)
		SELECT id, id, 'Acme', CASE id WHEN $2 THEN 'suspended' ELSE 'active' END,
			CASE id WHEN $3 THEN '[]'::jsonb ELSE jsonb_build_object('ways', jsonb_build_object('max_emails', n)) END, 1, 1
		FROM (SELECT n, 'project-' || lpad(n::text, 3, '0') AS id FROM generate_series(1, $1::int) n) made`,
		projects, suspended, unreadable)
	require.NoError(t, err)
	want := map[string]int{}
	for n := 1; n <= projects; n++ {
		if id := fmt.Sprintf("project-%03d", n); id != suspended && id != unreadable {
			want[id] = n
		}
	}
	server := newContextServer(db)
	errDo := errors.New("the work failed")

	got, calls := map[string]int{}, 0
	err = server.Each(ctx, func(ctx context.Context) error {
		calls++
		project := identity.ProjectOf(ctx)
		got[project.ID] = project.Ways.MaxEmails
		assert.Equal(t, project.ID, ctx.Value(scopeMark{}))
		assert.False(t, store.Inside(ctx))
		var one int
		if err := db.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil { // It would wait for a transaction left open.
			return err
		}
		if project.ID == failing {
			return errDo
		}
		return nil
	})
	require.ErrorIs(t, err, errDo)
	assert.Contains(t, err.Error(), failing)
	assert.Contains(t, err.Error(), unreadable)
	assert.NotContains(t, err.Error(), suspended)
	assert.Equal(t, want, got, "each has its own settings")
	assert.Equal(t, len(want), calls, "and none comes twice")

	calls = 0
	ended, end := context.WithCancel(ctx)
	defer end()
	err = server.Each(ended, func(context.Context) error {
		calls++
		if calls == 3 {
			end()
		}
		return nil
	})
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 3, calls)
}

func TestAProjectNeverSeesAnother(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	// The settings of one state belong together: two numbers of the ways, and the name in the look.
	configOf := func(name string, n int) string {
		return fmt.Sprintf(`{"ways":{"max_emails":%d,"max_phones":%d},"look":{"name":"%s %d"}}`, n, n, name, n)
	}
	whole := func(project identity.Project, name string) bool {
		n := project.Ways.MaxEmails
		return project.Ways.MaxPhones == n && project.Look.Name == fmt.Sprintf("%s %d", name, n)
	}
	server, other := newContextServer(db), newContextServer(db)
	first := identity.ProjectOf(storetest.Project(t, db)).ID
	second := identity.ProjectOf(storetest.Project(t, db)).ID
	saved, err := server.Save(t.Context(), first, 0, configOf("Acme", 1))
	require.NoError(t, err)
	_, err = server.Save(t.Context(), second, 0, configOf("Beta", 9))
	require.NoError(t, err)

	ctx, err := server.With(t.Context(), first)
	require.NoError(t, err)
	require.True(t, whole(identity.ProjectOf(ctx), "Acme"))
	ctx, err = server.With(ctx, second)
	require.NoError(t, err)
	assert.Equal(t, second, identity.ProjectOf(ctx).ID)
	assert.True(t, whole(identity.ProjectOf(ctx), "Beta"))
	assert.Equal(t, second, ctx.Value(scopeMark{}))
	_, err = other.With(t.Context(), first) // It remembers what is there before the saves below.
	require.NoError(t, err)

	const askers, last = 100, 8
	start, done := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	for range askers {
		wg.Go(func() {
			<-start
			for {
				ctx, err := server.With(t.Context(), first)
				if !assert.NoError(t, err) || !assert.True(t, whole(identity.ProjectOf(ctx), "Acme")) {
					return
				}
				ctx, err = server.With(ctx, second)
				if !assert.NoError(t, err) || !assert.True(t, whole(identity.ProjectOf(ctx), "Beta")) ||
					!assert.Equal(t, second, ctx.Value(scopeMark{})) {
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		})
	}
	close(start)
	for n := 2; n <= last && err == nil; n++ {
		saved, err = server.Save(t.Context(), first, saved.Version, configOf("Acme", n))
	}
	close(done)
	wg.Wait()
	require.NoError(t, err)

	ctx, err = server.With(t.Context(), first)
	require.NoError(t, err)
	assert.Equal(t, last, identity.ProjectOf(ctx).Ways.MaxEmails, "the server that saved has it at once")
	other.nowMs.Add(contextKeepMs)
	ctx, err = other.With(t.Context(), first)
	require.NoError(t, err)
	assert.Equal(t, last, identity.ProjectOf(ctx).Ways.MaxEmails, "another has it once its time is over")
	assert.True(t, whole(identity.ProjectOf(ctx), "Acme"))
}
