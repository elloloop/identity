package settings_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	waysPasskeyRule  = `{"ways":["passkey"]}`
	waysPasswordRule = `{"ways":["password"]}`
)

// waysLines stands for the area that keeps the audit list. It writes into the real one, in the transaction it is called
// in, so a write that is undone leaves no line.
type waysLines struct {
	identity.Events
	lines *store.AuditEvents
}

func (e waysLines) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	for i := range lines {
		lines[i].ID, lines[i].ProjectID, lines[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, identity.NowMs()
	}
	return e.lines.Insert(ctx, lines)
}

// waysServer is a server that keeps the settings of its projects in db, and remembers them for a while.
func waysServer(db *store.DB) *settings.Service {
	return settings.New(settings.Deps{
		DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: waysLines{lines: store.NewAuditEvents(db)},
		Seals: settings.KeysSeals(), Scopes: noScopes{}, Host: settings.Defaults(), KeepMs: contextKeepMs,
		LookFits: func(identity.ProjectLook) error { return nil },
		Record:   func(string, string) string { return "" },
	})
}

// waysWithout is the configuration of a project that allows every way but these.
func waysWithout(t *testing.T, ways ...string) string {
	t.Helper()
	sections := settings.Defaults()
	sections.Ways.Allowed = slices.DeleteFunc(sections.Ways.Allowed, func(way string) bool { return slices.Contains(ways, way) })
	config, err := settings.Write(`{}`, sections)
	require.NoError(t, err)
	return config
}

// waysCompany adds a company to the project of ctx, and returns its id. It sets no rule.
func waysCompany(ctx context.Context, t *testing.T, db *store.DB) string {
	t.Helper()
	id := identity.NewID()
	_, err := db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, 'Acme', 'claimed', 1, 1)`,
		id, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	return id
}

// waysStoreRule gives a company of the project of ctx a rule for its members.
func waysStoreRule(ctx context.Context, db *store.DB, tenantID, members string) error {
	_, err := db.Exec(ctx, `
		INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, $2, $3::jsonb, '{}', 1, 'alice', 1)
		ON CONFLICT (project_id, tenant_id) DO UPDATE SET members = excluded.members, version = tenant_rules.version + 1`,
		identity.ProjectOf(ctx).ID, tenantID, members)
	return err
}

// waysStored is the project of ctx as it is stored.
func waysStored(ctx context.Context, t *testing.T, db *store.DB) store.ProjectRow {
	t.Helper()
	row, err := store.NewProjects(db).ByID(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return *row
}

func TestAWayIsTurnedOff(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	id := identity.ProjectOf(ctx).ID
	server, audit := waysServer(db), store.NewAuditEvents(db)
	asks := waysCompany(ctx, t, db)
	require.NoError(t, waysStoreRule(ctx, db, asks, waysPasskeyRule))
	waysCompany(ctx, t, db)
	allowed := func() []string {
		now, err := server.With(t.Context(), id)
		require.NoError(t, err)
		return identity.ProjectOf(now).Ways.Allowed
	}
	require.Contains(t, allowed(), identity.WayPhoneCode)

	saved, err := server.Save(t.Context(), id, 0, waysWithout(t, identity.WayPhoneCode))
	require.NoError(t, err)
	assert.EqualValues(t, 1, saved.Version)
	assert.NotContains(t, allowed(), identity.WayPhoneCode, "at once, although the settings from before were remembered")
	lines, err := audit.Page(ctx, store.ProjectAuditFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, lines, 1)
	assert.Equal(t, id, lines[0].Target)
	assert.JSONEq(t, `{"settings":["ways.allowed"]}`, string(lines[0].Details), "the name of what changed, and no value")

	before, next := waysStored(ctx, t, db), waysWithout(t, identity.WayPhoneCode, identity.WayPasskey)
	_, err = server.Save(t.Context(), id, saved.Version, next)
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
	assert.Equal(t, refusal.SettingShutsOut, refused.Reason)
	assert.Contains(t, refused.Say, "leave a company that", "the one that asks for a passkey, and not the other")
	shut, err := server.Try(t.Context(), id, saved.Version, next)
	require.NoError(t, err)
	assert.Equal(t, 1, shut)
	assert.Equal(t, before, waysStored(ctx, t, db))
	assert.Contains(t, allowed(), identity.WayPasskey)
	after, err := audit.Page(ctx, store.ProjectAuditFilter{Limit: 10})
	require.NoError(t, err)
	assert.Equal(t, lines, after, "what is refused leaves no line")

	require.NoError(t, waysStoreRule(ctx, db, asks, waysPasswordRule))
	saved, err = server.Save(t.Context(), id, saved.Version, next)
	require.NoError(t, err)
	assert.EqualValues(t, 2, saved.Version)
	assert.NotContains(t, allowed(), identity.WayPasskey)
	after, err = audit.Page(ctx, store.ProjectAuditFilter{Limit: 10})
	require.NoError(t, err)
	assert.Len(t, after, 2)
}

// waysTogether runs both at the same moment and returns the error of each.
func waysTogether(first, second func() error) [2]error {
	var failed [2]error
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, do := range []func() error{first, second} {
		wg.Go(func() {
			<-start
			failed[i] = do()
		})
	}
	close(start)
	wg.Wait()
	return failed
}

func TestTwoSavesAtOnce(t *testing.T) {
	t.Parallel()
	const rounds = 20
	db, _ := storetest.New(t, func(config *pgxpool.Config) { config.MaxConns = 8 })
	server := waysServer(db)

	t.Run("two writes of one version", func(t *testing.T) {
		t.Parallel()
		without := []string{waysWithout(t, identity.WayPhoneCode), waysWithout(t, identity.WayPassword)}
		save := func(ctx context.Context, next string) func() error {
			return func() error {
				_, err := server.Save(ctx, identity.ProjectOf(ctx).ID, 0, next)
				return err
			}
		}
		for round := range rounds {
			ctx := storetest.Project(t, db)
			failed := waysTogether(save(ctx, without[0]), save(ctx, without[1]))
			won := 0
			if failed[0] != nil {
				won = 1
			}
			require.NoError(t, failed[won], "round %d: one is saved", round)
			require.ErrorIs(t, failed[1-won], settings.ErrConflict, "round %d", round)
			row := waysStored(ctx, t, db)
			assert.EqualValues(t, 1, row.ConfigVersion)
			assert.JSONEq(t, without[won], row.ConfigJSON, "round %d: all of the one, and nothing of the other", round)
		}
		var refused *identity.Refusal
		require.ErrorAs(t, settings.ErrConflict, &refused)
		assert.Equal(t, connect.CodeAborted, refused.Code)
	})
	t.Run("a way taken away beside a rule that asks for it", func(t *testing.T) {
		t.Parallel()
		next, errUnmet := waysWithout(t, identity.WayPasskey), errors.New("nobody could come in")
		rule, err := door.Read(json.RawMessage(waysPasskeyRule))
		require.NoError(t, err)
		for round := range rounds {
			ctx := storetest.Project(t, db)
			company := waysCompany(ctx, t, db)
			failed := waysTogether(func() error {
				_, err := server.Save(ctx, identity.ProjectOf(ctx).ID, 0, next)
				return err
			}, func() error {
				return db.InTx(ctx, func(ctx context.Context) error {
					ctx, err := server.Hold(ctx)
					if err != nil {
						return err
					}
					if !door.CanBeMet(rule, identity.ProjectOf(ctx).Ways) {
						return errUnmet
					}
					return waysStoreRule(ctx, db, company, waysPasskeyRule)
				})
			})
			var refused *identity.Refusal
			switch {
			case failed[0] == nil:
				require.ErrorIs(t, failed[1], errUnmet, "round %d: the setting is saved, so the rule is refused", round)
			case errors.As(failed[0], &refused):
				require.Equal(t, refusal.SettingShutsOut, refused.Reason, "round %d", round)
				require.NoError(t, failed[1], "round %d: the setting is refused, so the rule is there", round)
			default:
				require.NoError(t, failed[0], "round %d", round)
			}

			var rules int
			require.NoError(t, db.QueryRow(ctx, `SELECT count(*) FROM tenant_rules WHERE project_id = $1 AND tenant_id = $2`,
				identity.ProjectOf(ctx).ID, company).Scan(&rules))
			stored, err := settings.Read(waysStored(ctx, t, db).ConfigJSON)
			require.NoError(t, err)
			require.Equal(t, rules == 1, slices.Contains(stored.Ways.Allowed, identity.WayPasskey),
				"round %d: a company that asks for a passkey is in a project that has them", round)
		}
	})
}
