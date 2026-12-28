package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
)

// The services that go on as they are write to the list the areas write to: each line in the project of its request,
// once what it tells of is kept, and never where that was undone.
func TestAuditLinesOfTheServicesThatStay(t *testing.T) {
	const shop, host = "shop", "host"
	deps, built := onDatabase(t, Deps{Config: newTestConfig()})
	for _, project := range []string{shop, host} {
		_, err := built.ProjectStore.EnsureDefaultProject(t.Context(), project, project, project)
		require.NoError(t, err)
	}
	db := storeOf(deps.Repo)
	kept := func(project string) []string {
		rows, err := db.Query(keptIn(t, project), `SELECT target FROM audit_events WHERE project_id = $1 ORDER BY target`, project)
		require.NoError(t, err)
		defer rows.Close()
		var targets []string
		for rows.Next() {
			var target string
			require.NoError(t, rows.Scan(&target))
			targets = append(targets, target)
		}
		require.NoError(t, rows.Err())
		return targets
	}
	inShop := service.WithProjectScope(keptIn(t, shop), &service.ProjectScope{ProjectID: shop})
	undone := errors.New("the change was undone")

	t.Run("each in the project of its request", func(t *testing.T) {
		lines := auditLogOf(db, host, zap.NewNop())
		lines.Log(inShop, audit.EventLoginSuccess, audit.WithTarget("asked in the shop"))
		lines.Log(t.Context(), audit.EventLoginSuccess, audit.WithTarget("asked for no project"))
		assert.Equal(t, []string{"asked in the shop"}, kept(shop))
		assert.Equal(t, []string{"asked for no project"}, kept(host))
	})

	for name, queue := range map[string]int{"written at once": 0, "through the queue": 8} {
		t.Run("with its change, "+name, func(t *testing.T) {
			lines, stop := auditLogOf(db, host, zap.NewNop()), func() {}
			if queue > 0 {
				stop = lines.StartAsync(queue)
			}
			before := kept(shop)

			require.ErrorIs(t, db.InTx(inShop, func(ctx context.Context) error {
				lines.Log(ctx, audit.EventLoginSuccess, audit.WithTarget(name+", undone"))
				return undone
			}), undone)
			require.NoError(t, db.InTx(inShop, func(ctx context.Context) error {
				lines.Log(ctx, audit.EventLoginSuccess, audit.WithTarget(name+", kept"))
				assert.Equal(t, before, kept(shop), "a line came before its change was kept")
				return nil
			}))
			stop()
			assert.ElementsMatch(t, append(before, name+", kept"), kept(shop))
		})
	}

	t.Run("a user agent the database would refuse", func(t *testing.T) {
		auditLogOf(db, host, zap.NewNop()).Log(inShop, audit.EventLogout, audit.WithTarget("odd browser"),
			audit.WithIP("192.0.2.7"), audit.WithUserAgent("\xff"+strings.Repeat("ä", 600)),
			audit.WithDetails(map[string]any{"method": "password"}))
		page, err := store.NewAuditEvents(db).Page(keptIn(t, shop), store.ProjectAuditFilter{Type: string(audit.EventLogout), Limit: 5})
		require.NoError(t, err)
		require.Len(t, page, 1)
		assert.Equal(t, "\uFFFD"+strings.Repeat("ä", 511), page[0].UserAgent)
		assert.Equal(t, "192.0.2.7", page[0].IPAddress)
		assert.JSONEq(t, `{"method":"password"}`, string(page[0].Details))
		assert.True(t, page[0].Success)
		assert.NotZero(t, page[0].OccurredAtMs)
	})
}
