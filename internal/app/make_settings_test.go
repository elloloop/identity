package app

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestMakeSettings(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "settings", makeSettings)
	})

	t.Run("a change is in the audit list, though that area is made later", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		h, clock := peopleHost(t, db)
		a := peopleAreas(t, h)
		projectID := identity.ProjectOf(ctx).ID

		next := settings.Defaults()
		next.Ways.Allowed = slices.DeleteFunc(slices.Clone(next.Ways.Allowed), func(way string) bool {
			return way == identity.WayPhoneCode
		})
		require.Less(t, len(next.Ways.Allowed), len(settings.Defaults().Ways.Allowed))
		config, err := settings.Write("{}", next)
		require.NoError(t, err)
		saved, err := a.settings.Save(ctx, projectID, 0, config)
		require.NoError(t, err)
		assert.Equal(t, int64(1), saved.Version)

		page, err := a.event.ListAudit(ctx, event.AuditAsked{Type: "project_settings_updated"})
		require.NoError(t, err)
		require.Len(t, page.Lines, 1)
		line := page.Lines[0]
		assert.Equal(t, projectID, line.Target)
		assert.True(t, line.Success)
		assert.JSONEq(t, `{"settings":["ways.allowed"]}`, string(line.Details))
		assert.Equal(t, clock.Load(), line.OccurredAtMs)
	})

	t.Run("no project takes passwords where the host takes none", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		for name, takes := range map[string]bool{"a host that takes them": true, "one that does not": false} {
			h, _ := peopleHost(t, db, func(d *Deps) { d.Config.AuthAllowLocal = takes })
			in, err := peopleAreas(t, h).settings.With(ctx, identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			assert.Equal(t, takes, slices.Contains(identity.ProjectOf(in).Ways.Allowed, identity.WayPassword), name)
		}
	})

	t.Run("a domain is proved by the record that the console shows", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		h, _ := peopleHost(t, db)
		a := peopleAreas(t, h)

		ok, record, err := a.settings.Proves(ctx, "id.acme.example")
		require.NoError(t, err)
		assert.False(t, ok, "nobody has shown that it is theirs")
		assert.Equal(t, service.AuthDomainRecord(identity.ProjectOf(ctx).ID, "id.acme.example"), record)
	})
}
