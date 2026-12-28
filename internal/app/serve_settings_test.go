package app

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// checkedProjectsEvents stands for the area that keeps the audit list, and answers what it is told to.
type checkedProjectsEvents struct {
	identity.Events
	err error
}

func (e checkedProjectsEvents) Audit(context.Context, ...identity.AuditEvent) error { return e.err }

func TestCheckedProjectsUpdate(t *testing.T) {
	t.Parallel()
	const first = `{"later":{"a":1},"ways":{"max_emails":3}}`
	errAudit := errors.New("the audit list is away")
	db, _ := storetest.New(t)
	rows := store.NewProjects(db)

	// The embedded store is left out: a write that reached it would panic.
	over := func(auditErr error) *checkedProjects {
		return &checkedProjects{settings: settings.New(settings.Deps{
			DB: db, Projects: rows, Names: store.NewIdentifiers(db), Events: checkedProjectsEvents{err: auditErr},
			Host:     settings.Defaults(),
			Scopes:   projectsScopes{},
			LookFits: func(identity.ProjectLook) error { return nil },
			Record:   func(string, string) string { return "" },
		})}
	}
	stored := func(ctx context.Context, t *testing.T) *store.ProjectRow {
		t.Helper()
		row, err := rows.ByID(ctx, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		require.NotNil(t, row)
		return row
	}

	t.Run("stored, with its version", func(t *testing.T) {
		t.Parallel()
		ctx := storetest.Project(t, db)
		// The services that write are not at work in the project themselves.
		config, version, err := over(nil).UpdateProjectConfig(t.Context(), identity.ProjectOf(ctx).ID, 0, first)
		require.NoError(t, err)
		assert.EqualValues(t, 1, version)
		row := stored(ctx, t)
		assert.Equal(t, row.ConfigJSON, config)
		assert.Equal(t, row.ConfigVersion, version)
		var has struct {
			Later struct{ A int }
			Ways  struct {
				MaxEmails int `json:"max_emails"`
			}
		}
		require.NoError(t, json.Unmarshal([]byte(config), &has))
		assert.Equal(t, 1, has.Later.A)
		assert.Equal(t, 3, has.Ways.MaxEmails)
	})

	own := func(id string) string { return id }
	for _, tc := range []struct {
		name    string
		about   func(own string) string
		version int64
		config  string
		audit   error
		check   func(t *testing.T, err error)
	}{
		{"a version that is no longer the one stored", own, 0, `{"ways":{"max_emails":4}}`, nil, func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, service.ErrProjectConfigConflict)
		}},
		{"a project that is not there", func(id string) string { return id + "-not" }, 0, first, nil, func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, service.ErrNotFound)
		}},
		{"a setting that may not be", own, 1, `{"ways":{"allowed":["magic"]}}`, nil, func(t *testing.T, err error) {
			t.Helper()
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, refusal.SettingInvalid, refused.Reason)
		}},
		{"a fault", own, 1, `{"ways":{"max_emails":4}}`, errAudit, func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, errAudit)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := storetest.Project(t, db)
			id := identity.ProjectOf(ctx).ID
			_, _, err := over(nil).UpdateProjectConfig(t.Context(), id, 0, first)
			require.NoError(t, err)
			before := stored(ctx, t)

			config, version, err := over(tc.audit).UpdateProjectConfig(t.Context(), tc.about(id), tc.version, tc.config)
			tc.check(t, err)
			assert.Empty(t, config)
			assert.Zero(t, version)
			assert.Equal(t, before, stored(ctx, t))
		})
	}
}

// Whoever changed a configuration by a statement of its own would pass every check there is of the settings.
func TestOnlySettingsWriteAProjectsConfig(t *testing.T) {
	t.Parallel()
	const settingsStore = "internal/store/projects.go"
	may := map[string]int{
		settingsStore: 1,
		// The method that checkedProjects hides.
		"internal/repo/postgres/project_store.go": 1,
	}
	writes := regexp.MustCompile(`(?i)\bconfig_json\s*=`)
	root := filepath.Join("..", "..")
	found := map[string]int{}
	require.NoError(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "node_modules") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if n := len(writes.FindAll(source, -1)); n > 0 {
			within, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			found[filepath.ToSlash(within)] = n
		}
		return nil
	}))
	assert.Equal(t, 1, found[settingsStore], "the statement of the settings is what this test looks for")
	for path, n := range found {
		assert.LessOrEqual(t, n, may[path], "%s changes the configuration of a project by itself", path)
	}
}
