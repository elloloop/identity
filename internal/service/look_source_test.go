package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/settings"
)

func TestOwnersAndTheHostsLook(t *testing.T) {
	t.Parallel()
	look := func(source, name string) ProjectConfig {
		cfg := ProjectConfig{Look: settings.DefaultLook()}
		cfg.Look.Source, cfg.Look.Name = source, name
		return cfg
	}
	const own, hosts = IntegrationSourceProject, IntegrationSourceHostDefault
	allowed := &config.Config{LookOwnersMayChooseHostDefault: true, DeveloperProjectID: testConsoleProject}
	denied := &config.Config{DeveloperProjectID: testConsoleProject}

	for name, tc := range map[string]struct {
		project       string
		current, next ProjectConfig
		cfg           *config.Config
		refused       bool
	}{
		"to the host's, where owners may not":   {current: look(own, ""), next: look(hosts, ""), cfg: denied, refused: true},
		"to the host's, where owners may":       {current: look(own, ""), next: look(hosts, ""), cfg: allowed},
		"to the host's, on a server unknown":    {current: look(own, ""), next: look(hosts, ""), refused: true},
		"to the host's, from none chosen":       {current: look("", ""), next: look(hosts, ""), cfg: denied, refused: true},
		"another value where it is the host's":  {current: look(hosts, ""), next: look(hosts, "Acme"), cfg: denied},
		"back to its own":                       {current: look(hosts, ""), next: look(own, "Acme"), cfg: denied},
		"back to its own by clearing it":        {current: look(hosts, ""), next: look("", ""), cfg: denied},
		"the host's own project is no other":    {project: testConsoleProject, current: look(own, ""), next: look(hosts, ""), cfg: denied, refused: true},
		"the host's own project clears nothing": {project: testConsoleProject, current: look(own, ""), next: look("", ""), cfg: denied},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			project := &MemberProject{ID: "acme"}
			if tc.project != "" {
				project.ID = tc.project
			}

			err := refuseUnpermittedHostDefaults(project, tc.current, tc.next, tc.cfg)

			if !tc.refused {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrPermissionDenied)
			assert.ErrorContains(t, err, "look.source")
			assert.ErrorContains(t, err, "GATEWAY_LOOK_OWNERS_MAY_CHOOSE_HOST_DEFAULT", "it says what would let them")
		})
	}
}

// A project that has the server's permission saves the choice in the console.
func TestConsoleSettings_OwnersTakeTheHostsLookWhereTheyMay(t *testing.T) {
	const change = `{"look":{"source":"host_default"}}`
	f := newLinksConsole(t)

	require.ErrorIs(t, updateLinks(f, change), ErrPermissionDenied)
	assert.Equal(t, "{}", f.settings.config[testUsersProject])

	f.svc.serverConfig = &config.Config{LookOwnersMayChooseHostDefault: true}
	require.NoError(t, updateLinks(f, change))
	stored, err := ParseProjectConfig(f.settings.config[testUsersProject])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, stored.Look.Source)
}
