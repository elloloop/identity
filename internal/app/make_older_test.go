package app

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/store"
)

func TestMakeOlder(t *testing.T) {
	t.Parallel()

	t.Run("made", func(t *testing.T) {
		t.Parallel()
		peopleMade(t, "older", makeOlder)
	})

	t.Run("not before the proofs", func(t *testing.T) {
		t.Parallel()
		h, _ := peopleHost(t, store.New(nil))
		assert.EqualError(t, makeOlder(h, &areas{}), "older is made after proof")
	})
}

// TestOlderHost holds what the server's own settings say for its projects to those settings.
func TestOlderHost(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		cfg  config.Config
		want older.Host
	}{
		{
			"a server that sets nothing but its project",
			config.Config{DefaultProjectID: "shop"},
			older.Host{OwnProjects: []string{"shop"}, DefaultProject: "shop", LockoutSeconds: config.DefaultLoginLockoutSeconds},
		},
		{
			"projects for its developers and its staff, which are its own and not the default one",
			config.Config{DefaultProjectID: "shop", DeveloperProjectID: "developers", StaffProjectID: "staff"},
			older.Host{
				OwnProjects: []string{"shop", "developers", "staff"}, DefaultProject: "shop", LockoutSeconds: config.DefaultLoginLockoutSeconds,
			},
		},
		{
			"a console for its developers",
			config.Config{DefaultProjectID: "shop", DeveloperProjectID: "developers", ConsoleEnabled: true},
			older.Host{
				OwnProjects: []string{"shop", "developers"}, DefaultProject: "shop",
				ConsoleProject: "developers", ConsolePath: "/console/", LockoutSeconds: config.DefaultLoginLockoutSeconds,
			},
		},
		{
			"only one of the two",
			config.Config{DefaultProjectID: "shop", StaffProjectID: "staff"},
			older.Host{OwnProjects: []string{"shop", "staff"}, DefaultProject: "shop", LockoutSeconds: config.DefaultLoginLockoutSeconds},
		},
		{
			"texts, and a lockout of its own",
			config.Config{DefaultProjectID: "shop", SMSEnabled: true, LoginLockoutSeconds: 60},
			older.Host{OwnProjects: []string{"shop"}, DefaultProject: "shop", Phones: true, LockoutSeconds: 60},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, olderHost(&c.cfg, false))
		})
	}
}

// TestOlderHostSendsToPhonesByMessage holds a host that sends a phone's code as a message of a template to sending to
// phones, with its texts off: its projects that offered phones keep them when their settings are carried.
func TestOlderHostSendsToPhonesByMessage(t *testing.T) {
	t.Parallel()
	cfg := config.Config{DefaultProjectID: "shop"}
	assert.False(t, olderHost(&cfg, false).Phones)
	assert.True(t, olderHost(&cfg, true).Phones)
}
