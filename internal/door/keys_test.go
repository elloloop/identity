package door

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elloloop/identity/internal/identity"
)

func TestOldestKeyMs(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name           string
		project, rule  int64
		own, somebodys int64
	}{
		{"no limit", 0, 0, 0, 0},
		{"the company's alone", 0, 30, 30_000, 30_000},
		{"the project's alone is for the company's own", 40, 0, 40_000, 0},
		{"the project's is the shorter", 20, 30, 20_000, 30_000},
		{"the company's is the shorter", 40, 30, 30_000, 30_000},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			project := identity.ProjectWays{NonHumanKeyMaxAgeSeconds: c.project}
			rule := identity.NonHumanRule{MaxKeyAgeSeconds: c.rule}
			assert.Equal(t, c.own, OldestKeyMs(project, rule, true), "a key of the company's own")
			assert.Equal(t, c.somebodys, OldestKeyMs(project, rule, false), "a key of a person's")
		})
	}
}
