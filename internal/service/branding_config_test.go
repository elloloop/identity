package service

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// Each integration's adoption is a step of its own: a database that already
// ran the WhatsApp step, as one upgraded from the release that introduced
// sources has, still adopts email.
func TestHostDefaultAdoption_EmailRunsEvenWhenAnotherStepAlreadyDid(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	f.projects.configs[f.projectID] = `{"look":{"name":"Acme"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: 1}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true, Email: true},
		audit.NewLogger(f.audit, "test-project", zap.NewNop()))

	adopted, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, adopted.Adopted)
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.EmailDelivery.Source)
	assert.Equal(t, "Acme", parsed.Look.Name)
	assert.Contains(t, steps.done, adoptionStepOf(t, "email_delivery.source"))
	assert.Equal(t, int64(1), steps.done[adoptionStepName], "a step that was done is not run again")

	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted, "a step that finished never runs again")
}

// A step runs once per name, so one shared by two areas would leave the second
// unadopted on a database that had run it for the first. The settings of one
// area, such as the OAuth providers, share the step of their area.
func TestAdoptionSteps_EachAreaHasItsOwnName(t *testing.T) {
	t.Parallel()
	area := func(path string) string { return strings.SplitN(path, ".", 2)[0] }
	seen := map[string]string{}
	for _, setting := range integrationSourceSettings {
		require.NotEmpty(t, setting.AdoptionStep, setting.Path)
		if other, shared := seen[setting.AdoptionStep]; shared && area(other) != area(setting.Path) {
			t.Errorf("%s and %s share the adoption step %q: steps run once per name", setting.Path, other, setting.AdoptionStep)
		}
		seen[setting.AdoptionStep] = setting.Path
	}
	assert.Equal(t, "host_default_sources", adoptionStepName, "the name the first release recorded must not change")
}
