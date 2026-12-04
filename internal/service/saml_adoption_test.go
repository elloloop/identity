package service

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

func TestAdoptHostDefaults_SAMLSigningKey(t *testing.T) {
	t.Parallel()
	host := HostDefaults{SAMLIDP: true}
	i := slices.IndexFunc(integrationSourceSettings, func(s integrationSourceSetting) bool { return s.Path == "saml_idp.key_source" })
	require.GreaterOrEqual(t, i, 0)
	samlSettings := []integrationSourceSetting{integrationSourceSettings[i]}

	cases := map[string]struct {
		config  string
		host    HostDefaults
		adopted bool
	}{
		"a project already serving SAML":         {`{"saml_idp":{"enabled":true}}`, host, true},
		"a project that does not serve SAML":     {`{}`, host, false},
		"a project that turned it off":           {`{"saml_idp":{"enabled":false}}`, host, false},
		"a project that already chose a source":  {`{"saml_idp":{"enabled":true,"key_source":"none"}}`, host, false},
		"a host that serves no SAML":             {`{"saml_idp":{"enabled":true}}`, HostDefaults{}, false},
		"another section survives":               {`{"branding":{"product_name":"Acme"},"saml_idp":{"enabled":true}}`, host, true},
		"a project that already has its own key": {`{"saml_idp":{"enabled":true,"key_source":"project","signing_key_enc":"x"}}`, host, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			next, adopted, err := adoptHostDefaults(tc.config, tc.host, samlSettings)
			require.NoError(t, err)
			if !tc.adopted {
				assert.Empty(t, adopted)
				assert.Equal(t, tc.config, next)
				return
			}
			assert.Equal(t, []string{"saml_idp.key_source"}, adopted)
			parsed, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, IntegrationSourceHostDefault, parsed.SAMLIDP.KeySource)
			assert.True(t, parsed.SAMLIDP.Enabled)
		})
	}
}

// Each area adopts under a step of its own. A database that ran the WhatsApp
// step before the SAML key's source existed has that step recorded, and must
// still adopt the SAML key; reusing the first step's name would have it skip
// the second.
func TestHostDefaultAdoption_EachAreaHasItsOwnStep(t *testing.T) {
	// Settings of one area may share its step (TestAdoptionSteps_EachAreaHasItsOwnName);
	// the SAML key's source is an area of one setting.
	var samlStepUsers []string
	for _, setting := range integrationSourceSettings {
		if setting.AdoptionStep == adoptionStepSAMLIDP {
			samlStepUsers = append(samlStepUsers, setting.Path)
		}
	}
	assert.Equal(t, []string{"saml_idp.key_source"}, samlStepUsers)
	assert.NotEqual(t, adoptionStepName, adoptionStepSAMLIDP)

	f := newSecretsFixture(t)
	ctx := context.Background()
	f.projects.configs[f.projectID] = `{"saml_idp":{"enabled":true},"phone":{"channels":["message"],"message_template":"c"}}`
	// The project was made after the first area's adoption began, yet before
	// this area's: each area has its own cutoff, so this one reaches it.
	const (
		firstAreaBegan = int64(1_000)
		createdAt      = int64(2_000)
		areaBegan      = int64(3_000)
	)
	f.projects.listed = []*ProjectSummary{{ID: f.projectID, CreatedAtMs: createdAt}}
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: firstAreaBegan, adoptionCutoffStep(adoptionStepName): firstAreaBegan}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{TemplateMessages: true, SAMLIDP: true}, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())
	adoption.nowFunc = func() time.Time { return time.UnixMilli(areaBegan) }

	adopted, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, adopted.Adopted, "only the SAML area is left to adopt")
	assert.Equal(t, areaBegan, steps.done[adoptionCutoffStep(adoptionStepSAMLIDP)], "the area records its own cutoff")
	assert.Equal(t, firstAreaBegan, steps.done[adoptionStepName+adoptionCutoffSuffix], "the first area's is kept")
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, parsed.SAMLIDP.KeySource)
	assert.Empty(t, parsed.Phone.WhatsApp.Source, "the step that already ran is not run again")
	assert.Contains(t, steps.done, adoptionStepSAMLIDP)
	require.Equal(t, []string{string(audit.EventProjectConfigUpdated)}, f.audit.events, "one audit event for the project adopted")
	assert.Contains(t, f.audit.details[0], "saml_idp.key_source")

	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted)
}
