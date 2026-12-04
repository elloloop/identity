package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/agegate"
	"github.com/elloloop/identity/pkg/audit"
)

// The server's passkey relying party, age rules, guardian rule and allowed
// origins are host defaults: they reach a project only where its source is
// host_default. These tests pin each of them, and the writes and the upgrade
// that put a project on one.

func hostScope(source string) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{
		ProjectID:     "project-a",
		AgeGate:       ProjectAgeGateConfig{Source: source},
		Jurisdictions: ProjectJurisdictionsConfig{Source: source},
		Guardian:      ProjectGuardianConfig{Source: source},
		Passkey:       ProjectPasskeyConfig{Source: source},
	})
}

// ── Age gate: date of birth ──────────────────────────────────────────────

func TestRequiresDateOfBirth_TheServersRuleReachesOnlyAProjectThatTookIt(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		env  bool
		ctx  context.Context
		want bool
	}{
		"server asks, project did not opt in":   {true, hostScope(""), false},
		"server asks, project chose none":       {true, hostScope(IntegrationSourceNone), false},
		"server asks, project has its own":      {true, hostScope(IntegrationSourceProject), false},
		"server asks, project took the default": {true, hostScope(IntegrationSourceHostDefault), true},
		"server does not ask, project took it":  {false, hostScope(IntegrationSourceHostDefault), false},
		"server asks, no project in scope":      {true, context.Background(), true},
		"server does not ask, no project":       {false, context.Background(), false},
		"project asks for itself":               {false, WithProjectScope(context.Background(), &ProjectScope{AgeGate: ProjectAgeGateConfig{RequireDOB: true}}), true},
		"project asks for itself over the env":  {true, WithProjectScope(context.Background(), &ProjectScope{AgeGate: ProjectAgeGateConfig{RequireDOB: true}}), true},
	} {
		svc := newTestAuthService(t, newFakeRepo())
		svc.cfg.AgeGateRequireDOB = tc.env
		assert.Equal(t, tc.want, svc.requiresDateOfBirth(tc.ctx), name)
	}
}

// ── Age gate: thresholds ─────────────────────────────────────────────────

// The host's tuned thresholds classify only the projects that took them;
// every other project classifies with the compiled-in pair.
func TestDeterminerForUser_HostThresholdsReachOnlyAProjectThatTookThem(t *testing.T) {
	t.Parallel()
	const hostChildMax, hostAdult = 15, 21
	hostBands, err := agegate.NewThreshold(hostChildMax, hostAdult)
	require.NoError(t, err)
	svc := newTestAuthService(t, newFakeRepo())
	enableAgeGate(t, svc, false)
	svc.ageGate = hostBands

	// At 14 the host's bands say child; the compiled-in 12/18 say teen.
	const age = 14
	for name, tc := range map[string]struct {
		ctx  context.Context
		want agegate.AgeBand
	}{
		"took the host default":      {hostScope(IntegrationSourceHostDefault), agegate.BandChild},
		"did not opt in":             {hostScope(""), agegate.BandTeen},
		"chose none":                 {hostScope(IntegrationSourceNone), agegate.BandTeen},
		"no project in scope":        {context.Background(), agegate.BandChild},
		"own thresholds win":         {jurisdictionScope(t, `{"access":{"mode":"open"},"jurisdictions":{"default":"US","thresholds":{"US":{"child_max_age":10,"adult_age":18}}}}`), agegate.BandTeen},
		"own thresholds, host taken": {withOwnThresholdsAndHostDefault(t), agegate.BandTeen},
	} {
		got := bandAt(tc.ctx, t, svc, &User{Market: "US"}, age)
		assert.Equal(t, tc.want, got, name)
	}
}

func withOwnThresholdsAndHostDefault(t *testing.T) context.Context {
	t.Helper()
	cfg, err := ParseProjectConfig(`{"access":{"mode":"open"},"jurisdictions":{"source":"host_default","default":"US","thresholds":{"US":{"child_max_age":10,"adult_age":18}}}}`)
	require.NoError(t, err)
	return WithProjectScope(context.Background(), &ProjectScope{ProjectID: "project-a", Jurisdictions: cfg.Jurisdictions})
}

func TestDefaultAgeBands_AreTheCompiledInPair(t *testing.T) {
	t.Parallel()
	const (
		child = config.DefaultAgeGateChildMaxAge
		adult = config.DefaultAgeGateAdultAge
	)
	d := defaultAgeBands
	require.True(t, d.Enabled())
	assert.Equal(t, agegate.BandChild, d.Determine(new(dobAgeMs(child)), ageGateNow).Band)
	assert.Equal(t, agegate.BandTeen, d.Determine(new(dobAgeMs(child+1)), ageGateNow).Band)
	assert.Equal(t, agegate.BandAdult, d.Determine(new(dobAgeMs(adult)), ageGateNow).Band)
}

// ── Age gate: data minimization ──────────────────────────────────────────

func TestMinorDataMinimizer_TheServersFlagReachesOnlyAProjectThatTookIt(t *testing.T) {
	t.Parallel()
	child := &User{DateOfBirthMs: new(dobAgeMs(8))}
	own := WithProjectScope(context.Background(), &ProjectScope{AgeGate: ProjectAgeGateConfig{MinorDataMinimization: true}})
	for name, tc := range map[string]struct {
		serverFlag bool
		ctx        context.Context
		want       bool
	}{
		"server on, project did not opt in":  {true, hostScope(""), false},
		"server on, project chose none":      {true, hostScope(IntegrationSourceNone), false},
		"server on, project took the host":   {true, hostScope(IntegrationSourceHostDefault), true},
		"server off, project took the host":  {false, hostScope(IntegrationSourceHostDefault), false},
		"server on, no project in scope":     {true, context.Background(), true},
		"server off, project asks itself":    {false, own, true},
		"server on, project asks itself":     {true, own, true},
		"server off, project did not ask":    {false, hostScope(""), false},
		"project's own over the host's none": {true, own, true},
	} {
		m := childMinimizer(t, tc.serverFlag)
		assert.Equal(t, tc.want, m.BlocksChildFor(tc.ctx, child), name)
	}
}

// ── Guardian ─────────────────────────────────────────────────────────────

func TestGuardianMayActWithoutPassword_TheServersExceptionReachesOnlyAProjectThatTookIt(t *testing.T) {
	t.Parallel()
	strict := WithProjectScope(context.Background(), &ProjectScope{
		Guardian: ProjectGuardianConfig{Source: IntegrationSourceHostDefault, RequireStepUp: true},
	})
	for name, tc := range map[string]struct {
		env  bool
		ctx  context.Context
		want bool
	}{
		"server allows, project did not opt in": {true, hostScope(""), false},
		"server allows, project chose none":     {true, hostScope(IntegrationSourceNone), false},
		"server allows, project took it":        {true, hostScope(IntegrationSourceHostDefault), true},
		"server allows, project requires proof": {true, strict, false},
		"server does not allow":                 {false, hostScope(IntegrationSourceHostDefault), false},
		"server allows, no project in scope":    {true, context.Background(), true},
	} {
		svc := newTestAuthService(t, newFakeRepo())
		svc.cfg.GuardianStepUpAllowNoPassword = tc.env
		assert.Equal(t, tc.want, svc.guardianMayActWithoutPassword(tc.ctx), name)
	}
}

// ── Write-time validation of the new sources ─────────────────────────────

func TestProjectConfig_ValidatesTheNewSourceSettings(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"age_gate", "guardian", "cors", "passkey", "jurisdictions"} {
		for _, source := range integrationSources {
			parsed, err := ParseProjectConfig(`{"` + path + `":{"source":"` + source + `"}}`)
			require.NoError(t, err, "%s %s", path, source)
			assert.Equal(t, source, sourceAt(parsed, path+".source"), "%s %s", path, source)
		}
		_, err := ParseProjectConfig(`{"` + path + `":{"source":"everyone"}}`)
		require.ErrorIs(t, err, ErrInvalidArgument, path)
		assert.Contains(t, err.Error(), path+".source")
	}
}

// sourceAt reads the source setting at path from a parsed config.
func sourceAt(c ProjectConfig, path string) string {
	for _, setting := range integrationSourceSettings {
		if setting.Path == path {
			return setting.Source(c)
		}
	}
	return ""
}

func TestProjectConfig_JurisdictionsKeepTheirSourceThroughCanonicalization(t *testing.T) {
	t.Parallel()
	cfg, err := ParseProjectConfig(`{"jurisdictions":{"source":"host_default","default":"us","thresholds":{"us":{"child_max_age":12,"adult_age":18}}}}`)
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, cfg.Jurisdictions.Source)
	assert.Equal(t, "US", cfg.Jurisdictions.Default)
}

// ── Authority: who may choose the host default ───────────────────────────

func TestHostDefault_OwnersChooseItOnlyWhereTheMatchingSettingLetsThem(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path    string
		next    ProjectConfig
		allowed config.Config
		setting string
	}{
		{"age_gate.source", ProjectConfig{AgeGate: ProjectAgeGateConfig{Source: IntegrationSourceHostDefault}}, config.Config{AgeGateOwnersMayChooseHostDefault: true}, config.EnvAgegateOwnersMayChooseHostDefault},
		{"jurisdictions.source", ProjectConfig{Jurisdictions: ProjectJurisdictionsConfig{Source: IntegrationSourceHostDefault}}, config.Config{AgeGateOwnersMayChooseHostDefault: true}, config.EnvAgegateOwnersMayChooseHostDefault},
		{"guardian.source", ProjectConfig{Guardian: ProjectGuardianConfig{Source: IntegrationSourceHostDefault}}, config.Config{GuardianOwnersMayChooseHostDefault: true}, config.EnvGuardianOwnersMayChooseHostDefault},
		{"passkey.source", ProjectConfig{Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault}}, config.Config{PasskeyOwnersMayChooseHostDefault: true}, config.EnvPasskeyOwnersMayChooseHostDefault},
		{"cors.source", ProjectConfig{CORS: ProjectCORSConfig{Source: IntegrationSourceHostDefault}}, config.Config{CORSOwnersMayChooseHostDefault: true}, config.EnvCorsOwnersMayChooseHostDefault},
	} {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			err := refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, ProjectConfig{}, tc.next, &config.Config{})
			require.ErrorIs(t, err, ErrPermissionDenied)
			assert.Contains(t, err.Error(), tc.path)
			assert.Contains(t, err.Error(), tc.setting)
			require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, ProjectConfig{}, tc.next, nil), ErrPermissionDenied)
			require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, ProjectConfig{}, tc.next, &tc.allowed))
			require.NoError(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, tc.next, tc.next, &config.Config{}), "a project already on it keeps it")

			// One integration's permission is not another's.
			other := config.Config{
				AgeGateOwnersMayChooseHostDefault:  tc.path != "age_gate.source" && tc.path != "jurisdictions.source",
				GuardianOwnersMayChooseHostDefault: tc.path != "guardian.source",
				PasskeyOwnersMayChooseHostDefault:  tc.path != "passkey.source",
				CORSOwnersMayChooseHostDefault:     tc.path != "cors.source",
			}
			require.ErrorIs(t, refuseUnpermittedHostDefaults(&MemberProject{ID: "acme"}, ProjectConfig{}, tc.next, &other), ErrPermissionDenied)
		})
	}
}

// ── Passkey writes ───────────────────────────────────────────────────────

func TestCheckPasskeyChange(t *testing.T) {
	t.Parallel()
	domains := func(hostnames ...string) fakeAuthDomains {
		return fakeAuthDomains{byProject: map[string][]string{"p": hostnames}}
	}
	failing := fakeAuthDomains{err: errors.New("store down")}
	own := ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example"}
	for name, tc := range map[string]struct {
		current, next ProjectPasskeyConfig
		domains       fakeAuthDomains
		want          string // "" = accepted; otherwise a fragment of the refusal
		invalid       bool
	}{
		"an own relying party on a verified domain":  {ProjectPasskeyConfig{}, own, domains("acme.example"), "", false},
		"origin on a subdomain of a verified domain": {ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://app.auth.acme.example"}, domains("auth.acme.example"), "", false},
		"origin on a parent of the verified domain":  {ProjectPasskeyConfig{}, own, domains("auth.acme.example"), "must be on one of the project's verified auth domains", true},
		"origin on a sibling of the verified domain": {ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://www.acme.example"}, domains("auth.acme.example"), "must be on one of the project's verified auth domains", true},
		"the section is cleared":                     {own, ProjectPasskeyConfig{}, failing, "", false},
		"host default with no own values":            {ProjectPasskeyConfig{}, ProjectPasskeyConfig{Source: IntegrationSourceHostDefault}, failing, "", false},
		"host default keeps a display name":          {ProjectPasskeyConfig{}, ProjectPasskeyConfig{Source: IntegrationSourceHostDefault, RPName: "Acme"}, failing, "", false},
		"host default with an own rp_id":             {ProjectPasskeyConfig{}, ProjectPasskeyConfig{Source: IntegrationSourceHostDefault, RPID: "acme.example"}, domains("acme.example"), "set passkey.source to project", true},
		"host default with an own origin":            {ProjectPasskeyConfig{}, ProjectPasskeyConfig{Source: IntegrationSourceHostDefault, Origin: "https://acme.example"}, domains("acme.example"), "set passkey.source to project", true},
		"rp_id with no origin":                       {ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "acme.example"}, domains("acme.example"), "must both be set", true},
		"origin with no rp_id":                       {ProjectPasskeyConfig{}, ProjectPasskeyConfig{Origin: "https://acme.example"}, domains("acme.example"), "must both be set", true},
		"no verified domain":                         {ProjectPasskeyConfig{}, own, domains(), "verified auth domains", true},
		"another party's domain":                     {ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "globex.example", Origin: "https://globex.example"}, domains("auth.acme.example"), "verified auth domains", true},
		"a suffix that is no parent":                 {ProjectPasskeyConfig{}, own, domains("evilacme.example"), "verified auth domains", true},
		"origin over http":                           {ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "acme.example", Origin: "http://acme.example"}, domains("acme.example"), "https", true},
		"origin with a path":                         {ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example/x"}, domains("acme.example"), "https", true},
		"origin off the rp_id":                       {ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://globex.example"}, domains("acme.example"), "must be on passkey.rp_id", true},
		"a stale section is not rechecked":           {own, own, failing, "", false},
		"a stale section keeps its other edits":      {own, ProjectPasskeyConfig{RPID: own.RPID, Origin: own.Origin}, domains(), "", false},
		"the domain lookup fails":                    {ProjectPasskeyConfig{}, own, failing, "store down", false},
	} {
		err := checkPasskeyChange(context.Background(), tc.domains, nil, "p", tc.current, tc.next)
		if tc.want == "" {
			require.NoError(t, err, name)
			continue
		}
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), tc.want, name)
		assert.Equal(t, tc.invalid, errors.Is(err, ErrInvalidArgument), name)
	}
}

// A project's relying party is never one the host or another project stands on,
// nor a parent of one: a passkey works wherever its rp_id does, so a shared
// parent would make passkeys registered for one project work for another.
func TestCheckPasskeyChange_RefusesAnRPIDTheHostOrAnotherProjectStandsOn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	passkeyOn := func(rpID string) ProjectPasskeyConfig {
		return ProjectPasskeyConfig{RPID: rpID, Origin: "https://auth." + rpID}
	}
	ownDomains := func(hostnames ...string) map[string][]string {
		return map[string][]string{"p": hostnames}
	}
	withOther := func(hostname string, hostnames ...string) fakeAuthDomains {
		return fakeAuthDomains{byProject: map[string][]string{"p": hostnames, "other": {hostname}}}
	}

	for name, tc := range map[string]struct {
		next      ProjectPasskeyConfig
		domains   fakeAuthDomains
		hostRPIDs []string
		want      error
	}{
		"the host's own rp_id":                   {passkeyOn("acme.example"), fakeAuthDomains{byProject: ownDomains("auth.acme.example")}, []string{"acme.example"}, errPasskeyRPIDSharedWithHost},
		"a parent of the host's rp_id":           {passkeyOn("acme.example"), fakeAuthDomains{byProject: ownDomains("auth.acme.example")}, []string{"id.acme.example"}, errPasskeyRPIDSharedWithHost},
		"a parent of one of several host rp_ids": {passkeyOn("acme.example"), fakeAuthDomains{byProject: ownDomains("auth.acme.example")}, []string{"globex.example", "id.acme.example"}, errPasskeyRPIDSharedWithHost},
		"an rp_id equal to another project's":    {passkeyOn("acme.example"), withOther("acme.example", "auth.acme.example"), nil, errPasskeyRPIDSharedWithProject},
		"a parent of another project's domain":   {passkeyOn("acme.example"), withOther("auth.shop.acme.example", "auth.acme.example"), nil, errPasskeyRPIDSharedWithProject},
	} {
		err := checkPasskeyChange(ctx, tc.domains, tc.hostRPIDs, "p", ProjectPasskeyConfig{}, tc.next)
		require.ErrorIs(t, err, tc.want, name)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
	}

	for name, tc := range map[string]struct {
		next      ProjectPasskeyConfig
		domains   fakeAuthDomains
		hostRPIDs []string
	}{
		"a child of the host's rp_id":              {passkeyOn("shop.acme.example"), fakeAuthDomains{byProject: ownDomains("auth.shop.acme.example")}, []string{"acme.example"}},
		"a sibling of the host's rp_id":            {passkeyOn("acme.example"), fakeAuthDomains{byProject: ownDomains("auth.acme.example")}, []string{"globex.example"}},
		"a domain another project holds elsewhere": {passkeyOn("acme.example"), withOther("auth.globex.example", "auth.acme.example"), nil},
		"a name that only ends the same":           {passkeyOn("acme.example"), withOther("auth.notacme.example", "auth.acme.example"), nil},
		"a child of another project's domain":      {passkeyOn("shop.acme.example"), withOther("acme.example", "auth.shop.acme.example"), nil},
	} {
		require.NoError(t, checkPasskeyChange(ctx, tc.domains, tc.hostRPIDs, "p", ProjectPasskeyConfig{}, tc.next), name)
	}

	// The lookup across projects failing refuses the write rather than
	// letting an unchecked rp_id through.
	failing := fakeAuthDomains{byProject: ownDomains("auth.acme.example"), err: errors.New("store down")}
	require.Error(t, checkPasskeyChange(ctx, failing, nil, "p", ProjectPasskeyConfig{}, passkeyOn("acme.example")))
}

// The host's rp_id is compared without regard to case: whatever spelling it
// reaches the check in, a project's rp_id that is the same name is refused.
func TestCheckPasskeyWrite_ComparesTheHostsRelyingPartyWithoutRegardToCase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	domains := fakeAuthDomains{byProject: map[string][]string{"p": {"auth.acme.example"}}}
	for name, rpID := range map[string]string{
		"mixed case": "Acme.Example", "upper case": "ACME.EXAMPLE", "a mixed-case parent": "Example.Acme.Example",
	} {
		hostRPID := rpID
		if name == "a mixed-case parent" {
			hostRPID = "Id.Acme.Example"
		}
		require.ErrorIs(t, checkPasskeyWrite(ctx, domains, &config.Config{PasskeyRPID: hostRPID}, "p", `{}`, acmeRelyingPartyConfig), errPasskeyRPIDSharedWithHost, name)
		require.ErrorIs(t, checkPasskeyChange(ctx, domains, []string{hostRPID}, "p", ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://auth.acme.example"}), errPasskeyRPIDSharedWithHost, name+" given to the check as is")
	}

	// A project's own mixed-case rp_id is no spelling of a verified domain.
	err := checkPasskeyChange(ctx, domains, nil, "p", ProjectPasskeyConfig{}, ProjectPasskeyConfig{RPID: "ACME.example", Origin: "https://auth.acme.example"})
	require.ErrorIs(t, err, ErrInvalidArgument)
}

// passkey.source none says the project has no passkeys, so a relying party of
// its own beside it is a contradiction, refused when written.
func TestCheckPasskeyChange_RefusesAnOwnRelyingPartyBesideSourceNone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	domains := fakeAuthDomains{byProject: map[string][]string{"p": {"auth.acme.example"}}}
	none := func(rpID, origin string) ProjectPasskeyConfig {
		return ProjectPasskeyConfig{Source: IntegrationSourceNone, RPID: rpID, Origin: origin}
	}
	for name, next := range map[string]ProjectPasskeyConfig{
		"both":      none("acme.example", "https://auth.acme.example"),
		"an rp_id":  none("acme.example", ""),
		"an origin": none("", "https://auth.acme.example"),
	} {
		err := checkPasskeyChange(ctx, domains, nil, "p", ProjectPasskeyConfig{}, next)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
		require.ErrorIs(t, err, errPasskeyNoneOwnValues, name)
	}
	require.NoError(t, checkPasskeyChange(ctx, domains, nil, "p", ProjectPasskeyConfig{}, none("", "")), "none with nothing beside it")
	require.NoError(t, checkPasskeyChange(ctx, domains, nil, "p", ProjectPasskeyConfig{}, ProjectPasskeyConfig{Source: IntegrationSourceNone, RPName: "Acme"}), "a display name is not a relying party")
	require.NoError(t, checkPasskeyChange(ctx, domains, nil, "p", ProjectPasskeyConfig{},
		ProjectPasskeyConfig{Source: IntegrationSourceProject, RPID: "acme.example", Origin: "https://auth.acme.example"}), "source project is the project's own")

	// Through the write path, from a config an operator or owner sends.
	err := checkPasskeyWrite(ctx, domains, nil, "p", `{}`, `{"passkey":{"source":"none","rp_id":"acme.example","origin":"https://auth.acme.example"}}`)
	require.ErrorIs(t, err, ErrInvalidArgument)
	require.NoError(t, checkPasskeyWrite(ctx, domains, nil, "p", `{}`, `{"passkey":{"source":"none"}}`))

	// A stored contradiction that predates the check is not rewritten by an
	// unrelated edit, and the ceremony serves nothing for it either way.
	stored := `{"passkey":{"source":"none","rp_id":"acme.example","origin":"https://auth.acme.example"}}`
	require.NoError(t, checkPasskeyWrite(ctx, domains, nil, "p", stored, stored))
}

func TestCheckPasskeyWrite_TakesTheHostsRelyingPartiesFromTheServerConfig(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	domains := fakeAuthDomains{byProject: map[string][]string{"p": {"auth.acme.example"}}}
	require.NoError(t, checkPasskeyWrite(ctx, domains, &config.Config{PasskeyRPID: "globex.example"}, "p", `{}`, acmeRelyingPartyConfig))
	require.ErrorIs(t, checkPasskeyWrite(ctx, domains, &config.Config{PasskeyRPID: "acme.example"}, "p", `{}`, acmeRelyingPartyConfig), errPasskeyRPIDSharedWithHost)
	require.ErrorIs(t, checkPasskeyWrite(ctx, domains, &config.Config{PasskeyRPID: "id.acme.example"}, "p", `{}`, acmeRelyingPartyConfig), errPasskeyRPIDSharedWithHost)

	perHost := &config.Config{PasskeyRPID: "globex.example", PasskeyRelyingPartiesJSON: `[{"host":"id.acme.example","rp_id":"id.acme.example","origins":["https://id.acme.example"]}]`}
	require.NoError(t, perHost.ValidatePasskeyRelyingParties())
	require.ErrorIs(t, checkPasskeyWrite(ctx, domains, perHost, "p", `{}`, acmeRelyingPartyConfig), errPasskeyRPIDSharedWithHost, "a per-host entry's rp_id is the host's")
}

// ── The upgrade ──────────────────────────────────────────────────────────

func TestAdoptHostDefaults_CoversTheAgePasskeyGuardianAndCORSSources(t *testing.T) {
	t.Parallel()
	all := HostDefaults{CORSOrigins: true, Passkeys: true, AgeRules: true, AgeBands: true, GuardianNoPasswordStepUp: true}
	for name, tc := range map[string]struct {
		config string
		host   HostDefaults
		want   []string
	}{
		"a project with nothing set takes every default the host has": {`{}`, all, []string{"cors.source", "passkey.source", "age_gate.source", "jurisdictions.source", "guardian.source"}},
		"a host with no defaults grants nothing":                      {`{}`, HostDefaults{}, nil},
		"only the origins":                                            {`{}`, HostDefaults{CORSOrigins: true}, []string{"cors.source"}},
		"only the age rules":                                          {`{}`, HostDefaults{AgeRules: true}, []string{"age_gate.source"}},
		"only the age bands":                                          {`{}`, HostDefaults{AgeBands: true}, []string{"jurisdictions.source"}},
		"a project with its own relying party keeps it alone":         {`{"passkey":{"rp_id":"acme.example","origin":"https://acme.example"}}`, HostDefaults{Passkeys: true}, nil},
		"a project with its own thresholds keeps them alone":          {`{"jurisdictions":{"default":"US","thresholds":{"US":{"child_max_age":12,"adult_age":18}}}}`, HostDefaults{AgeBands: true}, nil},
		"a project that requires step-up has no use for the default":  {`{"guardian":{"require_step_up":true}}`, HostDefaults{GuardianNoPasswordStepUp: true}, nil},
		"a project that chose none keeps none":                        {`{"cors":{"source":"none"},"passkey":{"source":"none"},"age_gate":{"source":"none"}}`, HostDefaults{CORSOrigins: true, Passkeys: true, AgeRules: true}, nil},
		"a project that chose its own keeps it":                       {`{"cors":{"source":"project","allowed_origins":["https://acme.example"]}}`, HostDefaults{CORSOrigins: true}, nil},
	} {
		next, adopted, err := adoptHostDefaults(tc.config, tc.host, integrationSourceSettings)
		require.NoError(t, err, name)
		assert.ElementsMatch(t, tc.want, adopted, name)
		if len(tc.want) == 0 {
			assert.Equal(t, tc.config, next, name)
			continue
		}
		parsed, err := ParseProjectConfig(next)
		require.NoError(t, err, name)
		for _, path := range tc.want {
			assert.Equal(t, IntegrationSourceHostDefault, sourceAt(parsed, path), "%s: %s", name, path)
		}
	}
}

// The server's values are what make the host have a default: unset, a
// setting that is the compiled-in default is not one.
func TestHostDefaults_ComeFromTheServersValues(t *testing.T) {
	t.Parallel()
	assert.False(t, (&config.Config{PasskeyRPID: config.DefaultPasskeyRPID, PasskeyOrigin: config.DefaultPasskeyOrigin}).PasskeyRelyingPartyChosen(), "the localhost defaults are no one's relying party")
	assert.True(t, (&config.Config{PasskeyRPID: "acme.example", PasskeyOrigin: config.DefaultPasskeyOrigin}).PasskeyRelyingPartyChosen())
	assert.True(t, (&config.Config{PasskeyRPID: config.DefaultPasskeyRPID, PasskeyOrigin: "https://acme.example"}).PasskeyRelyingPartyChosen())
	assert.False(t, (&config.Config{AgeGateEnabled: true, AgeGateChildMaxAge: config.DefaultAgeGateChildMaxAge, AgeGateAdultAge: config.DefaultAgeGateAdultAge}).AgeBandsChosen())
	assert.False(t, (&config.Config{AgeGateChildMaxAge: 15, AgeGateAdultAge: config.DefaultAgeGateAdultAge}).AgeBandsChosen(), "with the gate off there are no bands to take")
	assert.True(t, (&config.Config{AgeGateEnabled: true, AgeGateChildMaxAge: 15, AgeGateAdultAge: config.DefaultAgeGateAdultAge}).AgeBandsChosen())
}

// The upgrade gives each existing project the defaults the host has, once,
// with an audit event naming each project and what it was given; a project
// created afterwards starts with none of them.
func TestHostDefaultAdoption_GivesEveryExistingProjectTheDefaultsTheHostHas(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	second, err := f.svc.AdminCreateProject(ctx, f.creds, "Second", "scope-second")
	require.NoError(t, err)
	f.projects.configs[f.projectID] = `{"branding":{"product_name":"Acme"}}`
	f.projects.configs[second] = `{"passkey":{"rp_id":"second.example","origin":"https://second.example"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}, {ID: second}}
	steps := &fakeUpgradeSteps{done: map[string]int64{}}
	host := HostDefaults{CORSOrigins: true, Passkeys: true, AgeRules: true}
	adoption := NewHostDefaultAdoption(f.projects, steps, host, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	adopted, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, adopted.Adopted)

	first, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, "Acme", first.Branding.ProductName, "the rest of the config survives")
	for _, path := range []string{"cors.source", "passkey.source", "age_gate.source"} {
		assert.Equal(t, IntegrationSourceHostDefault, sourceAt(first, path), path)
	}
	assert.Empty(t, sourceAt(first, "guardian.source"), "the host has no guardian default to give")
	assert.Empty(t, sourceAt(first, "jurisdictions.source"))

	own, err := ParseProjectConfig(f.projects.configs[second])
	require.NoError(t, err)
	assert.Empty(t, sourceAt(own, "passkey.source"), "a project with its own relying party is not given the host's")
	assert.Equal(t, "second.example", own.Passkey.RPID)
	assert.Equal(t, IntegrationSourceHostDefault, sourceAt(own, "cors.source"))

	require.Len(t, f.audit.events, 2, "one event per project")
	for i, id := range []string{f.projectID, second} {
		assert.Equal(t, string(audit.EventProjectConfigUpdated), f.audit.events[i])
		assert.Contains(t, f.audit.details[i], id)
		assert.Contains(t, f.audit.details[i], "cors.source")
	}
	assert.Contains(t, f.audit.details[0], "passkey.source")
	assert.NotContains(t, f.audit.details[1], "passkey.source")

	late, err := f.svc.AdminCreateProject(ctx, f.creds, "Late", "scope-late")
	require.NoError(t, err)
	again, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Zero(t, again.Adopted)
	assert.NotContains(t, f.projects.configs[late], "host_default", "a project made after the upgrade starts at none")
}

// adoptionStepOf is the upgrade step that adopts the setting at path.
func adoptionStepOf(t *testing.T, path string) string {
	t.Helper()
	for _, setting := range integrationSourceSettings {
		if setting.Path == path {
			return setting.AdoptionStep
		}
	}
	t.Fatalf("no source setting at %s", path)
	return ""
}

// A database that already ran the earlier step, the WhatsApp sender's, has
// not adopted these sources: each setting has its own record.
func TestHostDefaultAdoption_ADatabaseThatRanAnEarlierStepStillAdoptsTheLaterOne(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = `{"phone":{"channels":["message"],"message_template":"c"}}`
	f.projects.listed = []*ProjectSummary{{ID: f.projectID}}
	const earlier = int64(1)
	steps := &fakeUpgradeSteps{done: map[string]int64{adoptionStepName: earlier}}
	host := HostDefaults{TemplateMessages: true, CORSOrigins: true}
	adoption := NewHostDefaultAdoption(f.projects, steps, host, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())

	adopted, err := adoption.Run(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, adopted.Adopted)
	parsed, err := ParseProjectConfig(f.projects.configs[f.projectID])
	require.NoError(t, err)
	assert.Equal(t, IntegrationSourceHostDefault, sourceAt(parsed, "cors.source"))
	assert.Empty(t, sourceAt(parsed, "phone.whatsapp.source"), "the earlier step is not run again")
	assert.Equal(t, earlier, steps.done[adoptionStepName])
	assert.Contains(t, steps.done, adoptionStepOf(t, "cors.source"))
}

// Each setting is bounded by the moment its own adoption first began, not an
// earlier setting's: a project made after the earlier one began, and before
// this release's first boot, was reached by the server's values all along, so
// it is adopted; one made after this one began is not.
func TestHostDefaultAdoption_EachSettingHasItsOwnCutoff(t *testing.T) {
	const (
		earlierBegan = int64(1_000)
		laterBegan   = int64(5_000)
	)
	f := newSecretsFixture(t)
	ctx := context.Background()
	between := f.projectID
	after, err := f.svc.AdminCreateProject(ctx, f.creds, "After", "scope-after")
	require.NoError(t, err)
	f.projects.configs[between] = `{}`
	f.projects.configs[after] = `{}`
	f.projects.listed = []*ProjectSummary{
		{ID: between, CreatedAtMs: earlierBegan + 1},
		{ID: after, CreatedAtMs: laterBegan + 1},
	}
	slices.SortFunc(f.projects.listed, func(a, b *ProjectSummary) int { return strings.Compare(a.ID, b.ID) })
	steps := &fakeUpgradeSteps{done: map[string]int64{
		adoptionStepName:                     earlierBegan,
		adoptionCutoffStep(adoptionStepName): earlierBegan,
	}}
	adoption := NewHostDefaultAdoption(f.projects, steps, HostDefaults{CORSOrigins: true}, audit.NewLogger(f.audit, "test-project", zap.NewNop()), zap.NewNop())
	adoption.nowFunc = func() time.Time { return time.UnixMilli(laterBegan) }

	result, err := adoption.Run(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Adopted)
	assert.Contains(t, f.projects.configs[between], "host_default")
	assert.NotContains(t, f.projects.configs[after], "host_default")
	assert.Equal(t, laterBegan, steps.done[adoptionCutoffStep(adoptionStepOf(t, "cors.source"))])
	assert.Equal(t, earlierBegan, steps.done[adoptionCutoffStep(adoptionStepName)], "the earlier setting's cutoff is not moved")
}

func TestAdoptionSteps_NameEveryIntegrationsStep(t *testing.T) {
	t.Parallel()
	// A step is one area's: the OAuth providers' settings share theirs, since a
	// provider is one setting of an area adopted together, and no step is shared
	// across areas.
	seen := map[string]string{}
	for _, setting := range integrationSourceSettings {
		require.NotEmpty(t, setting.AdoptionStep, setting.Path)
		area, _, _ := strings.Cut(setting.Path, settingPathSeparator)
		other, dup := seen[setting.AdoptionStep]
		require.False(t, dup && other != area, "%s shares the step %s with the %s area", setting.Path, setting.AdoptionStep, other)
		seen[setting.AdoptionStep] = area
	}
	assert.Equal(t, "host_default_sources", adoptionStepOf(t, "phone.whatsapp.source"), "the name an earlier release recorded")
}

// ── The two write paths hold a relying party to the same domains ─────────

type fakeAuthDomains struct {
	byProject map[string][]string
	err       error
}

func (f fakeAuthDomains) VerifiedAuthHostnames(_ context.Context, projectID string) ([]string, error) {
	return f.byProject[projectID], f.err
}

func (f fakeAuthDomains) AnotherProjectVerifiedUnder(_ context.Context, projectID, domain string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	for other, hostnames := range f.byProject {
		if other == projectID {
			continue
		}
		for _, host := range hostnames {
			if host == domain || strings.HasSuffix(host, "."+domain) {
				return true, nil
			}
		}
	}
	return false, nil
}

const acmeRelyingPartyConfig = `{"passkey":{"rp_id":"acme.example","origin":"https://auth.acme.example"}}`

func TestCheckPasskeyWrite_ReadsTheProjectsDomainsOnlyForAnOwnRelyingParty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	domains := fakeAuthDomains{byProject: map[string][]string{"p": {"auth.acme.example"}}}
	require.NoError(t, checkPasskeyWrite(ctx, domains, nil, "p", `{}`, acmeRelyingPartyConfig))
	require.ErrorIs(t, checkPasskeyWrite(ctx, domains, nil, "other", `{}`, acmeRelyingPartyConfig), ErrInvalidArgument, "another project's domains are not this one's")
	require.ErrorIs(t, checkPasskeyWrite(ctx, domains, nil, "p", `{}`, `{"passkey":`), ErrInvalidArgument)
	broken := fakeAuthDomains{err: errors.New("store down")}
	require.NoError(t, checkPasskeyWrite(ctx, broken, nil, "p", `{}`, `{"branding":{"product_name":"Acme"}}`), "no lookup when there is no own relying party")
	require.Error(t, checkPasskeyWrite(ctx, broken, nil, "p", `{}`, acmeRelyingPartyConfig))
	require.NoError(t, checkPasskeyWrite(ctx, broken, nil, "p", acmeRelyingPartyConfig, acmeRelyingPartyConfig), "an unchanged section is not rechecked")
}

func TestUpsertProjectConfig_RefusesARelyingPartyOnADomainTheProjectHasNotVerified(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	_, _, err := f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, acmeRelyingPartyConfig, nil)
	require.ErrorIs(t, err, ErrInvalidArgument, "no verified auth domain")

	require.NoError(t, f.projects.EnsureAuthDomain(ctx, f.projectID, "Auth.Acme.Example", false, 0))
	_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, acmeRelyingPartyConfig, nil)
	require.ErrorIs(t, err, ErrInvalidArgument, "an unverified domain is not one")

	require.NoError(t, f.projects.SetAuthDomainVerified(ctx, f.projectID, "Auth.Acme.Example", 1))
	_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, acmeRelyingPartyConfig, nil)
	require.NoError(t, err, "a verified domain, in any case")

	_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, `{"passkey":{"source":"host_default","rp_id":"acme.example","origin":"https://auth.acme.example"}}`, nil)
	require.ErrorIs(t, err, ErrInvalidArgument, "the host default and an own relying party together")
}

func TestUpdateProjectSettings_RefusesARelyingPartyOnADomainTheProjectHasNotVerified(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["passkey"]}}`
	update := func() error {
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject,
			`{"passkey":{"rp_id":"acme.example","origin":"https://auth.acme.example"}}`, version, "", "")
		return err
	}

	f.svc.authDomains = fakeAuthDomains{byProject: map[string][]string{testUsersProject: nil}}
	require.ErrorIs(t, update(), ErrInvalidArgument)
	assert.NotContains(t, f.settings.config[testUsersProject], "acme.example")

	f.svc.authDomains = fakeAuthDomains{byProject: map[string][]string{testUsersProject: {"auth.acme.example"}}}
	require.NoError(t, update())
	assert.Contains(t, f.settings.config[testUsersProject], "acme.example")
}
