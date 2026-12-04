package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/pkg/passkeys"
)

func TestPasskeysFor_NoScope_ReturnsGlobal(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	got, err := svc.passkeysFor(context.Background())
	require.NoError(t, err)
	assert.Same(t, svc.passkeys, got)
}

func TestPasskeysFor_ProjectWithNoRelyingParty_HasNoPasskeys(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	ctx := WithProjectScope(context.Background(), &ProjectScope{EmailDelivery: testHostMail, ProjectID: "p1"})
	_, err := svc.passkeysFor(ctx)
	require.ErrorIs(t, err, ErrPasskeysUnavailable, "the host's relying party is not another project's to use")
}

func TestPasskeysFor_HostDefault_ReturnsGlobal(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	ctx := WithProjectScope(context.Background(), &ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "p1", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault},
	})
	got, err := svc.passkeysFor(ctx)
	require.NoError(t, err)
	assert.Same(t, svc.passkeys, got)
}

func TestPasskeysFor_HostDefault_KeepsTheProjectsDisplayName(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	ctx := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "p1", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault, RPName: "Acme Kids"},
	})
	got, err := svc.passkeysFor(ctx)
	require.NoError(t, err)
	want, err := svc.relyingParty(passkeys.Config{RPID: svc.cfg.PasskeyRPID, RPName: "Acme Kids", Origin: svc.cfg.PasskeyOrigin})
	require.NoError(t, err)
	assert.Same(t, want, got)
}

func TestPasskeysFor_ProjectOverride_ReturnsDistinctCachedInstance(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	kidsCtx := WithProjectScope(context.Background(), &ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "kids",
		AuthDomains:   []string{"auth.kids.example.com"},
		Passkey: ProjectPasskeyConfig{
			RPID:   "kids.example.com",
			RPName: "Acme Kids",
			Origin: "https://auth.kids.example.com",
		},
	})
	prosCtx := WithProjectScope(context.Background(), &ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "pros",
		AuthDomains:   []string{"pros.example.com"},
		Passkey: ProjectPasskeyConfig{
			RPID:   "pros.example.com",
			RPName: "Acme Pros",
			Origin: "https://pros.example.com",
		},
	})

	kids, err := svc.passkeysFor(kidsCtx)
	require.NoError(t, err)
	pros, err := svc.passkeysFor(prosCtx)
	require.NoError(t, err)

	require.NotNil(t, kids)
	require.NotNil(t, pros)
	// Each product gets its own RP-bound instance, distinct from the global
	// and from each other.
	assert.NotSame(t, svc.passkeys, kids)
	assert.NotSame(t, svc.passkeys, pros)
	assert.NotSame(t, kids, pros)

	// A second resolution of the same project reuses the cached instance.
	again, err := svc.passkeysFor(kidsCtx)
	require.NoError(t, err)
	assert.Same(t, kids, again)
}

// A project's own block never borrows a missing field from the host, so a
// half-written one gives the project no passkeys rather than the host's.
func TestPasskeysFor_IncompleteOwnBlock_IsRefusedNotCompletedFromTheHost(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	for name, block := range map[string]ProjectPasskeyConfig{
		"no origin": {RPID: "kids.example.com"},
		"no rp id":  {Origin: "https://kids.example.com"},
	} {
		ctx := WithProjectScope(context.Background(), &ProjectScope{
			EmailDelivery: testHostMail,
			ProjectID:     "broken", AuthDomains: []string{"kids.example.com"}, Passkey: block,
		})
		_, err := svc.passkeysFor(ctx)
		require.ErrorIs(t, err, ErrPasskeysUnavailable, name)
	}
}

// A project's own relying party stands on a domain it has proven. Naming
// another party's, the host's, or one under none of its own is refused at the
// ceremony as at the write.
func TestPasskeysFor_OwnRelyingPartyMustSitUnderAVerifiedAuthDomain(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	for name, tc := range map[string]struct {
		block   ProjectPasskeyConfig
		domains []string
		ok      bool
	}{
		"rp id is the verified domain":    {ProjectPasskeyConfig{RPID: "auth.acme.example", Origin: "https://auth.acme.example"}, []string{"auth.acme.example"}, true},
		"rp id is a parent of it":         {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://auth.acme.example"}, []string{"auth.acme.example"}, true},
		"origin on a subdomain of it":     {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://app.auth.acme.example"}, []string{"auth.acme.example"}, true},
		"origin on a parent of it":        {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example"}, []string{"auth.acme.example"}, false},
		"origin on a sibling of it":       {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://www.acme.example"}, []string{"auth.acme.example"}, false},
		"no verified domain":              {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example"}, nil, false},
		"another party's domain":          {ProjectPasskeyConfig{RPID: "globex.example", Origin: "https://globex.example"}, []string{"auth.acme.example"}, false},
		"the host's own relying party":    {ProjectPasskeyConfig{RPID: "localhost", Origin: "http://localhost:9002"}, []string{"auth.acme.example"}, false},
		"a child of the verified domain":  {ProjectPasskeyConfig{RPID: "evil.auth.acme.example", Origin: "https://evil.auth.acme.example"}, []string{"auth.acme.example"}, false},
		"a public suffix":                 {ProjectPasskeyConfig{RPID: "example", Origin: "https://acme.example"}, []string{"auth.acme.example"}, false},
		"origin off the rp id":            {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://globex.example"}, []string{"auth.acme.example"}, false},
		"origin that only ends the same":  {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://evilacme.example"}, []string{"auth.acme.example"}, false},
		"origin over plain http":          {ProjectPasskeyConfig{RPID: "acme.example", Origin: "http://acme.example"}, []string{"auth.acme.example"}, false},
		"origin with a path":              {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example/app"}, []string{"auth.acme.example"}, false},
		"origin in mixed case":            {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://Acme.example"}, []string{"auth.acme.example"}, false},
		"domain that only ends the same":  {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example"}, []string{"evilacme.example"}, false},
		"an unverified domain is not one": {ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example"}, []string{}, false},
	} {
		ctx := WithProjectScope(context.Background(), &ProjectScope{EmailDelivery: testHostMail, ProjectID: "acme", AuthDomains: tc.domains, Passkey: tc.block})
		got, err := svc.passkeysFor(ctx)
		if !tc.ok {
			require.ErrorIs(t, err, ErrPasskeysUnavailable, name)
			continue
		}
		require.NoError(t, err, name)
		assert.NotSame(t, svc.passkeys, got, name)
	}
}

// A passkey works wherever its rp_id does, so a project whose rp_id is the
// host's, or a parent of it, would share the host's passkeys. The ceremony
// refuses it however the config got there, for the host's single relying party
// and for each entry of the per-host table.
func TestPasskeysFor_OwnRelyingPartyIsNeverTheHostsOrAParentOfIt(t *testing.T) {
	t.Parallel()
	own := ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://auth.acme.example"}
	scope := &ProjectScope{EmailDelivery: testHostMail, ProjectID: "acme", AuthDomains: []string{"auth.acme.example"}, Passkey: own}

	for name, host := range map[string]func(*config.Config){
		"the host's rp_id":               func(c *config.Config) { c.PasskeyRPID = "acme.example" },
		"a child of the project's rp_id": func(c *config.Config) { c.PasskeyRPID = "id.acme.example" },
		"a per-host entry's rp_id": func(c *config.Config) {
			c.PasskeyRelyingPartiesJSON = `[{"host":"id.acme.example","rp_id":"id.acme.example","origins":["https://id.acme.example"]}]`
		},
		"one of several per-host entries": func(c *config.Config) {
			c.PasskeyRelyingPartiesJSON = `[{"host":"id.globex.example","rp_id":"globex.example","origins":["https://id.globex.example"]},{"host":"acme.example","rp_id":"acme.example","origins":["https://acme.example"]}]`
		},
	} {
		svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
		host(svc.cfg)
		require.NoError(t, svc.cfg.ValidatePasskeyRelyingParties(), name)
		_, err := svc.passkeysFor(WithProjectScope(context.Background(), scope))
		require.ErrorIs(t, err, ErrPasskeysUnavailable, name)
	}

	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
	svc.cfg.PasskeyRPID = "globex.example"
	_, err := svc.passkeysFor(WithProjectScope(context.Background(), scope))
	require.NoError(t, err, "a host relying party elsewhere does not stand in the way")
}

// Another project verifying a domain at or under the project's rp_id after the
// rp_id was set stops the project's passkeys, which the write-time check could
// not see: the resolver reads it into the scope.
func TestPasskeysFor_OwnRelyingPartyIsRefusedOnceAnotherProjectHoldsADomainUnderIt(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
	scope := &ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "acme", AuthDomains: []string{"auth.acme.example"},
		Passkey: ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://auth.acme.example"},
	}
	_, err := svc.passkeysFor(WithProjectScope(context.Background(), scope))
	require.NoError(t, err)

	scope.PasskeyRPIDShared = true
	_, err = svc.passkeysFor(WithProjectScope(context.Background(), scope))
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
}

// A host rp_id spelled in mixed case is still the host's: the ceremony refuses
// a project's own rp_id that is the same name.
func TestPasskeysFor_OwnRelyingPartyIsComparedWithTheHostsWithoutRegardToCase(t *testing.T) {
	t.Parallel()
	scope := &ProjectScope{
		ProjectID: "acme", AuthDomains: []string{"auth.acme.example"},
		Passkey: ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://auth.acme.example"},
	}
	for name, hostRPID := range map[string]string{"mixed case": "Acme.Example", "upper case": "ACME.EXAMPLE", "a mixed-case child": "Id.Acme.Example"} {
		svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
		svc.cfg.PasskeyRPID = hostRPID
		_, err := svc.passkeysFor(WithProjectScope(context.Background(), scope))
		require.ErrorIs(t, err, ErrPasskeysUnavailable, name)
	}
}

// passkey.source none is no passkeys: a relying party of its own that sits
// beside it, however it got there, is not served. An empty source beside one
// is the project's own, as it always was, and source project is too.
func TestPasskeysFor_SourceNoneServesNoRelyingParty(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
	own := func(source string) *ProjectScope {
		return &ProjectScope{
			ProjectID: "acme", AuthDomains: []string{"auth.acme.example"},
			Passkey: ProjectPasskeyConfig{Source: source, RPID: "acme.example", Origin: "https://auth.acme.example"},
		}
	}

	_, err := svc.passkeysFor(WithProjectScope(context.Background(), own(IntegrationSourceNone)))
	require.ErrorIs(t, err, ErrPasskeysUnavailable, "none with a valid own relying party")

	_, err = svc.passkeysFor(WithProjectScope(context.Background(), &ProjectScope{ProjectID: "acme", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceNone}}))
	require.ErrorIs(t, err, ErrPasskeysUnavailable, "none with nothing")

	for _, source := range []string{"", IntegrationSourceProject} {
		got, err := svc.passkeysFor(WithProjectScope(context.Background(), own(source)))
		require.NoError(t, err, "source %q", source)
		assert.NotSame(t, svc.passkeys, got, "source %q", source)
	}
}

// One project's relying party never reaches another: each resolves its own,
// and a sibling with none has none.
func TestPasskeysFor_AProjectsRelyingPartyNeverReachesAnother(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
	acme := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "acme", AuthDomains: []string{"auth.acme.example"},
		Passkey: ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://auth.acme.example"},
	})
	globex := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "globex"})
	hostDefault := WithProjectScope(context.Background(), &ProjectScope{
		ProjectID: "initech", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault},
	})

	got, err := svc.passkeysFor(acme)
	require.NoError(t, err)
	assert.NotSame(t, svc.passkeys, got)
	_, err = svc.passkeysFor(globex)
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
	host, err := svc.passkeysFor(hostDefault)
	require.NoError(t, err)
	assert.Same(t, svc.passkeys, host, "choosing the host default gives the host's relying party, not acme's")
}

// A project that has not chosen the host default is not served by the host's
// per-host relying parties, even on a host the table lists.
func TestPasskeysFor_HostTableServesOnlyProjectsThatChoseIt(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)
	host := WithRequestHost(context.Background(), "auth.acme.example")

	hostDefault := WithProjectScope(host, &ProjectScope{
		ProjectID: "hosted", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault},
	})
	assert.Equal(t, "acme.example", rpIDOffered(hostDefault, t, svc))

	none := WithProjectScope(host, &ProjectScope{ProjectID: "squatter"})
	_, err := svc.passkeysFor(none)
	require.ErrorIs(t, err, ErrPasskeysUnavailable)

	own := WithProjectScope(host, &ProjectScope{
		ProjectID: "own", AuthDomains: []string{"auth.own.example"},
		Passkey: ProjectPasskeyConfig{RPID: "own.example", Origin: "https://auth.own.example"},
	})
	assert.Equal(t, "own.example", rpIDOffered(own, t, svc), "its own relying party, not the table's entry for the host")
}

const acmeRelyingParties = `[
	{"host": "auth.acme.example", "rp_id": "acme.example", "rp_name": "Acme", "origins": ["https://acme.example", "https://app.acme.example"]},
	{"host": "auth.widgets.example", "rp_id": "widgets.example", "origins": ["https://widgets.example"]}
]`

// rpIDOffered runs BeginPasskeyLogin and returns the relying party its options
// name: what a browser or a platform authenticator would be told.
func rpIDOffered(ctx context.Context, t *testing.T, svc *AuthService) string {
	t.Helper()
	optionsJSON, _, err := svc.BeginPasskeyLogin(ctx, "")
	require.NoError(t, err)
	var options struct {
		PublicKey struct {
			RPID string `json:"rpId"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal([]byte(optionsJSON), &options))
	return options.PublicKey.RPID
}

func svcWithRelyingParties(t *testing.T) *AuthService {
	t.Helper()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
	svc.cfg.PasskeyRelyingPartiesJSON = acmeRelyingParties
	require.NoError(t, svc.cfg.ValidatePasskeyRelyingParties())
	return svc
}

func TestPasskeysFor_HostEntry_ChoosesItsRelyingParty(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)

	acme := WithRequestHost(context.Background(), "auth.acme.example")
	widgets := WithRequestHost(context.Background(), "auth.widgets.example")

	assert.Equal(t, "acme.example", rpIDOffered(acme, t, svc))
	assert.Equal(t, "widgets.example", rpIDOffered(widgets, t, svc))

	first, err := svc.passkeysFor(acme)
	require.NoError(t, err)
	second, err := svc.passkeysFor(acme)
	require.NoError(t, err)
	assert.Same(t, first, second)
}

func TestPasskeysFor_HostEntry_ServesAHostDefaultProject(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)

	ctx := WithProjectScope(
		WithRequestHost(context.Background(), "auth.acme.example"),
		&ProjectScope{EmailDelivery: testHostMail, ProjectID: "p", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault}},
	)
	assert.Equal(t, "acme.example", rpIDOffered(ctx, t, svc))
}

func TestPasskeysFor_UnlistedHost_NeverGetsAnotherRelyingParty(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)

	for _, host := range []string{"auth.other.example", "", "acme.example", "evil.auth.acme.example"} {
		ctx := WithRequestHost(context.Background(), host)
		_, err := svc.passkeysFor(ctx)
		require.ErrorIs(t, err, ErrPasskeysUnavailable, "host %q", host)
		_, _, err = svc.BeginPasskeyLogin(ctx, "")
		require.ErrorIs(t, err, ErrPasskeysUnavailable, "host %q", host)
		_, _, err = svc.BeginPasskeySignup(ctx, "new@example.com", "")
		require.ErrorIs(t, err, ErrPasskeysUnavailable, "host %q", host)
	}
	// A call with no host at all, such as native gRPC, is refused too.
	_, err := svc.passkeysFor(context.Background())
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
}

func TestPasskeysFor_UnlistedHost_KeepsItsProjectsOwnRelyingParty(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)

	ctx := WithProjectScope(
		WithRequestHost(context.Background(), "auth.other.example"),
		&ProjectScope{
			EmailDelivery: testHostMail,
			ProjectID:     "p", AuthDomains: []string{"auth.other.example"},
			Passkey: ProjectPasskeyConfig{RPID: "other.example", Origin: "https://auth.other.example"},
		},
	)
	assert.Equal(t, "other.example", rpIDOffered(ctx, t, svc))
}

// A block that leaves out rp_id or origin would inherit the global relying
// party, which on an unlisted host is another product's.
func TestPasskeysFor_UnlistedHost_PartialProjectBlockIsRefused(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)

	for name, block := range map[string]ProjectPasskeyConfig{
		"name only": {RPName: "Other"},
		"no origin": {RPID: "other.example"},
		"no rp id":  {Origin: "https://other.example"},
	} {
		ctx := WithProjectScope(
			WithRequestHost(context.Background(), "auth.other.example"),
			&ProjectScope{EmailDelivery: testHostMail, ProjectID: "p", Passkey: block},
		)
		_, err := svc.passkeysFor(ctx)
		require.ErrorIs(t, err, ErrPasskeysUnavailable, name)
	}
}

func TestPasskeysFor_UnvalidatedConfig_FailsClosed(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())
	svc.cfg.PasskeyRelyingPartiesJSON = acmeRelyingParties

	_, err := svc.passkeysFor(WithRequestHost(context.Background(), "auth.acme.example"))
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
}

func TestPasskeysFor_Unset_EveryHostKeepsTheGlobal(t *testing.T) {
	t.Parallel()
	svc, _ := newAuthSvcWithMailerForRepo(t, newFakeRepo())

	got, err := svc.passkeysFor(WithRequestHost(context.Background(), "auth.anything.example"))
	require.NoError(t, err)
	assert.Same(t, svc.passkeys, got)
}

// The begin-login and complete-login refusals answer before any lookup, so a
// refused host learns nothing about an email or a credential.
func TestPasskeyLogin_UnlistedHost_Refused(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)
	ctx := WithRequestHost(context.Background(), "auth.other.example")

	_, _, err := svc.BeginPasskeyLogin(ctx, "")
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
	_, err = svc.CompletePasskeyLogin(ctx, "challenge", "{}", "", "")
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
}

// vectorRelyingParties lists the spec vectors' relying party on one host, and
// another relying party on a second.
const vectorRelyingParties = `[
	{"host":"auth.example.org","rp_id":"example.org","origins":["https://example.org"]},
	{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]}
]`

// vectorHostSvc is a service with vectorRelyingParties, and the account the spec
// vectors' credential was made for, signed up on the vectors' host.
func vectorHostSvc(t *testing.T) (*AuthService, *fakeRepo, string) {
	t.Helper()
	svc, repo, rec := newPasskeyVectorSvc(t)
	svc.cfg.PasskeyRelyingPartiesJSON = vectorRelyingParties
	require.NoError(t, svc.cfg.ValidatePasskeyRelyingParties())
	ctx := WithRequestHost(context.Background(), "auth.example.org")

	_, challengeID, err := svc.BeginPasskeySignup(ctx, pkVectorEmail, "My Key")
	require.NoError(t, err)
	otp := passkeySignupOTP(t, rec, pkVectorEmail)
	setFakeChallengeValue(repo, challengeID, pkB64URL(t, pkRegChallengeHex))
	res, err := svc.CompletePasskeySignup(ctx, challengeID, pkRegCredentialJSON(t), pkVectorEmail, otp, "My Key", "1.2.3.4", "ua")
	require.NoError(t, err)
	return svc, repo, res.User.ID
}

// A ceremony that begins on a listed host cannot complete on an unlisted one, and
// neither registration step runs on an unlisted host for a real account.
func TestPasskeyRegistration_UnlistedHost_Refused(t *testing.T) {
	t.Parallel()
	svc, _, userID := vectorHostSvc(t)
	listed := WithRequestHost(context.Background(), "auth.example.org")
	unlisted := WithRequestHost(context.Background(), "auth.other.example")

	_, _, err := svc.BeginPasskeyRegistration(unlisted, userID, SessionSignIn{AuthTimeSec: svc.nowMs() / 1000, AMR: []string{AMRCredentialEnrollment}}, "Second", false)
	require.ErrorIs(t, err, ErrPasskeysUnavailable)

	_, challengeID, err := svc.BeginPasskeyRegistration(listed, userID, SessionSignIn{AuthTimeSec: svc.nowMs() / 1000, AMR: []string{AMRCredentialEnrollment}}, "Second", false)
	require.NoError(t, err)
	_, _, err = svc.CompletePasskeyRegistration(unlisted, userID, SessionSignIn{AuthTimeSec: svc.nowMs() / 1000, AMR: []string{AMRCredentialEnrollment}}, challengeID, pkRegCredentialJSON(t), "Second", false, "1.2.3.4", "ua")
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
}

func TestPasskeySignup_UnlistedHost_Refused(t *testing.T) {
	t.Parallel()
	svc, _, rec := newPasskeyVectorSvc(t)
	svc.cfg.PasskeyRelyingPartiesJSON = vectorRelyingParties
	require.NoError(t, svc.cfg.ValidatePasskeyRelyingParties())
	listed := WithRequestHost(context.Background(), "auth.example.org")
	unlisted := WithRequestHost(context.Background(), "auth.other.example")

	_, _, err := svc.BeginPasskeySignup(unlisted, pkVectorEmail, "My Key")
	require.ErrorIs(t, err, ErrPasskeysUnavailable)

	_, challengeID, err := svc.BeginPasskeySignup(listed, pkVectorEmail, "My Key")
	require.NoError(t, err)
	otp := passkeySignupOTP(t, rec, pkVectorEmail)
	_, err = svc.CompletePasskeySignup(unlisted, challengeID, pkRegCredentialJSON(t), pkVectorEmail, otp, "My Key", "1.2.3.4", "ua")
	require.ErrorIs(t, err, ErrPasskeysUnavailable)
}

// An assertion made for one relying party verifies on its own host and on no other
// listed host, so naming another host gains nothing.
func TestPasskeyLogin_AssertionVerifiesOnlyOnItsOwnHost(t *testing.T) {
	t.Parallel()
	svc, repo, _ := vectorHostSvc(t)
	own := WithRequestHost(context.Background(), "auth.example.org")
	other := WithRequestHost(context.Background(), "auth.acme.example")

	_, challengeID, err := svc.BeginPasskeyLogin(own, pkVectorEmail)
	require.NoError(t, err)
	setFakeChallengeValue(repo, challengeID, pkB64URL(t, pkLoginChallengeHex))
	_, err = svc.CompletePasskeyLogin(other, challengeID, pkAssertionCredentialJSON(t), "1.2.3.4", "ua")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrPasskeysUnavailable)

	_, challengeID, err = svc.BeginPasskeyLogin(own, pkVectorEmail)
	require.NoError(t, err)
	setFakeChallengeValue(repo, challengeID, pkB64URL(t, pkLoginChallengeHex))
	res, err := svc.CompletePasskeyLogin(own, challengeID, pkAssertionCredentialJSON(t), "1.2.3.4", "ua")
	require.NoError(t, err)
	assert.NotEmpty(t, res.AccessToken)
}

// The refusal is the operator's only signal, so its event and fields are held
// here, and a Host longer than a DNS name is cut to that length.
func TestPasskeysFor_Refusal_LogsTheHostBounded(t *testing.T) {
	t.Parallel()
	svc := svcWithRelyingParties(t)
	core, logs := observer.New(zap.WarnLevel)
	svc.logger = zap.New(core)
	long := strings.Repeat("a", origin.MaxDNSNameLen+50)
	ctx := WithProjectScope(WithRequestHost(context.Background(), long), &ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "p1", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault},
	})

	_, err := svc.passkeysFor(ctx)
	require.ErrorIs(t, err, ErrPasskeysUnavailable)

	entries := logs.FilterMessage("passkey_relying_party_unavailable").All()
	require.Len(t, entries, 1)
	fields := entries[0].ContextMap()
	assert.Equal(t, long[:origin.MaxDNSNameLen], fields["host"])
	assert.Equal(t, "p1", fields["project_id"])
	assert.NotEmpty(t, fields["hint"])
}

// A project that has no passkeys because it never set up a relying party is in
// a normal state that any caller can repeat, so it is a debug line; a block
// the project wrote that does not hold, or a host with no entry for a project
// that took the host's, is a fault and a warning.
func TestPasskeysFor_Refusal_LogsAProjectWithNoPasskeysAtDebugAndAFaultAtWarn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		scope ProjectScope
		want  zapcore.Level
	}{
		"no relying party set":   {ProjectScope{ProjectID: "p"}, zap.DebugLevel},
		"source none":            {ProjectScope{ProjectID: "p", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceNone}}, zap.DebugLevel},
		"a half-written block":   {ProjectScope{ProjectID: "p", Passkey: ProjectPasskeyConfig{RPID: "acme.example"}}, zap.WarnLevel},
		"an unverified domain":   {ProjectScope{ProjectID: "p", Passkey: ProjectPasskeyConfig{RPID: "acme.example", Origin: "https://acme.example"}}, zap.WarnLevel},
		"host default, no entry": {ProjectScope{ProjectID: "p", Passkey: ProjectPasskeyConfig{Source: IntegrationSourceHostDefault}}, zap.WarnLevel},
	} {
		svc := svcWithRelyingParties(t)
		core, logs := observer.New(zap.DebugLevel)
		svc.logger = zap.New(core)
		scope := tc.scope
		ctx := WithProjectScope(WithRequestHost(context.Background(), "auth.other.example"), &scope)

		_, err := svc.passkeysFor(ctx)
		require.ErrorIs(t, err, ErrPasskeysUnavailable, name)
		entries := logs.FilterMessage("passkey_relying_party_unavailable").All()
		require.Len(t, entries, 1, name)
		assert.Equal(t, tc.want, entries[0].Level, name)
	}
}

// The spec vectors' clientData names https://example.org. A ceremony verifies when
// that is any of the entry's origins, not only the first.
func TestPasskeySignup_HostEntry_VerifiesAgainstALaterOrigin(t *testing.T) {
	t.Parallel()
	svc, repo, rec := newPasskeyVectorSvc(t)
	svc.cfg.PasskeyRelyingPartiesJSON = `[{"host":"auth.example.org","rp_id":"example.org","origins":["https://accounts.example.org","https://example.org"]}]`
	require.NoError(t, svc.cfg.ValidatePasskeyRelyingParties())
	ctx := WithRequestHost(context.Background(), "auth.example.org")

	_, challengeID, err := svc.BeginPasskeySignup(ctx, pkVectorEmail, "My Key")
	require.NoError(t, err)
	otp := passkeySignupOTP(t, rec, pkVectorEmail)
	setFakeChallengeValue(repo, challengeID, pkB64URL(t, pkRegChallengeHex))

	res, err := svc.CompletePasskeySignup(ctx, challengeID, pkRegCredentialJSON(t), pkVectorEmail, otp, "My Key", "1.2.3.4", "ua")
	require.NoError(t, err)
	require.NotNil(t, res.User)
}

// A signature made for one relying party does not verify under another, so a
// spoofed Host gains nothing.
func TestPasskeySignup_HostEntry_RefusesAnotherOrigin(t *testing.T) {
	t.Parallel()
	svc, repo, rec := newPasskeyVectorSvc(t)
	svc.cfg.PasskeyRelyingPartiesJSON = `[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]}]`
	require.NoError(t, svc.cfg.ValidatePasskeyRelyingParties())
	ctx := WithRequestHost(context.Background(), "auth.acme.example")

	_, challengeID, err := svc.BeginPasskeySignup(ctx, pkVectorEmail, "My Key")
	require.NoError(t, err)
	otp := passkeySignupOTP(t, rec, pkVectorEmail)
	setFakeChallengeValue(repo, challengeID, pkB64URL(t, pkRegChallengeHex))

	_, err = svc.CompletePasskeySignup(ctx, challengeID, pkRegCredentialJSON(t), pkVectorEmail, otp, "My Key", "1.2.3.4", "ua")
	require.Error(t, err)
}

// A project's own relying party names itself: rp_name is not borrowed from the
// host, and with none the rp_id is the name.
func TestPasskeysFor_OwnBlockWithoutNameIsNamedByItsRPID(t *testing.T) {
	t.Parallel()
	svc, _, _ := newPasskeyVectorSvc(t)
	svc.cfg.PasskeyRPName = "Global Name"
	svc.cfg.PasskeyRelyingPartiesJSON = `[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]}]`
	require.NoError(t, svc.cfg.ValidatePasskeyRelyingParties())
	ctx := WithProjectScope(context.Background(), &ProjectScope{
		EmailDelivery: testHostMail,
		ProjectID:     "widgets",
		Access:        ProjectAccessConfig{Mode: AccessModeOpen},
		AuthDomains:   []string{"auth.widgets.example"},
		Passkey:       ProjectPasskeyConfig{RPID: "widgets.example", Origin: "https://auth.widgets.example"},
	})

	optionsJSON, _, err := svc.BeginPasskeySignup(ctx, pkVectorEmail, "My Key")
	require.NoError(t, err)
	var options struct {
		PublicKey struct {
			RP struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"rp"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal([]byte(optionsJSON), &options))
	assert.Equal(t, "widgets.example", options.PublicKey.RP.ID)
	assert.Equal(t, "widgets.example", options.PublicKey.RP.Name)
}
