package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/netguard"
)

const (
	testWebSiteKey      = "0x4AAAAAAAacme"
	testHostWebSiteKey  = "0x4AAAAAAAhost"
	testHostWebSecret   = "HOST-CAPTCHA-SECRET-must-not-be-used"
	testWebCaptchaToken = "captcha-solution"
)

// countingWeb is a host web verifier that counts what reaches it.
type countingWeb struct{ calls atomic.Int32 }

func (c *countingWeb) Name() string { return "host-web" }
func (c *countingWeb) Verify(context.Context, string, string) error {
	c.calls.Add(1)
	return nil
}

// providerCalls stands in for every CAPTCHA provider's siteverify endpoint,
// recording the secret each call carried.
type providerCalls struct {
	mu      sync.Mutex
	secrets []string
	urls    []string
}

func (p *providerCalls) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.secrets = append(p.secrets, form.Get("secret"))
	p.urls = append(p.urls, r.URL.String())
	p.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{"success":true,"score":0.9}`)), Request: r,
	}, nil
}

// webFixture is a service whose assurance layer is on, with a host web
// verifier, the provider endpoints recorded and the audit trail and log
// recorded.
type webFixture struct {
	svc      *AuthService
	resolver *AssuranceResolver
	host     *countingWeb
	provider *providerCalls
	audit    *recordingAuditWriter
	logs     *observer.ObservedLogs
	vault    *ProjectSecretVault
}

func newWebFixture(t *testing.T) *webFixture {
	t.Helper()
	f := &webFixture{host: &countingWeb{}, provider: &providerCalls{}, audit: newRecordingAuditWriter(), vault: testSecretVault()}
	f.svc = newAssuranceService(t, newFakeRepo(), nil, f.host)
	f.resolver = NewAssuranceResolver("", AssuranceProviders{}, testAdminSecretsKey(), nil)
	f.resolver.outbound = &http.Client{Transport: f.provider}
	f.svc.WithAssurance(f.resolver, f.host)
	f.svc.audit = audit.NewLogger(f.audit, "project-a", zap.NewNop())
	core, logs := observer.New(zap.DebugLevel)
	f.logs = logs
	f.svc.logger = zap.New(core)
	return f
}

// seal returns secret sealed as the CAPTCHA secret of projectID, entered for
// the provider and site key web holds, as ProjectSecrets.Set does.
func (f *webFixture) seal(t *testing.T, projectID, secret string, web ProjectAssuranceWeb) string {
	t.Helper()
	return sealForTest(t, f.vault, projectID, ProjectSecretWebCaptchaSecret, secret, ProjectAssuranceConfig{Web: web})
}

func (f *webFixture) own(t *testing.T, projectID, siteKey, secret string) ProjectAssuranceWeb {
	t.Helper()
	web := ProjectAssuranceWeb{Source: IntegrationSourceProject, Provider: assurance.ProviderTurnstile, SiteKey: siteKey}
	web.SecretEnc = f.seal(t, projectID, secret, web)
	return web
}

func inProjectWeb(projectID string, web ProjectAssuranceWeb) context.Context {
	return WithProjectScope(context.Background(), &ProjectScope{ProjectID: projectID, Assurance: ProjectAssuranceConfig{Web: web}})
}

func (f *webFixture) issue(ctx context.Context) error {
	_, err := f.svc.IssueAssuranceToken(ctx, AssuranceEvidence{Platform: AssurancePlatformWeb, WebToken: testWebCaptchaToken, ClientIP: "203.0.113.7"})
	return err
}

func (f *webFixture) refusals() []string {
	var details []string
	for i, event := range f.audit.events {
		if event == string(audit.EventProjectDeliveryRefused) {
			details = append(details, f.audit.details[i])
		}
	}
	return details
}

func TestWebSource_NoneRefusesEvenWhereTheHostHasACaptcha(t *testing.T) {
	for _, source := range []string{"", IntegrationSourceNone} {
		t.Run("source "+source, func(t *testing.T) {
			f := newWebFixture(t)

			err := f.issue(inProjectWeb("project-a", ProjectAssuranceWeb{Source: source}))
			require.ErrorIs(t, err, ErrAssuranceDisabled)
			assert.Zero(t, f.host.calls.Load(), "a project never falls back to the host's CAPTCHA")
			assert.Empty(t, f.provider.secrets)
			require.Len(t, f.refusals(), 1, "the refusal is audited with its reason")
			assert.Contains(t, f.refusals()[0], webRefusedSourceNone)
			assert.Contains(t, f.refusals()[0], webAssuranceIntegration)
		})
	}
}

func TestWebSource_AProjectWithNoAssuranceBlockUsesNothingOfTheHost(t *testing.T) {
	f := newWebFixture(t)

	err := f.issue(WithProjectScope(context.Background(), &ProjectScope{ProjectID: "project-new"}))
	require.ErrorIs(t, err, ErrAssuranceDisabled)
	assert.Zero(t, f.host.calls.Load())
}

func TestWebSource_HostDefaultUsesTheHostsCaptchaOrFailsClosed(t *testing.T) {
	f := newWebFixture(t)
	ctx := inProjectWeb("project-a", ProjectAssuranceWeb{Source: IntegrationSourceHostDefault})

	require.NoError(t, f.issue(ctx))
	assert.Equal(t, int32(1), f.host.calls.Load())
	assert.Empty(t, f.provider.secrets, "no CAPTCHA of the project's own is built")

	f.svc.webAssurance = nil
	require.ErrorIs(t, f.issue(ctx), ErrAssuranceDisabled, "the host has no default")
	require.Len(t, f.refusals(), 1)
	assert.Contains(t, f.refusals()[0], webRefusedHostDefaultMissing)
}

func TestWebSource_AProjectChecksAgainstItsOwnCaptchaWithItsOwnSecret(t *testing.T) {
	f := newWebFixture(t)

	require.NoError(t, f.issue(inProjectWeb("project-acme", f.own(t, "project-acme", testWebSiteKey, "secret-acme"))))
	require.NoError(t, f.issue(inProjectWeb("project-globex", f.own(t, "project-globex", testWebSiteKey, "secret-globex"))))
	require.NoError(t, f.issue(inProjectWeb("project-acme", f.own(t, "project-acme", testWebSiteKey, "secret-acme"))))

	assert.Equal(t, []string{"secret-acme", "secret-globex", "secret-acme"}, f.provider.secrets,
		"each project's response is checked with that project's secret")
	assert.Zero(t, f.host.calls.Load(), "no project touched the host's CAPTCHA")
}

func TestWebSource_AnUnreadableOwnSecretFailsClosedAndNeverFallsBack(t *testing.T) {
	f := newWebFixture(t)
	good := f.own(t, "project-a", testWebSiteKey, "secret")
	forOther := f.own(t, "project-other", testWebSiteKey, "secret")
	notCiphertext := good
	notCiphertext.SecretEnc = "garbage"
	neverSet := good
	neverSet.SecretEnc = ""
	for name, own := range map[string]ProjectAssuranceWeb{
		"sealed for another project": forOther,
		"not a ciphertext":           notCiphertext,
		"never set":                  neverSet,
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, f.issue(inProjectWeb("project-a", own)), ErrAssuranceDisabled)
			assert.Zero(t, f.host.calls.Load())
			assert.Empty(t, f.provider.secrets)
		})
	}
	assert.NotEmpty(t, f.refusals())
	for _, details := range f.refusals() {
		assert.Contains(t, details, webRefusedProjectSecretNotSet)
	}

	f.svc.assuranceResolver = nil
	require.ErrorIs(t, f.issue(inProjectWeb("project-a", good)), ErrAssuranceDisabled)
}

func TestWebSource_NoSecretReachesAResponseALogOrTheAuditTrail(t *testing.T) {
	const secret = "SECRET-CAPTCHA-must-not-leak-1234567890"
	f := newWebFixture(t)
	broken := f.own(t, "project-a", testWebSiteKey, secret)
	broken.SecretEnc = broken.SecretEnc[:len(broken.SecretEnc)-4]

	for _, web := range []ProjectAssuranceWeb{f.own(t, "project-a", testWebSiteKey, secret), broken} {
		err := f.issue(inProjectWeb("project-a", web))
		if err != nil {
			assert.NotContains(t, err.Error(), secret)
		}
	}
	for _, entry := range f.logs.All() {
		assert.NotContains(t, entry.Message, secret)
		for key, value := range entry.ContextMap() {
			assert.NotContains(t, key, secret)
			assert.NotContains(t, toText(value), secret)
			if e, ok := value.(error); ok {
				assert.NotContains(t, e.Error(), secret)
			}
		}
	}
	for _, details := range f.audit.details {
		assert.NotContains(t, details, secret)
	}
}

func TestWebSource_AVerifierIsBuiltOnceAndRebuiltWhenTheConfigChanges(t *testing.T) {
	f := newWebFixture(t)
	cfg := ProjectAssuranceConfig{Web: f.own(t, "project-a", testWebSiteKey, "secret-one")}

	first, err := f.resolver.WebFor("project-a", cfg)
	require.NoError(t, err)
	again, err := f.resolver.WebFor("project-a", cfg)
	require.NoError(t, err)
	assert.Same(t, first, again, "an unchanged config reuses its verifier")

	cfg.Web = f.own(t, "project-a", testWebSiteKey, "secret-two")
	rebuilt, err := f.resolver.WebFor("project-a", cfg)
	require.NoError(t, err)
	assert.NotSame(t, first, rebuilt, "a rotated secret is used at once")
	require.NoError(t, rebuilt.Verify(context.Background(), testWebCaptchaToken, ""))
	assert.Equal(t, []string{"secret-two"}, f.provider.secrets)
}

func TestWebSource_ARecaptchaProjectUsesItsOwnThreshold(t *testing.T) {
	f := newWebFixture(t)
	web := ProjectAssuranceWeb{Source: IntegrationSourceProject, Provider: assurance.ProviderRecaptchaV3, SiteKey: testWebSiteKey, ScoreThresholdPercent: 70}
	web.SecretEnc = f.seal(t, "project-a", "secret", web)

	verifier, err := f.resolver.WebFor("project-a", ProjectAssuranceConfig{Web: web})
	require.NoError(t, err)
	assert.Equal(t, assurance.ProviderRecaptchaV3, verifier.Name())
	assert.InDelta(t, 0.7, web.scoreThreshold(), 1e-9)
	assert.InDelta(t, float64(config.DefaultAssuranceRecaptchaScoreThreshold), ProjectAssuranceWeb{}.scoreThreshold(), 1e-9)
}

// A project's CAPTCHA site is called through the outbound address guard, as
// every other URL a project influences is.
func TestWebSource_TheProjectsProviderIsCalledThroughTheGuard(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(server.Close)

	resolver := NewAssuranceResolver("", AssuranceProviders{}, testAdminSecretsKey(), nil)
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL, http.NoBody)
	require.NoError(t, err)
	resp, err := resolver.outbound.Do(request)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorIs(t, err, netguard.ErrBlocked)
	assert.Zero(t, hits.Load(), "the loopback server was never reached")
}

// The guard is the operator's policy: a range the operator allows is reached,
// and nothing else is, so the refusal above is the policy at work and not a
// client that can reach nowhere.
func TestWebSource_TheOperatorsAllowListWidensTheGuard(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(server.Close)

	allow, err := netguard.ParseCIDRs("127.0.0.0/8")
	require.NoError(t, err)
	resolver := NewAssuranceResolver("", AssuranceProviders{}, testAdminSecretsKey(), nil).WithOutboundPolicy(netguard.NewPolicy(allow, nil))
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL, http.NoBody)
	require.NoError(t, err)
	resp, err := resolver.outbound.Do(request)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, int32(1), hits.Load())
}

func TestAssuranceEnforced_TheHostIsTheFloorAndAProjectOnlyAdds(t *testing.T) {
	endpoints := []AssuranceEndpoint{
		AssuranceEndpointPasswordLogin, AssuranceEndpointPasswordSignup, AssuranceEndpointPasswordReset,
		AssuranceEndpointMagicLink, AssuranceEndpointEmailLoginCode, AssuranceEndpointPasskeySignup, AssuranceEndpointAnonymous,
	}
	hostSets := map[AssuranceEndpoint]func(*config.Config){
		AssuranceEndpointPasswordLogin:  func(c *config.Config) { c.AssuranceEnforcePasswordLogin = true },
		AssuranceEndpointPasswordSignup: func(c *config.Config) { c.AssuranceEnforcePasswordSignup = true },
		AssuranceEndpointPasswordReset:  func(c *config.Config) { c.AssuranceEnforcePasswordReset = true },
		AssuranceEndpointMagicLink:      func(c *config.Config) { c.AssuranceEnforceMagicLink = true },
		AssuranceEndpointEmailLoginCode: func(c *config.Config) { c.AssuranceEnforceEmailLoginCode = true },
		AssuranceEndpointPasskeySignup:  func(c *config.Config) { c.AssuranceEnforcePasskeySignup = true },
		AssuranceEndpointAnonymous:      func(c *config.Config) { c.AnonymousRequireAssurance = true },
	}
	projectSets := map[AssuranceEndpoint]func(*ProjectAssuranceEnforce){
		AssuranceEndpointPasswordLogin:  func(e *ProjectAssuranceEnforce) { e.PasswordLogin = true },
		AssuranceEndpointPasswordSignup: func(e *ProjectAssuranceEnforce) { e.PasswordSignup = true },
		AssuranceEndpointPasswordReset:  func(e *ProjectAssuranceEnforce) { e.PasswordReset = true },
		AssuranceEndpointMagicLink:      func(e *ProjectAssuranceEnforce) { e.MagicLink = true },
		AssuranceEndpointEmailLoginCode: func(e *ProjectAssuranceEnforce) { e.EmailLoginCode = true },
		AssuranceEndpointPasskeySignup:  func(e *ProjectAssuranceEnforce) { e.PasskeySignup = true },
		AssuranceEndpointAnonymous:      func(e *ProjectAssuranceEnforce) { e.Anonymous = true },
	}
	require.Len(t, hostSets, len(endpoints))
	require.Len(t, projectSets, len(endpoints))

	for _, endpoint := range endpoints {
		t.Run(string(endpoint), func(t *testing.T) {
			svc := newTestAuthService(t, newFakeRepo())
			svc.cfg.AssuranceEnabled = true
			other := endpoints[0]
			if other == endpoint {
				other = endpoints[1]
			}
			scope := func(set func(*ProjectAssuranceEnforce)) context.Context {
				var enforce ProjectAssuranceEnforce
				if set != nil {
					set(&enforce)
				}
				return WithProjectScope(context.Background(), &ProjectScope{ProjectID: "project-a", Assurance: ProjectAssuranceConfig{Enforce: enforce}})
			}

			assert.False(t, svc.AssuranceEnforced(scope(nil), endpoint), "nothing demands a token by default")
			assert.True(t, svc.AssuranceEnforced(scope(projectSets[endpoint]), endpoint), "a project adds an endpoint")
			assert.False(t, svc.AssuranceEnforced(scope(projectSets[endpoint]), other), "only the endpoint it named")

			hostSets[endpoint](svc.cfg)
			assert.True(t, svc.AssuranceEnforced(scope(nil), endpoint), "the host's floor holds for a project that says nothing")
			assert.True(t, svc.AssuranceEnforced(context.Background(), endpoint), "and for a request with no project")
			assert.False(t, svc.AssuranceEnforced(scope(nil), other), "the floor is per endpoint")

			svc.cfg.AssuranceEnabled = false
			assert.False(t, svc.AssuranceEnforced(scope(projectSets[endpoint]), endpoint), "the whole layer is the host's switch")
		})
	}
}

func TestHostedUICaptcha_EachProjectSeesItsOwnWidgetAndItsOwnEnforcement(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	svc.cfg.AssuranceEnabled = true
	svc.cfg.AssuranceWebProvider = config.AssuranceWebProviderTurnstile
	svc.cfg.AssuranceTurnstileSiteKey = testHostWebSiteKey
	svc.cfg.AssuranceEnforcePasswordReset = true
	scoped := func(web ProjectAssuranceWeb, enforce ProjectAssuranceEnforce) context.Context {
		return WithProjectScope(context.Background(), &ProjectScope{ProjectID: "p", Assurance: ProjectAssuranceConfig{Web: web, Enforce: enforce}})
	}

	cases := map[string]struct {
		ctx  context.Context
		want HostedUICaptcha
	}{
		"a project with none shows no widget": {
			scoped(ProjectAssuranceWeb{}, ProjectAssuranceEnforce{}),
			HostedUICaptcha{EnforceReset: true},
		},
		"a project on the host default shows the host's widget": {
			scoped(ProjectAssuranceWeb{Source: IntegrationSourceHostDefault}, ProjectAssuranceEnforce{PasswordLogin: true}),
			HostedUICaptcha{Provider: assurance.ProviderTurnstile, SiteKey: testHostWebSiteKey, EnforceLogin: true, EnforceReset: true},
		},
		"a project with its own site shows its own key": {
			scoped(ProjectAssuranceWeb{Source: IntegrationSourceProject, Provider: assurance.ProviderTurnstile, SiteKey: testWebSiteKey}, ProjectAssuranceEnforce{PasswordSignup: true}),
			HostedUICaptcha{Provider: assurance.ProviderTurnstile, SiteKey: testWebSiteKey, EnforceSignup: true, EnforceReset: true},
		},
		"a recaptcha project has no widget a page can render": {
			scoped(ProjectAssuranceWeb{Source: IntegrationSourceProject, Provider: assurance.ProviderRecaptchaV3, SiteKey: testWebSiteKey}, ProjectAssuranceEnforce{PasswordLogin: true}),
			HostedUICaptcha{EnforceLogin: true, EnforceReset: true},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := svc.HostedUICaptcha(tc.ctx)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.want, svc.HostedUIOptions(tc.ctx, "").Captcha)
		})
	}

	svc.cfg.AssuranceEnabled = false
	assert.Equal(t, HostedUICaptcha{}, svc.HostedUICaptcha(cases["a project on the host default shows the host's widget"].ctx),
		"nothing is shown or demanded where the layer is off")
}

// A site key is the project owner's, and the page writes it into a script. A
// key no provider could have issued is refused when written and, whatever
// wrote it, never rendered.
func TestHostedUICaptcha_ASiteKeyOutsideItsAlphabetIsNeverRendered(t *testing.T) {
	svc := newTestAuthService(t, newFakeRepo())
	svc.cfg.AssuranceEnabled = true
	for _, key := range []string{
		`</script><script>alert(1)</script>`,
		`a"b`, `a'b`, `a b`, `a<b`, `a\b`, "a\nb", `a;b`,
		strings.Repeat("k", maxWebSiteKeyLen+1),
	} {
		ctx := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "p", Assurance: ProjectAssuranceConfig{
			Web: ProjectAssuranceWeb{Source: IntegrationSourceProject, Provider: assurance.ProviderTurnstile, SiteKey: key},
		}})
		assert.Empty(t, svc.HostedUICaptcha(ctx).SiteKey, key)
		assert.False(t, svc.HostedUICaptcha(ctx).Renders(), key)
	}

	svc.cfg.AssuranceWebProvider = config.AssuranceWebProviderTurnstile
	svc.cfg.AssuranceTurnstileSiteKey = `</script>`
	host := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "p", Assurance: ProjectAssuranceConfig{Web: ProjectAssuranceWeb{Source: IntegrationSourceHostDefault}}})
	assert.False(t, svc.HostedUICaptcha(host).Renders(), "the host's own key is held to the same alphabet")
}

// The host enforces tokens as a floor, and a new project's web source is none:
// its browsers can never have a token. The refusal says so, in the log and the
// audit trail, and is silent where the project has a CAPTCHA.
func TestNoteAssuranceRefused_ExplainsARefusalNoBrowserCouldHaveAvoided(t *testing.T) {
	cases := map[string]struct {
		web        ProjectAssuranceWeb
		hostVerify bool
		wantReason string
	}{
		"a project with none":                      {ProjectAssuranceWeb{}, true, webRefusedEnforcedWithoutCaptcha},
		"a project that chose none":                {ProjectAssuranceWeb{Source: IntegrationSourceNone}, true, webRefusedEnforcedWithoutCaptcha},
		"the host default where the host has none": {ProjectAssuranceWeb{Source: IntegrationSourceHostDefault}, false, webRefusedEnforcedWithoutCaptcha},
		"the host default the host has":            {ProjectAssuranceWeb{Source: IntegrationSourceHostDefault}, true, ""},
		"a project with its own":                   {ProjectAssuranceWeb{Source: IntegrationSourceProject, Provider: assurance.ProviderTurnstile}, false, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			svc := newTestAuthService(t, newFakeRepo())
			svc.cfg.AssuranceEnabled = true
			svc.cfg.AssuranceEnforcePasswordLogin = true
			if tc.hostVerify {
				svc.webAssurance = fakeWebVerifier{}
			} else {
				svc.webAssurance = nil
			}
			writer := newRecordingAuditWriter()
			svc.audit = audit.NewLogger(writer, "project-a", zap.NewNop())
			core, logs := observer.New(zap.WarnLevel)
			svc.logger = zap.New(core)
			ctx := WithProjectScope(context.Background(), &ProjectScope{ProjectID: "project-a", Assurance: ProjectAssuranceConfig{Web: tc.web}})
			require.True(t, svc.AssuranceEnforced(ctx, AssuranceEndpointPasswordLogin), "the host's floor holds for this project")

			svc.NoteAssuranceRefused(ctx)

			if tc.wantReason == "" {
				assert.Empty(t, writer.events)
				assert.Zero(t, logs.Len())
				return
			}
			require.Equal(t, []string{string(audit.EventProjectDeliveryRefused)}, writer.events)
			assert.Contains(t, writer.details[0], webAssuranceIntegration)
			assert.Contains(t, writer.details[0], tc.wantReason)
			require.Equal(t, 1, logs.Len())
			assert.Equal(t, tc.wantReason, logs.All()[0].ContextMap()["reason"])
			assert.Equal(t, "project-a", logs.All()[0].ContextMap()["project_id"])

			svc.NoteAssuranceRefused(ctx)
			assert.Len(t, writer.events, 1, "paced: a client retrying does not write a row per request")
		})
	}
}
