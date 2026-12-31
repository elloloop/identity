//go:build browsere2e

// Package browsere2e drives the service's pages in a real headless Chrome through chromedp: the pages of apps and of
// programs, the console, the sign-in page and passkeys.
//
// It runs with the browsere2e build tag alone:
//
//	go test -tags=browsere2e -timeout=600s ./tests/browsere2e/...
//
// A test that needs a browser skips where the host has none. A test of the whole server gets a database of its own on
// the server named by GATEWAY_TEST_POSTGRES_DSN, or on one started in a container. It sets the server up as its host's
// staff would: nothing is put into the database by hand.
package browsere2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpg "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/bcrypt"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/file"
	"github.com/elloloop/identity/pkg/passwords"
)

const (
	// postgresImage is the one the rest of the repository's tests use.
	postgresImage   = "postgres:16.13-alpine3.23"
	databaseSetting = "GATEWAY_TEST_POSTGRES_DSN"

	// adminSecret makes the host's first admin and opens nothing else.
	adminSecret    = "browsere2e-admin-secret"
	staffProject   = "staff"
	consoleProject = "console"
	// issuerURL and audience are what every token names.
	issuerURL = "https://identity.example.test"
	audience  = "https://api.example.test"

	// What the host's relay asks a sender to publish.
	relayInclude = "spf.relay.example"
	relayKeyName = "s1._domainkey"
	relayKeyHost = "s1.relay.example"
	relayKey     = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
)

func TestMain(m *testing.M) {
	passwords.SetCostForTests(bcrypt.MinCost)
	address := os.Getenv(databaseSetting)
	// The servers under test read the settings of the shell, so it must hold none. The database's name stays, as no server
	// reads it and storetest runs this program once more.
	for _, setting := range os.Environ() {
		if name, _, _ := strings.Cut(setting, "="); strings.HasPrefix(name, "GATEWAY_") && name != databaseSetting {
			if err := os.Unsetenv(name); err != nil {
				log.Fatalf("unsetting %s: %v", name, err)
			}
		}
	}
	// Without a browser every test that needs a database skips, so none is started.
	if address == "" && chromePath() != "" {
		started, err := startPostgres(context.Background())
		if err != nil {
			log.Fatalf("the tests need Postgres: start Docker, or name a server in %s: %v", databaseSetting, err)
		}
		address = started
	}
	storetest.Main(m, address)
}

// startPostgres starts a database server, which testcontainers removes once the process has ended.
func startPostgres(ctx context.Context) (string, error) {
	pg, err := tcpg.Run(ctx, postgresImage,
		tcpg.WithDatabase("identity"), tcpg.WithUsername("identity"), tcpg.WithPassword("identity"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(time.Minute),
		),
	)
	if err != nil {
		return "", err
	}
	return pg.ConnectionString(ctx, "sslmode=disable")
}

// chromePath returns the first Chrome/Chromium binary found on the host, or
// "" when none is available. The candidate list mirrors chromedp's internal
// findExecPath so the skip decision matches what chromedp would actually use.
func chromePath() string {
	var locations []string
	switch runtime.GOOS {
	case "darwin":
		locations = []string{
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		}
	case "windows":
		locations = []string{"chrome", "chrome.exe"}
	default:
		locations = []string{
			"headless_shell", "headless-shell",
			"chromium", "chromium-browser",
			"google-chrome", "google-chrome-stable",
			"/usr/bin/google-chrome", "/usr/local/bin/chrome",
			"/snap/bin/chromium", "chrome",
		}
	}
	for _, loc := range locations {
		if p, err := exec.LookPath(loc); err == nil {
			return p
		}
	}
	return ""
}

// requireChrome skips the test when no browser binary is present, so a CI
// runner without Chrome does not fail the suite.
func requireChrome(t *testing.T) string {
	t.Helper()
	p := chromePath()
	if p == "" {
		t.Skip("no Chrome/Chromium binary found on host — skipping browser e2e")
	}
	return p
}

// host is one running server, at the address a browser reaches it by.
type host struct {
	origin string // http://localhost:<port>, which passkeys accept
	api    identityv1connect.IdentityServiceClient
	log    *observer.ObservedLogs
	mail   *recordedMail
	clock  *clock

	staffOnce sync.Once
	staffed   http.Header
}

// clock is the time a host goes by: the machine's, and what a test had it go on by.
type clock struct{ ahead atomic.Int64 }

func (c *clock) now() time.Time { return time.Now().Add(time.Duration(c.ahead.Load())) }

func (c *clock) goOn(by time.Duration) { c.ahead.Add(int64(by)) }

// project is a project the staff set up, and the public key a page or an app names it by.
type project struct{ id, key string }

// records are the TXT records the server finds.
type records struct {
	mu   sync.Mutex
	text map[string][]string
}

func (r *records) publish(name string, values ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.text[name] = values
}

func (r *records) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if values, there := r.text[strings.TrimSuffix(name, ".")]; there {
		return values, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// published are the records of every server of a run: what one test publishes is true for the others.
var published = &records{text: map[string][]string{}}

// key is a key of 32 bytes in base64.
func key(use string) string {
	sum := sha256.Sum256([]byte(use))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// boot starts the server with a database of the test's own, everything a page needs turned on.
func boot(t *testing.T) *host {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	origin := fmt.Sprintf("http://localhost:%d", listener.Addr().(*net.TCPAddr).Port)

	c := identityserver.OptionsFromEnv().Config
	c.PostgresDSN, c.PostgresMaxConns = storetest.DSN(t), 5
	c.ProjectLookJSON = `{"link_base":"` + origin + `"}`
	c.JWTIssuer, c.JWTAudience, c.JWTRequireAudience = issuerURL, audience, true
	c.StaffProjectID, c.AdminAPISecret = staffProject, adminSecret
	c.ConsoleEnabled, c.DeveloperProjectID = true, consoleProject
	c.ProjectSecretsKey = key("secrets of projects")
	c.TOTPEncryptionKey, c.TOTPRecoveryPepper = key("authenticators"), key("recovery codes")
	c.SMTPFrom = "login@identity.example"
	c.EmailRelaySPF, c.EmailRelayDKIM = relayInclude, relayKeyName+"="+relayKeyHost
	c.RevocationMode = config.RevocationModeSession
	c.NonHumanIdentitiesEnabled, c.OIDCProviderEnabled = true, true
	c.PasskeyRPID, c.PasskeyRPName, c.PasskeyOrigin = "localhost", "Identity browser tests", origin
	published.publish(relayKeyHost, relayKey)

	core, logged := observer.New(zapcore.InfoLevel)
	mail, clock := &recordedMail{}, &clock{}
	signer, err := file.GenerateInMemory("browsere2e", 0, file.Options{Now: clock.now})
	require.NoError(t, err)
	server, err := identityserver.New(t.Context(), identityserver.Options{
		Config:          c,
		Clock:           clock.now,
		Logger:          zap.New(core),
		MetricsRegistry: prometheus.NewRegistry(),
		Signer:          signer,
		EmailTransport:  mail,
		DNSResolver:     published,
	})
	require.NoError(t, err)
	served := httptest.NewUnstartedServer(server.Handler())
	require.NoError(t, served.Listener.Close())
	served.Listener = listener
	served.Start()
	require.NoError(t, server.Start(t.Context()))
	t.Cleanup(func() {
		served.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		require.NoError(t, server.Shutdown(ctx))
	})
	return &host{
		origin: origin, log: logged, mail: mail, clock: clock,
		api: identityv1connect.NewIdentityServiceClient(served.Client(), origin),
	}
}

// with is msg as a request that carries headers.
func with[T any](msg *T, headers http.Header) *connect.Request[T] {
	r := connect.NewRequest(msg)
	maps.Copy(r.Header(), headers)
	return r
}

// toProject says which project a call is for.
func toProject(publicKey string) http.Header {
	h := http.Header{}
	h.Set(middleware.ProjectKeyHeader, publicKey)
	return h
}

// signedIn says which project a call is for, and who makes it.
func signedIn(publicKey, token string) http.Header {
	h := toProject(publicKey)
	h.Set("Authorization", "Bearer "+token)
	return h
}

// signsUp makes an account at the project publicKey names, proves its address with the mailed code, and returns the
// account's id and the token of that sign-in.
func (h *host) signsUp(t *testing.T, publicKey, address, password string) (id, token string) {
	t.Helper()
	ctx := context.Background()
	_, err := h.api.PasswordSignup(ctx, with(&identitypb.PasswordSignupRequest{Email: address, Password: password}, toProject(publicKey)))
	require.NoError(t, err)
	first, err := h.api.PasswordLogin(ctx, with(&identitypb.PasswordLoginRequest{Email: address, Password: password}, toProject(publicKey)))
	require.NoError(t, err)
	proved, err := h.api.VerifyTotp(ctx, with(&identitypb.VerifyTotpRequest{
		LoginChallengeId: first.Msg.GetLoginChallengeId(), Code: h.mail.codeTo(t, address),
	}, toProject(publicKey)))
	require.NoError(t, err)
	return proved.Msg.GetUser().GetId(), proved.Msg.GetAccessToken()
}

// loggedKey is the public key the server wrote down when it made a project of its own.
func (h *host) loggedKey(t *testing.T, line string) string {
	t.Helper()
	for _, entry := range h.log.FilterMessage(line).All() {
		if publicKey, is := entry.ContextMap()["publishable_key"].(string); is && publicKey != "" {
			return publicKey
		}
	}
	t.Fatalf("the line %s has no publishable_key", line)
	return ""
}

// staff are the headers of the host's first admin, signed in with two steps. A set-up script makes them and gives the
// staff's project its name, without which an authenticator has nothing to be listed under.
func (h *host) staff(t *testing.T) http.Header {
	t.Helper()
	h.staffOnce.Do(func() { h.staffed = h.firstOfStaff(t) })
	require.NotNil(t, h.staffed, "the staff could not be set up")
	return h.staffed
}

func (h *host) firstOfStaff(t *testing.T) http.Header {
	t.Helper()
	ctx := context.Background()
	const address = "admin@staff.example"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	written, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	secret := http.Header{}
	secret.Set(middleware.AdminAPISecretHeader, adminSecret)
	made, err := h.api.CreateFirstPlatformAdmin(ctx, with(&identitypb.CreateFirstPlatformAdminRequest{
		Email: address,
		MachineKey: &identitypb.AddNonHumanIdentityKeyRequest{
			Name: "Set-up", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: written,
		},
	}, secret))
	require.NoError(t, err)

	staffKey := h.loggedKey(t, "staff_project_ensured")
	id, err := jwt.NewNonHumanIdentityJTI()
	require.NoError(t, err)
	now := time.Now()
	assertion, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: made.Msg.GetKeyId(),
		Issuer: made.Msg.GetNonHumanIdentityId(), Subject: made.Msg.GetNonHumanIdentityId(),
		Audience: jwt.NonHumanIdentityAudience(issuerURL, staffProject),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(), JWTID: id,
	}, private)
	require.NoError(t, err)
	entered, err := h.api.SignInNonHumanIdentity(ctx, with(&identitypb.SignInNonHumanIdentityRequest{Assertion: assertion}, toProject(staffKey)))
	require.NoError(t, err)
	script := signedIn(staffKey, entered.Msg.GetToken().GetAccessToken())
	h.addresses(t, script, staffProject, "Staff")
	h.set(t, script, staffProject, map[string]any{"look.name": "Staff"})

	login := &identitypb.PasswordLoginRequest{Email: address, Password: made.Msg.GetGeneratedPassword()}
	first, err := h.api.PasswordLogin(ctx, with(login, toProject(staffKey)))
	require.NoError(t, err)
	asFirst := signedIn(staffKey, first.Msg.GetAccessToken())
	begun, err := h.api.BeginTotpSetup(ctx, with(&identitypb.BeginTotpSetupRequest{}, asFirst))
	require.NoError(t, err)
	_, err = h.api.VerifyTotpSetup(ctx, with(&identitypb.VerifyTotpSetupRequest{Code: totpCodeAt(t, begun.Msg.GetSecret(), time.Now())}, asFirst))
	require.NoError(t, err)
	again, err := h.api.PasswordLogin(ctx, with(login, toProject(staffKey)))
	require.NoError(t, err)
	require.True(t, again.Msg.GetTotpRequired())
	// The next period's code: the set-up used this one, and a code works once.
	two, err := h.api.VerifyTotp(ctx, with(&identitypb.VerifyTotpRequest{
		LoginChallengeId: again.Msg.GetLoginChallengeId(),
		Code:             totpCodeAt(t, begun.Msg.GetSecret(), time.Now().Add(consoleTOTPPeriod)),
	}, toProject(staffKey)))
	require.NoError(t, err)
	return signedIn(staffKey, two.Msg.GetAccessToken())
}

// domainOf is the site of a project of this name, one of its own on every server of a run.
func domainOf(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), " ", "-") + ".example"
}

// addresses gives a project the address its people sign in at, and the one its app is at.
func (h *host) addresses(t *testing.T, as http.Header, projectID, name string) {
	t.Helper()
	domain := domainOf(name)
	for _, hostname := range []string{"auth." + domain, "app." + domain} {
		_, err := h.api.AdminAddProjectAuthDomain(context.Background(), with(&identitypb.AdminAddProjectAuthDomainRequest{
			ProjectId: projectID, Hostname: hostname, IsPrimary: strings.HasPrefix(hostname, "auth."),
		}, as))
		require.NoError(t, err)
	}
}

// open lets a project be used: it has a name and addresses, anybody may sign up at it, passkeys work on this server,
// and its mail goes the host's way. more are settings by their dotted keys.
func (h *host) open(t *testing.T, as http.Header, projectID, name string, more map[string]any) {
	t.Helper()
	ctx := context.Background()
	h.addresses(t, as, projectID, name)
	domain := domainOf(name)
	app := "https://app." + domain
	values := map[string]any{
		"access.mode":           "open",
		"email_delivery.source": "host_default",
		"look.name":             name,
		"look.sender_address":   "login@auth." + domain,
		"look.link_base":        app,
		"passkey":               map[string]any{"source": "host_default", "rp_name": name},
		"return_urls":           map[string]any{"source": "project", "allowed": []string{app}},
	}
	maps.Copy(values, more)
	h.set(t, as, projectID, values)

	sender := "auth." + domain
	published.publish(sender, "v=spf1 include:"+relayInclude+" ~all")
	published.publish(relayKeyName+"."+sender, relayKey)
	published.publish("_dmarc."+sender, "v=DMARC1; p=quarantine")
	checked, err := h.api.CheckSender(ctx, with(&identitypb.CheckSenderRequest{ProjectId: projectID}, as))
	require.NoError(t, err)
	require.Equal(t, message.SenderReady, checked.Msg.GetSender().GetState(), checked.Msg.GetSender().GetFindings())
}

// set writes settings of a project by their dotted keys and leaves the others.
func (h *host) set(t *testing.T, as http.Header, projectID string, values map[string]any) {
	t.Helper()
	ctx := context.Background()
	now, err := h.api.GetProjectConfig(ctx, with(&identitypb.GetProjectConfigRequest{ProjectId: projectID}, as))
	require.NoError(t, err)
	tree := map[string]any{}
	if written := now.Msg.GetConfigJson(); written != "" {
		require.NoError(t, json.Unmarshal([]byte(written), &tree))
	}
	for path, value := range values {
		at, parts := tree, strings.Split(path, ".")
		for _, part := range parts[:len(parts)-1] {
			under, is := at[part].(map[string]any)
			if !is {
				under = map[string]any{}
				at[part] = under
			}
			at = under
		}
		at[parts[len(parts)-1]] = value
	}
	changed, err := json.Marshal(tree)
	require.NoError(t, err)
	version := now.Msg.GetVersion()
	_, err = h.api.UpsertProjectConfig(ctx, with(&identitypb.UpsertProjectConfigRequest{
		ProjectId: projectID, ConfigJson: string(changed), ExpectedVersion: &version,
	}, as))
	require.NoError(t, err)
}

// publicKey makes a key that pages and apps name a project by.
func (h *host) publicKey(t *testing.T, projectID string) string {
	t.Helper()
	made, err := h.api.AdminCreateProjectCredential(context.Background(), with(&identitypb.AdminCreateProjectCredentialRequest{
		ProjectId: projectID, Kind: "publishable",
	}, h.staff(t)))
	require.NoError(t, err)
	return made.Msg.GetPublicId()
}

// newProject makes a project of this name that is open for use. more are settings by their dotted keys.
func (h *host) newProject(t *testing.T, name string, more map[string]any) project {
	t.Helper()
	made, err := h.api.AdminCreateProject(context.Background(), with(&identitypb.AdminCreateProjectRequest{
		Name: name, StorageScopeId: fmt.Sprintf("%s-%d", strings.TrimSuffix(domainOf(name), ".example"), time.Now().UnixNano()),
	}, h.staff(t)))
	require.NoError(t, err)
	id := made.Msg.GetProjectId()
	h.open(t, h.staff(t), id, name, more)
	return project{id: id, key: h.publicKey(t, id)}
}
