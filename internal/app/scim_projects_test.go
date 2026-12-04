package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/scim"
)

// fakeActiveProjects is a control-plane project-by-id lookup returning one
// answer for every id.
type fakeActiveProjects struct {
	proj *service.AdminProject
	err  error
}

func (f fakeActiveProjects) ActiveProjectByID(context.Context, string) (*service.AdminProject, error) {
	return f.proj, f.err
}

// activeProjectSet is a control-plane lookup of the projects it holds.
type activeProjectSet map[string]bool

func (s activeProjectSet) ActiveProjectByID(_ context.Context, id string) (*service.AdminProject, error) {
	if !s[id] {
		return nil, nil
	}
	return &service.AdminProject{ID: id}, nil
}

// memSCIMTokenStore is an in-memory service.SCIMTokenStore.
type memSCIMTokenStore struct {
	mu      sync.Mutex
	digests map[string][]byte
}

func newMemSCIMTokenStore() *memSCIMTokenStore {
	return &memSCIMTokenStore{digests: map[string][]byte{}}
}

func (s *memSCIMTokenStore) SCIMTokenDigest(_ context.Context, projectID string) ([]byte, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.digests[projectID], 1, nil
}

func (s *memSCIMTokenStore) SetSCIMToken(_ context.Context, projectID string, digest []byte, _ int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.digests[projectID] = digest
	return nil
}

func (s *memSCIMTokenStore) DeleteSCIMToken(_ context.Context, projectID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, had := s.digests[projectID]
	delete(s.digests, projectID)
	return had, nil
}

func (s *memSCIMTokenStore) ImportSCIMToken(context.Context, string, string, []byte, int64) (bool, error) {
	return false, nil
}

const (
	scimDefaultProject = "proj-default"
	scimProjectA       = "proj-acme"
	scimProjectB       = "proj-globex"
	scimProjectNoToken = "proj-initech"
	scimProjectGone    = "proj-suspended"
)

// multiProjectSCIM is a SCIM surface over several projects, each with the
// token ProjectSCIM issued it, as a server with a control plane has.
type multiProjectSCIM struct {
	handler http.Handler
	served  *scimHandler
	repo    service.Repository
	scim    *service.ProjectSCIM
	tokens  map[string]string
	audit   *captureNodeWriter
}

func newMultiProjectSCIM(t *testing.T) *multiProjectSCIM {
	t.Helper()
	store := newMemSCIMTokenStore()
	m := &multiProjectSCIM{repo: memory.New(), scim: service.NewProjectSCIM(store, nil), tokens: map[string]string{}, audit: &captureNodeWriter{}}
	for _, p := range []string{scimDefaultProject, scimProjectA, scimProjectB, scimProjectGone} {
		token, _, err := m.scim.Rotate(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		m.tokens[p] = token
	}
	auditLog := audit.NewLogger(m.audit, scimDefaultProject, zap.NewNop()).
		WithProjectScoper(func(ctx context.Context) (audit.NodeWriter, string) {
			if sc := service.ProjectScopeFromContext(ctx); sc != nil && sc.ProjectID != "" {
				return m.audit, sc.ProjectID
			}
			return m.audit, scimDefaultProject
		})
	mux := http.NewServeMux()
	m.served = &scimHandler{
		repo:             m.repo,
		tokens:           service.NewStoredSCIMTokens(store),
		audit:            auditLog,
		logger:           zap.NewNop(),
		projects:         activeProjectSet{scimProjectA: true, scimProjectB: true, scimProjectNoToken: true},
		defaultProjectID: scimDefaultProject,
	}
	m.served.register(mux)
	m.handler = mux
	return m
}

// do sends a SCIM request that resolved to scopeProject (its host or key),
// with token as the bearer.
func (m *multiProjectSCIM) do(t *testing.T, scopeProject, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/scim+json")
	req = req.WithContext(service.WithProjectScope(req.Context(), &service.ProjectScope{ProjectID: scopeProject}))
	rec := httptest.NewRecorder()
	m.handler.ServeHTTP(rec, req)
	return rec
}

func (m *multiProjectSCIM) hasUser(t *testing.T, projectID, email string) bool {
	t.Helper()
	u, err := m.repo.WithProject(projectID).FindUserByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u != nil
}

func scimUserBody(email string) string {
	return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + email + `","active":true}`
}

// Each project's token provisions that project's users and no other's.
func TestSCIM_EachProjectProvisionsOnlyItsOwnUsers(t *testing.T) {
	m := newMultiProjectSCIM(t)
	for _, p := range []string{scimProjectA, scimProjectB} {
		if rec := m.do(t, p, http.MethodPost, "/scim/v2/Users", m.tokens[p], scimUserBody("user@"+p+".example.com")); rec.Code != http.StatusCreated {
			t.Fatalf("%s create = %d %s", p, rec.Code, rec.Body.String())
		}
	}
	for _, p := range []string{scimProjectA, scimProjectB} {
		for _, q := range []string{scimProjectA, scimProjectB} {
			if got, want := m.hasUser(t, q, "user@"+p+".example.com"), p == q; got != want {
				t.Fatalf("user of %s present in %s = %v, want %v", p, q, got, want)
			}
		}
	}
}

// A token for project A is refused on project B, at B's own address and at
// B's path on the main host, and nothing is written anywhere.
func TestSCIM_TokenOfAnotherProjectIsRefused(t *testing.T) {
	m := newMultiProjectSCIM(t)
	cases := []struct{ scope, path string }{
		{scimProjectB, "/scim/v2/Users"},
		{scimProjectB, "/scim/v2/projects/" + scimProjectB + "/Users"},
		{scimDefaultProject, "/scim/v2/projects/" + scimProjectB + "/Users"},
		{scimDefaultProject, "/scim/v2/Users"},
	}
	for _, c := range cases {
		rec := m.do(t, c.scope, http.MethodPost, c.path, m.tokens[scimProjectA], scimUserBody("intruder@example.com"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("scope %s path %s: status = %d, want 401", c.scope, c.path, rec.Code)
		}
		if rec := m.do(t, c.scope, http.MethodGet, c.path, m.tokens[scimProjectA], ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("scope %s path %s: list status = %d, want 401", c.scope, c.path, rec.Code)
		}
	}
	for _, p := range []string{scimDefaultProject, scimProjectA, scimProjectB} {
		if m.hasUser(t, p, "intruder@example.com") {
			t.Fatalf("a refused request wrote a user into %s", p)
		}
	}
}

// The main host serves any project by its path, under that path, so a
// client that follows a location stays on the project it called.
func TestSCIM_ProjectPathOnTheMainHost(t *testing.T) {
	m := newMultiProjectSCIM(t)
	base := "/scim/v2/projects/" + scimProjectA
	rec := m.do(t, scimDefaultProject, http.MethodPost, base+"/Users", m.tokens[scimProjectA], scimUserBody("bob@acme.example.com"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"location":"`+base+`/Users/`) {
		t.Fatalf("location not under the project's path: %s", rec.Body.String())
	}
	if !m.hasUser(t, scimProjectA, "bob@acme.example.com") || m.hasUser(t, scimDefaultProject, "bob@acme.example.com") {
		t.Fatal("user not provisioned into the project its path names alone")
	}
}

// One project's address never answers for another project's path, even
// with that project's own token.
func TestSCIM_ProjectPathRefusedOnAnotherProjectsAddress(t *testing.T) {
	m := newMultiProjectSCIM(t)
	rec := m.do(t, scimProjectB, http.MethodPost, "/scim/v2/projects/"+scimProjectA+"/Users", m.tokens[scimProjectA], scimUserBody("x@acme.example.com"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if m.hasUser(t, scimProjectA, "x@acme.example.com") {
		t.Fatal("refused request wrote a user")
	}
}

// A path that cannot name a project is not served.
func TestSCIM_MalformedProjectPathIsNotFound(t *testing.T) {
	m := newMultiProjectSCIM(t)
	for _, path := range []string{"/scim/v2/projects/a{b}/Users", "/scim/v2/projects/a%20b/Users"} {
		if rec := m.do(t, scimDefaultProject, http.MethodGet, path, m.tokens[scimDefaultProject], ""); rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", path, rec.Code)
		}
	}
}

// A project with no token refuses every request, and a guess at it is not
// written to any audit log.
func TestSCIM_ProjectWithoutTokenRefusesEverything(t *testing.T) {
	m := newMultiProjectSCIM(t)
	for _, token := range []string{"", m.tokens[scimProjectA], m.tokens[scimDefaultProject]} {
		if rec := m.do(t, scimProjectNoToken, http.MethodGet, "/scim/v2/Users", token, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: status = %d, want 401", token, rec.Code)
		}
	}
	if writes := m.audit.all(); len(writes) != 0 {
		t.Fatalf("audit writes = %+v, want none", writes)
	}
}

// A wrong token at a project that has one is audited under that project.
func TestSCIM_RefusalIsAuditedUnderTheProjectGuessedAt(t *testing.T) {
	m := newMultiProjectSCIM(t)
	if rec := m.do(t, scimProjectA, http.MethodGet, "/scim/v2/Users", m.tokens[scimProjectB], ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	writes := m.audit.all()
	if len(writes) != 1 || writes[0].projectID != scimProjectA || writes[0].eventType != string(audit.EventSCIMAuthFailed) {
		t.Fatalf("audit writes = %+v, want one scim_auth_failed under %s", writes, scimProjectA)
	}
}

// A stream of guesses at one project writes one scim_auth_failed entry per
// cooldown into its audit log, the next one counting those not recorded;
// another project's cooldown is its own.
func TestSCIM_RefusalAuditIsCooledDownPerProject(t *testing.T) {
	m := newMultiProjectSCIM(t)
	clock := time.Unix(1_700_000_000, 0)
	m.served.now = func() time.Time { return clock }
	guess := func(project string) {
		t.Helper()
		if rec := m.do(t, project, http.MethodGet, "/scim/v2/Users", "a-guess-that-is-not-the-token", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	}
	const guesses = 5
	for range guesses {
		guess(scimProjectA)
	}
	guess(scimProjectB)
	writes := m.audit.all()
	if len(writes) != 2 || writes[0].projectID != scimProjectA || writes[1].projectID != scimProjectB {
		t.Fatalf("audit writes = %+v, want one under each project", writes)
	}

	clock = clock.Add(scimAuthFailureAuditCooldown)
	guess(scimProjectA)
	writes = m.audit.all()
	if len(writes) != 3 || writes[2].projectID != scimProjectA {
		t.Fatalf("audit writes = %+v, want a second entry under %s after the cooldown", writes, scimProjectA)
	}
	details, _ := writes[2].data[fieldDetails].(string)
	if !strings.Contains(details, `"refusals_not_recorded":`+strconv.Itoa(guesses-1)) {
		t.Fatalf("details = %s, want the %d refusals not recorded", details, guesses-1)
	}
}

// A project's SCIM surface under a base path is built once and served to
// every request after.
func TestSCIM_SurfaceIsBuiltOncePerProjectAndBasePath(t *testing.T) {
	m := newMultiProjectSCIM(t)
	for range 2 {
		if rec := m.do(t, scimProjectA, http.MethodGet, "/scim/v2/Users", m.tokens[scimProjectA], ""); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if rec := m.do(t, scimDefaultProject, http.MethodGet, "/scim/v2/projects/"+scimProjectA+"/Users", m.tokens[scimProjectA], ""); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	}
	if got := len(m.served.surfaces); got != 2 {
		t.Fatalf("surfaces built = %d, want 2 (one per base path)", got)
	}
	if m.served.surface(scimProjectA, scim.DefaultBasePath) != m.served.surface(scimProjectA, scim.DefaultBasePath) {
		t.Fatal("the same surface was built twice")
	}
	if rec := m.do(t, scimProjectB, http.MethodGet, "/scim/v2/Users", "not-b-token", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if got := len(m.served.surfaces); got != 2 {
		t.Fatalf("a refused request built a surface: %d", got)
	}
}

// Rotating a token ends the old one at once; revoking ends every one.
func TestSCIM_RotatedAndRevokedTokensAreRefused(t *testing.T) {
	m := newMultiProjectSCIM(t)
	old := m.tokens[scimProjectA]
	fresh, _, err := m.scim.Rotate(context.Background(), scimProjectA)
	if err != nil {
		t.Fatal(err)
	}
	if rec := m.do(t, scimProjectA, http.MethodGet, "/scim/v2/Users", old, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token after rotation: status = %d, want 401", rec.Code)
	}
	if rec := m.do(t, scimProjectA, http.MethodGet, "/scim/v2/Users", fresh, ""); rec.Code != http.StatusOK {
		t.Fatalf("new token: status = %d, want 200", rec.Code)
	}
	if err := m.scim.Revoke(context.Background(), scimProjectA); err != nil {
		t.Fatal(err)
	}
	if rec := m.do(t, scimProjectA, http.MethodGet, "/scim/v2/Users", fresh, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token: status = %d, want 401", rec.Code)
	}
}

// A project that is no longer active is refused, its token included.
func TestSCIM_InactiveProjectIsRefused(t *testing.T) {
	m := newMultiProjectSCIM(t)
	if rec := m.do(t, scimDefaultProject, http.MethodGet, "/scim/v2/projects/"+scimProjectGone+"/Users", m.tokens[scimProjectGone], ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func newSCIMBootApp(t *testing.T, cfg *config.Config) (*Built, error) {
	t.Helper()
	signer := jwttest.NewSigner(t, "scim-boot")
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity Test", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	repo := memory.New()
	return New(Deps{
		Config:             cfg,
		Logger:             zap.NewNop(),
		Signer:             signer,
		Repo:               repo,
		DB:                 repo,
		Passkeys:           pk,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
	})
}

// Without a control plane the environment's token is the default project's:
// the boot refuses SCIM without one, or with one for another project, and
// serves the default project with it.
func TestSCIM_SingleProjectBoot(t *testing.T) {
	scimConfig := func(token, projectID string) *config.Config {
		cfg := eventsTestConfig()
		cfg.DefaultProjectID = scimDefaultProject
		cfg.SCIMEnabled = true
		cfg.SCIMBearerToken = token
		cfg.SCIMProjectID = projectID
		return cfg
	}
	token := strings.Repeat("s", config.MinSCIMBearerTokenLength+8)

	t.Run("no token refuses boot", func(t *testing.T) {
		if _, err := newSCIMBootApp(t, scimConfig("", "")); err == nil || !strings.Contains(err.Error(), config.EnvScimBearerToken) {
			t.Fatalf("boot error = %v, want a refusal naming the token setting", err)
		}
	})
	t.Run("another project refuses boot", func(t *testing.T) {
		if _, err := newSCIMBootApp(t, scimConfig(token, "proj-other")); err == nil || !strings.Contains(err.Error(), "is not the default project") {
			t.Fatalf("boot error = %v, want a refusal naming the default project", err)
		}
	})
	t.Run("default project serves", func(t *testing.T) {
		built, err := newSCIMBootApp(t, scimConfig(token, scimDefaultProject))
		if err != nil {
			t.Fatalf("boot: %v", err)
		}
		defer built.Stop()
		req := httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		built.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %s, want 200", rec.Code, rec.Body.String())
		}
		req = httptest.NewRequest(http.MethodGet, "/scim/v2/Users", nil)
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", config.MinSCIMBearerTokenLength+8))
		rec = httptest.NewRecorder()
		built.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong token: status = %d, want 401", rec.Code)
		}
	})
}

// unreadableSCIMTokenStore is a token store that cannot be read.
type unreadableSCIMTokenStore struct{ *memSCIMTokenStore }

func (unreadableSCIMTokenStore) SCIMTokenDigest(context.Context, string) ([]byte, int64, error) {
	return nil, 0, errors.New("store down")
}

// A project whose token cannot be read is answered 503, never let through or
// refused as if its token were wrong, and nothing is provisioned.
func TestSCIM_UnreadableTokenAnswersUnavailable(t *testing.T) {
	m := newMultiProjectSCIM(t)
	m.served.tokens = service.NewStoredSCIMTokens(unreadableSCIMTokenStore{newMemSCIMTokenStore()})

	rec := m.do(t, scimProjectA, http.MethodPost, "/scim/v2/Users", m.tokens[scimProjectA], scimUserBody("ann@acme.example.com"))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if m.hasUser(t, scimProjectA, "ann@acme.example.com") {
		t.Fatal("a request whose token could not be checked provisioned a user")
	}
}
