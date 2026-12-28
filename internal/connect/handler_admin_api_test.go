package connect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

// adminControlStore is a minimal in-memory service.ControlPlaneProjectStore
// for the admin handler tests. It records the project/credential ids it mints
// and the last auth-domain it was asked to ensure.
type adminControlStore struct {
	nextID         int
	credentials    map[string]*service.AdminProjectCredential // credential id → row
	domains        map[string]*service.AdminProjectAuthDomain // hostname → row
	configs        map[string]string                          // projectID → config_json
	configVersions map[string]int64                           // projectID → CAS token
	listed         []*service.ProjectSummary                  // what ListProjects pages through, in id order
	lastDomain     struct {
		projectID string
		hostname  string
		isPrimary bool
	}
}

func (s *adminControlStore) UpdateProjectConfig(_ context.Context, projectID string, expectedVersion int64, configJSON string) (string, int64, error) {
	if s.configs == nil {
		s.configs = map[string]string{}
	}
	if s.configVersions == nil {
		s.configVersions = map[string]int64{}
	}
	if s.configVersions[projectID] != expectedVersion {
		return "", 0, service.ErrProjectConfigConflict
	}
	if configJSON == "" {
		configJSON = "{}"
	}
	s.configs[projectID] = configJSON
	s.configVersions[projectID] = expectedVersion + 1
	return configJSON, expectedVersion + 1, nil
}

func (s *adminControlStore) GetProjectConfig(_ context.Context, projectID string) (string, int64, error) {
	if s.configVersions == nil {
		s.configVersions = map[string]int64{}
	}
	if cfg, ok := s.configs[projectID]; ok {
		return cfg, s.configVersions[projectID], nil
	}
	return "{}", s.configVersions[projectID], nil
}

// adminDNSResolver is a fixed-record TXT resolver for the handler tests.
type adminDNSResolver struct {
	txt map[string][]string
}

func (r *adminDNSResolver) LookupTXT(_ context.Context, host string) ([]string, error) {
	return r.txt[host], nil
}

func (s *adminControlStore) mint(prefix string) string {
	s.nextID++
	switch s.nextID {
	case 1:
		return prefix + "-1"
	default:
		return prefix + "-n"
	}
}

func (s *adminControlStore) CreateProject(_ context.Context, p *service.AdminProject) (string, error) {
	id := s.mint("proj")
	p.ID = id
	return id, nil
}

func (s *adminControlStore) CreateProjectCredential(_ context.Context, c *service.AdminProjectCredential) (string, error) {
	id := s.mint("cred")
	c.ID = id
	if s.credentials == nil {
		s.credentials = map[string]*service.AdminProjectCredential{}
	}
	cp := *c
	s.credentials[id] = &cp
	return id, nil
}

func (s *adminControlStore) RevokeProjectCredential(_ context.Context, projectID, credentialID string, _ int64) error {
	c, ok := s.credentials[credentialID]
	if !ok || c.ProjectID != projectID {
		return service.ErrNotFound
	}
	c.Revoked = true
	return nil
}

func (s *adminControlStore) CredentialByPublicIDInActiveProject(_ context.Context, publicID string) (*service.AdminProjectCredential, error) {
	for _, c := range s.credentials {
		if c.PublicID == publicID {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *adminControlStore) EnsureAuthDomain(_ context.Context, projectID, hostname string, isPrimary bool, _ int64) error {
	s.lastDomain.projectID = projectID
	s.lastDomain.hostname = hostname
	s.lastDomain.isPrimary = isPrimary
	return nil
}

func (s *adminControlStore) CreateAuthDomain(_ context.Context, projectID, hostname string, isPrimary bool) error {
	if s.domains == nil {
		s.domains = map[string]*service.AdminProjectAuthDomain{}
	}
	s.domains[hostname] = &service.AdminProjectAuthDomain{Hostname: hostname, IsPrimary: isPrimary}
	s.lastDomain.projectID = projectID
	s.lastDomain.hostname = hostname
	s.lastDomain.isPrimary = isPrimary
	return nil
}

func (s *adminControlStore) GetAuthDomain(_ context.Context, _, hostname string) (*service.AdminProjectAuthDomain, error) {
	d := s.domains[hostname]
	if d == nil {
		return nil, nil
	}
	cp := *d
	return &cp, nil
}

func (s *adminControlStore) VerifiedAuthHostnames(ctx context.Context, projectID string) ([]string, error) {
	domains, err := s.ListAuthDomains(ctx, projectID)
	if err != nil {
		return nil, err
	}
	hostnames := []string{}
	for _, d := range domains {
		if d.VerifiedAtMs > 0 {
			hostnames = append(hostnames, strings.ToLower(d.Hostname))
		}
	}
	slices.Sort(hostnames)
	return hostnames, nil
}

// AnotherProjectVerifiedUnder reports no other project: the store holds one
// project's domains.
func (s *adminControlStore) AnotherProjectVerifiedUnder(context.Context, string, string) (bool, error) {
	return false, nil
}

func (s *adminControlStore) ListAuthDomains(_ context.Context, _ string) ([]*service.AdminProjectAuthDomain, error) {
	var out []*service.AdminProjectAuthDomain
	for _, d := range s.domains {
		cp := *d
		out = append(out, &cp)
	}
	return out, nil
}

func (s *adminControlStore) SetAuthDomainVerified(_ context.Context, _, hostname string, verifiedAtMs int64) error {
	d := s.domains[hostname]
	if d == nil {
		return service.ErrNotFound
	}
	d.VerifiedAtMs = verifiedAtMs
	return nil
}

func (s *adminControlStore) SetPrimaryAuthDomain(_ context.Context, _, hostname string) (*service.AdminProjectAuthDomain, error) {
	target := s.domains[hostname]
	if target == nil {
		return nil, service.ErrNotFound
	}
	if target.VerifiedAtMs <= 0 {
		return nil, service.ErrAuthDomainNotVerified
	}
	for _, d := range s.domains {
		d.IsPrimary = false
	}
	target.IsPrimary = true
	cp := *target
	return &cp, nil
}

var _ service.ControlPlaneProjectStore = (*adminControlStore)(nil)

// asOperator is ctx once the gate let a call of the operator in.
func asOperator(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "the-operator", SID: "a-session", Operator: true})
}

// startAdminServer mounts a handler whose only wired service is the
// control-plane admin one, or nil to simulate the no-control-plane build,
// behind a gate that has found the operator in every call.
func startAdminServer(t *testing.T, svc *service.ControlPlaneAdminService) identityconnectgen.IdentityServiceClient {
	t.Helper()
	return startAdminServerFor(t, svc, asOperator)
}

// startAdminServerFor is startAdminServer behind a gate that says found of
// every call.
func startAdminServerFor(t *testing.T, svc *service.ControlPlaneAdminService, found func(context.Context) context.Context) identityconnectgen.IdentityServiceClient {
	t.Helper()
	h := NewIdentityHandler(nil, svc, testConfig())
	mux := http.NewServeMux()
	path, handler := identityconnectgen.NewIdentityServiceHandler(h)
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(found(r.Context())))
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return identityconnectgen.NewIdentityServiceClient(srv.Client(), srv.URL)
}

// somebody is ctx once the gate let a call of an account in that is no
// operator.
func somebody(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "bob", SID: "a-session"})
}

// handlerSecretsKey is a fixed 32-byte AES-256 key so the OAuth-provider admin
// RPCs can encrypt a plaintext secret in the handler tests.
func handlerSecretsKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	return key
}

// newAdminControlSvc is an operator service over a store that keeps what it is told.
func newAdminControlSvc() (*service.ControlPlaneAdminService, *adminControlStore) {
	store := &adminControlStore{}
	svc := service.NewControlPlaneAdminService(handlerSecretsKey(), store, &adminDNSResolver{txt: map[string][]string{}}, nil, zap.NewNop())
	return svc, store
}

// ── nil service (no control plane) → Unimplemented ───────────────────────

func TestAdminRPCs_NilService_ReturnUnimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.AdminCreateProject(ctx, connect.NewRequest(&identitypb.AdminCreateProjectRequest{StorageScopeId: "s"}))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminCreateProjectCredential(ctx, connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminRevokeProjectCredential(ctx, connect.NewRequest(&identitypb.AdminRevokeProjectCredentialRequest{ProjectId: "p", CredentialId: "c"}))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminAddProjectAuthDomain(ctx, connect.NewRequest(&identitypb.AdminAddProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}))
	requireCode(t, err, connect.CodeUnimplemented)
}

// ── not the operator → PermissionDenied ──────────────────────────────────

func TestAdminRPCs_BadSecret_Denied(t *testing.T) {
	t.Parallel()
	svc, store := newAdminControlSvc()
	client := startAdminServerFor(t, svc, somebody)
	ctx := context.Background()

	// Every RPC refuses somebody who is not the operator (exercising each
	// handler's error path through toConnectError → PermissionDenied).
	_, err := client.AdminCreateProject(ctx,
		connect.NewRequest(&identitypb.AdminCreateProjectRequest{StorageScopeId: "s"}))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminCreateProjectCredential(ctx,
		connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminRevokeProjectCredential(ctx,
		connect.NewRequest(&identitypb.AdminRevokeProjectCredentialRequest{ProjectId: "p", CredentialId: "c"}))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminAddProjectAuthDomain(ctx,
		connect.NewRequest(&identitypb.AdminAddProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}))
	requireCode(t, err, connect.CodePermissionDenied)

	// So is a call no gate was asked about.
	_, err = startAdminServerFor(t, svc, func(ctx context.Context) context.Context { return ctx }).AdminCreateProject(ctx,
		connect.NewRequest(&identitypb.AdminCreateProjectRequest{StorageScopeId: "s"}))
	requireCode(t, err, connect.CodePermissionDenied)

	if store.nextID != 0 {
		t.Fatal("a denied call must not reach the store")
	}
}

// ── customer custom auth-domain flow through the handler ─────────────────

func TestAdminRPCs_CustomAuthDomain_Handler(t *testing.T) {
	t.Parallel()
	store := &adminControlStore{}
	dns := &adminDNSResolver{txt: map[string][]string{}}
	svc := service.NewControlPlaneAdminService(handlerSecretsKey(), store, dns, nil, zap.NewNop())
	client := startAdminServer(t, svc)
	ctx := context.Background()

	// Add a custom domain → unverified, with a TXT challenge.
	add, err := client.AddProjectAuthDomain(ctx,
		connect.NewRequest(&identitypb.AddProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test", IsPrimary: false}))
	if err != nil {
		t.Fatalf("AddProjectAuthDomain: %v", err)
	}
	if add.Msg.GetDomain().GetVerifiedAtMs() != 0 {
		t.Fatalf("custom domain must start unverified, got %d", add.Msg.GetDomain().GetVerifiedAtMs())
	}
	if add.Msg.GetTxtValue() == "" || add.Msg.GetTxtName() != "auth.customer.test" {
		t.Fatalf("challenge incomplete: %+v", add.Msg)
	}

	// Verify without the TXT published → PermissionDenied, stays unverified.
	_, err = client.VerifyProjectAuthDomain(ctx,
		connect.NewRequest(&identitypb.VerifyProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test"}))
	requireCode(t, err, connect.CodePermissionDenied)

	// Publish the challenge → verify succeeds, domain flips verified.
	dns.txt["auth.customer.test"] = []string{add.Msg.GetTxtValue()}
	ver, err := client.VerifyProjectAuthDomain(ctx,
		connect.NewRequest(&identitypb.VerifyProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test"}))
	if err != nil {
		t.Fatalf("VerifyProjectAuthDomain: %v", err)
	}
	if ver.Msg.GetDomain().GetVerifiedAtMs() <= 0 {
		t.Fatalf("verified_at_ms not stamped: %+v", ver.Msg.GetDomain())
	}

	// List returns the domain.
	list, err := client.ListProjectAuthDomains(ctx,
		connect.NewRequest(&identitypb.ListProjectAuthDomainsRequest{ProjectId: "proj-1"}))
	if err != nil {
		t.Fatalf("ListProjectAuthDomains: %v", err)
	}
	if len(list.Msg.GetDomains()) != 1 {
		t.Fatalf("listed %d domains, want 1", len(list.Msg.GetDomains()))
	}

	// SetPrimary on the verified domain promotes it.
	sp, err := client.SetPrimaryAuthDomain(ctx,
		connect.NewRequest(&identitypb.SetPrimaryAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test"}))
	if err != nil {
		t.Fatalf("SetPrimaryAuthDomain: %v", err)
	}
	if !sp.Msg.GetDomain().GetIsPrimary() {
		t.Fatalf("promoted domain must be primary: %+v", sp.Msg.GetDomain())
	}
}

func TestAdminRPCs_SetPrimaryAuthDomain_UnverifiedRejected_Handler(t *testing.T) {
	t.Parallel()
	store := &adminControlStore{}
	dns := &adminDNSResolver{txt: map[string][]string{}}
	svc := service.NewControlPlaneAdminService(handlerSecretsKey(), store, dns, nil, zap.NewNop())
	client := startAdminServer(t, svc)
	ctx := context.Background()

	if _, err := client.AddProjectAuthDomain(ctx,
		connect.NewRequest(&identitypb.AddProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "pending.customer.test"})); err != nil {
		t.Fatalf("add: %v", err)
	}
	_, err := client.SetPrimaryAuthDomain(ctx,
		connect.NewRequest(&identitypb.SetPrimaryAuthDomainRequest{ProjectId: "proj-1", Hostname: "pending.customer.test"}))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestAdminRPCs_CustomAuthDomain_NilService_Unimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.AddProjectAuthDomain(ctx, connect.NewRequest(&identitypb.AddProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.VerifyProjectAuthDomain(ctx, connect.NewRequest(&identitypb.VerifyProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.ListProjectAuthDomains(ctx, connect.NewRequest(&identitypb.ListProjectAuthDomainsRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.SetPrimaryAuthDomain(ctx, connect.NewRequest(&identitypb.SetPrimaryAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}))
	requireCode(t, err, connect.CodeUnimplemented)
}

// ── correct secret → full provisioning flow through the handler ──────────

func TestAdminRPCs_HappyPath_Handler(t *testing.T) {
	t.Parallel()
	svc, store := newAdminControlSvc()
	client := startAdminServer(t, svc)
	ctx := context.Background()

	proj, err := client.AdminCreateProject(ctx,
		connect.NewRequest(&identitypb.AdminCreateProjectRequest{Name: "Acme", StorageScopeId: "scope-1"}))
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	if proj.Msg.GetProjectId() == "" {
		t.Fatal("expected a project id")
	}

	cred, err := client.AdminCreateProjectCredential(ctx,
		connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: proj.Msg.GetProjectId(), Kind: service.CredentialKindSecret}))
	if err != nil {
		t.Fatalf("AdminCreateProjectCredential: %v", err)
	}
	if cred.Msg.GetRawKey() == "" || cred.Msg.GetPublicId() == "" || cred.Msg.GetCredentialId() == "" {
		t.Fatalf("credential response incomplete: %+v", cred.Msg)
	}

	if _, err := client.AdminAddProjectAuthDomain(ctx,
		connect.NewRequest(&identitypb.AdminAddProjectAuthDomainRequest{ProjectId: proj.Msg.GetProjectId(), Hostname: "auth.acme.test", IsPrimary: true})); err != nil {
		t.Fatalf("AdminAddProjectAuthDomain: %v", err)
	}
	if store.lastDomain.hostname != "auth.acme.test" || !store.lastDomain.isPrimary {
		t.Fatalf("auth domain not ensured: %+v", store.lastDomain)
	}
}

// ── zero-config first-admin bootstrap through the handler ────────────────

func TestAdminRPCs_ProjectConfig_Handler(t *testing.T) {
	t.Parallel()
	svc, _ := newAdminControlSvc()
	client := startAdminServer(t, svc)
	ctx := context.Background()

	const cfg = `{"cors":{"allowed_origins":["https://pro.example.com"]}}`
	up, err := client.UpsertProjectConfig(ctx,
		connect.NewRequest(&identitypb.UpsertProjectConfigRequest{ProjectId: "p", ConfigJson: cfg}))
	if err != nil {
		t.Fatalf("UpsertProjectConfig: %v", err)
	}
	if up.Msg.GetConfigJson() != cfg {
		t.Fatalf("stored = %q", up.Msg.GetConfigJson())
	}

	got, err := client.GetProjectConfig(ctx,
		connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: "p"}))
	if err != nil {
		t.Fatalf("GetProjectConfig: %v", err)
	}
	if got.Msg.GetConfigJson() != cfg {
		t.Fatalf("read = %q", got.Msg.GetConfigJson())
	}

	// Malformed config is rejected.
	_, err = client.UpsertProjectConfig(ctx,
		connect.NewRequest(&identitypb.UpsertProjectConfigRequest{ProjectId: "p", ConfigJson: "{bad"}))
	requireCode(t, err, connect.CodeInvalidArgument)
}

// ── Per-project OAuth provider admin RPCs through the handler ─────────────

func TestAdminRPCs_OAuthProviderX_AskAddress(t *testing.T) {
	t.Parallel()
	svc, _ := newAdminControlSvc()
	client := startAdminServer(t, svc)
	set := func(cfg *identitypb.ProjectOAuthProviderConfig) (*identitypb.ProjectOAuthProviderConfig, error) {
		res, err := client.AdminSetProjectOAuthProvider(t.Context(), connect.NewRequest(&identitypb.AdminSetProjectOAuthProviderRequest{
			ProjectId: "p", Config: cfg,
		}))
		if err != nil {
			return nil, err
		}
		return res.Msg.GetConfig(), nil
	}

	for _, asks := range []bool{true, false} {
		answered, err := set(&identitypb.ProjectOAuthProviderConfig{Provider: "x", ClientId: "own-x", ClientSecret: "x-plaintext", AskAddress: asks})
		require.NoError(t, err)
		require.Equal(t, asks, answered.GetAskAddress())
		list, err := client.AdminListProjectOAuthProviders(t.Context(), connect.NewRequest(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}))
		require.NoError(t, err)
		require.Len(t, list.Msg.GetProviders(), 1)
		require.Equal(t, asks, list.Msg.GetProviders()[0].GetAskAddress())
	}

	for name, cfg := range map[string]*identitypb.ProjectOAuthProviderConfig{
		"another provider":    {Provider: "google", ClientId: "g", ClientSecret: "g-plaintext", AskAddress: true},
		"the server's client": {Provider: "x", Source: "host_default", AskAddress: true},
	} {
		_, err := set(cfg)
		requireCode(t, err, connect.CodeInvalidArgument)
		require.ErrorContains(t, err, "ask_address", name)
	}
}

func TestAdminRPCs_OAuthProvider_Handler(t *testing.T) {
	t.Parallel()
	svc, store := newAdminControlSvc()
	client := startAdminServer(t, svc)
	ctx := context.Background()

	// Set a Google provider with a PLAINTEXT secret over the API.
	set, err := client.AdminSetProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthProviderRequest{
		ProjectId: "p",
		Config: &identitypb.ProjectOAuthProviderConfig{
			Provider:     "google",
			ClientId:     "goog-client",
			ClientSecret: "goog-plaintext",
		},
	}))
	if err != nil {
		t.Fatalf("AdminSetProjectOAuthProvider: %v", err)
	}
	// The response redacts the secret but reports its presence.
	if !set.Msg.GetConfig().GetHasClientSecret() || set.Msg.GetConfig().GetClientSecret() != "" {
		t.Fatalf("response not redacted: %+v", set.Msg.GetConfig())
	}
	// The stored config carries ciphertext, never the plaintext.
	if strings.Contains(store.configs["p"], "goog-plaintext") {
		t.Fatalf("plaintext leaked into stored config: %s", store.configs["p"])
	}

	// List returns the provider with the secret redacted.
	list, err := client.AdminListProjectOAuthProviders(ctx, connect.NewRequest(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}))
	if err != nil {
		t.Fatalf("AdminListProjectOAuthProviders: %v", err)
	}
	if n := len(list.Msg.GetProviders()); n != 1 {
		t.Fatalf("providers = %d, want 1", n)
	}
	if p := list.Msg.GetProviders()[0]; p.GetClientSecret() != "" || !p.GetHasClientSecret() {
		t.Fatalf("listed provider not redacted: %+v", p)
	}

	// Delete removes it.
	if _, err := client.AdminDeleteProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminDeleteProjectOAuthProviderRequest{ProjectId: "p", Provider: "google"})); err != nil {
		t.Fatalf("AdminDeleteProjectOAuthProvider: %v", err)
	}
	list, err = client.AdminListProjectOAuthProviders(ctx, connect.NewRequest(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}))
	if err != nil {
		t.Fatalf("list after delete: %v", err)
	}
	if n := len(list.Msg.GetProviders()); n != 0 {
		t.Fatalf("providers after delete = %d, want 0", n)
	}

	// A bad issuer_format is rejected at author time.
	_, err = client.AdminSetProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthProviderRequest{
		ProjectId: "p",
		Config: &identitypb.ProjectOAuthProviderConfig{
			Provider:              "microsoft",
			ClientId:              "ms",
			ClientSecret:          "ms-secret",
			MicrosoftIssuerFormat: "https://login.test/no-verb/v2.0",
		},
	}))
	requireCode(t, err, connect.CodeInvalidArgument)
}

// TestAdminRPCs_OAuthHostClient_Handler maps a host client through its own
// RPCs: a set writes the host's client and leaves the base provider, the list
// returns it in host_clients (redacted) and not among the providers, and a
// delete removes only it.
func TestAdminRPCs_OAuthHostClient_Handler(t *testing.T) {
	t.Parallel()
	svc, store := newAdminControlSvc()
	client := startAdminServer(t, svc)
	ctx := context.Background()

	if _, err := client.AdminSetProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthProviderRequest{
		ProjectId: "p",
		Config:    &identitypb.ProjectOAuthProviderConfig{Provider: "google", ClientId: "base-client", ClientSecret: "base-plaintext"},
	})); err != nil {
		t.Fatalf("set base: %v", err)
	}
	set, err := client.AdminSetProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthHostClientRequest{
		ProjectId: "p",
		Client:    &identitypb.ProjectOAuthHostClient{Provider: "google", CallbackHost: "Auth.B.Example", ClientId: "host-client", ClientSecret: "host-plaintext"},
	}))
	if err != nil {
		t.Fatalf("set host client: %v", err)
	}
	if got := set.Msg.GetClient(); got.GetCallbackHost() != "auth.b.example" || got.GetClientId() != "host-client" || !got.GetHasClientSecret() || got.GetClientSecret() != "" {
		t.Fatalf("set host client response = %+v", got)
	}
	if strings.Contains(store.configs["p"], "host-plaintext") {
		t.Fatalf("plaintext leaked into stored config: %s", store.configs["p"])
	}

	list, err := client.AdminListProjectOAuthProviders(ctx, connect.NewRequest(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if ps := list.Msg.GetProviders(); len(ps) != 1 || ps[0].GetClientId() != "base-client" {
		t.Fatalf("providers = %+v", ps)
	}
	hc := list.Msg.GetHostClients()
	if len(hc) != 1 || hc[0].GetProvider() != "google" || hc[0].GetCallbackHost() != "auth.b.example" ||
		hc[0].GetClientId() != "host-client" || !hc[0].GetHasClientSecret() || hc[0].GetClientSecret() != "" {
		t.Fatalf("host_clients = %+v", hc)
	}

	if _, err := client.AdminDeleteProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminDeleteProjectOAuthHostClientRequest{
		ProjectId: "p", Provider: "google", CallbackHost: "auth.b.example",
	})); err != nil {
		t.Fatalf("delete host client: %v", err)
	}
	list, err = client.AdminListProjectOAuthProviders(ctx, connect.NewRequest(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}))
	if err != nil || len(list.Msg.GetProviders()) != 1 || len(list.Msg.GetHostClients()) != 0 {
		t.Fatalf("after delete: %+v, %v", list.Msg, err)
	}

	// No client, or no callback host, is refused.
	_, err = client.AdminSetProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthHostClientRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodeInvalidArgument)
	_, err = client.AdminSetProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthHostClientRequest{
		ProjectId: "p",
		Client:    &identitypb.ProjectOAuthHostClient{Provider: "google", ClientId: "c", ClientSecret: "s"},
	}))
	requireCode(t, err, connect.CodeInvalidArgument)
	_, err = client.AdminDeleteProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminDeleteProjectOAuthHostClientRequest{ProjectId: "p", Provider: "google"}))
	requireCode(t, err, connect.CodeInvalidArgument)
}

func TestAdminOAuthRPCs_NilService_Unimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.AdminSetProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthProviderRequest{ProjectId: "p", Config: &identitypb.ProjectOAuthProviderConfig{Provider: "google"}}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminDeleteProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminDeleteProjectOAuthProviderRequest{ProjectId: "p", Provider: "google"}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminListProjectOAuthProviders(ctx, connect.NewRequest(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminSetProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthHostClientRequest{ProjectId: "p", Client: &identitypb.ProjectOAuthHostClient{Provider: "google"}}))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminDeleteProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminDeleteProjectOAuthHostClientRequest{ProjectId: "p", Provider: "google", CallbackHost: "auth.b.example"}))
	requireCode(t, err, connect.CodeUnimplemented)
}

func TestAdminOAuthRPCs_BadSecret_Denied(t *testing.T) {
	t.Parallel()
	svc, _ := newAdminControlSvc()
	client := startAdminServerFor(t, svc, somebody)
	ctx := context.Background()

	_, err := client.AdminSetProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthProviderRequest{ProjectId: "p", Config: &identitypb.ProjectOAuthProviderConfig{Provider: "google", ClientId: "g", ClientSecret: "s"}}))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminDeleteProjectOAuthProvider(ctx, connect.NewRequest(&identitypb.AdminDeleteProjectOAuthProviderRequest{ProjectId: "p", Provider: "google"}))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminListProjectOAuthProviders(ctx, connect.NewRequest(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminSetProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminSetProjectOAuthHostClientRequest{ProjectId: "p", Client: &identitypb.ProjectOAuthHostClient{Provider: "google", CallbackHost: "auth.b.example", ClientId: "g", ClientSecret: "s"}}))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminDeleteProjectOAuthHostClient(ctx, connect.NewRequest(&identitypb.AdminDeleteProjectOAuthHostClientRequest{ProjectId: "p", Provider: "google", CallbackHost: "auth.b.example"}))
	requireCode(t, err, connect.CodePermissionDenied)
}

// ── Per-project assurance admin RPCs through the handler ─────────────────
