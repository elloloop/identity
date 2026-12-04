package connect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

const handlerAdminSecret = "handler-operator-secret"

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

// adminLoginPolicyStore is an in-memory LoginPolicyStore for the handler
// tests.
type adminLoginPolicyStore struct {
	policies map[string]*service.LoginPolicy // projectID|tenantID → policy
}

func (s *adminLoginPolicyStore) key(p, t string) string { return p + "|" + t }

func (s *adminLoginPolicyStore) UpsertLoginPolicy(_ context.Context, p *service.LoginPolicy) (string, error) {
	if s.policies == nil {
		s.policies = map[string]*service.LoginPolicy{}
	}
	if p.ID == "" {
		p.ID = "lp-1"
	}
	if p.SSOConnectionJSON == "" {
		p.SSOConnectionJSON = "{}"
	}
	cp := *p
	s.policies[s.key(p.ProjectID, p.TenantID)] = &cp
	return p.ID, nil
}

func (s *adminLoginPolicyStore) GetLoginPolicy(_ context.Context, projectID, tenantID string) (*service.LoginPolicy, error) {
	if p, ok := s.policies[s.key(projectID, tenantID)]; ok {
		cp := *p
		return &cp, nil
	}
	return nil, nil
}

func (s *adminLoginPolicyStore) DeleteLoginPolicy(_ context.Context, projectID, tenantID string) error {
	delete(s.policies, s.key(projectID, tenantID))
	return nil
}

var _ service.LoginPolicyStore = (*adminLoginPolicyStore)(nil)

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

// startAdminServer mounts a handler whose only wired service is the
// control-plane admin one (built with the given secret), or nil to simulate
// the no-control-plane build.
func startAdminServer(t *testing.T, svc *service.ControlPlaneAdminService) identityconnectgen.IdentityServiceClient {
	t.Helper()
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, svc, nil, testConfig())
	mux := http.NewServeMux()
	path, handler := identityconnectgen.NewIdentityServiceHandler(h)
	mux.Handle(path, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return identityconnectgen.NewIdentityServiceClient(srv.Client(), srv.URL)
}

// connectPlatformAdminStore is a minimal in-memory service.PlatformAdminStore
// for the admin handler tests. repo, when set, says which accounts exist.
type connectPlatformAdminStore struct {
	mu     sync.Mutex
	repo   *fakeRepo
	grants map[string]bool // user id → granted
}

func (s *connectPlatformAdminStore) GrantPlatformAdmin(ctx context.Context, g service.PlatformAdminGrant, firstOnly bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.grants == nil {
		s.grants = map[string]bool{}
	}
	if firstOnly && len(s.grants) > 0 {
		return false, service.ErrPlatformAdminExists
	}
	if s.repo != nil {
		if u, _ := s.repo.GetUser(ctx, g.UserID); u == nil {
			return false, service.ErrNotFound
		}
	}
	if s.grants[g.UserID] {
		return false, nil
	}
	s.grants[g.UserID] = true
	return true, nil
}

func (s *connectPlatformAdminStore) RevokePlatformAdmin(_ context.Context, _, userID string, allowLast bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.grants[userID] {
		return false, nil
	}
	if len(s.grants) == 1 && !allowLast {
		return false, service.ErrLastPlatformAdmin
	}
	delete(s.grants, userID)
	return true, nil
}

func (s *connectPlatformAdminStore) IsPlatformAdmin(_ context.Context, _, userID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.grants[userID], nil
}

func (s *connectPlatformAdminStore) ListPlatformAdmins(_ context.Context, projectID string) ([]*service.PlatformAdminGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*service.PlatformAdminGrant
	for id := range s.grants {
		out = append(out, &service.PlatformAdminGrant{ProjectID: projectID, UserID: id})
	}
	return out, nil
}

var _ service.PlatformAdminStore = (*connectPlatformAdminStore)(nil)

// handlerSecretsKey is a fixed 32-byte AES-256 key so the OAuth-provider admin
// RPCs can encrypt a plaintext secret in the handler tests.
func handlerSecretsKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	return key
}

// newAdminControlSvc is an operator service whose tenant store reads every id
// as one claimed tenant and whose project, the first one AdminCreateProject
// mints, holds the account user-1.
func newAdminControlSvc(secret string) (*service.ControlPlaneAdminService, *adminControlStore, *connectMembershipStore) {
	store := &adminControlStore{}
	members := &connectMembershipStore{}
	users := &connectUserDirectory{byID: map[string]*service.User{
		"user-1": {ID: "user-1", Email: "user-1@example.test", Status: service.StatusActive, EmailVerified: true},
	}}
	svc := service.NewControlPlaneAdminService(secret, false, handlerSecretsKey(), store, claimedTenantStore(), members, users, &adminLoginPolicyStore{}, &connectPlatformAdminStore{}, &adminDNSResolver{txt: map[string][]string{}}, nil, zap.NewNop())
	return svc, store, members
}

// withAdminSecret returns a request carrying the operator's admin secret.
func withAdminSecret[T any](msg *T, secret string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	if secret != "" {
		req.Header().Set(middleware.AdminAPISecretHeader, secret)
	}
	return req
}

// ── nil service (no control plane) → Unimplemented ───────────────────────

func TestAdminRPCs_NilService_ReturnUnimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.AdminCreateProject(ctx, withAdminSecret(&identitypb.AdminCreateProjectRequest{StorageScopeId: "s"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminCreateProjectCredential(ctx, withAdminSecret(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminRevokeProjectCredential(ctx, withAdminSecret(&identitypb.AdminRevokeProjectCredentialRequest{ProjectId: "p", CredentialId: "c"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminAddProjectAuthDomain(ctx, withAdminSecret(&identitypb.AdminAddProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminCreateTenant(ctx, withAdminSecret(&identitypb.AdminCreateTenantRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminAddTenantAdmin(ctx, withAdminSecret(&identitypb.AdminAddTenantAdminRequest{ProjectId: "p", TenantId: "t", UserId: "u"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)

	_, err = client.AdminAddTenantMember(ctx, withAdminSecret(&identitypb.AdminAddTenantMemberRequest{ProjectId: "p", TenantId: "t", UserId: "u"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}

// ── secret configured but unset on this build (empty secret) → Unimplemented

func TestAdminRPCs_SecretDisabled_ReturnUnimplemented(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc("") // empty secret disables the surface
	client := startAdminServer(t, svc)

	_, err := client.AdminCreateProject(context.Background(),
		withAdminSecret(&identitypb.AdminCreateProjectRequest{StorageScopeId: "s"}, "whatever"))
	requireCode(t, err, connect.CodeUnimplemented)
}

// ── wrong / missing secret → PermissionDenied ────────────────────────────

func TestAdminRPCs_BadSecret_Denied(t *testing.T) {
	t.Parallel()
	svc, store, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	// Every RPC rejects a wrong secret (exercising each handler's error path
	// through toConnectError → PermissionDenied).
	_, err := client.AdminCreateProject(ctx,
		withAdminSecret(&identitypb.AdminCreateProjectRequest{StorageScopeId: "s"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminCreateProjectCredential(ctx,
		withAdminSecret(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: "p"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminRevokeProjectCredential(ctx,
		withAdminSecret(&identitypb.AdminRevokeProjectCredentialRequest{ProjectId: "p", CredentialId: "c"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminAddProjectAuthDomain(ctx,
		withAdminSecret(&identitypb.AdminAddProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminCreateTenant(ctx,
		withAdminSecret(&identitypb.AdminCreateTenantRequest{ProjectId: "p"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)

	_, err = client.AdminAddTenantAdmin(ctx,
		withAdminSecret(&identitypb.AdminAddTenantAdminRequest{ProjectId: "p", TenantId: "t", UserId: "u"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)

	// Missing secret header entirely is likewise denied.
	_, err = client.AdminCreateProject(ctx,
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
	svc := service.NewControlPlaneAdminService(handlerAdminSecret, false, handlerSecretsKey(), store, &connectTenantStore{}, &connectMembershipStore{}, nil, &adminLoginPolicyStore{}, &connectPlatformAdminStore{}, dns, nil, zap.NewNop())
	client := startAdminServer(t, svc)
	ctx := context.Background()

	// Add a custom domain → unverified, with a TXT challenge.
	add, err := client.AddProjectAuthDomain(ctx,
		withAdminSecret(&identitypb.AddProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test", IsPrimary: false}, handlerAdminSecret))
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
		withAdminSecret(&identitypb.VerifyProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test"}, handlerAdminSecret))
	requireCode(t, err, connect.CodePermissionDenied)

	// Publish the challenge → verify succeeds, domain flips verified.
	dns.txt["auth.customer.test"] = []string{add.Msg.GetTxtValue()}
	ver, err := client.VerifyProjectAuthDomain(ctx,
		withAdminSecret(&identitypb.VerifyProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("VerifyProjectAuthDomain: %v", err)
	}
	if ver.Msg.GetDomain().GetVerifiedAtMs() <= 0 {
		t.Fatalf("verified_at_ms not stamped: %+v", ver.Msg.GetDomain())
	}

	// List returns the domain.
	list, err := client.ListProjectAuthDomains(ctx,
		withAdminSecret(&identitypb.ListProjectAuthDomainsRequest{ProjectId: "proj-1"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("ListProjectAuthDomains: %v", err)
	}
	if len(list.Msg.GetDomains()) != 1 {
		t.Fatalf("listed %d domains, want 1", len(list.Msg.GetDomains()))
	}

	// SetPrimary on the verified domain promotes it.
	sp, err := client.SetPrimaryAuthDomain(ctx,
		withAdminSecret(&identitypb.SetPrimaryAuthDomainRequest{ProjectId: "proj-1", Hostname: "auth.customer.test"}, handlerAdminSecret))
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
	svc := service.NewControlPlaneAdminService(handlerAdminSecret, false, handlerSecretsKey(), store, &connectTenantStore{}, &connectMembershipStore{}, nil, &adminLoginPolicyStore{}, &connectPlatformAdminStore{}, dns, nil, zap.NewNop())
	client := startAdminServer(t, svc)
	ctx := context.Background()

	if _, err := client.AddProjectAuthDomain(ctx,
		withAdminSecret(&identitypb.AddProjectAuthDomainRequest{ProjectId: "proj-1", Hostname: "pending.customer.test"}, handlerAdminSecret)); err != nil {
		t.Fatalf("add: %v", err)
	}
	_, err := client.SetPrimaryAuthDomain(ctx,
		withAdminSecret(&identitypb.SetPrimaryAuthDomainRequest{ProjectId: "proj-1", Hostname: "pending.customer.test"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestAdminRPCs_CustomAuthDomain_NilService_Unimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.AddProjectAuthDomain(ctx, withAdminSecret(&identitypb.AddProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.VerifyProjectAuthDomain(ctx, withAdminSecret(&identitypb.VerifyProjectAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.ListProjectAuthDomains(ctx, withAdminSecret(&identitypb.ListProjectAuthDomainsRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.SetPrimaryAuthDomain(ctx, withAdminSecret(&identitypb.SetPrimaryAuthDomainRequest{ProjectId: "p", Hostname: "h.example.com"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}

// ── correct secret → full provisioning flow through the handler ──────────

func TestAdminRPCs_HappyPath_Handler(t *testing.T) {
	t.Parallel()
	svc, store, members := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	proj, err := client.AdminCreateProject(ctx,
		withAdminSecret(&identitypb.AdminCreateProjectRequest{Name: "Acme", StorageScopeId: "scope-1"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	if proj.Msg.GetProjectId() == "" {
		t.Fatal("expected a project id")
	}

	cred, err := client.AdminCreateProjectCredential(ctx,
		withAdminSecret(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: proj.Msg.GetProjectId(), Kind: service.CredentialKindSecret}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminCreateProjectCredential: %v", err)
	}
	if cred.Msg.GetRawKey() == "" || cred.Msg.GetPublicId() == "" || cred.Msg.GetCredentialId() == "" {
		t.Fatalf("credential response incomplete: %+v", cred.Msg)
	}

	if _, err := client.AdminAddProjectAuthDomain(ctx,
		withAdminSecret(&identitypb.AdminAddProjectAuthDomainRequest{ProjectId: proj.Msg.GetProjectId(), Hostname: "auth.acme.test", IsPrimary: true}, handlerAdminSecret)); err != nil {
		t.Fatalf("AdminAddProjectAuthDomain: %v", err)
	}
	if store.lastDomain.hostname != "auth.acme.test" || !store.lastDomain.isPrimary {
		t.Fatalf("auth domain not ensured: %+v", store.lastDomain)
	}

	if _, err := client.AdminCreateTenant(ctx,
		withAdminSecret(&identitypb.AdminCreateTenantRequest{ProjectId: proj.Msg.GetProjectId(), Name: "Acme Inc", PrimaryDomain: "acme.test"}, handlerAdminSecret)); err != nil {
		t.Fatalf("AdminCreateTenant: %v", err)
	}

	// connectTenantStore mints no id, so the admin supplies the tenant id
	// explicitly (the handler-layer assertion is the secret gate + wiring,
	// not the tenant store's id generation — that is the e2e's job). The
	// store reads it as its one claimed tenant.
	admin, err := client.AdminAddTenantAdmin(ctx,
		withAdminSecret(&identitypb.AdminAddTenantAdminRequest{
			ProjectId: proj.Msg.GetProjectId(),
			TenantId:  "tenant-1",
			UserId:    "user-1",
			Role:      service.RoleOwner,
		}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminAddTenantAdmin: %v", err)
	}
	m := admin.Msg.GetMembership()
	if m.GetUserId() != "user-1" || m.GetRole() != service.RoleOwner || m.GetSource() != service.MembershipSourceAdded {
		t.Fatalf("membership = %+v", m)
	}
	if members.upserted == nil || members.upserted.UserID != "user-1" {
		t.Fatalf("membership not upserted: %+v", members.upserted)
	}
}

// ── zero-config first-admin bootstrap through the handler ────────────────

// startBootstrapServer mounts a handler whose control-admin service is built
// with an EMPTY secret (the fresh-deployer shape) but a real platform-admin
// handlerStaffProject is the staff project the bootstrap handler tests use.
const handlerStaffProject = "staff-project"

// startBootstrapServer mounts an admin handler with the given admin secret
// and bootstrap switch, with platform admins on for handlerStaffProject.
func startBootstrapServer(t *testing.T, secret string, disableBootstrap bool) (identityconnectgen.IdentityServiceClient, *connectPlatformAdminStore, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo()
	admins := &connectPlatformAdminStore{repo: repo}
	svc := service.NewControlPlaneAdminService(secret, disableBootstrap, handlerSecretsKey(), &adminControlStore{}, &connectTenantStore{}, &connectMembershipStore{}, nil, &adminLoginPolicyStore{}, admins, &adminDNSResolver{txt: map[string][]string{}}, nil, zap.NewNop())
	svc.WithStaff(service.StaffAccess{ProjectID: handlerStaffProject, ReauthMaxAge: time.Hour, Accounts: repo, Config: testConfig()})
	return startAdminServer(t, svc), admins, repo
}

func TestCreateFirstPlatformAdmin_NilService_Unimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	_, err := client.CreateFirstPlatformAdmin(context.Background(),
		connect.NewRequest(&identitypb.CreateFirstPlatformAdminRequest{Email: "ops@acme.com"}))
	requireCode(t, err, connect.CodeUnimplemented)
}

// The bootstrap makes an account able to act as the operator, so it always
// needs the admin secret: there is no zero-config path.
func TestCreateFirstPlatformAdmin_NeedsTheAdminSecret(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	unset, _, _ := startBootstrapServer(t, "", false)
	_, err := unset.CreateFirstPlatformAdmin(ctx, connect.NewRequest(&identitypb.CreateFirstPlatformAdminRequest{Email: "ops@acme.com"}))
	requireCode(t, err, connect.CodeUnimplemented)

	client, admins, _ := startBootstrapServer(t, handlerAdminSecret, false)
	for _, presented := range []string{"", "wrong-secret"} {
		_, err := client.CreateFirstPlatformAdmin(ctx, withAdminSecret(&identitypb.CreateFirstPlatformAdminRequest{Email: "ops@acme.com"}, presented))
		requireCode(t, err, connect.CodePermissionDenied)
	}
	if len(admins.grants) != 0 {
		t.Fatal("a refused bootstrap granted platform admin")
	}

	resp, err := client.CreateFirstPlatformAdmin(ctx, withAdminSecret(&identitypb.CreateFirstPlatformAdminRequest{Email: "ops@acme.com"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("CreateFirstPlatformAdmin: %v", err)
	}
	if resp.Msg.GetAdminId() == "" || resp.Msg.GetEmail() != "ops@acme.com" || resp.Msg.GetGeneratedPassword() == "" {
		t.Fatalf("response = %+v", resp.Msg)
	}
	if !admins.grants[resp.Msg.GetAdminId()] {
		t.Fatal("the bootstrapped account holds no grant")
	}

	_, err = client.CreateFirstPlatformAdmin(ctx, withAdminSecret(&identitypb.CreateFirstPlatformAdminRequest{Email: "second@acme.com"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestCreateFirstPlatformAdmin_Disabled_FailedPrecondition(t *testing.T) {
	t.Parallel()
	client, _, _ := startBootstrapServer(t, handlerAdminSecret, true)
	_, err := client.CreateFirstPlatformAdmin(context.Background(), withAdminSecret(&identitypb.CreateFirstPlatformAdminRequest{Email: "ops@acme.com"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeFailedPrecondition)
}

// The handler hands the service the identity the auth middleware verified,
// read from its headers, so a platform admin's token reaches the check; and
// the platform-admin RPCs answer with their codes.
func TestPlatformAdminRPCs_Handler(t *testing.T) {
	t.Parallel()
	ctx := service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: handlerStaffProject})
	repo := newFakeRepo()
	admins := &connectPlatformAdminStore{repo: repo}
	svc := service.NewControlPlaneAdminService(handlerAdminSecret, false, handlerSecretsKey(), &adminControlStore{}, &connectTenantStore{}, &connectMembershipStore{}, nil, &adminLoginPolicyStore{}, admins, &adminDNSResolver{txt: map[string][]string{}}, nil, zap.NewNop())
	svc.WithStaff(service.StaffAccess{ProjectID: handlerStaffProject, ReauthMaxAge: time.Hour, Accounts: repo, Config: testConfig()})
	h := NewIdentityHandler(nil, nil, nil, nil, nil, nil, nil, nil, svc, nil, testConfig())

	ops, err := repo.CreateUser(ctx, &service.User{Email: "ops@acme.com", Status: service.StatusActive, EmailVerified: true, Kind: service.UserKindHuman})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateSession(ctx, &service.SessionRecord{SID: "sid-1", UserID: ops, SecondFactor: true}); err != nil {
		t.Fatal(err)
	}
	colleague, err := repo.CreateUser(ctx, &service.User{Email: "colleague@acme.com", Status: service.StatusActive, EmailVerified: true, Kind: service.UserKindHuman})
	if err != nil {
		t.Fatal(err)
	}
	admins.grants = map[string]bool{ops: true}

	asStaff := func(req interface{ Header() http.Header }) {
		req.Header().Set(authUserHeader, ops)
		req.Header().Set(middleware.AuthenticatedSessionIDHeader, "sid-1")
		req.Header().Set(middleware.AuthenticatedAuthTimeHeader, strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10))
	}

	grantReq := connect.NewRequest(&identitypb.AdminGrantPlatformAdminRequest{UserId: colleague})
	asStaff(grantReq)
	granted, err := h.AdminGrantPlatformAdmin(ctx, grantReq)
	if err != nil || !granted.Msg.GetGranted() {
		t.Fatalf("grant by a platform admin: %v %+v", err, granted)
	}

	listReq := connect.NewRequest(&identitypb.AdminListPlatformAdminsRequest{})
	asStaff(listReq)
	listed, err := h.AdminListPlatformAdmins(ctx, listReq)
	if err != nil || len(listed.Msg.GetPlatformAdmins()) != 2 {
		t.Fatalf("list: %v %+v", err, listed)
	}

	// Without the token's identity, the same call is refused.
	_, err = h.AdminGrantPlatformAdmin(ctx, connect.NewRequest(&identitypb.AdminGrantPlatformAdminRequest{UserId: colleague}))
	requireCode(t, err, connect.CodePermissionDenied)

	// Revoking the colleague works; revoking the last grant by token does not.
	revokeReq := connect.NewRequest(&identitypb.AdminRevokePlatformAdminRequest{UserId: colleague})
	asStaff(revokeReq)
	if revoked, err := h.AdminRevokePlatformAdmin(ctx, revokeReq); err != nil || !revoked.Msg.GetRevoked() {
		t.Fatalf("revoke: %v %+v", err, revoked)
	}
	lastReq := connect.NewRequest(&identitypb.AdminRevokePlatformAdminRequest{UserId: ops})
	asStaff(lastReq)
	_, err = h.AdminRevokePlatformAdmin(ctx, lastReq)
	requireCode(t, err, connect.CodeFailedPrecondition)
}

func TestAdminRPCs_LoginPolicy_Handler(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	// Get before any policy is set → empty policy.
	got, err := client.GetLoginPolicy(ctx,
		withAdminSecret(&identitypb.GetLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("GetLoginPolicy (none): %v", err)
	}
	if got.Msg.GetPolicy() != nil {
		t.Fatalf("expected nil policy, got %+v", got.Msg.GetPolicy())
	}

	// Upsert, including the per-tenant password/session governance fields —
	// they must travel through the proto, the handler, and the service without
	// being dropped (the blocker-5 regression).
	up, err := client.UpsertLoginPolicy(ctx, withAdminSecret(&identitypb.UpsertLoginPolicyRequest{
		ProjectId:                     "p",
		TenantId:                      "t",
		AllowedMethods:                "password,email_otp",
		Require_2Fa:                   true,
		PasswordMinLength:             14,
		SessionIdleTimeoutSeconds:     1800,
		SessionAbsoluteTimeoutSeconds: 43200,
	}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("UpsertLoginPolicy: %v", err)
	}
	if !up.Msg.GetPolicy().GetRequire_2Fa() {
		t.Fatalf("require_2fa not echoed: %+v", up.Msg.GetPolicy())
	}
	if p := up.Msg.GetPolicy(); p.GetPasswordMinLength() != 14 ||
		p.GetSessionIdleTimeoutSeconds() != 1800 || p.GetSessionAbsoluteTimeoutSeconds() != 43200 {
		t.Fatalf("governance fields not echoed: %+v", p)
	}

	// Get reads it back, governance fields and all.
	got, err = client.GetLoginPolicy(ctx,
		withAdminSecret(&identitypb.GetLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("GetLoginPolicy: %v", err)
	}
	if got.Msg.GetPolicy().GetAllowedMethods() != "password,email_otp" {
		t.Fatalf("allowed methods = %q", got.Msg.GetPolicy().GetAllowedMethods())
	}
	if p := got.Msg.GetPolicy(); p.GetPasswordMinLength() != 14 ||
		p.GetSessionIdleTimeoutSeconds() != 1800 || p.GetSessionAbsoluteTimeoutSeconds() != 43200 {
		t.Fatalf("read-back dropped governance fields: %+v", p)
	}

	// Delete clears it.
	if _, err := client.DeleteLoginPolicy(ctx,
		withAdminSecret(&identitypb.DeleteLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, handlerAdminSecret)); err != nil {
		t.Fatalf("DeleteLoginPolicy: %v", err)
	}
	got, err = client.GetLoginPolicy(ctx,
		withAdminSecret(&identitypb.GetLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("GetLoginPolicy (after delete): %v", err)
	}
	if got.Msg.GetPolicy() != nil {
		t.Fatalf("policy not cleared: %+v", got.Msg.GetPolicy())
	}
}

func TestAdminRPCs_ProjectConfig_Handler(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	const cfg = `{"cors":{"allowed_origins":["https://pro.example.com"]}}`
	up, err := client.UpsertProjectConfig(ctx,
		withAdminSecret(&identitypb.UpsertProjectConfigRequest{ProjectId: "p", ConfigJson: cfg}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("UpsertProjectConfig: %v", err)
	}
	if up.Msg.GetConfigJson() != cfg {
		t.Fatalf("stored = %q", up.Msg.GetConfigJson())
	}

	got, err := client.GetProjectConfig(ctx,
		withAdminSecret(&identitypb.GetProjectConfigRequest{ProjectId: "p"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("GetProjectConfig: %v", err)
	}
	if got.Msg.GetConfigJson() != cfg {
		t.Fatalf("read = %q", got.Msg.GetConfigJson())
	}

	// Malformed config is rejected.
	_, err = client.UpsertProjectConfig(ctx,
		withAdminSecret(&identitypb.UpsertProjectConfigRequest{ProjectId: "p", ConfigJson: "{bad"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeInvalidArgument)
}

func TestAdminRPCs_PolicyConfig_NilService_Unimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.UpsertLoginPolicy(ctx, withAdminSecret(&identitypb.UpsertLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.GetLoginPolicy(ctx, withAdminSecret(&identitypb.GetLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.DeleteLoginPolicy(ctx, withAdminSecret(&identitypb.DeleteLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.UpsertProjectConfig(ctx, withAdminSecret(&identitypb.UpsertProjectConfigRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.GetProjectConfig(ctx, withAdminSecret(&identitypb.GetProjectConfigRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}

func TestAdminRPCs_PolicyConfig_BadSecret_Denied(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	_, err := client.UpsertLoginPolicy(ctx, withAdminSecret(&identitypb.UpsertLoginPolicyRequest{ProjectId: "p", TenantId: "t"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.UpsertProjectConfig(ctx, withAdminSecret(&identitypb.UpsertProjectConfigRequest{ProjectId: "p"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
}

// ── Per-project OAuth provider admin RPCs through the handler ─────────────

func TestAdminRPCs_OAuthProvider_Handler(t *testing.T) {
	t.Parallel()
	svc, store, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	// Set a Google provider with a PLAINTEXT secret over the API.
	set, err := client.AdminSetProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthProviderRequest{
		ProjectId: "p",
		Config: &identitypb.ProjectOAuthProviderConfig{
			Provider:     "google",
			ClientId:     "goog-client",
			ClientSecret: "goog-plaintext",
		},
	}, handlerAdminSecret))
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
	list, err := client.AdminListProjectOAuthProviders(ctx, withAdminSecret(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}, handlerAdminSecret))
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
	if _, err := client.AdminDeleteProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminDeleteProjectOAuthProviderRequest{ProjectId: "p", Provider: "google"}, handlerAdminSecret)); err != nil {
		t.Fatalf("AdminDeleteProjectOAuthProvider: %v", err)
	}
	list, err = client.AdminListProjectOAuthProviders(ctx, withAdminSecret(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("list after delete: %v", err)
	}
	if n := len(list.Msg.GetProviders()); n != 0 {
		t.Fatalf("providers after delete = %d, want 0", n)
	}

	// A bad issuer_format is rejected at author time.
	_, err = client.AdminSetProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthProviderRequest{
		ProjectId: "p",
		Config: &identitypb.ProjectOAuthProviderConfig{
			Provider:              "microsoft",
			ClientId:              "ms",
			ClientSecret:          "ms-secret",
			MicrosoftIssuerFormat: "https://login.test/no-verb/v2.0",
		},
	}, handlerAdminSecret))
	requireCode(t, err, connect.CodeInvalidArgument)
}

// TestAdminRPCs_OAuthHostClient_Handler maps a host client through its own
// RPCs: a set writes the host's client and leaves the base provider, the list
// returns it in host_clients (redacted) and not among the providers, and a
// delete removes only it.
func TestAdminRPCs_OAuthHostClient_Handler(t *testing.T) {
	t.Parallel()
	svc, store, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	if _, err := client.AdminSetProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthProviderRequest{
		ProjectId: "p",
		Config:    &identitypb.ProjectOAuthProviderConfig{Provider: "google", ClientId: "base-client", ClientSecret: "base-plaintext"},
	}, handlerAdminSecret)); err != nil {
		t.Fatalf("set base: %v", err)
	}
	set, err := client.AdminSetProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthHostClientRequest{
		ProjectId: "p",
		Client:    &identitypb.ProjectOAuthHostClient{Provider: "google", CallbackHost: "Auth.B.Example", ClientId: "host-client", ClientSecret: "host-plaintext"},
	}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("set host client: %v", err)
	}
	if got := set.Msg.GetClient(); got.GetCallbackHost() != "auth.b.example" || got.GetClientId() != "host-client" || !got.GetHasClientSecret() || got.GetClientSecret() != "" {
		t.Fatalf("set host client response = %+v", got)
	}
	if strings.Contains(store.configs["p"], "host-plaintext") {
		t.Fatalf("plaintext leaked into stored config: %s", store.configs["p"])
	}

	list, err := client.AdminListProjectOAuthProviders(ctx, withAdminSecret(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}, handlerAdminSecret))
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

	if _, err := client.AdminDeleteProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminDeleteProjectOAuthHostClientRequest{
		ProjectId: "p", Provider: "google", CallbackHost: "auth.b.example",
	}, handlerAdminSecret)); err != nil {
		t.Fatalf("delete host client: %v", err)
	}
	list, err = client.AdminListProjectOAuthProviders(ctx, withAdminSecret(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}, handlerAdminSecret))
	if err != nil || len(list.Msg.GetProviders()) != 1 || len(list.Msg.GetHostClients()) != 0 {
		t.Fatalf("after delete: %+v, %v", list.Msg, err)
	}

	// No client, or no callback host, is refused.
	_, err = client.AdminSetProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthHostClientRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeInvalidArgument)
	_, err = client.AdminSetProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthHostClientRequest{
		ProjectId: "p",
		Client:    &identitypb.ProjectOAuthHostClient{Provider: "google", ClientId: "c", ClientSecret: "s"},
	}, handlerAdminSecret))
	requireCode(t, err, connect.CodeInvalidArgument)
	_, err = client.AdminDeleteProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminDeleteProjectOAuthHostClientRequest{ProjectId: "p", Provider: "google"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeInvalidArgument)
}

func TestAdminOAuthRPCs_NilService_Unimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.AdminSetProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthProviderRequest{ProjectId: "p", Config: &identitypb.ProjectOAuthProviderConfig{Provider: "google"}}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminDeleteProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminDeleteProjectOAuthProviderRequest{ProjectId: "p", Provider: "google"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminListProjectOAuthProviders(ctx, withAdminSecret(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminSetProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthHostClientRequest{ProjectId: "p", Client: &identitypb.ProjectOAuthHostClient{Provider: "google"}}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminDeleteProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminDeleteProjectOAuthHostClientRequest{ProjectId: "p", Provider: "google", CallbackHost: "auth.b.example"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}

func TestAdminOAuthRPCs_BadSecret_Denied(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	_, err := client.AdminSetProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthProviderRequest{ProjectId: "p", Config: &identitypb.ProjectOAuthProviderConfig{Provider: "google", ClientId: "g", ClientSecret: "s"}}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminDeleteProjectOAuthProvider(ctx, withAdminSecret(&identitypb.AdminDeleteProjectOAuthProviderRequest{ProjectId: "p", Provider: "google"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminListProjectOAuthProviders(ctx, withAdminSecret(&identitypb.AdminListProjectOAuthProvidersRequest{ProjectId: "p"}, ""))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminSetProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminSetProjectOAuthHostClientRequest{ProjectId: "p", Client: &identitypb.ProjectOAuthHostClient{Provider: "google", CallbackHost: "auth.b.example", ClientId: "g", ClientSecret: "s"}}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminDeleteProjectOAuthHostClient(ctx, withAdminSecret(&identitypb.AdminDeleteProjectOAuthHostClientRequest{ProjectId: "p", Provider: "google", CallbackHost: "auth.b.example"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
}

// ── Per-project assurance admin RPCs through the handler ─────────────────

// TestAdminRPCs_Assurance_Handler drives the assurance authoring surface
// over the wire: the Play service-account key goes in as PLAINTEXT and must
// never come back out or reach stored config in the clear, and a write that
// mentions only one platform must leave the other's stored key intact.
func TestAdminRPCs_Assurance_Handler(t *testing.T) {
	t.Parallel()
	svc, store, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()
	const saKey = `{"client_email":"svc@x.iam.gserviceaccount.com","private_key":"pk-plaintext"}`

	set, err := client.AdminSetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminSetProjectAssuranceRequest{
		ProjectId: "p",
		Config: &identitypb.ProjectAssuranceConfig{
			IosTeamId:                "TEAM123456",
			IosBundleId:              "com.example.app",
			AndroidPackageName:       "com.example.app",
			AndroidCertSha256Digests: []string{"ZGlnZXN0"},
			AndroidServiceAccountKey: saKey,
		},
	}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminSetProjectAssurance: %v", err)
	}
	if got := set.Msg.GetConfig(); !got.GetHasServiceAccountKey() || got.GetAndroidServiceAccountKey() != "" {
		t.Fatalf("response not redacted: %+v", got)
	}
	if strings.Contains(store.configs["p"], "pk-plaintext") {
		t.Fatalf("plaintext service-account key leaked into stored config: %s", store.configs["p"])
	}

	// Read back: the key is reported only as present.
	got, err := client.AdminGetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminGetProjectAssuranceRequest{
		ProjectId: "p",
	}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("AdminGetProjectAssurance: %v", err)
	}
	if c := got.Msg.GetConfig(); !c.GetHasServiceAccountKey() || c.GetAndroidServiceAccountKey() != "" ||
		c.GetIosBundleId() != "com.example.app" {
		t.Fatalf("read view wrong: %+v", c)
	}

	// An iOS-only write must not destroy the stored Android key.
	rot, err := client.AdminSetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminSetProjectAssuranceRequest{
		ProjectId: "p",
		Config:    &identitypb.ProjectAssuranceConfig{IosTeamId: "TEAM123456", IosBundleId: "com.example.renamed"},
	}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("iOS-only rotate: %v", err)
	}
	if c := rot.Msg.GetConfig(); !c.GetHasServiceAccountKey() || c.GetAndroidPackageName() == "" {
		t.Fatalf("iOS-only write destroyed the Android block: %+v", c)
	}

	// Explicit clear removes only the named platform.
	cleared, err := client.AdminSetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminSetProjectAssuranceRequest{
		ProjectId: "p",
		Config:    &identitypb.ProjectAssuranceConfig{ClearAndroid: true},
	}, handlerAdminSecret))
	if err != nil {
		t.Fatalf("clear android: %v", err)
	}
	if c := cleared.Msg.GetConfig(); c.GetHasServiceAccountKey() || c.GetIosTeamId() == "" {
		t.Fatalf("clear removed the wrong platform: %+v", c)
	}

	// A nil config is a no-op write, not a wipe.
	if _, err := client.AdminSetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminSetProjectAssuranceRequest{
		ProjectId: "p",
	}, handlerAdminSecret)); err != nil {
		t.Fatalf("nil config: %v", err)
	}
}

func TestAdminRPCs_Assurance_BadSecret_Denied(t *testing.T) {
	t.Parallel()
	svc, _, _ := newAdminControlSvc(handlerAdminSecret)
	client := startAdminServer(t, svc)
	ctx := context.Background()

	_, err := client.AdminSetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminSetProjectAssuranceRequest{ProjectId: "p"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
	_, err = client.AdminGetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminGetProjectAssuranceRequest{ProjectId: "p"}, "nope"))
	requireCode(t, err, connect.CodePermissionDenied)
}

// TestAdminRPCs_Assurance_NoControlPlane_Unimplemented pins that the
// surface reports Unimplemented on a driver with no control plane, like
// every other control-plane admin RPC.
func TestAdminRPCs_Assurance_NoControlPlane_Unimplemented(t *testing.T) {
	t.Parallel()
	client := startAdminServer(t, nil)
	ctx := context.Background()

	_, err := client.AdminSetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminSetProjectAssuranceRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
	_, err = client.AdminGetProjectAssurance(ctx, withAdminSecret(&identitypb.AdminGetProjectAssuranceRequest{ProjectId: "p"}, handlerAdminSecret))
	requireCode(t, err, connect.CodeUnimplemented)
}
