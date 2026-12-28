package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/pkg/audit"
)

// fakeControlPlaneStore is an in-memory ControlPlaneProjectStore. It reuses
// the same nil-on-miss conventions as the real postgres store and records
// what it was handed so the credential-hashing and auth-domain seeding can be
// asserted without a database.
type fakeControlPlaneStore struct {
	projects    map[string]*AdminProject
	credentials map[string]*AdminProjectCredential
	authDomains map[string]string                             // hostname → projectID (ownership, any state)
	domainRows  map[string]map[string]*AdminProjectAuthDomain // projectID → hostname → row
	configs     map[string]string                             // projectID → config_json
	// configVersions is the per-project optimistic-concurrency token the real
	// postgres store keeps in the config_version column; the fake tracks it so it
	// enforces the same compare-and-swap semantics the service retry loop relies
	// on. configMu guards configs/configVersions so the concurrent-RMW tests run
	// clean under -race.
	configVersions map[string]int64
	configMu       sync.Mutex
	// listed is what ListProjects pages through, and listErr fails it.
	listed  []*ProjectSummary
	listErr error
	// forceConflict makes every UpdateProjectConfig lose its CAS, so a test can
	// drive the retry loop to exhaustion (ErrProjectConfigConflict → Aborted).
	forceConflict bool
	// updateErr makes UpdateProjectConfig fail with a NON-conflict store error, so
	// a test can prove the retry helper surfaces such an error immediately rather
	// than retrying it.
	updateErr error
	createErr error
	credErr   error
	// lookupErr makes CredentialByPublicIDInActiveProject fail (an infrastructure
	// error on the directory-credential read).
	lookupErr error
	// suspended marks projects whose credentials no longer resolve.
	suspended  map[string]bool
	domainErr  error
	nextID     int
	lastDomain struct {
		projectID    string
		hostname     string
		isPrimary    bool
		verifiedAtMs int64
	}
}

func newFakeControlPlaneStore() *fakeControlPlaneStore {
	return &fakeControlPlaneStore{
		projects:       map[string]*AdminProject{},
		credentials:    map[string]*AdminProjectCredential{},
		suspended:      map[string]bool{},
		authDomains:    map[string]string{},
		domainRows:     map[string]map[string]*AdminProjectAuthDomain{},
		configs:        map[string]string{},
		configVersions: map[string]int64{},
	}
}

func (f *fakeControlPlaneStore) id(prefix string) string {
	f.nextID++
	return prefix + "-" + strings.Repeat("0", 0) + itoa(f.nextID)
}

func (f *fakeControlPlaneStore) CreateProject(_ context.Context, p *AdminProject) (string, error) {
	if f.createErr != nil {
		return "", f.createErr
	}
	id := p.ID
	if id == "" {
		id = f.id("proj")
	}
	cp := *p
	cp.ID = id
	f.projects[id] = &cp
	p.ID = id
	return id, nil
}

func (f *fakeControlPlaneStore) CreateProjectCredential(_ context.Context, c *AdminProjectCredential) (string, error) {
	if f.credErr != nil {
		return "", f.credErr
	}
	id := c.ID
	if id == "" {
		id = f.id("cred")
	}
	cp := *c
	cp.ID = id
	f.credentials[id] = &cp
	c.ID = id
	return id, nil
}

// RevokeProjectCredential mirrors the postgres store: idempotent on an
// already-revoked credential, ErrNotFound for an id the project does not own.
func (f *fakeControlPlaneStore) RevokeProjectCredential(_ context.Context, projectID, credentialID string, _ int64) error {
	c, ok := f.credentials[credentialID]
	if !ok || c.ProjectID != projectID {
		return ErrNotFound
	}
	c.Revoked = true
	return nil
}

// CredentialByPublicIDInActiveProject mirrors the postgres DirectoryCredentialStore
// read: any credential with that public id, unless its project is suspended.
func (f *fakeControlPlaneStore) CredentialByPublicIDInActiveProject(_ context.Context, publicID string) (*AdminProjectCredential, error) {
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	for _, c := range f.credentials {
		if c.PublicID != publicID || f.suspended[c.ProjectID] {
			continue
		}
		cp := *c
		return &cp, nil
	}
	return nil, nil
}

func (f *fakeControlPlaneStore) EnsureAuthDomain(_ context.Context, projectID, hostname string, isPrimary bool, verifiedAtMs int64) error {
	if f.domainErr != nil {
		return f.domainErr
	}
	if owner, ok := f.authDomains[hostname]; ok && owner != projectID {
		return ErrAlreadyExists
	}
	f.putDomain(projectID, hostname, isPrimary, verifiedAtMs)
	f.lastDomain.projectID = projectID
	f.lastDomain.hostname = hostname
	f.lastDomain.isPrimary = isPrimary
	f.lastDomain.verifiedAtMs = verifiedAtMs
	return nil
}

func (f *fakeControlPlaneStore) putDomain(projectID, hostname string, isPrimary bool, verifiedAtMs int64) {
	f.authDomains[hostname] = projectID
	if f.domainRows[projectID] == nil {
		f.domainRows[projectID] = map[string]*AdminProjectAuthDomain{}
	}
	f.domainRows[projectID][hostname] = &AdminProjectAuthDomain{
		Hostname:     hostname,
		IsPrimary:    isPrimary,
		VerifiedAtMs: verifiedAtMs,
	}
}

func (f *fakeControlPlaneStore) CreateAuthDomain(_ context.Context, projectID, hostname string, isPrimary bool) error {
	if f.domainErr != nil {
		return f.domainErr
	}
	if owner, ok := f.authDomains[hostname]; ok && owner != projectID {
		return ErrAlreadyExists
	}
	if _, ok := f.domainRows[projectID][hostname]; ok {
		return ErrAlreadyExists
	}
	f.putDomain(projectID, hostname, isPrimary, 0) // unverified
	return nil
}

func (f *fakeControlPlaneStore) GetAuthDomain(_ context.Context, projectID, hostname string) (*AdminProjectAuthDomain, error) {
	if f.domainErr != nil {
		return nil, f.domainErr
	}
	d := f.domainRows[projectID][hostname]
	if d == nil {
		return nil, nil
	}
	cp := *d
	return &cp, nil
}

func (f *fakeControlPlaneStore) ListAuthDomains(_ context.Context, projectID string) ([]*AdminProjectAuthDomain, error) {
	if f.domainErr != nil {
		return nil, f.domainErr
	}
	var out []*AdminProjectAuthDomain
	for _, d := range f.domainRows[projectID] {
		cp := *d
		out = append(out, &cp)
	}
	return out, nil
}

func (f *fakeControlPlaneStore) VerifiedAuthHostnames(ctx context.Context, projectID string) ([]string, error) {
	domains, err := f.ListAuthDomains(ctx, projectID)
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

func (f *fakeControlPlaneStore) AnotherProjectVerifiedUnder(_ context.Context, projectID, domain string) (bool, error) {
	for other, rows := range f.domainRows {
		if other == projectID {
			continue
		}
		for _, d := range rows {
			host := strings.ToLower(d.Hostname)
			if d.VerifiedAtMs > 0 && (host == domain || strings.HasSuffix(host, "."+domain)) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (f *fakeControlPlaneStore) SetAuthDomainVerified(_ context.Context, projectID, hostname string, verifiedAtMs int64) error {
	if f.domainErr != nil {
		return f.domainErr
	}
	d := f.domainRows[projectID][hostname]
	if d == nil {
		return ErrNotFound
	}
	d.VerifiedAtMs = verifiedAtMs
	return nil
}

func (f *fakeControlPlaneStore) SetPrimaryAuthDomain(_ context.Context, projectID, hostname string) (*AdminProjectAuthDomain, error) {
	if f.domainErr != nil {
		return nil, f.domainErr
	}
	target := f.domainRows[projectID][hostname]
	if target == nil {
		return nil, ErrNotFound
	}
	if target.VerifiedAtMs <= 0 {
		return nil, ErrAuthDomainNotVerified
	}
	for _, d := range f.domainRows[projectID] {
		d.IsPrimary = false
	}
	target.IsPrimary = true
	cp := *target
	return &cp, nil
}

func (f *fakeControlPlaneStore) UpdateProjectConfig(_ context.Context, projectID string, expectedVersion int64, configJSON string) (string, int64, error) {
	f.configMu.Lock()
	defer f.configMu.Unlock()
	if _, ok := f.projects[projectID]; !ok {
		return "", 0, ErrNotFound
	}
	if f.updateErr != nil {
		return "", 0, f.updateErr
	}
	if f.forceConflict || f.configVersions[projectID] != expectedVersion {
		return "", 0, ErrProjectConfigConflict
	}
	if strings.TrimSpace(configJSON) == "" {
		configJSON = "{}"
	}
	f.configs[projectID] = configJSON
	f.configVersions[projectID] = expectedVersion + 1
	return configJSON, expectedVersion + 1, nil
}

func (f *fakeControlPlaneStore) GetProjectConfig(_ context.Context, projectID string) (string, int64, error) {
	f.configMu.Lock()
	defer f.configMu.Unlock()
	if _, ok := f.projects[projectID]; !ok {
		return "", 0, ErrNotFound
	}
	cfg, ok := f.configs[projectID]
	if !ok {
		cfg = "{}"
	}
	return cfg, f.configVersions[projectID], nil
}

var _ ControlPlaneProjectStore = (*fakeControlPlaneStore)(nil)

var _ DirectoryCredentialStore = (*fakeControlPlaneStore)(nil)

// itoa avoids importing strconv just for the fake's id minting.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

type adminFixture struct {
	svc      *ControlPlaneAdminService
	projects *fakeControlPlaneStore
	dns      *fakeDNSResolver
	audit    *recordingAuditWriter
}

// testAdminSecretsKey is a fixed 32-byte AES-256 key the admin fixture uses to
// encrypt per-project OAuth secrets, so an encrypted secret round-trips through
// the resolver's decrypt path in tests.
func testAdminSecretsKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func newAdminFixture() *adminFixture {
	return newAdminFixtureWithKey(testAdminSecretsKey())
}

func newAdminFixtureWithKey(secretsKey []byte) *adminFixture {
	p := newFakeControlPlaneStore()
	dns := &fakeDNSResolver{records: map[string][]string{}}
	auditWriter := newRecordingAuditWriter()
	auditLog := audit.NewLogger(auditWriter, "test-project", zap.NewNop())
	return &adminFixture{
		svc:      NewControlPlaneAdminService(secretsKey, p, dns, auditLog, zap.NewNop()),
		projects: p,
		dns:      dns,
		audit:    auditWriter,
	}
}

// ── secret empty → every RPC is Unimplemented ────────────────────────────

// ── wrong / missing secret → PermissionDenied ────────────────────────────

// ── correct secret → each RPC succeeds ───────────────────────────────────

func TestControlPlaneAdmin_CreateProject(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	id, err := f.svc.AdminCreateProject(asOperator(ctx), "  Acme  ", "  scope-1  ")
	if err != nil {
		t.Fatalf("AdminCreateProject: %v", err)
	}
	stored := f.projects.projects[id]
	if stored == nil {
		t.Fatalf("project %q not stored", id)
	}
	if stored.StorageScopeID != "scope-1" || stored.Name != "Acme" {
		t.Fatalf("stored project = %+v (storage scope/name not trimmed)", stored)
	}
}

func TestControlPlaneAdmin_CreateProject_RequiresStorageScope(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if _, err := f.svc.AdminCreateProject(asOperator(context.Background()), "Acme", "   "); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank storage scope: err = %v, want ErrInvalidArgument", err)
	}
}

func TestControlPlaneAdmin_CreateSecretCredential_ReturnsRawKeyOnce(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	got, err := f.svc.AdminCreateProjectCredential(asOperator(ctx), "proj-1", CredentialKindSecret)
	if err != nil {
		t.Fatalf("AdminCreateProjectCredential: %v", err)
	}
	if got.RawKey == "" {
		t.Fatal("secret credential must return a raw key once")
	}
	if !strings.HasPrefix(got.PublicID, secretKeyPrefix) {
		t.Fatalf("public id %q lacks the secret-key prefix %q", got.PublicID, secretKeyPrefix)
	}
	// The raw key is publicID.secret — the public-id half must match.
	if !strings.HasPrefix(got.RawKey, got.PublicID+".") {
		t.Fatalf("raw key %q does not embed public id %q", got.RawKey, got.PublicID)
	}
	rawSecret := strings.TrimPrefix(got.RawKey, got.PublicID+".")

	stored := f.projects.credentials[got.ID]
	if stored == nil {
		t.Fatalf("credential %q not stored", got.ID)
	}
	// Only the HASH of the secret is persisted — never the raw secret.
	if stored.SecretHash == "" || stored.SecretHash == rawSecret {
		t.Fatalf("secret hash must be a hash of the raw secret, got %q (raw %q)", stored.SecretHash, rawSecret)
	}
	if stored.SecretHash != sha256Hex(rawSecret) {
		t.Fatal("stored hash is not sha256 of the raw secret")
	}
	if strings.Contains(stored.PublicID, rawSecret) {
		t.Fatal("raw secret must not appear in the stored public id")
	}
}

func TestControlPlaneAdmin_CreatePublishableCredential_NoSecret(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	// Default (blank) kind is publishable.
	got, err := f.svc.AdminCreateProjectCredential(asOperator(ctx), "proj-1", "")
	if err != nil {
		t.Fatalf("AdminCreateProjectCredential: %v", err)
	}
	if got.RawKey != "" {
		t.Fatalf("publishable credential must have no raw key, got %q", got.RawKey)
	}
	if !strings.HasPrefix(got.PublicID, publishableKeyPrefix) {
		t.Fatalf("public id %q lacks publishable prefix %q", got.PublicID, publishableKeyPrefix)
	}
	stored := f.projects.credentials[got.ID]
	if stored == nil || stored.Kind != CredentialKindPublishable || stored.SecretHash != "" {
		t.Fatalf("stored publishable credential = %+v", stored)
	}
}

func TestControlPlaneAdmin_CreateDirectoryReaderCredential(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	got, err := f.svc.AdminCreateProjectCredential(asOperator(ctx), "proj-1", "  Directory_Reader ")
	if err != nil {
		t.Fatalf("AdminCreateProjectCredential: %v", err)
	}
	if !strings.HasPrefix(got.PublicID, directoryReaderKeyPrefix) {
		t.Fatalf("public id %q lacks the directory-key prefix %q", got.PublicID, directoryReaderKeyPrefix)
	}
	publicID, rawSecret, ok := strings.Cut(got.RawKey, rawKeySeparator)
	if !ok || publicID != got.PublicID || rawSecret == "" {
		t.Fatalf("raw key %q is not %q + %q + secret", got.RawKey, got.PublicID, rawKeySeparator)
	}
	stored := f.projects.credentials[got.ID]
	if stored == nil {
		t.Fatalf("credential %q not stored", got.ID)
	}
	if stored.Kind != CredentialKindDirectoryReader || stored.ProjectID != "proj-1" {
		t.Fatalf("stored credential = %+v, want a proj-1 directory_reader", stored)
	}
	if stored.SecretHash != sha256Hex(rawSecret) {
		t.Fatal("stored secret hash is not the hash of the secret half")
	}
	if n := f.audit.countByEventTypeAndDetail(string(audit.EventProjectCredentialCreated), "kind", CredentialKindDirectoryReader); n != 1 {
		t.Fatalf("project_credential_created events = %d, want 1", n)
	}
	for _, d := range f.audit.details {
		if strings.Contains(d, rawSecret) || strings.Contains(d, stored.SecretHash) {
			t.Fatalf("audit details leak the secret or its hash: %s", d)
		}
	}
}

func TestControlPlaneAdmin_RevokeProjectCredential(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()
	minted, err := f.svc.AdminCreateProjectCredential(asOperator(ctx), "proj-1", CredentialKindDirectoryReader)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if err := f.svc.AdminRevokeProjectCredential(asOperator(ctx), "other-project", minted.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke through the wrong project: err = %v, want ErrNotFound", err)
	}
	if f.projects.credentials[minted.ID].Revoked {
		t.Fatal("a refused revoke must not revoke")
	}
	if err := f.svc.AdminRevokeProjectCredential(asOperator(ctx), "proj-1", "no-such-cred"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke unknown credential: err = %v, want ErrNotFound", err)
	}
	for _, args := range [][2]string{{"", minted.ID}, {"proj-1", ""}, {"  ", "  "}} {
		if err := f.svc.AdminRevokeProjectCredential(asOperator(ctx), args[0], args[1]); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("revoke(%q, %q): err = %v, want ErrInvalidArgument", args[0], args[1], err)
		}
	}
	if n := f.audit.countByEventType(string(audit.EventProjectCredentialRevoked)); n != 0 {
		t.Fatalf("refused revokes were audited as revocations: %d", n)
	}

	if err := f.svc.AdminRevokeProjectCredential(asOperator(ctx), " proj-1 ", " "+minted.ID+" "); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !f.projects.credentials[minted.ID].Revoked {
		t.Fatal("credential not revoked")
	}
	if err := f.svc.AdminRevokeProjectCredential(asOperator(ctx), "proj-1", minted.ID); err != nil {
		t.Fatalf("re-revoke must be idempotent: %v", err)
	}
	if n := f.audit.countByEventTypeAndDetail(string(audit.EventProjectCredentialRevoked), "credential_id", minted.ID); n != 2 {
		t.Fatalf("project_credential_revoked events = %d, want 2", n)
	}
}

func TestControlPlaneAdmin_CreateCredential_UnknownKindRejected(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if _, err := f.svc.AdminCreateProjectCredential(asOperator(context.Background()), "proj", "mtls"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("unknown kind: err = %v, want ErrInvalidArgument", err)
	}
}

func TestControlPlaneAdmin_CreateCredential_RequiresProjectID(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if _, err := f.svc.AdminCreateProjectCredential(asOperator(context.Background()), "  ", CredentialKindSecret); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank project id: err = %v, want ErrInvalidArgument", err)
	}
}

func TestControlPlaneAdmin_AddAuthDomain_SeededVerified(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	before := f.svc.nowFunc()
	if err := f.svc.AdminAddProjectAuthDomain(asOperator(ctx), "proj-1", "  Auth.Acme.COM ", true); err != nil {
		t.Fatalf("AdminAddProjectAuthDomain: %v", err)
	}
	d := f.projects.lastDomain
	if d.projectID != "proj-1" || d.hostname != "auth.acme.com" {
		t.Fatalf("auth domain = %+v (hostname not normalized)", d)
	}
	if !d.isPrimary {
		t.Fatal("is_primary not propagated")
	}
	if d.verifiedAtMs < before {
		t.Fatalf("verified_at_ms %d should be >= %d (operator-asserted, seeded verified)", d.verifiedAtMs, before)
	}
}

func TestControlPlaneAdmin_AddAuthDomain_RequiresHostname(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if err := f.svc.AdminAddProjectAuthDomain(asOperator(context.Background()), "proj", "  ", false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank hostname: err = %v, want ErrInvalidArgument", err)
	}
}

func TestControlPlaneAdmin_AddAuthDomain_RequiresProjectID(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if err := f.svc.AdminAddProjectAuthDomain(asOperator(context.Background()), "   ", "h.example.com", false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank project id: err = %v, want ErrInvalidArgument", err)
	}
}

// ── customer custom auth-domains: add → verify → list ────────────────────

func TestControlPlaneAdmin_AddCustomAuthDomain_Unverified(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	reg, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "  Auth.Customer.COM ", false)
	if err != nil {
		t.Fatalf("AddProjectAuthDomain: %v", err)
	}
	if reg.Domain.Hostname != "auth.customer.com" {
		t.Fatalf("hostname not normalized: %q", reg.Domain.Hostname)
	}
	if reg.Domain.VerifiedAtMs != 0 {
		t.Fatalf("a customer domain must start unverified, got verified_at_ms=%d", reg.Domain.VerifiedAtMs)
	}
	// The TXT challenge is deterministic and prefixed.
	if reg.TXTName != "auth.customer.com" {
		t.Fatalf("txt name = %q, want the hostname", reg.TXTName)
	}
	if !strings.HasPrefix(reg.TXTValue, authDomainVerifyTXTPrefix) {
		t.Fatalf("txt value %q lacks prefix %q", reg.TXTValue, authDomainVerifyTXTPrefix)
	}
	// Re-adding returns the SAME deterministic challenge, no conflict.
	reg2, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com", false)
	if err != nil {
		t.Fatalf("re-add: %v", err)
	}
	if reg2.TXTValue != reg.TXTValue {
		t.Fatalf("re-issued challenge %q differs from %q", reg2.TXTValue, reg.TXTValue)
	}
}

func TestControlPlaneAdmin_AddCustomAuthDomain_Primary_Rejected(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	// Promoting a custom auth-domain to primary is a planned follow-up: a
	// request with is_primary=true is rejected, and registers nothing.
	if _, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com", true); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("AddProjectAuthDomain(is_primary=true): err = %v, want ErrInvalidArgument", err)
	}
	d, err := f.projects.GetAuthDomain(ctx, "proj-1", "auth.customer.com")
	if err != nil {
		t.Fatalf("GetAuthDomain: %v", err)
	}
	if d != nil {
		t.Fatalf("a rejected primary add must register nothing, got %+v", d)
	}

	// The default (is_primary=false) still works end to end: add registers the
	// domain NON-primary and unverified, verification flips verified_at_ms.
	reg, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com", false)
	if err != nil {
		t.Fatalf("AddProjectAuthDomain(is_primary=false): %v", err)
	}
	if reg.Domain.IsPrimary {
		t.Fatal("a custom auth-domain must be added non-primary")
	}
	if reg.Domain.VerifiedAtMs != 0 {
		t.Fatalf("must start unverified, got verified_at_ms=%d", reg.Domain.VerifiedAtMs)
	}
	f.dns.records["auth.customer.com"] = []string{reg.TXTValue}
	verified, err := f.svc.VerifyProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com")
	if err != nil {
		t.Fatalf("VerifyProjectAuthDomain: %v", err)
	}
	if verified.VerifiedAtMs <= 0 {
		t.Fatalf("verify must stamp verified_at_ms positive, got %d", verified.VerifiedAtMs)
	}
}

func TestControlPlaneAdmin_VerifyCustomAuthDomain_WrongOrMissingTXT_StaysUnverified(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	_, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com", false)
	if err != nil {
		t.Fatalf("add: %v", err)
	}

	// No TXT record at all → verification failure, domain stays unverified.
	if _, err := f.svc.VerifyProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("missing TXT: err = %v, want ErrPermissionDenied", err)
	}
	d, _ := f.projects.GetAuthDomain(ctx, "proj-1", "auth.customer.com")
	if d.VerifiedAtMs != 0 {
		t.Fatalf("domain must stay unverified after a failed verify, got %d", d.VerifiedAtMs)
	}

	// A wrong TXT value → still fails.
	f.dns.records["auth.customer.com"] = []string{"some-other-value", authDomainVerifyTXTPrefix + "deadbeef"}
	if _, err := f.svc.VerifyProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("wrong TXT: err = %v, want ErrPermissionDenied", err)
	}
	d, _ = f.projects.GetAuthDomain(ctx, "proj-1", "auth.customer.com")
	if d.VerifiedAtMs != 0 {
		t.Fatal("domain must stay unverified after a wrong-TXT verify")
	}
}

func TestControlPlaneAdmin_VerifyCustomAuthDomain_CorrectTXT_FlipsVerified(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	reg, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com", false)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	// Publish the exact challenge.
	f.dns.records["auth.customer.com"] = []string{"unrelated", reg.TXTValue}

	d, err := f.svc.VerifyProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com")
	if err != nil {
		t.Fatalf("verify with correct TXT: %v", err)
	}
	if d.VerifiedAtMs <= 0 {
		t.Fatalf("verified_at_ms must be stamped positive, got %d", d.VerifiedAtMs)
	}

	// Re-verify is idempotent and does not move the timestamp.
	first := d.VerifiedAtMs
	d2, err := f.svc.VerifyProjectAuthDomain(asOperator(ctx), "proj-1", "auth.customer.com")
	if err != nil {
		t.Fatalf("re-verify: %v", err)
	}
	if d2.VerifiedAtMs != first {
		t.Fatalf("re-verify moved the timestamp: %d → %d", first, d2.VerifiedAtMs)
	}
}

func TestControlPlaneAdmin_VerifyCustomAuthDomain_UnknownHost_NotFound(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if _, err := f.svc.VerifyProjectAuthDomain(asOperator(context.Background()), "proj-1", "never.added.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("verify unknown host: err = %v, want ErrNotFound", err)
	}
}

func TestControlPlaneAdmin_ListCustomAuthDomains(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	if _, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "a.customer.com", false); err != nil {
		t.Fatalf("add a: %v", err)
	}
	if _, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "b.customer.com", false); err != nil {
		t.Fatalf("add b: %v", err)
	}
	got, err := f.svc.ListProjectAuthDomains(asOperator(ctx), "proj-1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("listed %d domains, want 2", len(got))
	}
}

func TestControlPlaneAdmin_SetPrimaryAuthDomain_PromotesVerifiedAndDemotesOld(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	// Seed an existing verified primary, then add+verify a second custom domain.
	f.projects.putDomain("proj-1", "old.customer.com", true, 1)
	reg, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "new.customer.com", false)
	if err != nil {
		t.Fatalf("add new: %v", err)
	}
	f.dns.records["new.customer.com"] = []string{reg.TXTValue}
	if _, err := f.svc.VerifyProjectAuthDomain(asOperator(ctx), "proj-1", "new.customer.com"); err != nil {
		t.Fatalf("verify new: %v", err)
	}

	promoted, err := f.svc.SetPrimaryAuthDomain(asOperator(ctx), "proj-1", "new.customer.com")
	if err != nil {
		t.Fatalf("SetPrimaryAuthDomain: %v", err)
	}
	if !promoted.IsPrimary || promoted.Hostname != "new.customer.com" {
		t.Fatalf("promoted = %+v, want new.customer.com primary", promoted)
	}
	old, _ := f.projects.GetAuthDomain(ctx, "proj-1", "old.customer.com")
	if old.IsPrimary {
		t.Fatal("the old primary must be demoted")
	}
}

func TestControlPlaneAdmin_SetPrimaryAuthDomain_UnverifiedRejected(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	if _, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "proj-1", "pending.customer.com", false); err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, err := f.svc.SetPrimaryAuthDomain(asOperator(ctx), "proj-1", "pending.customer.com"); !errors.Is(err, ErrAuthDomainNotVerified) {
		t.Fatalf("promote unverified: err = %v, want ErrAuthDomainNotVerified", err)
	}
}

func TestControlPlaneAdmin_SetPrimaryAuthDomain_UnknownHost_NotFound(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	if _, err := f.svc.SetPrimaryAuthDomain(asOperator(context.Background()), "proj-1", "never.added.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("promote unknown: err = %v, want ErrNotFound", err)
	}
}

func TestControlPlaneAdmin_SetPrimaryAuthDomain_ValidateArgsAndSecret(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()
	if _, err := f.svc.SetPrimaryAuthDomain(ctx, "proj-1", "h.example.com"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("wrong secret: err = %v, want ErrPermissionDenied", err)
	}
	if _, err := f.svc.SetPrimaryAuthDomain(asOperator(ctx), " ", "h.example.com"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank project id: err = %v, want ErrInvalidArgument", err)
	}
	if _, err := f.svc.SetPrimaryAuthDomain(asOperator(ctx), "proj-1", "no-dot"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid hostname: err = %v, want ErrInvalidArgument", err)
	}
}

func TestControlPlaneAdmin_CustomDomainRPCs_ValidateArgs(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	ctx := context.Background()

	if _, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "  ", "h.example.com", false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank project id: err = %v, want ErrInvalidArgument", err)
	}
	if _, err := f.svc.AddProjectAuthDomain(asOperator(ctx), "p", "no-dot", false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid hostname: err = %v, want ErrInvalidArgument", err)
	}
	if _, err := f.svc.VerifyProjectAuthDomain(asOperator(ctx), "p", "  "); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank hostname: err = %v, want ErrInvalidArgument", err)
	}
	if _, err := f.svc.ListProjectAuthDomains(asOperator(ctx), " "); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("blank project id (list): err = %v, want ErrInvalidArgument", err)
	}
}

func TestControlPlaneAdmin_CustomDomainRPCs_Gated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	en := newAdminFixture()
	if _, err := en.svc.AddProjectAuthDomain(ctx, "p", "h.example.com", false); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("AddProjectAuthDomain by nobody the gate found: err = %v, want ErrPermissionDenied", err)
	}
	if _, err := en.svc.VerifyProjectAuthDomain(ctx, "p", "h.example.com"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("VerifyProjectAuthDomain by nobody the gate found: err = %v, want ErrPermissionDenied", err)
	}
	if _, err := en.svc.ListProjectAuthDomains(ctx, "p"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("ListProjectAuthDomains by nobody the gate found: err = %v, want ErrPermissionDenied", err)
	}
}

// ── store errors propagate (after a successful auth) ─────────────────────

func TestControlPlaneAdmin_CreateManagedChildReaderCredential(t *testing.T) {
	f := newAdminFixture()
	minted, err := f.svc.AdminCreateProjectCredential(asOperator(context.Background()), "proj-1", CredentialKindManagedChildReader)
	if err != nil {
		t.Fatal(err)
	}
	public, secret, ok := strings.Cut(minted.RawKey, rawKeySeparator)
	if !ok || !strings.HasPrefix(public, managedChildReaderKeyPrefix) || public != minted.PublicID || secret == "" {
		t.Fatal("invalid managed-child credential shape")
	}
	stored := f.projects.credentials[minted.ID]
	if stored == nil || stored.Kind != CredentialKindManagedChildReader || stored.ProjectID != "proj-1" || stored.SecretHash != sha256Hex(secret) {
		t.Fatal("credential kind, scope or stored secret incorrect")
	}
	for _, entry := range f.audit.details {
		if strings.Contains(entry, secret) || strings.Contains(entry, stored.SecretHash) {
			t.Fatal("credential audit disclosed secret")
		}
	}
}

func TestControlPlaneAdmin_CreateAccountClassifierCredential(t *testing.T) {
	f := newAdminFixture()
	minted, err := f.svc.AdminCreateProjectCredential(asOperator(context.Background()), "proj-1", CredentialKindAccountClassifier)
	if err != nil {
		t.Fatal(err)
	}
	public, secret, ok := strings.Cut(minted.RawKey, rawKeySeparator)
	if !ok || !strings.HasPrefix(public, accountClassifierKeyPrefix) || public != minted.PublicID || secret == "" {
		t.Fatal("invalid account-classifier credential shape")
	}
	stored := f.projects.credentials[minted.ID]
	if stored == nil || stored.Kind != CredentialKindAccountClassifier || stored.ProjectID != "proj-1" || stored.SecretHash != sha256Hex(secret) {
		t.Fatal("credential kind, scope or stored secret incorrect")
	}
	for _, entry := range f.audit.details {
		if strings.Contains(entry, secret) || strings.Contains(entry, stored.SecretHash) {
			t.Fatal("credential audit disclosed secret")
		}
	}
}
