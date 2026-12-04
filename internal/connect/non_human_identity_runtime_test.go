package connect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strconv"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/graph"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	runtimeProject  = "acme"
	runtimeIssuer   = "https://id.example.test"
	runtimeOperator = "runtime-operator-secret"
	runtimeAddress  = "203.0.113.9"
	// runtimeResource is the one resource the project's delegated access is
	// configured for.
	runtimeResource = "https://api.example.test/v1"
	runtimeScope    = "files.read"
)

// allowAll admits every attempt of a non-human identity.
type allowAll struct{}

func (allowAll) Allow(string, time.Time) bool { return true }

// knownProjects resolves the projects it holds, each with its non-human
// identity settings, and no other.
type knownProjects map[string]service.ProjectNonHumanIdentitiesConfig

func (k knownProjects) ResolveByID(_ context.Context, projectID string) (*service.ResolvedProject, error) {
	settings, ok := k[projectID]
	if !ok {
		return nil, nil
	}
	return &service.ResolvedProject{ID: projectID, NonHumanIdentities: settings}, nil
}

// repoPurger erases an account by deleting its record, standing in for the
// admin service's cascade, which is tested where it lives.
type repoPurger struct{ store service.Repository }

func (p repoPurger) PurgeAccount(ctx context.Context, _ string, u *service.User) error {
	return p.store.DeleteUser(ctx, u.ID)
}

func (p repoPurger) PurgeManagedChildAccount(ctx context.Context, _ string, u *service.User) error {
	return p.store.DeleteUser(ctx, u.ID)
}

// auditRecord is one audit event as the logger wrote it.
type auditRecord struct {
	event, actor, target string
	success              bool
	details              string
}

// auditRecorder keeps the audit events written to it. The event type lives
// at field "1" of a node's data, the actor at "2", the target at "3", the
// outcome at "6" and the JSON details at "7" (pkg/audit/logger.go).
type auditRecorder struct {
	mu      sync.Mutex
	records []auditRecord
}

func (w *auditRecorder) ExecuteAtomic(_ context.Context, _, _ string, ops []graph.Operation) (*graph.CommitResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, op := range ops {
		event, ok := op.Data["1"].(string)
		if !ok {
			continue
		}
		rec := auditRecord{event: event}
		rec.actor, _ = op.Data["2"].(string)
		rec.target, _ = op.Data["3"].(string)
		rec.success, _ = op.Data["6"].(bool)
		rec.details, _ = op.Data["7"].(string)
		w.records = append(w.records, rec)
	}
	return &graph.CommitResult{}, nil
}

// of is the records of event type, in the order they were written.
func (w *auditRecorder) of(event audit.EventType) []auditRecord {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []auditRecord
	for _, rec := range w.records {
		if rec.event == string(event) {
			out = append(out, rec)
		}
	}
	return out
}

// nonHumanIdentityRuntime is the handler over the in-memory store with the
// services that act on non-human identities behind it: the project's own
// calls, and the operator's.
type nonHumanIdentityRuntime struct {
	h    *IdentityHandler
	auth *service.AuthService
	// store is the project's store, which the services read.
	store service.Repository
	audit *auditRecorder
	ctx   context.Context
	owner *service.User
	peer  *service.User
	// admin is a project administrator, who registers OAuth clients.
	admin *service.User
	// delegation is the project's delegated-access service the handler uses.
	delegation *service.NonHumanIdentityDelegationService
	// projects are the projects the operator's calls can name.
	projects knownProjects
	// opened counts the sessions signIn has opened, so each has its own id.
	opened int
}

func newNonHumanIdentityRuntime(t *testing.T) *nonHumanIdentityRuntime {
	t.Helper()
	cfg := testConfig()
	cfg.NonHumanIdentitiesEnabled = true
	cfg.JWTIssuer = runtimeIssuer
	cfg.RevocationMode = config.RevocationModeSession
	cfg.AgeGateEnabled, cfg.AgeGateChildMaxAge, cfg.AgeGateAdultAge = true, 12, 18
	cfg.NonHumanIdentityDelegationEnabled = true
	cfg.NonHumanIdentityDelegationAccessSeconds = config.DefaultNonHumanIdentityDelegationAccessSeconds
	cfg.NonHumanIdentityDelegationConsentSeconds = config.DefaultNonHumanIdentityDelegationConsentSeconds
	cfg.NonHumanIdentityDelegationRefreshIdleSeconds = config.DefaultNonHumanIdentityDelegationRefreshIdleSeconds
	secretDigest := sha256.Sum256([]byte("resource-secret"))
	cfg.NonHumanIdentityDelegationResourceCredentialsJSON = `[{"id":"api","project_id":"` + runtimeProject + `","resource":"` + runtimeResource + `","secret_sha256":"` + hex.EncodeToString(secretDigest[:]) + `"}]`
	require.NoError(t, cfg.ValidateNonHumanIdentityDelegation())
	passkeysSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	require.NoError(t, err)
	repo := memory.New()
	recorder := &auditRecorder{}
	auth := service.NewAuthServiceWithOAuth(repo, cfg, testKeyRing(t), passkeysSvc,
		audit.NewLogger(recorder, runtimeProject, zap.NewNop()),
		[]byte("01234567890123456789012345678901"), []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		nil, nil, zap.NewNop(), nil).WithNonHumanIdentityLimiter(allowAll{}).WithAccountPurger(repoPurger{store: repo.WithProject(runtimeProject)})
	projects := knownProjects{runtimeProject: {}}
	operator := service.NewControlPlaneAdminService(runtimeOperator, false, nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop()).
		WithNonHumanIdentities(auth, nil, projects)
	credentials, err := cfg.NonHumanIdentityDelegationCredentials()
	require.NoError(t, err)
	resources, err := service.NewSingleProjectResourceServers(runtimeProject, credentials)
	require.NoError(t, err)
	delegation, err := service.NewNonHumanIdentityDelegationService(auth, repo, resources)
	require.NoError(t, err)
	r := &nonHumanIdentityRuntime{
		h:          NewIdentityHandler(auth, nil, nil, nil, nil, nil, nil, nil, operator, nil, cfg).WithNonHumanIdentityDelegation(delegation),
		auth:       auth,
		projects:   projects,
		delegation: delegation,
		store:      repo.WithProject(runtimeProject),
		audit:      recorder,
		ctx:        service.WithProjectScope(context.Background(), &service.ProjectScope{ProjectID: runtimeProject, Access: service.ProjectAccessConfig{Mode: service.AccessModeOpen}}),
	}
	r.owner = r.seedHuman(t, "owner@example.test", service.RoleMember)
	r.peer = r.seedHuman(t, "peer@example.test", service.RoleMember)
	r.admin = r.seedHuman(t, "admin@example.test", service.RoleAdmin)
	return r
}

func (r *nonHumanIdentityRuntime) seedHuman(t *testing.T, address, role string) *service.User {
	t.Helper()
	id, err := r.store.CreateUser(r.ctx, &service.User{Email: address, Name: address, Role: role, Status: service.StatusActive, EmailVerified: true})
	require.NoError(t, err)
	u, err := r.store.GetUser(r.ctx, id)
	require.NoError(t, err)
	return u
}

// signIn opens a session of userID that proved a second factor a moment ago
// and returns the marks the auth middleware would put on its requests.
func (r *nonHumanIdentityRuntime) signIn(t *testing.T, userID string) map[string]string {
	t.Helper()
	r.opened++
	sid := "session-" + strconv.Itoa(r.opened) + "-" + userID
	_, err := r.store.CreateSession(r.ctx, &service.SessionRecord{SID: sid, UserID: userID, CreatedAtMs: time.Now().UnixMilli(), SecondFactor: true})
	require.NoError(t, err)
	return map[string]string{
		"X-Authenticated-User-Id":               userID,
		middleware.AuthenticatedSessionIDHeader: sid,
		middleware.AuthenticatedAuthTimeHeader:  strconv.FormatInt(time.Now().Unix(), 10),
		"X-Client-IP":                           runtimeAddress,
	}
}

// marked is msg as a request carrying marks.
func marked[T any](msg *T, marks map[string]string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	for name, value := range marks {
		req.Header().Set(name, value)
	}
	return req
}

// byOperator is msg as a request made with the operator's admin secret from
// runtimeAddress.
func byOperator[T any](msg *T) *connect.Request[T] {
	req := withAdminSecret(msg, runtimeOperator)
	req.Header().Set("X-Client-IP", runtimeAddress)
	return req
}

// identityKey is an Ed25519 key an identity's runtime holds.
type identityKey struct {
	signer ed25519.PrivateKey
	der    []byte
	id     string
}

func newIdentityKey(t *testing.T) *identityKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return &identityKey{signer: priv, der: der}
}

// assertion is a sign-in (or, with a session id, a renewal) assertion for
// identityID that k signed a moment ago.
func (r *nonHumanIdentityRuntime) assertion(t *testing.T, k *identityKey, identityID, sessionID string) string {
	t.Helper()
	jti, err := jwt.NewNonHumanIdentityJTI()
	require.NoError(t, err)
	now := time.Now()
	compact, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: k.id, Issuer: identityID, Subject: identityID,
		Audience: jwt.NonHumanIdentityAudience(runtimeIssuer, runtimeProject), SessionID: sessionID,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), JWTID: jti,
	}, k.signer)
	require.NoError(t, err)
	return compact
}
