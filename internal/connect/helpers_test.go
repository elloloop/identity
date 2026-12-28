package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/assurance"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// fakeRepo keeps in memory what the calls that stay with the older services
// read and write: accounts, sessions, and an app's attested devices with
// their challenges. It is one store, so every project reads the same rows,
// and a call of anything else panics.
type fakeRepo struct {
	service.Repository

	mu                  sync.Mutex
	users               map[string]*service.User
	sessions            map[string]*service.SessionRecord
	attestedDevices     map[string]*service.AttestedDeviceRecord
	assuranceChallenges map[string]*service.AssuranceChallengeRecord
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		users:    make(map[string]*service.User),
		sessions: make(map[string]*service.SessionRecord),
	}
}

func (r *fakeRepo) WithProject(string) service.Repository { return r }

func (r *fakeRepo) GetSessionBySid(_ context.Context, sid string) (*service.SessionRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[sid]
	if !ok {
		return nil, nil
	}
	cp := *s
	return &cp, nil
}

// testHarness is the calls that stay, over a store in memory and behind HTTP.
type testHarness struct {
	repo   *fakeRepo
	client identityconnect.IdentityServiceClient
}

func testConfig() *config.Config {
	// #nosec G101 -- test configuration field names contain password/passkey labels.
	return &config.Config{
		DefaultTenantID:             "test-tenant",
		AuthAllowLocal:              true,
		PasswordSignupEnabled:       true,
		PasswordResetEnabled:        true,
		PasswordlessSignupEnabled:   true,
		PasswordlessCodeMaxAttempts: 5,
		OAuthAllowedReturnURLs:      "https://app.test/",
		JWTExpirySeconds:            900,
		RefreshExpirySeconds:        604800,
		LoginMaxFailedAttempts:      5,
		LoginLockoutSeconds:         900,
		PasskeyRPID:                 "localhost",
		PasskeyRPName:               "Test",
		PasskeyOrigin:               "http://localhost:9002",
		QRLoginExpirySeconds:        300,
		PasswordResetExpirySeconds:  3600,
	}
}

func testKeyRing(t *testing.T) *jwttest.Signer {
	t.Helper()
	return jwttest.NewSigner(t, "test-kid")
}

// newHarness is a server that asks no app for a proof of itself.
func newHarness(t *testing.T) *testHarness {
	t.Helper()
	return newHarnessWithWebAssurance(t, nil, nil)
}

// newHarnessWithWebAssurance is a server whose verifier decides on a browser's
// proof. mutate changes the configuration before the server is made of it.
func newHarnessWithWebAssurance(t *testing.T, verifier assurance.Verifier, mutate func(*config.Config)) *testHarness {
	t.Helper()
	repo, cfg := newFakeRepo(), testConfig()
	if mutate != nil {
		mutate(cfg)
	}
	auth := service.NewAuthServiceWithOAuth(repo, cfg, testKeyRing(t), audit.NewLogger(nil, "test", zap.NewNop()), nil, zap.NewNop(), nil)
	if verifier != nil {
		auth.WithAssurance(service.NewAssuranceResolver(cfg.DefaultProjectID, service.AssuranceProviders{}, nil, nil), verifier)
	}

	mux := http.NewServeMux()
	mux.Handle(identityconnect.NewIdentityServiceHandler(NewIdentityHandler(auth, nil, cfg)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &testHarness{repo: repo, client: identityconnect.NewIdentityServiceClient(srv.Client(), srv.URL)}
}

// withClientHeaders attaches the client address the ClientIPMiddleware would
// have resolved, which this harness does not run, and a user agent.
func withClientHeaders[T any](r *connect.Request[T]) *connect.Request[T] {
	r.Header().Set("X-Client-IP", "10.0.0.1")
	r.Header().Set("User-Agent", "test-non-human-identity/1.0")
	return r
}

// Simple sanity helpers used across tests.

// connectCodeOf returns the connect code of err, or 0 when err is nil
// (helpful to assert on non-connect errors as well).
func connectCodeOf(err error) connect.Code {
	if err == nil {
		return 0
	}
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce.Code()
	}
	return connect.CodeUnknown
}

// ── Assurance (attested devices + one-shot challenges) ────────────────

func (r *fakeRepo) CreateAttestedDevice(_ context.Context, d *service.AttestedDeviceRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.attestedDevices == nil {
		r.attestedDevices = make(map[string]*service.AttestedDeviceRecord)
	}
	for _, existing := range r.attestedDevices {
		if existing.KeyID == d.KeyID {
			return "", fmt.Errorf("fake: CreateAttestedDevice: %w", service.ErrAlreadyExists)
		}
	}
	id := d.NodeID
	if id == "" {
		id = fmt.Sprintf("attdev-%d", len(r.attestedDevices)+1)
	}
	cp := *d
	cp.NodeID = id
	r.attestedDevices[id] = &cp
	d.NodeID = id
	return id, nil
}

func (r *fakeRepo) GetAttestedDeviceByKeyID(_ context.Context, keyID string) (*service.AttestedDeviceRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.attestedDevices {
		if d.KeyID == keyID {
			cp := *d
			return &cp, nil
		}
	}
	return nil, nil
}

func (r *fakeRepo) UpdateAttestedDeviceCounter(_ context.Context, nodeID string, fromCount, toCount, lastUsedAtMs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.attestedDevices[nodeID]
	if !ok {
		return fmt.Errorf("%w: attested device", service.ErrNotFound)
	}
	if d.SignCount != fromCount {
		return service.ErrCounterStale
	}
	d.SignCount = toCount
	d.LastUsedAt = lastUsedAtMs
	return nil
}

func (r *fakeRepo) CreateAssuranceChallenge(_ context.Context, c *service.AssuranceChallengeRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.assuranceChallenges == nil {
		r.assuranceChallenges = make(map[string]*service.AssuranceChallengeRecord)
	}
	id := c.NodeID
	if id == "" {
		id = fmt.Sprintf("assurchal-%d", len(r.assuranceChallenges)+1)
	}
	cp := *c
	cp.NodeID = id
	r.assuranceChallenges[id] = &cp
	c.NodeID = id
	return id, nil
}

func (r *fakeRepo) ConsumeAssuranceChallenge(_ context.Context, nodeID string) (*service.AssuranceChallengeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.assuranceChallenges[nodeID]
	if !ok {
		return nil, nil
	}
	delete(r.assuranceChallenges, nodeID)
	cp := *c
	return &cp, nil
}
