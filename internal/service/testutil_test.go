package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/oauth"
)

// recordingAuditWriter implements audit.Writer and keeps each audit event the
// service emits, field by field, so tests can assert on them.
type recordingAuditWriter struct {
	mu        sync.Mutex
	events    []string
	projects  []string
	successes []bool
	actors    []string // actor user id, index-aligned with events
	targets   []string // target user id, index-aligned with events
	ips       []string // client IP, index-aligned with events
	uas       []string // user agent, index-aligned with events
	details   []string // JSON details, index-aligned with events
}

func newRecordingAuditWriter() *recordingAuditWriter {
	return &recordingAuditWriter{}
}

func (w *recordingAuditWriter) WriteAudit(_ context.Context, record audit.Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, string(record.Event))
	w.projects = append(w.projects, record.ProjectID)
	w.successes = append(w.successes, record.Success)
	w.actors = append(w.actors, record.ActorUserID)
	w.targets = append(w.targets, record.TargetUserID)
	w.ips = append(w.ips, record.IPAddress)
	w.uas = append(w.uas, record.UserAgent)
	w.details = append(w.details, record.Details)
	return nil
}

// clientsOf returns the client IP and user agent of each recorded event of
// eventType, in order.
func (w *recordingAuditWriter) clientsOf(eventType string) [][2]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out [][2]string
	for i, et := range w.events {
		if et == eventType {
			out = append(out, [2]string{w.ips[i], w.uas[i]})
		}
	}
	return out
}

func (w *recordingAuditWriter) countByEventType(eventType string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, et := range w.events {
		if et == eventType {
			n++
		}
	}
	return n
}

// countByEventTypeAndDetail counts recorded events of eventType whose
// JSON-encoded WithDetails map maps key to want (a string value).
func (w *recordingAuditWriter) countByEventTypeAndDetail(eventType, key, want string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for i, et := range w.events {
		if et != eventType {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(w.details[i]), &m) != nil {
			continue
		}
		if v, ok := m[key].(string); ok && v == want {
			n++
		}
	}
	return n
}

// detailsOf returns the decoded WithDetails map of every recorded event of
// eventType, in order.
func (w *recordingAuditWriter) detailsOf(eventType string) []map[string]any {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []map[string]any
	for i, et := range w.events {
		if et != eventType {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(w.details[i]), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// ── fakeRepo ───────────────────────────────────────────────────────────
// In-memory implementation of Repository for testing.

var nodeIDCounter atomic.Int64

func nextNodeID() string {
	return "node-" + strconv.FormatInt(nodeIDCounter.Add(1), 10)
}

type fakeRepo struct {
	mu sync.Mutex

	updateCounterErr    error
	consumeChallengeErr error
	createChallengeErr  error

	users               map[string]*User
	passkeyCreds        map[string]*PasskeyCredRecord
	attestedDevices     map[string]*AttestedDeviceRecord
	assuranceChallenges map[string]*AssuranceChallengeRecord
	sessions            map[string]*SessionRecord
}

// WithProject returns the fake itself: it is one store, so every project
// reads the same rows.
func (r *fakeRepo) WithProject(string) Repository { return r }

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		users:        make(map[string]*User),
		passkeyCreds: make(map[string]*PasskeyCredRecord),
		sessions:     make(map[string]*SessionRecord),
	}
}

// ── Users ──────────────────────────────────────────────────────────────

// ── Refresh Tokens ─────────────────────────────────────────────────────

// ── Passkey Credentials ────────────────────────────────────────────────

// ── Passkey Challenges ─────────────────────────────────────────────────

// ── QR Login Sessions ──────────────────────────────────────────────────

// ── TOTP Credentials ───────────────────────────────────────────────────

// ── Recovery Codes ─────────────────────────────────────────────────────

// ── Login Challenges ───────────────────────────────────────────────────

// ── Invitations ────────────────────────────────────────────────────────

// ── Test helpers ───────────────────────────────────────────────────────

func testConfig() *config.Config {
	// #nosec G101 -- test configuration field names contain password/passkey labels.
	return &config.Config{
		DefaultTenantID:             "test-tenant",
		ProjectSecretsKey:           base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")),
		AuthAllowLocal:              true,
		PasswordSignupEnabled:       true,
		PasswordResetEnabled:        true,
		PasswordlessSignupEnabled:   true,
		PasswordlessCodeMaxAttempts: 5,
		JWTExpirySeconds:            900,
		RefreshExpirySeconds:        604800,
		LoginMaxFailedAttempts:      5,
		LoginLockoutSeconds:         900,
		PasskeyRPID:                 "localhost",
		PasskeyRPName:               "Test",
		PasskeyOrigin:               "http://localhost:9002",
		PasskeySignupEnabled:        true,
		QRLoginExpirySeconds:        300,
	}
}

func testKeyRing(t *testing.T) *jwttest.Signer {
	t.Helper()
	return jwttest.NewSigner(t, "test-kid")
}

func newTestAuthService(t *testing.T, repo *fakeRepo) *AuthService {
	t.Helper()
	return newTestAuthServiceWithRegistry(t, repo, defaultTestOAuthRegistry())
}

func newTestAuthServiceWithRegistry(t *testing.T, repo *fakeRepo, reg *oauth.Registry) *AuthService {
	t.Helper()
	cfg := testConfig()
	kr := testKeyRing(t)

	return NewAuthServiceWithOAuth(
		repo, cfg, kr,
		audit.NewLogger(nil, "test", nil), nil, zap.NewNop(),
		reg,
	)
}

// fakeOAuthExchanger is a deterministic Exchanger used in service-layer
// tests. It encodes the desired Identity in the authorization code so
// each test can express different scenarios without setting up an HTTP
// fake. Codes can take these forms:
//
//	"ok|<email>|<name>|<avatar>|<provider>"  → success
//	"err|<reason>"                            → returns ErrCodeExchangeFailed
//	"unverified|<email>"                      → returns ErrEmailNotVerified
type fakeOAuthExchanger struct {
	provider string
	calls    atomic.Int32
}

func (f *fakeOAuthExchanger) Exchange(_ context.Context, params oauth.ExchangeParams) (*oauth.Identity, error) {
	f.calls.Add(1)
	parts := splitCode(params.Code)
	switch parts[0] {
	case "ok":
		return &oauth.Identity{
			ProviderUserID: "sub-" + parts[1],
			Email:          parts[1],
			EmailVerified:  true,
			Name:           parts[2],
			AvatarURL:      parts[3],
			Provider:       parts[4],
		}, nil
	case "unverified":
		return nil, oauth.ErrEmailNotVerified
	case "err":
		return nil, oauth.ErrCodeExchangeFailed
	default:
		return nil, oauth.ErrCodeExchangeFailed
	}
}

func (f *fakeOAuthExchanger) AuthorizationURL(_ context.Context, redirectURI, state, codeChallenge string) (string, error) {
	params := url.Values{}
	params.Set("redirect_uri", redirectURI)
	params.Set("state", state)
	params.Set("code_challenge", codeChallenge)
	params.Set("provider", f.provider)
	return "https://oauth.test/authorize?" + params.Encode(), nil
}

func splitCode(code string) []string {
	out := []string{"", "", "", "", ""}
	cur := 0
	last := 0
	for i := 0; i < len(code); i++ {
		if code[i] == '|' {
			if cur < len(out) {
				out[cur] = code[last:i]
				cur++
				last = i + 1
			}
		}
	}
	if cur < len(out) {
		out[cur] = code[last:]
	}
	return out
}

// defaultTestOAuthRegistry returns the providers exercised by service tests.
func defaultTestOAuthRegistry() *oauth.Registry {
	r := oauth.NewRegistry()
	for _, p := range []string{"google", "microsoft", "github"} {
		r.Register(p, &fakeOAuthExchanger{provider: p})
	}
	return r
}

// ── Password Reset Tokens ──────────────────────────────────────────────

// ── Email Verification Tokens ──────────────────────────────────────────

// ── Email Change Tokens ────────────────────────────────────────────────

// ── OAuth Identities ───────────────────────────────────────────────────

// ── Audit Events ────────────────────────────────────────────────────────

// ── Identity Verification ──────────────────────────────────────────────

// ── Sessions ──────────────────────────────────────────────────────────

func (r *fakeRepo) GetSessionBySid(_ context.Context, sid string) (*SessionRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sessions {
		if s.SID == sid {
			cp := *s
			return &cp, nil
		}
	}
	return nil, nil
}

// ── Assurance (attested devices + one-shot challenges) ────────────────

func (r *fakeRepo) CreateAttestedDevice(_ context.Context, d *AttestedDeviceRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.attestedDevices == nil {
		r.attestedDevices = make(map[string]*AttestedDeviceRecord)
	}
	for _, existing := range r.attestedDevices {
		if existing.KeyID == d.KeyID {
			return "", fmt.Errorf("fake: CreateAttestedDevice: %w", ErrAlreadyExists)
		}
	}
	id := d.NodeID
	if id == "" {
		id = nextNodeID()
	}
	cp := *d
	cp.NodeID = id
	r.attestedDevices[id] = &cp
	d.NodeID = id
	return id, nil
}

func (r *fakeRepo) GetAttestedDeviceByKeyID(_ context.Context, keyID string) (*AttestedDeviceRecord, error) {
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
	// updateCounterErr lets a test drive the CAS outcomes the service must
	// collapse to a replay rejection (ErrCounterStale / ErrNotFound) without
	// racing a real concurrent assertion.
	if r.updateCounterErr != nil {
		return r.updateCounterErr
	}
	d, ok := r.attestedDevices[nodeID]
	if !ok {
		return fmt.Errorf("%w: attested device", ErrNotFound)
	}
	if d.SignCount != fromCount {
		return ErrCounterStale
	}
	d.SignCount = toCount
	d.LastUsedAt = lastUsedAtMs
	return nil
}

func (r *fakeRepo) CreateAssuranceChallenge(_ context.Context, c *AssuranceChallengeRecord) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.createChallengeErr != nil {
		return "", r.createChallengeErr
	}
	if r.assuranceChallenges == nil {
		r.assuranceChallenges = make(map[string]*AssuranceChallengeRecord)
	}
	id := c.NodeID
	if id == "" {
		id = nextNodeID()
	}
	cp := *c
	cp.NodeID = id
	r.assuranceChallenges[id] = &cp
	c.NodeID = id
	return id, nil
}

func (r *fakeRepo) ConsumeAssuranceChallenge(_ context.Context, nodeID string) (*AssuranceChallengeRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.consumeChallengeErr != nil {
		return nil, r.consumeChallengeErr
	}
	c, ok := r.assuranceChallenges[nodeID]
	if !ok {
		return nil, nil
	}
	delete(r.assuranceChallenges, nodeID)
	cp := *c
	return &cp, nil
}

// testHostMail is the email source of a project in a test that sends mail
// through the test's own transport: the project chose the host default, as
// every project sends nothing otherwise (ADR-0027).
var testHostMail = ProjectEmailDeliveryConfig{Source: IntegrationSourceHostDefault}
