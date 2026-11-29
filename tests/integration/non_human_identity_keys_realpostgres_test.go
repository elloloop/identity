//go:build realpostgres

package integration

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
	"github.com/elloloop/identity/pkg/passwords"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	nonHumanIdentityKeyIssuer   = "https://auth.example.test"
	nonHumanIdentityKeyAudience = "https://api.example.test"
)

// The fixture's labels: what the non-human identity's owner approves, and what
// its provisioning service registers, which adds one of its own.
func nonHumanIdentityKeyApprovedLabels() map[string]string {
	return map[string]string{"environment": "staging"}
}

func nonHumanIdentityKeyLabels() map[string]string {
	return map[string]string{"environment": "staging", "host": "host-1"}
}

type nonHumanIdentityKeyHarness struct {
	BaseURL   string
	HTTP      *http.Client
	Client    identityconnectgen.IdentityServiceClient
	ProjectID string
	Users     service.Repository
	Built     *repo.Built
	Metrics   *prometheus.Registry
}

// nonHumanIdentityKeyFixture is a project with non-human identity keys on: a
// non-human identity, its owner signed in, and a provisioning service. keys
// calls NonHumanIdentityKeyService with the provisioning service's credential
// and owner with the owner's access token.
type nonHumanIdentityKeyFixture struct {
	h              *nonHumanIdentityKeyHarness
	keys           identityconnectgen.NonHumanIdentityKeyServiceClient
	owner          identityconnectgen.NonHumanIdentityKeyServiceClient
	nonHumanIdentityID        string
	ownerID        string
	ownerToken     string
	unique         string
	provisionerKey string
}

func startNonHumanIdentityKeyHarness(t *testing.T, enabled bool, configure ...func(*config.Config)) *nonHumanIdentityKeyHarness {
	t.Helper()
	dsn := os.Getenv("GATEWAY_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GATEWAY_POSTGRES_DSN not set")
	}
	project := fmt.Sprintf("non-human-identity-keys-%d", time.Now().UnixNano())
	cfg := newIssue3TestConfig()
	cfg.DefaultTenantID = project
	cfg.DefaultProjectID = project
	cfg.NonHumanIdentityKeysEnabled = enabled
	cfg.NonHumanIdentitiesEnabled = true
	cfg.RevocationMode = config.RevocationModeSession
	cfg.JWTIssuer = nonHumanIdentityKeyIssuer
	cfg.JWTAudience = nonHumanIdentityKeyAudience
	for _, apply := range configure {
		apply(cfg)
	}
	built, err := repo.Build(context.Background(), repo.Config{Driver: repo.DriverPostgres, PostgresDSN: dsn, PostgresMaxConns: 5, PostgresAutoMigrate: true, ProjectID: project}, zap.NewNop())
	if err != nil {
		t.Fatalf("repo.Build: %v", err)
	}
	if closer, ok := built.Repository.(interface{ Close() }); ok {
		t.Cleanup(closer.Close)
	}
	if _, err = built.ProjectStore.EnsureDefaultProject(context.Background(), project, project, "non-human-identity-keys"); err != nil {
		t.Fatalf("seed default project: %v", err)
	}
	pkSvc, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: cfg.PasskeyRPID, RPName: cfg.PasskeyRPName, Origin: cfg.PasskeyOrigin})
	if err != nil {
		t.Fatalf("init webauthn: %v", err)
	}
	metrics := prometheus.NewRegistry()
	appBuilt, err := app.New(app.Deps{
		Config:               cfg,
		Logger:               zap.NewNop(),
		Signer:               jwttest.NewSigner(t, "non-human-identity-keys-kid"),
		Repo:                 built.Repository,
		DB:                   built.DB,
		Passkeys:             pkSvc,
		TOTPKey:              []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper:   []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		EmailTransport:       issue3SilentMailer{},
		DirectoryCredentials: built.DirectoryCredentialStore(),
		MembershipStore:      built.MembershipStoreIface(),
		TenantStore:          built.TenantStoreIface(),
		MetricsRegistry:      metrics,
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	appBuilt.Start()
	t.Cleanup(appBuilt.Stop)
	srv := httptest.NewServer(appBuilt.Handler)
	t.Cleanup(srv.Close)
	return &nonHumanIdentityKeyHarness{BaseURL: srv.URL, HTTP: srv.Client(), Client: identityconnectgen.NewIdentityServiceClient(srv.Client(), srv.URL), ProjectID: project, Users: built.Repository, Built: built, Metrics: metrics}
}

func newNonHumanIdentityKeyFixture(t *testing.T, configure ...func(*config.Config)) *nonHumanIdentityKeyFixture {
	t.Helper()
	h := startNonHumanIdentityKeyHarness(t, true, configure...)
	ctx := context.Background()
	unique := fmt.Sprintf("%d", time.Now().UnixNano())
	email := "owner-" + unique + "@example.com"
	passwordHash, err := passwords.Hash(issue3Password)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := h.Users.CreateUser(ctx, &service.User{Email: email, Name: "Owner", Status: service.StatusActive, EmailVerified: true, PasswordHash: passwordHash})
	if err != nil {
		t.Fatalf("CreateUser(owner): %v", err)
	}
	nonHumanIdentity, err := h.Users.CreateUser(ctx, &service.User{Name: "Agent", Kind: service.UserKindNonHuman, OwnerUserID: owner, Status: service.StatusActive})
	if err != nil {
		t.Fatalf("CreateUser(non-human identity): %v", err)
	}
	login, err := h.Client.PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: issue3Password}))
	if err != nil {
		t.Fatalf("PasswordLogin(owner): %v", err)
	}
	provisioner := mintNonHumanIdentityKeyCredential(t, h, service.CredentialKindNonHumanIdentityKeyProvisioner, "nk_"+unique)
	return &nonHumanIdentityKeyFixture{h: h, keys: nonHumanIdentityKeyClient(h, provisioner), owner: personKeyClient(h, login.Msg.AccessToken), nonHumanIdentityID: nonHumanIdentity, ownerID: owner, ownerToken: login.Msg.AccessToken, unique: unique, provisionerKey: provisioner}
}

func (f *nonHumanIdentityKeyFixture) person(t *testing.T, name, role string) identityconnectgen.NonHumanIdentityKeyServiceClient {
	t.Helper()
	client, _ := f.personWithID(t, name, role)
	return client
}

func (f *nonHumanIdentityKeyFixture) personWithID(t *testing.T, name, role string) (identityconnectgen.NonHumanIdentityKeyServiceClient, string) {
	t.Helper()
	token, id := f.signedIn(t, name, role)
	return personKeyClient(f.h, token), id
}

// signedIn creates an active person with role and returns the access token
// of a session they have just opened, and their id.
func (f *nonHumanIdentityKeyFixture) signedIn(t *testing.T, name, role string) (string, string) {
	t.Helper()
	email := name + "-" + f.unique + "@example.com"
	passwordHash, err := passwords.Hash(issue3Password)
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.h.Users.CreateUser(context.Background(), &service.User{Email: email, Name: name, Role: role, Status: service.StatusActive, EmailVerified: true, PasswordHash: passwordHash})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
	login, err := f.h.Client.PasswordLogin(context.Background(), connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: issue3Password}))
	if err != nil {
		t.Fatalf("PasswordLogin(%s): %v", name, err)
	}
	return login.Msg.AccessToken, id
}

// personKeyClient calls NonHumanIdentityKeyService as the person accessToken
// signs in, who presents no provisioner's credential.
func personKeyClient(h *nonHumanIdentityKeyHarness, accessToken string) identityconnectgen.NonHumanIdentityKeyServiceClient {
	return identityconnectgen.NewNonHumanIdentityKeyServiceClient(issue3BearerHTTPClient{base: h.HTTP, token: accessToken}, h.BaseURL)
}

func mintNonHumanIdentityKeyCredential(t *testing.T, h *nonHumanIdentityKeyHarness, kind, publicID string) string {
	t.Helper()
	secret := "secret-" + publicID
	digest := sha256.Sum256([]byte(secret))
	if _, err := h.Built.ProjectStore.CreateProjectCredential(context.Background(), &service.AdminProjectCredential{ProjectID: h.ProjectID, Kind: kind, PublicID: publicID, SecretHash: hex.EncodeToString(digest[:])}); err != nil {
		t.Fatalf("CreateProjectCredential(%s): %v", kind, err)
	}
	return publicID + "." + secret
}

func requireNonHumanIdentityKeyCode(t *testing.T, what string, err error, want connect.Code) {
	t.Helper()
	if connect.CodeOf(err) != want {
		t.Fatalf("%s: err = %v, want %v", what, err, want)
	}
}

func nonHumanIdentityKeyClient(h *nonHumanIdentityKeyHarness, rawKey string) identityconnectgen.NonHumanIdentityKeyServiceClient {
	return identityconnectgen.NewNonHumanIdentityKeyServiceClient(provisionerKeyClient{base: h.HTTP, key: rawKey}, h.BaseURL)
}

type provisionerKeyClient struct {
	base *http.Client
	key  string
}

func (c provisionerKeyClient) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set(identityconnect.NonHumanIdentityKeyProvisionerHeader, c.key)
	return c.base.Do(req)
}

func (f *nonHumanIdentityKeyFixture) externalID(name string) string { return name + "-" + f.unique }

// approve has the non-human identity's owner approve a non-human identity key
// for it under the fixture's approved labels, and returns the approval's id.
func (f *nonHumanIdentityKeyFixture) approve(t *testing.T) string {
	t.Helper()
	resp, err := f.owner.CreateNonHumanIdentityKeyApproval(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: f.nonHumanIdentityID, Labels: nonHumanIdentityKeyApprovedLabels()}))
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityKeyApproval: %v", err)
	}
	if resp.Msg.ApprovalId == "" || time.Until(resp.Msg.ExpiresAt.AsTime()) < 23*time.Hour {
		t.Fatalf("CreateNonHumanIdentityKeyApproval = %+v", resp.Msg)
	}
	return resp.Msg.ApprovalId
}

func (f *nonHumanIdentityKeyFixture) registration(externalID string, public []byte, approvalID string) *identitypb.RegisterNonHumanIdentityKeyRequest {
	return &identitypb.RegisterNonHumanIdentityKeyRequest{ExternalId: externalID, NonHumanIdentityId: f.nonHumanIdentityID, Labels: nonHumanIdentityKeyLabels(), PublicKey: public, Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256, ApprovalId: approvalID}
}

func (f *nonHumanIdentityKeyFixture) send(req *identitypb.RegisterNonHumanIdentityKeyRequest) (string, error) {
	resp, err := f.keys.RegisterNonHumanIdentityKey(context.Background(), connect.NewRequest(req))
	if err != nil {
		return "", err
	}
	return resp.Msg.KeyId, nil
}

func (f *nonHumanIdentityKeyFixture) register(t *testing.T, externalID string, public []byte) (string, error) {
	t.Helper()
	return f.send(f.registration(externalID, public, f.approve(t)))
}

func (f *nonHumanIdentityKeyFixture) revoke(externalID string, deadline time.Time) (*identitypb.RevokeNonHumanIdentityKeyResponse, error) {
	req := &identitypb.RevokeNonHumanIdentityKeyRequest{ExternalId: externalID, Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNENROLLED}
	if !deadline.IsZero() {
		req.Deadline = timestamppb.New(deadline)
	}
	resp, err := f.keys.RevokeNonHumanIdentityKey(context.Background(), connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func p256Key(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return private, der
}

func signP256(t *testing.T, private *ecdsa.PrivateKey) func([]byte) []byte {
	return func(message []byte) []byte {
		digest := sha256.Sum256(message)
		signature, err := private.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
}

func (f *nonHumanIdentityKeyFixture) challenge(t *testing.T, keyID string) (*identitypb.CreateNonHumanIdentityMachineChallengeResponse, error) {
	t.Helper()
	resp, err := f.h.Client.CreateNonHumanIdentityMachineChallenge(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityMachineChallengeRequest{NonHumanIdentityKeyId: keyID, Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_EXCHANGE_IDENTITY}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (f *nonHumanIdentityKeyFixture) exchange(t *testing.T, keyID, challengeID string, signature []byte) (*identitypb.ExchangeNonHumanIdentityMachineCredentialResponse, error) {
	t.Helper()
	resp, err := f.h.Client.ExchangeNonHumanIdentityMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{NonHumanIdentityKeyId: keyID, Proof: &identitypb.NonHumanIdentityMachineProof{ChallengeId: challengeID, Signature: signature}}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (f *nonHumanIdentityKeyFixture) issue(t *testing.T, keyID string, sign func([]byte) []byte) *identitypb.ExchangeNonHumanIdentityMachineCredentialResponse {
	t.Helper()
	challenge, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	tokens, err := f.exchange(t, keyID, challenge.ChallengeId, sign(challenge.Message))
	if err != nil {
		t.Fatalf("ExchangeNonHumanIdentityMachineCredential: %v", err)
	}
	return tokens
}

type nonHumanIdentityTokenClaims struct {
	Sub        string            `json:"sub"`
	Kind       string            `json:"kind"`
	Issuer     string            `json:"iss"`
	Project    string            `json:"project"`
	Audience   []string          `json:"aud"`
	ExternalID string            `json:"external_id"`
	Labels     map[string]string `json:"labels"`
	IssuedAt   int64             `json:"iat"`
	ExpiresAt  int64             `json:"exp"`
	Scope      *string           `json:"scope"`
	Actor      struct {
		Sub string `json:"sub"`
	} `json:"act"`
}

func verifiedNonHumanIdentityClaims(t *testing.T, h *nonHumanIdentityKeyHarness, token string) nonHumanIdentityTokenClaims {
	t.Helper()
	keys, err := jwk.Fetch(context.Background(), h.BaseURL+"/.well-known/jwks.json", jwk.WithHTTPClient(h.HTTP))
	if err != nil {
		t.Fatalf("fetch JWKS: %v", err)
	}
	payload, err := jws.Verify([]byte(token), jws.WithKeySet(keys, jws.WithInferAlgorithmFromKey(true)))
	if err != nil {
		t.Fatalf("verify non-human identity token: %v", err)
	}
	message, err := jws.Parse([]byte(token))
	if err != nil {
		t.Fatal(err)
	}
	if typ := message.Signatures()[0].ProtectedHeaders().Type(); typ != "at+jwt" {
		t.Fatalf("typ = %q, want at+jwt", typ)
	}
	var claims nonHumanIdentityTokenClaims
	if err = json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestNonHumanIdentityKeys_P256Exchange(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	private, public := p256Key(t)
	externalID := f.externalID("external-p256")
	approval := f.approve(t)
	keyID, err := f.send(f.registration(externalID, public, approval))
	if err != nil || keyID == "" {
		t.Fatalf("RegisterNonHumanIdentityKey: id=%q err=%v", keyID, err)
	}
	again, err := f.send(f.registration(externalID, public, approval))
	if err != nil || again != keyID {
		t.Fatalf("idempotent RegisterNonHumanIdentityKey: id=%q err=%v, want %q", again, err, keyID)
	}

	tokens := f.issue(t, keyID, signP256(t, private))
	if tokens.ExpiresIn != config.NonHumanIdentityAccessSeconds || tokens.TokenType != "Bearer" || tokens.Scope != "" {
		t.Fatalf("exchange response = %+v", tokens)
	}
	claims := verifiedNonHumanIdentityClaims(t, f.h, tokens.AccessToken)
	if claims.Sub != f.nonHumanIdentityID || claims.Actor.Sub != f.ownerID || claims.Kind != service.UserKindNonHuman || claims.Issuer != nonHumanIdentityKeyIssuer || claims.Project != f.h.ProjectID || len(claims.Audience) != 1 || claims.Audience[0] != nonHumanIdentityKeyAudience || claims.ExternalID != externalID || !maps.Equal(claims.Labels, nonHumanIdentityKeyLabels()) || claims.ExpiresAt-claims.IssuedAt != config.NonHumanIdentityAccessSeconds || claims.Scope != nil {
		t.Fatalf("non-human identity claims = %+v", claims)
	}

	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_registered_total", map[string]string{"result": "created"}); got != 1 {
		t.Fatalf("registered{created} = %v", got)
	}
	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_registered_total", map[string]string{"result": "existing"}); got != 1 {
		t.Fatalf("registered{existing} = %v", got)
	}
	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_exchanges_total", map[string]string{"key_kind": "non_human_identity", "result": "issued"}); got != 1 {
		t.Fatalf("exchanges{non_human_identity,issued} = %v", got)
	}
}

func TestNonHumanIdentityKeys_RegistrationNeedsTheOwnersApprovalForThisNonHumanIdentityAndItsLabels(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	_, public := p256Key(t)
	externalID := f.externalID("external-approved")

	for name, req := range map[string]*identitypb.RegisterNonHumanIdentityKeyRequest{
		"no approval":      f.registration(externalID, public, ""),
		"unknown approval": f.registration(externalID, public, "approval-that-was-never-made"),
	} {
		_, err := f.send(req)
		requireNonHumanIdentityKeyCode(t, name, err, connect.CodePermissionDenied)
	}
	otherLabels, err := f.owner.CreateNonHumanIdentityKeyApproval(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: f.nonHumanIdentityID, Labels: map[string]string{"environment": "production"}}))
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityKeyApproval(another value): %v", err)
	}
	_, err = f.send(f.registration(externalID, public, otherLabels.Msg.ApprovalId))
	requireNonHumanIdentityKeyCode(t, "an approval for a label the registration carries with another value", err, connect.CodePermissionDenied)
	other, err := f.h.Users.CreateUser(context.Background(), &service.User{Name: "Other non-human identity", Kind: service.UserKindNonHuman, OwnerUserID: f.ownerID, Status: service.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	otherNonHumanIdentity, err := f.owner.CreateNonHumanIdentityKeyApproval(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: other, Labels: nonHumanIdentityKeyApprovedLabels()}))
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityKeyApproval(other non-human identity): %v", err)
	}
	_, err = f.send(f.registration(externalID, public, otherNonHumanIdentity.Msg.ApprovalId))
	requireNonHumanIdentityKeyCode(t, "an approval for another non-human identity", err, connect.CodePermissionDenied)

	approval := f.approve(t)
	keyID, err := f.send(f.registration(externalID, public, approval))
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey with the approval: %v", err)
	}
	_, second := p256Key(t)
	_, err = f.send(f.registration(externalID, second, f.approve(t)))
	requireNonHumanIdentityKeyCode(t, "a second key for the same external id", err, connect.CodeFailedPrecondition)
	_, err = f.send(f.registration(externalID, public, f.approve(t)))
	requireNonHumanIdentityKeyCode(t, "the same key for the external id under another approval", err, connect.CodeFailedPrecondition)
	if again, err := f.send(f.registration(externalID, public, approval)); err != nil || again != keyID {
		t.Fatalf("retry with the used approval: id=%q err=%v, want %q", again, err, keyID)
	}
	_, err = f.send(f.registration(f.externalID("external-reuse"), second, approval))
	requireNonHumanIdentityKeyCode(t, "an approval another external id used", err, connect.CodePermissionDenied)

	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_registered_total", map[string]string{"result": "approval_refused"}); got != 5 {
		t.Fatalf("registered{approval_refused} = %v", got)
	}
}

func TestNonHumanIdentityKeys_ApprovalNeedsTheNonHumanIdentitiesOwnerOrAnAdmin(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	request := func(nonHumanIdentity string) *connect.Request[identitypb.CreateNonHumanIdentityKeyApprovalRequest] {
		return connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: nonHumanIdentity, Labels: nonHumanIdentityKeyApprovedLabels()})
	}
	_, err := personKeyClient(f.h, "").CreateNonHumanIdentityKeyApproval(context.Background(), request(f.nonHumanIdentityID))
	requireNonHumanIdentityKeyCode(t, "no session", err, connect.CodeUnauthenticated)
	stranger := f.person(t, "stranger", "")
	for name, nonHumanIdentity := range map[string]string{"another person's non-human identity": f.nonHumanIdentityID, "a person": f.ownerID, "nothing": "no-such-account"} {
		_, err = stranger.CreateNonHumanIdentityKeyApproval(context.Background(), request(nonHumanIdentity))
		requireNonHumanIdentityKeyCode(t, "a non-owner approving a key for "+name, err, connect.CodePermissionDenied)
	}
	_, err = f.owner.CreateNonHumanIdentityKeyApproval(context.Background(), request(f.ownerID))
	requireNonHumanIdentityKeyCode(t, "the owner approving a key for a person", err, connect.CodePermissionDenied)
	if _, err = f.person(t, "admin", service.RoleAdmin).CreateNonHumanIdentityKeyApproval(context.Background(), request(f.nonHumanIdentityID)); err != nil {
		t.Fatalf("a project admin approving a key for the non-human identity: %v", err)
	}
	tooMany := map[string]string{}
	for i := range service.MaxNonHumanIdentityKeyLabels + 1 {
		tooMany[fmt.Sprintf("label_%d", i)] = "value"
	}
	for name, labels := range map[string]map[string]string{
		"a label name that is not a lower-case identifier": {"Environment": "staging"},
		"a label value with a space":                       {"environment": "two words"},
		"a label value over the length bound":              {"environment": strings.Repeat("v", service.MaxNonHumanIdentityKeyLabelValueBytes+1)},
		"more labels than a key may carry":                 tooMany,
	} {
		_, err = f.owner.CreateNonHumanIdentityKeyApproval(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: f.nonHumanIdentityID, Labels: labels}))
		requireNonHumanIdentityKeyCode(t, name, err, connect.CodeInvalidArgument)
	}
}

func TestNonHumanIdentityKeys_ExchangesEndWhenTheApproverCouldNoLongerApprove(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	ctx := context.Background()
	private, public := p256Key(t)
	externalID := f.externalID("external-transfer")
	keyID, err := f.register(t, externalID, public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	f.issue(t, keyID, signP256(t, private))
	_, strangerID := f.personWithID(t, "new-owner", "")
	raw, err := pgx.Connect(ctx, os.Getenv("GATEWAY_POSTGRES_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close(ctx) }()
	if _, err = raw.Exec(ctx, `SELECT set_config('app.current_project_id',$1,false)`, f.h.ProjectID); err != nil {
		t.Fatal(err)
	}
	if _, err = raw.Exec(ctx, `UPDATE users SET owner_user_id=$1 WHERE id=$2`, strangerID, f.nonHumanIdentityID); err != nil {
		t.Fatalf("transfer the non-human identity: %v", err)
	}
	next, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	_, err = f.exchange(t, keyID, next.ChallengeId, signP256(t, private)(next.Message))
	requireNonHumanIdentityKeyCode(t, "an exchange after the non-human identity moved to another owner", err, connect.CodeUnauthenticated)

	admin, adminID := f.personWithID(t, "admin", service.RoleAdmin)
	adminExternalID := f.externalID("external-admin")
	approval, err := admin.CreateNonHumanIdentityKeyApproval(ctx, connect.NewRequest(&identitypb.CreateNonHumanIdentityKeyApprovalRequest{NonHumanIdentityId: f.nonHumanIdentityID, Labels: nonHumanIdentityKeyApprovedLabels()}))
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityKeyApproval(admin): %v", err)
	}
	adminPrivate, adminPublic := p256Key(t)
	adminKey, err := f.send(f.registration(adminExternalID, adminPublic, approval.Msg.ApprovalId))
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey(admin approval): %v", err)
	}
	if claims := verifiedNonHumanIdentityClaims(t, f.h, f.issue(t, adminKey, signP256(t, adminPrivate)).AccessToken); claims.Actor.Sub != adminID {
		t.Fatalf("act.sub = %q, want the approving admin %q", claims.Actor.Sub, adminID)
	}
	if err = f.h.Users.UpdateUser(ctx, adminID, map[string]any{"role": service.RoleMember}); err != nil {
		t.Fatal(err)
	}
	next, err = f.challenge(t, adminKey)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	_, err = f.exchange(t, adminKey, next.ChallengeId, signP256(t, adminPrivate)(next.Message))
	requireNonHumanIdentityKeyCode(t, "an exchange after the approving admin lost the role", err, connect.CodeUnauthenticated)
}

func TestNonHumanIdentityKeys_Ed25519IsRefused(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	externalID := f.externalID("external-ed25519")
	req := f.registration(externalID, der, f.approve(t))
	req.Algorithm = identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519
	_, err = f.send(req)
	requireNonHumanIdentityKeyCode(t, "an Ed25519 key", err, connect.CodeInvalidArgument)
	req.Algorithm = identitypb.KeyAlgorithm_KEY_ALGORITHM_ECDSA_P256
	_, err = f.send(req)
	requireNonHumanIdentityKeyCode(t, "an Ed25519 key labelled P-256", err, connect.CodeInvalidArgument)
}

func TestNonHumanIdentityKeys_RegistrationRefusals(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	_, public := p256Key(t)
	_, other := p256Key(t)
	externalID := f.externalID("external-a")
	if _, err := f.register(t, externalID, public); err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	_, err := f.register(t, externalID, other)
	requireNonHumanIdentityKeyCode(t, "same external id, different key", err, connect.CodeFailedPrecondition)
	_, err = f.register(t, f.externalID("external-b"), public)
	requireNonHumanIdentityKeyCode(t, "same key, another external id", err, connect.CodeFailedPrecondition)
	unspecified := f.registration(f.externalID("external-c"), other, "approval")
	unspecified.Algorithm = identitypb.KeyAlgorithm_KEY_ALGORITHM_UNSPECIFIED
	_, err = f.send(unspecified)
	requireNonHumanIdentityKeyCode(t, "unspecified algorithm", err, connect.CodeInvalidArgument)
	_, err = f.send(f.registration(f.externalID("external-c"), append([]byte{}, other[:len(other)-1]...), "approval"))
	requireNonHumanIdentityKeyCode(t, "truncated key", err, connect.CodeInvalidArgument)
	overLong := f.registration(f.externalID("external-c"), other, "approval")
	overLong.Labels = map[string]string{"environment": strings.Repeat("v", service.MaxNonHumanIdentityKeyLabelValueBytes+1)}
	_, err = f.send(overLong)
	requireNonHumanIdentityKeyCode(t, "a label value over the length bound", err, connect.CodeInvalidArgument)

	human := f.registration(f.externalID("external-human"), other, "approval")
	human.NonHumanIdentityId = f.ownerID
	_, err = f.send(human)
	requireNonHumanIdentityKeyCode(t, "a person as non-human identity", err, connect.CodeInvalidArgument)
	blank := f.registration(f.externalID("external-blank"), other, "approval")
	blank.Labels = map[string]string{"": "value"}
	_, err = f.send(blank)
	requireNonHumanIdentityKeyCode(t, "a label with no name", err, connect.CodeInvalidArgument)

	directory := mintNonHumanIdentityKeyCredential(t, f.h, service.CredentialKindDirectoryReader, "dk_"+f.unique)
	for name, key := range map[string]string{"no credential": "", "malformed": "nodot", "wrong secret": "dk_" + f.unique + ".wrong", "directory key": directory} {
		_, err = nonHumanIdentityKeyClient(f.h, key).RegisterNonHumanIdentityKey(context.Background(), connect.NewRequest(f.registration(f.externalID("external-d"), other, "approval")))
		requireNonHumanIdentityKeyCode(t, name, err, connect.CodePermissionDenied)
	}
	_, err = nonHumanIdentityKeyClient(f.h, f.provisionerKey+"x").RevokeNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{ExternalId: externalID, Reason: identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNENROLLED}))
	requireNonHumanIdentityKeyCode(t, "revoke with a wrong secret", err, connect.CodePermissionDenied)

	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_registered_total", map[string]string{"result": "conflict"}); got != 2 {
		t.Fatalf("registered{conflict} = %v", got)
	}
	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_registered_total", map[string]string{"result": "denied"}); got != 4 {
		t.Fatalf("registered{denied} = %v", got)
	}
}

func TestNonHumanIdentityKeys_ProofRefusals(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	private, public := p256Key(t)
	impostor, _ := p256Key(t)
	keyID, err := f.register(t, f.externalID("external-proof"), public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	challenge, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	_, err = f.exchange(t, keyID, challenge.ChallengeId, signP256(t, impostor)(challenge.Message))
	requireNonHumanIdentityKeyCode(t, "another key's signature", err, connect.CodeUnauthenticated)
	digest := sha256.Sum256(challenge.Message)
	r, sv, err := ecdsa.Sign(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.exchange(t, keyID, challenge.ChallengeId, append(r.FillBytes(make([]byte, 32)), sv.FillBytes(make([]byte, 32))...))
	requireNonHumanIdentityKeyCode(t, "a raw r and s signature", err, connect.CodeUnauthenticated)
	signature := signP256(t, private)(challenge.Message)
	if _, err = f.exchange(t, keyID, challenge.ChallengeId, signature); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	_, err = f.exchange(t, keyID, challenge.ChallengeId, signature)
	requireNonHumanIdentityKeyCode(t, "replayed challenge", err, connect.CodeUnauthenticated)
	_, err = f.exchange(t, "unknown-key", challenge.ChallengeId, signature)
	requireNonHumanIdentityKeyCode(t, "unknown key", err, connect.CodeUnauthenticated)
	_, err = f.challenge(t, "unknown-key")
	requireNonHumanIdentityKeyCode(t, "challenge for an unknown key", err, connect.CodeUnauthenticated)

	_, err = f.h.Client.CreateNonHumanIdentityMachineChallenge(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityMachineChallengeRequest{NonHumanIdentityKeyId: keyID, MachineId: "machine", Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_EXCHANGE_IDENTITY}))
	requireNonHumanIdentityKeyCode(t, "non-human identity key with a machine id", err, connect.CodeInvalidArgument)
	_, err = f.h.Client.CreateNonHumanIdentityMachineChallenge(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityMachineChallengeRequest{NonHumanIdentityKeyId: keyID, Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_LIST_IDENTITIES}))
	requireNonHumanIdentityKeyCode(t, "non-human identity key for another operation", err, connect.CodeInvalidArgument)
	_, err = f.h.Client.ExchangeNonHumanIdentityMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{NonHumanIdentityKeyId: keyID, NonHumanIdentityId: f.nonHumanIdentityID, Proof: &identitypb.NonHumanIdentityMachineProof{ChallengeId: challenge.ChallengeId, Signature: signature}}))
	requireNonHumanIdentityKeyCode(t, "non-human identity exchange naming a non-human identity", err, connect.CodeInvalidArgument)

	if err = f.h.Users.UpdateUser(context.Background(), f.ownerID, map[string]any{"status": service.StatusDeactivated}); err != nil {
		t.Fatal(err)
	}
	next, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	_, err = f.exchange(t, keyID, next.ChallengeId, signP256(t, private)(next.Message))
	requireNonHumanIdentityKeyCode(t, "deactivated owner", err, connect.CodeUnauthenticated)
	if err = f.h.Users.UpdateUser(context.Background(), f.ownerID, map[string]any{"status": service.StatusActive}); err != nil {
		t.Fatal(err)
	}
	if err = f.h.Users.UpdateUser(context.Background(), f.nonHumanIdentityID, map[string]any{"status": service.StatusDeactivated}); err != nil {
		t.Fatal(err)
	}
	next, err = f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	_, err = f.exchange(t, keyID, next.ChallengeId, signP256(t, private)(next.Message))
	requireNonHumanIdentityKeyCode(t, "deactivated non-human identity", err, connect.CodeUnauthenticated)
	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_exchanges_total", map[string]string{"key_kind": "non_human_identity", "result": "refused"}); got < 6 {
		t.Fatalf("exchanges{non-human identity,refused} = %v", got)
	}
}

func TestNonHumanIdentityKeys_RevocationIsImmediate(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	private, public := p256Key(t)
	externalID := f.externalID("external-revoke")
	keyID, err := f.register(t, externalID, public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	pending, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge: %v", err)
	}
	revoke := func(externalID string, reason identitypb.NonHumanIdentityKeyRevocationReason) (*identitypb.RevokeNonHumanIdentityKeyResponse, error) {
		resp, err := f.keys.RevokeNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.RevokeNonHumanIdentityKeyRequest{ExternalId: externalID, Reason: reason}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	before := time.Now()
	first, err := revoke(externalID, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNENROLLED)
	if err != nil || first.RevokedAt.AsTime().Before(before.Add(-time.Second)) || first.RevokedAt.AsTime().After(time.Now()) {
		t.Fatalf("RevokeNonHumanIdentityKey = %+v, %v", first, err)
	}
	_, err = f.exchange(t, keyID, pending.ChallengeId, signP256(t, private)(pending.Message))
	requireNonHumanIdentityKeyCode(t, "challenge issued before revocation", err, connect.CodeUnauthenticated)
	_, err = f.challenge(t, keyID)
	requireNonHumanIdentityKeyCode(t, "challenge after revocation", err, connect.CodeUnauthenticated)
	second, err := revoke(externalID, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_REMOVED)
	if err != nil || !second.RevokedAt.AsTime().Equal(first.RevokedAt.AsTime()) {
		t.Fatalf("second RevokeNonHumanIdentityKey = %+v, %v", second, err)
	}
	unknown, err := revoke(f.externalID("never-registered"), identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_KEY_COMPROMISED)
	if err != nil || unknown.RevokedAt != nil {
		t.Fatalf("RevokeNonHumanIdentityKey(unknown) = %+v, %v", unknown, err)
	}
	_, err = revoke(externalID, identitypb.NonHumanIdentityKeyRevocationReason_NON_HUMAN_IDENTITY_KEY_REVOCATION_REASON_UNSPECIFIED)
	requireNonHumanIdentityKeyCode(t, "unspecified reason", err, connect.CodeInvalidArgument)
	_, err = f.register(t, externalID, public)
	requireNonHumanIdentityKeyCode(t, "re-register a revoked external id", err, connect.CodeFailedPrecondition)
	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_revoked_total", map[string]string{"schedule": "immediate"}); got != 1 {
		t.Fatalf("revoked{immediate} = %v", got)
	}
}

func TestNonHumanIdentityKeys_ExchangesStopAtTheDeadlineWithoutAnotherCall(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	private, public := p256Key(t)
	externalID := f.externalID("external-drain")
	keyID, err := f.register(t, externalID, public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	_, err = f.revoke(externalID, time.Now().Add(service.MaxNonHumanIdentityKeyDrain+time.Minute))
	requireNonHumanIdentityKeyCode(t, "a deadline beyond the drain limit", err, connect.CodeInvalidArgument)

	deadline := time.Now().Add(3 * time.Second).Truncate(time.Millisecond)
	revoked, err := f.revoke(externalID, deadline)
	if err != nil || !revoked.RevokedAt.AsTime().Equal(deadline) {
		t.Fatalf("RevokeNonHumanIdentityKey(deadline) = %+v, %v", revoked, err)
	}
	later, err := f.revoke(externalID, deadline.Add(time.Minute))
	if err != nil || !later.RevokedAt.AsTime().Equal(deadline) {
		t.Fatalf("a later deadline moved it: %+v, %v", later, err)
	}

	tokens := f.issue(t, keyID, signP256(t, private))
	claims := verifiedNonHumanIdentityClaims(t, f.h, tokens.AccessToken)
	if claims.ExpiresAt > deadline.Unix() || int64(tokens.ExpiresIn) != claims.ExpiresAt-claims.IssuedAt {
		t.Fatalf("a token issued while draining expires at %d, after the deadline %d (expires_in %d)", claims.ExpiresAt, deadline.Unix(), tokens.ExpiresIn)
	}
	pending, err := f.challenge(t, keyID)
	if err != nil {
		t.Fatalf("CreateNonHumanIdentityMachineChallenge while draining: %v", err)
	}
	time.Sleep(time.Until(deadline) + 100*time.Millisecond)

	_, err = f.exchange(t, keyID, pending.ChallengeId, signP256(t, private)(pending.Message))
	requireNonHumanIdentityKeyCode(t, "an exchange after the deadline", err, connect.CodeUnauthenticated)
	_, err = f.challenge(t, keyID)
	requireNonHumanIdentityKeyCode(t, "a challenge after the deadline", err, connect.CodeUnauthenticated)
	if got := nonHumanIdentityKeyCounter(t, f.h, "identity_non_human_identity_keys_revoked_total", map[string]string{"schedule": "deadline"}); got != 1 {
		t.Fatalf("revoked{deadline} = %v", got)
	}
}

func TestNonHumanIdentityKeys_ChallengesHaveAPerAddressLimit(t *testing.T) {
	const limit = 3
	f := newNonHumanIdentityKeyFixture(t, func(c *config.Config) { c.NonHumanIdentityMachineChallengePerIP = limit })
	_, public := p256Key(t)
	keyID, err := f.register(t, f.externalID("external-limit"), public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	for i := range limit {
		if _, err = f.challenge(t, keyID); err != nil {
			t.Fatalf("challenge %d within the limit: %v", i, err)
		}
	}
	_, err = f.challenge(t, keyID)
	requireNonHumanIdentityKeyCode(t, "a challenge beyond the per-address limit", err, connect.CodeUnavailable)
	_, err = f.challenge(t, "unknown-key")
	requireNonHumanIdentityKeyCode(t, "an unknown key beyond the per-address limit", err, connect.CodeUnavailable)
}

func TestNonHumanIdentityKeys_DisabledByDefault(t *testing.T) {
	h := startNonHumanIdentityKeyHarness(t, false)
	provisioner := mintNonHumanIdentityKeyCredential(t, h, service.CredentialKindNonHumanIdentityKeyProvisioner, fmt.Sprintf("nk_off_%d", time.Now().UnixNano()))
	_, err := nonHumanIdentityKeyClient(h, provisioner).RegisterNonHumanIdentityKey(context.Background(), connect.NewRequest(&identitypb.RegisterNonHumanIdentityKeyRequest{ExternalId: "external"}))
	requireNonHumanIdentityKeyCode(t, "unmounted NonHumanIdentityKeyService", err, connect.CodeUnimplemented)
	_, err = h.Client.CreateNonHumanIdentityMachineChallenge(context.Background(), connect.NewRequest(&identitypb.CreateNonHumanIdentityMachineChallengeRequest{NonHumanIdentityKeyId: "key", Operation: identitypb.NonHumanIdentityMachineOperation_NON_HUMAN_IDENTITY_MACHINE_OPERATION_EXCHANGE_IDENTITY}))
	requireNonHumanIdentityKeyCode(t, "non-human identity challenge while disabled", err, connect.CodeFailedPrecondition)
	_, err = h.Client.ExchangeNonHumanIdentityMachineCredential(context.Background(), connect.NewRequest(&identitypb.ExchangeNonHumanIdentityMachineCredentialRequest{NonHumanIdentityKeyId: "key", Proof: &identitypb.NonHumanIdentityMachineProof{ChallengeId: "c", Signature: []byte{1}}}))
	requireNonHumanIdentityKeyCode(t, "non-human identity exchange while disabled", err, connect.CodeFailedPrecondition)
}

func nonHumanIdentityKeyCounter(t *testing.T, h *nonHumanIdentityKeyHarness, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := h.Metrics.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			matched := 0
			for _, pair := range metric.GetLabel() {
				if labels[pair.GetName()] == pair.GetValue() {
					matched++
				}
			}
			if matched == len(labels) && len(metric.GetLabel()) == len(labels) {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// manageOwner makes the fixture's owner an account a new tenant manages, set
// up and an active member, and returns the tenant.
func (f *nonHumanIdentityKeyFixture) manageOwner(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	tenantID, err := f.h.Built.TenantStoreIface().CreateTenant(ctx, &service.Tenant{
		ProjectID: f.h.ProjectID, Name: "Acme", PrimaryDomain: "acme-" + f.unique + ".example.com", Status: service.TenantStatusClaimed,
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	f.setOwnerMembership(t, tenantID, service.MembershipStatusActive)
	conn, err := pgx.Connect(ctx, os.Getenv("GATEWAY_POSTGRES_DSN"))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `UPDATE users SET managed_by_tenant_id = $3, set_up_at_ms = $4 WHERE project_id = $1 AND id = $2`,
		f.h.ProjectID, f.ownerID, tenantID, time.Now().UnixMilli()); err != nil {
		t.Fatalf("manage the owner: %v", err)
	}
	return tenantID
}

func (f *nonHumanIdentityKeyFixture) setOwnerMembership(t *testing.T, tenantID, status string) {
	t.Helper()
	if _, err := f.h.Built.MembershipStoreIface().UpsertMembership(context.Background(), &service.TenantMembership{
		ProjectID: f.h.ProjectID, TenantID: tenantID, UserID: f.ownerID,
		Source: service.MembershipSourceAdded, Role: service.RoleOwner, Status: status,
	}); err != nil {
		t.Fatalf("UpsertMembership(%s): %v", status, err)
	}
}

// exchangeOnce asks for one challenge and exchanges it, returning the error.
func (f *nonHumanIdentityKeyFixture) exchangeOnce(t *testing.T, keyID string, sign func([]byte) []byte) error {
	t.Helper()
	challenge, err := f.challenge(t, keyID)
	if err != nil {
		return err
	}
	_, err = f.exchange(t, keyID, challenge.ChallengeId, sign(challenge.Message))
	return err
}

// TestNonHumanIdentityKeys_ManagedOwnerNeedsItsStanding: a non-human identity
// whose owner is an account a tenant manages gets tokens, a minute long at
// most, while the owner stands in its tenant, none once the owner is suspended
// there, and tokens again once restored.
func TestNonHumanIdentityKeys_ManagedOwnerNeedsItsStanding(t *testing.T) {
	f := newNonHumanIdentityKeyFixture(t)
	private, public := p256Key(t)
	externalID := f.externalID("external-managed")
	keyID, err := f.register(t, externalID, public)
	if err != nil {
		t.Fatalf("RegisterNonHumanIdentityKey: %v", err)
	}
	before := f.issue(t, keyID, signP256(t, private))
	tenantID := f.manageOwner(t)
	managed := f.issue(t, keyID, signP256(t, private))
	if before.GetExpiresIn() != 300 || managed.GetExpiresIn() > 60 {
		t.Fatalf("non-human identity token lifetimes = %ds before and %ds after the owner became managed, want 300 and at most 60", before.GetExpiresIn(), managed.GetExpiresIn())
	}
	f.setOwnerMembership(t, tenantID, service.MembershipStatusSuspended)
	if err := f.exchangeOnce(t, keyID, signP256(t, private)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("exchange for a suspended managed owner's non-human identity = %v, want Unauthenticated", err)
	}
	f.setOwnerMembership(t, tenantID, service.MembershipStatusActive)
	if err := f.exchangeOnce(t, keyID, signP256(t, private)); err != nil {
		t.Fatalf("exchange once the managed owner is restored: %v", err)
	}
}
