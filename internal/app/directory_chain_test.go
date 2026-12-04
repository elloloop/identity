package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

const (
	chainDirectoryProject = "directory-project"
	chainDirectoryPublic  = "dk_chaintest"
	chainDirectorySecret  = "chain-directory-secret"
	chainDirectoryKey     = chainDirectoryPublic + "." + chainDirectorySecret
	lookupUsersPath       = "/identity.v1.IdentityService/LookupUsers"
	phoneMatchPath        = "/identity.v1.IdentityService/MatchTenantMemberPhones"
)

// chainCredentials is a one-credential DirectoryCredentialStore standing in
// for the postgres control plane, so the served chain can be driven on the
// memory driver.
type chainCredentials struct {
	cred *service.AdminProjectCredential
}

func (c chainCredentials) CredentialByPublicIDInActiveProject(_ context.Context, publicID string) (*service.AdminProjectCredential, error) {
	if publicID != c.cred.PublicID {
		return nil, nil
	}
	cp := *c.cred
	return &cp, nil
}

// chainPhoneMembers stands in for the postgres membership store's phone
// match: it answers matches for tenant in project, and records the project
// and hashes it was asked about.
type chainPhoneMembers struct {
	service.MembershipStore
	project, tenant string
	matches         []string
	askedProject    string
	askedHashes     [][]byte
}

func (c *chainPhoneMembers) MatchTenantMemberPhones(_ context.Context, projectID, tenantID string, hashes [][]byte) ([]string, error) {
	c.askedProject, c.askedHashes = projectID, hashes
	if projectID != c.project || tenantID != c.tenant {
		return nil, service.ErrNotFound
	}
	return c.matches, nil
}

func newDirectoryChainApp(t *testing.T, cfg *config.Config) (http.Handler, service.Repository) {
	t.Helper()
	return newDirectoryChainAppWith(t, cfg, nil)
}

// newDirectoryChainAppWith serves the chain with members as its membership
// store, when given, so the phone match is wired.
func newDirectoryChainAppWith(t *testing.T, cfg *config.Config, members service.MembershipStore) (http.Handler, service.Repository) {
	t.Helper()
	sum := sha256.Sum256([]byte(chainDirectorySecret))
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity Test", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	repo := memory.New()
	built, err := New(Deps{
		Config:             cfg,
		Logger:             zap.NewNop(),
		Signer:             jwttest.NewSigner(t, "directory-chain"),
		Repo:               repo,
		DB:                 repo,
		Passkeys:           pk,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
		DirectoryCredentials: chainCredentials{cred: &service.AdminProjectCredential{
			ID:         "cred-chain",
			ProjectID:  chainDirectoryProject,
			Kind:       service.CredentialKindDirectoryReader,
			PublicID:   chainDirectoryPublic,
			SecretHash: hex.EncodeToString(sum[:]),
		}},
		MembershipStore: members,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	built.Start()
	t.Cleanup(built.Stop)
	return built.Handler, repo
}

// postRPC issues a Connect unary JSON call through the served chain.
func postRPC(t *testing.T, h http.Handler, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestDirectoryLookup_ServedThroughFullChain proves the JWT-exempt LookupUsers
// reaches its handler with only a directory key, resolves the credential's
// project (not the Host-resolved default one), and discloses the minimal
// profile — under both revocation modes, since session mode decorates the
// repository the directory service binds to the credential's project.
func TestDirectoryLookup_ServedThroughFullChain(t *testing.T) {
	for name, mode := range map[string]config.RevocationMode{
		"ttl":     config.RevocationModeTTL,
		"session": config.RevocationModeSession,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := newTestConfig()
			cfg.RevocationMode = mode
			assertDirectoryLookupServed(t, cfg)
		})
	}
}

func assertDirectoryLookupServed(t *testing.T, cfg *config.Config) {
	t.Helper()
	h, repo := newDirectoryChainApp(t, cfg)
	ctx := context.Background()
	if _, err := repo.WithProject(chainDirectoryProject).CreateUser(ctx, &service.User{
		Email: "member@corp.test", Name: "Member", Status: service.StatusActive, PhoneNumber: "+15550100", EmailVerified: true,
	}); err != nil {
		t.Fatalf("seed directory project: %v", err)
	}
	// Same address in the default project the request's Host resolves to.
	if _, err := repo.CreateUser(ctx, &service.User{Email: "member@corp.test", Name: "Other", Status: service.StatusActive}); err != nil {
		t.Fatalf("seed default project: %v", err)
	}

	rec := postRPC(t, h, lookupUsersPath, `{"emails":["member@corp.test"]}`,
		map[string]string{identityconnect.DirectoryKeyHeader: chainDirectoryKey})
	if rec.Code != http.StatusOK {
		t.Fatalf("LookupUsers: status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Users []map[string]any `json:"users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// The two projects' memory stores both number their first user mem-1, so
	// the name is what tells the credential project's account from the
	// default project's.
	if len(resp.Users) != 1 || resp.Users[0]["name"] != "Member" {
		t.Fatalf("users = %v, want only the credential project's account (name Member)", resp.Users)
	}
	for field := range resp.Users[0] {
		switch field {
		// requestedEmails echoes the caller's own input back.
		case "id", "email", "name", "avatarUrl", "emailVerified", "requestedEmails":
		default:
			t.Fatalf("directory entry discloses %q: %v", field, resp.Users[0])
		}
	}

	// Without the key, or with a wrong one, the RPC is refused.
	for name, hdr := range map[string]map[string]string{
		"no key":       nil,
		"wrong secret": {identityconnect.DirectoryKeyHeader: chainDirectoryPublic + ".nope"},
		"as bearer":    {"Authorization": "Bearer " + chainDirectoryKey},
	} {
		if rec := postRPC(t, h, lookupUsersPath, `{"emails":["member@corp.test"]}`, hdr); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d body=%s, want 401", name, rec.Code, rec.Body.String())
		}
	}
}

// TestDirectoryLookup_ServedWithVerifiedEmailRequired proves the served
// lookup honours GATEWAY_AUTH_REQUIRE_VERIFIED_EMAIL: an account whose email is
// unverified is not returned, a verified one is.
func TestDirectoryLookup_ServedWithVerifiedEmailRequired(t *testing.T) {
	cfg := newTestConfig()
	cfg.AuthRequireVerifiedEmail = true
	h, repo := newDirectoryChainApp(t, cfg)
	users := repo.WithProject(chainDirectoryProject)
	ctx := context.Background()
	if _, err := users.CreateUser(ctx, &service.User{Email: "unproven@corp.test", Status: service.StatusActive}); err != nil {
		t.Fatalf("seed unverified: %v", err)
	}
	if _, err := users.CreateUser(ctx, &service.User{Email: "proven@corp.test", Status: service.StatusActive, EmailVerified: true}); err != nil {
		t.Fatalf("seed verified: %v", err)
	}

	rec := postRPC(t, h, lookupUsersPath, `{"emails":["unproven@corp.test","proven@corp.test"]}`,
		map[string]string{identityconnect.DirectoryKeyHeader: chainDirectoryKey})
	if rec.Code != http.StatusOK {
		t.Fatalf("LookupUsers: status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Users []map[string]any `json:"users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Users) != 1 || resp.Users[0]["email"] != "proven@corp.test" || resp.Users[0]["emailVerified"] != true {
		t.Fatalf("users = %v, want only the verified account", resp.Users)
	}
}

// TestMatchTenantMemberPhones_ServedThroughFullChain proves the JWT-exempt
// match reaches its handler with only a directory key, asks about the
// credential's project (not the Host-resolved default one), and is refused
// without the key or with it as a bearer token.
func TestMatchTenantMemberPhones_ServedThroughFullChain(t *testing.T) {
	members := &chainPhoneMembers{project: chainDirectoryProject, tenant: "t-acme", matches: []string{"member-1"}}
	h, _ := newDirectoryChainAppWith(t, newTestConfig(), members)
	hash := sha256.Sum256([]byte("+14155550123"))
	body := `{"tenantId":"t-acme","phoneNumberHashes":["` + base64.StdEncoding.EncodeToString(hash[:]) + `"]}`

	rec := postRPC(t, h, phoneMatchPath, body, map[string]string{identityconnect.DirectoryKeyHeader: chainDirectoryKey})
	if rec.Code != http.StatusOK {
		t.Fatalf("MatchTenantMemberPhones: status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		UserIDs []string `json:"userIds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.UserIDs) != 1 || resp.UserIDs[0] != "member-1" {
		t.Fatalf("userIds = %v, want the store's match", resp.UserIDs)
	}
	if members.askedProject != chainDirectoryProject || len(members.askedHashes) != 1 || string(members.askedHashes[0]) != string(hash[:]) {
		t.Fatalf("store asked about project %q with %d hashes, want the credential's project and the one hash", members.askedProject, len(members.askedHashes))
	}

	for name, hdr := range map[string]map[string]string{
		"no key":       nil,
		"wrong secret": {identityconnect.DirectoryKeyHeader: chainDirectoryPublic + ".nope"},
		"as bearer":    {"Authorization": "Bearer " + chainDirectoryKey},
	} {
		if rec := postRPC(t, h, phoneMatchPath, body, hdr); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d body=%s, want 401", name, rec.Code, rec.Body.String())
		}
	}
}

// TestDirectoryKey_GrantsNothingElse walks EVERY IdentityService RPC and
// asserts presenting the directory key — in its own header and as a Bearer
// token — changes nothing but the directory reads it authorizes: each other
// RPC answers exactly as it does for a caller holding no credential at all.
// That is the read-only guarantee, held for RPCs added later too, since the
// list comes from the descriptor. The user-management RPCs are additionally
// pinned to 401.
func TestDirectoryKey_GrantsNothingElse(t *testing.T) {
	h, repo := newDirectoryChainApp(t, newTestConfig())
	target, err := repo.WithProject(chainDirectoryProject).CreateUser(context.Background(),
		&service.User{Email: "victim@corp.test", Status: service.StatusActive})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	withKey := map[string]string{
		identityconnect.DirectoryKeyHeader: chainDirectoryKey,
		"Authorization":                    "Bearer " + chainDirectoryKey,
	}

	methods := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
	for i := 0; i < methods.Len(); i++ {
		name := string(methods.Get(i).Name())
		if name == "LookupUsers" || name == "MatchTenantMemberPhones" {
			continue
		}
		path := "/identity.v1.IdentityService/" + name
		body := `{"userId":"` + target + `","email":"victim@corp.test"}`
		anonymous := postRPC(t, h, path, body, nil)
		keyed := postRPC(t, h, path, body, withKey)
		if keyed.Code == http.StatusOK && anonymous.Code != http.StatusOK {
			t.Errorf("%s: the directory key unlocked it (status %d, anonymous %d)", name, keyed.Code, anonymous.Code)
		}
		if keyed.Code != anonymous.Code {
			t.Errorf("%s: status with directory key = %d, without = %d — the key must change nothing", name, keyed.Code, anonymous.Code)
		}
	}

	for _, name := range []string{"ListUsers", "GetUser", "CreateUser", "UpdateUser", "DeleteUser", "DeactivateUser", "InviteUser", "ResetUserPassword"} {
		if rec := postRPC(t, h, "/identity.v1.IdentityService/"+name, `{"userId":"`+target+`"}`, withKey); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s with the directory key: status = %d body=%s, want 401", name, rec.Code, rec.Body.String())
		}
	}

	u, err := repo.WithProject(chainDirectoryProject).GetUser(context.Background(), target)
	if err != nil || u == nil || u.Status != service.StatusActive || u.Email != "victim@corp.test" {
		t.Fatalf("target account changed under the directory key: %+v %v", u, err)
	}
}
