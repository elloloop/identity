package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/repo"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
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

// chainKeeps gives the chain's project its row and its one machine credential, of the kind.
func chainKeeps(t *testing.T, built *repo.Built, kind string) {
	t.Helper()
	_, err := built.ProjectStore.EnsureDefaultProject(t.Context(), chainDirectoryProject, chainDirectoryProject, "Directory")
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(chainDirectorySecret))
	_, err = built.ProjectStore.CreateProjectCredential(t.Context(), &service.AdminProjectCredential{
		ProjectID: chainDirectoryProject, Kind: kind, PublicID: chainDirectoryPublic,
		SecretHash: hex.EncodeToString(sum[:]),
	})
	require.NoError(t, err)
}

// chainHuman gives the project an active account that signs in with the address and has proved it.
func chainHuman(t *testing.T, db *store.DB, projectID, id, name, address string) {
	t.Helper()
	ctx := keptIn(t, projectID)
	_, err := db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, 'active', 1, 1)`, id, projectID, name)
	require.NoError(t, err)
	storetest.Address(ctx, t, db, id, address, 1)
}

// kind is the credential's: one for a lookup within a company, one for a lookup over the whole project.
func newDirectoryChainApp(t *testing.T, cfg *config.Config, kind string) (http.Handler, service.Repository) {
	t.Helper()
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Identity Test", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatalf("NewWebAuthnService: %v", err)
	}
	deps, kept := onDatabase(t, Deps{
		Config:             cfg,
		Logger:             zap.NewNop(),
		Signer:             jwttest.NewSigner(t, "directory-chain"),
		Passkeys:           pk,
		TOTPKey:            []byte("01234567890123456789012345678901"),
		TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
	})
	chainKeeps(t, kept, kind)
	built, err := New(t.Context(), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	built.Start()
	stops(t, built)
	return built.Handler, deps.Repo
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
	h, repo := newDirectoryChainApp(t, cfg, service.CredentialKindProjectDirectoryReader)
	chainHuman(t, storeOf(repo), chainDirectoryProject, "member", "Member", "member@corp.test")
	// Same address in the default project the request's Host resolves to.
	chainHuman(t, storeOf(repo), cfg.DefaultProjectID, "other", "Other", "member@corp.test")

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
	// The name tells the credential project's account from the default project's.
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

// TestMatchTenantMemberPhones_ServedThroughFullChain proves the JWT-exempt
// match reaches its handler with only a directory key, asks about the
// credential's project (not the Host-resolved default one), and is refused
// without the key or with it as a bearer token.
func TestMatchTenantMemberPhones_ServedThroughFullChain(t *testing.T) {
	h, repo := newDirectoryChainApp(t, newTestConfig(), service.CredentialKindDirectoryReader)
	db := storeOf(repo)
	// Only the credential's project has the company, the place in it and the number its member can be found by.
	chainHuman(t, db, chainDirectoryProject, "member-1", "Member", "member@acme.example")
	for _, statement := range []string{
		`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
			VALUES ('t-acme', $1, 'Acme', 'claimed', 1, 1)`,
		`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, status,
				created_at_ms, updated_at_ms)
			SELECT 'member-1-place', $1, 't-acme', user_id, id, 'invited', 'member', 'active', 1, 1
			FROM identifiers WHERE project_id = $1 AND user_id = 'member-1'`,
		`INSERT INTO identifiers (id, project_id, user_id, kind, value, state, findable, added_at_ms, proved_at_ms)
			VALUES ('member-1-phone', $1, 'member-1', 'phone', '+14155550123', 'active', true, 1, 1)`,
	} {
		_, err := db.Exec(keptIn(t, chainDirectoryProject), statement, chainDirectoryProject)
		require.NoError(t, err, statement)
	}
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
		t.Fatalf("userIds = %v, want the member of the credential's project who has the number", resp.UserIDs)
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
