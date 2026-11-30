package identityserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/app"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/repo/memory"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/passkeys"
)

// What a caller is (its kind and its role) comes only from a verified
// token, or, on the native gRPC bridge, from its account. A client that
// sends the headers or metadata the server uses for them changes nothing:
// not with a non-human identity's token, not with no token, not with a
// human's.

const (
	spoofedKindHeader = "X-Authenticated-Kind"
	spoofedRoleHeader = "X-Authenticated-Role"
)

type spoofStack struct {
	built    *app.Built
	server   *httptest.Server
	signer   *jwttest.Signer
	project  string
	tenant   string
	member   string
	identity string
}

func startSpoofStack(t *testing.T) *spoofStack {
	t.Helper()
	cfg := config.Load()
	cfg.RepoDriver = "memory"
	cfg.DefaultProjectID = "spoof-project"
	cfg.DefaultProjectAccessMode = "open"
	cfg.NonHumanIdentitiesEnabled = true
	cfg.RevocationMode = config.RevocationModeSession
	cfg.JWTIssuer = "https://identity.example.test"
	repo := memory.New()
	signer := jwttest.NewSigner(t, "spoof")
	pk, err := passkeys.NewWebAuthnService(passkeys.Config{RPID: "localhost", RPName: "Example", Origin: "http://localhost:9002"})
	if err != nil {
		t.Fatal(err)
	}
	built, err := app.New(app.Deps{
		Config: cfg, Logger: zap.NewNop(), Signer: signer, Repo: repo, DB: repo, Passkeys: pk,
		TOTPKey: []byte("01234567890123456789012345678901"), TOTPRecoveryPepper: []byte("test-recovery-pepper!@#$%^&*()_+ABCDEFGH"),
	})
	if err != nil {
		t.Fatal(err)
	}
	scoped := repo.WithProject(cfg.DefaultProjectID)
	ctx := context.Background()
	member, err := scoped.CreateUser(ctx, &service.User{Email: "member@example.test", Status: service.StatusActive, Kind: service.UserKindHuman, Role: service.RoleMember, EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := scoped.CreateUser(ctx, &service.User{Name: "Build runner", Status: service.StatusActive, Kind: service.UserKindNonHuman, OwnerUserID: member, Role: service.RoleMember})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(built.Handler)
	t.Cleanup(server.Close)
	return &spoofStack{built: built, server: server, signer: signer, project: cfg.DefaultProjectID, tenant: cfg.DefaultTenantID, member: member, identity: identity}
}

func (s *spoofStack) token(t *testing.T, sub, kind, role string) string {
	t.Helper()
	token, err := s.signer.SignAccessToken(context.Background(), jwt.Claims{Sub: sub, Project: s.project, Tenant: s.tenant, Role: role, Kind: kind}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// call is one Connect unary call by procedure name with an empty JSON body.
func (s *spoofStack) call(t *testing.T, name string, headers map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.server.URL+"/identity.v1.IdentityService/"+name, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := s.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	var envelope struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(raw, &envelope)
	return res.StatusCode, envelope.Code
}

func spoofed(extra map[string]string) map[string]string {
	out := map[string]string{spoofedKindHeader: "human", spoofedRoleHeader: "admin"}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func identityServiceRPCs(t *testing.T, match func(string) bool) []string {
	t.Helper()
	methods := identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService").Methods()
	var out []string
	for i := range methods.Len() {
		if name := string(methods.Get(i).Name()); match(name) {
			out = append(out, name)
		}
	}
	return out
}

func operatorNonHumanIdentityRPC(name string) bool {
	return strings.HasPrefix(name, "Admin") && strings.Contains(name, "NonHumanIdentit")
}

// With a non-human identity's token, the headers that name a human admin
// open nothing: not a project admin's call, not a human's own call, not an
// operator call, and they leave the assertion calls as they were.
func TestSpoofedIdentityHeaders_ChangeNothingForANonHumanIdentity(t *testing.T) {
	s := startSpoofStack(t)
	token := s.token(t, s.identity, service.UserKindNonHuman, service.RoleMember)
	auth := map[string]string{"Authorization": "Bearer " + token}

	for _, name := range append([]string{"ListUsers", "GetUser", "UpdateProfile", "ChangePassword", "CreateTenant", "DeleteMyAccount", "ExportMyData"},
		identityServiceRPCs(t, operatorNonHumanIdentityRPC)...) {
		status, code := s.call(t, name, spoofed(auth))
		if !notServed(status, code) {
			t.Errorf("%s with a non-human identity's token and headers naming a human admin: %d %s", name, status, code)
		}
	}
	for _, name := range []string{"SignInNonHumanIdentity", "RenewNonHumanIdentitySession", "RotateNonHumanIdentityKey"} {
		plainStatus, plainCode := s.call(t, name, auth)
		spoofStatus, spoofCode := s.call(t, name, spoofed(auth))
		if plainStatus != spoofStatus || plainCode != spoofCode {
			t.Errorf("%s: the headers changed the answer from %d %s to %d %s", name, plainStatus, plainCode, spoofStatus, spoofCode)
		}
	}
}

func TestSpoofedIdentityHeaders_ChangeNothingWithoutAToken(t *testing.T) {
	s := startSpoofStack(t)
	for _, name := range append([]string{"ListUsers", "GetUser", "UpdateProfile", "ListNonHumanIdentityKeys"}, identityServiceRPCs(t, operatorNonHumanIdentityRPC)...) {
		status, code := s.call(t, name, spoofed(map[string]string{"X-Authenticated-User-Id": s.member}))
		if !notServed(status, code) {
			t.Errorf("%s with no token and identity headers: %d %s", name, status, code)
		}
	}
}

// A member's own token with a header naming it an admin stays a member's.
func TestSpoofedIdentityHeaders_DoNotRaiseAHumansRole(t *testing.T) {
	s := startSpoofStack(t)
	auth := map[string]string{"Authorization": "Bearer " + s.token(t, s.member, "", service.RoleMember)}
	for _, name := range []string{"ListUsers", "GetUser", "DeactivateUser", "CreateUser", "UpsertLoginPolicy"} {
		status, code := s.call(t, name, spoofed(auth))
		if status == http.StatusOK || code == "invalid_argument" {
			t.Errorf("%s: a member with a header naming it an admin got %d %s", name, status, code)
		}
	}
	// And a header naming it a non-human identity does not take its own
	// calls from it.
	status, _ := s.call(t, "GetCurrentUser", map[string]string{"Authorization": auth["Authorization"], spoofedKindHeader: service.UserKindNonHuman})
	if status != http.StatusOK {
		t.Errorf("a human's GetCurrentUser refused because of a header naming it non-human: %d", status)
	}
}

// The gate decides by kind, default-deny: a validly signed token whose kind
// is neither a human's nor a non-human identity's is refused.
func TestTokenOfAnUnknownKind_IsRefused(t *testing.T) {
	s := startSpoofStack(t)
	for _, kind := range []string{"agent", "person", "robot", "service", "Human", "NON_HUMAN", " "} {
		status, code := s.call(t, "GetCurrentUser", map[string]string{"Authorization": "Bearer " + s.token(t, s.member, kind, service.RoleMember)})
		if status == http.StatusOK || code != "permission_denied" {
			t.Errorf("a token of kind %q was served: %d %s", kind, status, code)
		}
	}
	if status, _ := s.call(t, "GetCurrentUser", map[string]string{"Authorization": "Bearer " + s.token(t, s.member, "", service.RoleMember)}); status != http.StatusOK {
		t.Errorf("a human's token with no kind was refused: %d", status)
	}
}

// On the native gRPC bridge the caller is the account the host's
// interceptor names; metadata naming a kind or a role changes nothing.
func TestSpoofedIdentityMetadata_ChangeNothingOnTheBridge(t *testing.T) {
	s := startSpoofStack(t)
	bridge := newGRPCBridge(s.built, zap.NewNop(), grpcTrust{})
	ctx := context.Background()
	with := func(pairs ...string) context.Context {
		return metadata.NewIncomingContext(ctx, metadata.Pairs(append(pairs, "x-authenticated-kind", "human", "x-authenticated-role", "admin")...))
	}

	if _, err := bridge.ListUsers(with("x-authenticated-user-id", s.identity), &identitypb.ListUsersRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("a non-human identity's ListUsers with metadata naming a human admin: %v", err)
	}
	if _, err := bridge.UpdateProfile(with("x-authenticated-user-id", s.identity), &identitypb.UpdateProfileRequest{Name: "x"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("a non-human identity's UpdateProfile with metadata naming a human: %v", err)
	}
	if _, err := bridge.ListUsers(with("x-authenticated-user-id", s.member), &identitypb.ListUsersRequest{}); err == nil {
		t.Errorf("a member's ListUsers with metadata naming an admin was served")
	}
	if _, err := bridge.ListUsers(with(), &identitypb.ListUsersRequest{}); err == nil {
		t.Errorf("ListUsers with no caller and metadata naming an admin was served")
	}
}

// notServed reports whether a call was refused for who asked, or is not
// served at all here (an operator call on a server with no control plane).
func notServed(status int, code string) bool {
	if status == http.StatusOK {
		return false
	}
	return code == "permission_denied" || code == "unauthenticated" || code == "unimplemented"
}
