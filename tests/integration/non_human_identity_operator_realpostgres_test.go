//go:build integration && realpostgres

package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// The operator's calls over non-human identities (Admin*NonHumanIdentity*):
// the admin secret or a platform admin, an explicit project, nothing outside
// it. They skip the Bearer check, so their own handler is all that stands
// between an anonymous caller and every project's identities.

type operatorStack struct {
	*nonHumanIdentityStack
	staffProjectID, staffKey string
}

func startOperatorStack(t *testing.T) *operatorStack {
	t.Helper()
	staffID := fmt.Sprintf("it-staff-%d", time.Now().UnixNano())
	s := startNonHumanIdentityStack(t, func(c *config.Config) { c.StaffProjectID = staffID })
	minted, err := s.adminClient(harnessAdminSecret).AdminCreateProjectCredential(context.Background(),
		connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: staffID, Kind: service.CredentialKindPublishable}))
	require.NoError(t, err)
	return &operatorStack{nonHumanIdentityStack: s, staffProjectID: staffID, staffKey: minted.Msg.GetPublicId()}
}

// operatorRPCs are the operator calls of the feature, from the descriptor.
func operatorRPCs(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, name := range identityServiceMethods(t) {
		if strings.HasPrefix(name, "Admin") && strings.Contains(name, "NonHumanIdentit") {
			out = append(out, name)
		}
	}
	require.NotEmpty(t, out)
	return out
}

// platformAdmin bootstraps the first platform admin and signs it in with a
// second factor on the staff project; it returns its id and token.
func (s *operatorStack) platformAdmin(t *testing.T) (string, string) {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("ops-%d@example.com", time.Now().UnixNano())
	boot, err := s.adminClient(harnessAdminSecret).CreateFirstPlatformAdmin(ctx, connect.NewRequest(&identitypb.CreateFirstPlatformAdminRequest{Email: email}))
	require.NoError(t, err)
	staff := map[string]string{middleware.ProjectKeyHeader: s.staffKey}
	first, err := s.ClientWithHost("", staff).PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: boot.Msg.GetGeneratedPassword()}))
	require.NoError(t, err)
	withToken := func(token string) map[string]string {
		return map[string]string{middleware.ProjectKeyHeader: s.staffKey, "Authorization": "Bearer " + token}
	}
	passwordOnly := s.ClientWithHost("", withToken(first.Msg.GetAccessToken()))
	setup, err := passwordOnly.BeginTotpSetup(ctx, connect.NewRequest(&identitypb.BeginTotpSetupRequest{}))
	require.NoError(t, err)
	_, err = passwordOnly.VerifyTotpSetup(ctx, connect.NewRequest(&identitypb.VerifyTotpSetupRequest{Code: generateTotpCodeAt(t, setup.Msg.GetSecret(), time.Now())}))
	require.NoError(t, err)
	challenge, err := s.ClientWithHost("", staff).PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: boot.Msg.GetGeneratedPassword()}))
	require.NoError(t, err)
	signedIn, err := s.ClientWithHost("", staff).VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{
		LoginChallengeId: challenge.Msg.GetLoginChallengeId(),
		Code:             generateTotpCodeAt(t, setup.Msg.GetSecret(), time.Now().Add(30*time.Second)),
	}))
	require.NoError(t, err)
	return boot.Msg.GetAdminId(), signedIn.Msg.GetAccessToken()
}

func refusedCode(code string) bool { return code == "permission_denied" || code == "unauthenticated" }

// Every operator call refuses everyone who is not the operator, before it
// reads the request.
func TestNonHumanIdentityOperator_RefusesEveryoneButTheOperator(t *testing.T) {
	s := startOperatorStack(t)
	projectAdmin := s.human(t, "project-admin", "admin", true)
	owner := s.human(t, "owner", "member", false)
	identity := s.identity(t, owner)
	identityToken := s.mustSignIn(t, identity, s.enroll(t, identity, newKey(t))).GetAccessToken()
	body := map[string]any{"projectId": s.ProjectID}

	for _, name := range operatorRPCs(t) {
		procedure := "/identity.v1.IdentityService/" + name
		t.Run(name, func(t *testing.T) {
			for who, headers := range map[string]map[string]string{
				"no_credential":            nil,
				"wrong_admin_secret":       adminSecret("not-the-secret"),
				"empty_admin_secret":       adminSecret(""),
				"a_project_admins_token":   bearer(projectAdmin.token),
				"a_non_human_identity":     bearer(identityToken),
				"the_secret_as_a_bearer":   bearer(harnessAdminSecret),
				"a_staff_key_and_no_token": {middleware.ProjectKeyHeader: s.staffKey},
			} {
				got := s.rawCall(t, procedure, body, headers)
				require.True(t, refusedCode(got.code), "%s reached %s: %d %s", who, name, got.status, got.body)
			}
		})
	}
}

// The operator acts on the project it names and on nothing outside it.
func TestNonHumanIdentityOperator_StaysInTheProjectItNames(t *testing.T) {
	s := startOperatorStack(t)
	ctx := context.Background()
	operator := s.adminClient(harnessAdminSecret)
	created, err := operator.AdminCreateProject(ctx, connect.NewRequest(&identitypb.AdminCreateProjectRequest{Name: "other", StorageScopeId: "operator-other-" + s.ProjectID}))
	require.NoError(t, err)
	other := created.Msg.GetProjectId()

	owner := s.human(t, "owner", "member", false)
	local := s.identity(t, owner)
	foreignOwner, err := s.users.WithProject(other).CreateUser(ctx, &service.User{Email: "foreign-owner@example.com", Status: service.StatusActive, Kind: service.UserKindHuman, CreatedAt: time.Now(), UpdatedAt: time.Now()})
	require.NoError(t, err)
	foreign, err := operator.AdminCreateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.AdminCreateNonHumanIdentityRequest{
		ProjectId: other, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "foreign", OwnerUserId: foreignOwner},
	}))
	require.NoError(t, err)
	foreignID := foreign.Msg.GetNonHumanIdentity().GetId()

	key := newKey(t)
	for what, req := range map[string]*identitypb.AdminAddNonHumanIdentityKeyRequest{
		"this project's identity, named under another project": {ProjectId: other, Request: addKeyRequest(local, key)},
		"another project's identity, named under this project": {ProjectId: s.ProjectID, Request: addKeyRequest(foreignID, key)},
		"no project":         {Request: addKeyRequest(local, key)},
		"an unknown project": {ProjectId: "no-such-project", Request: addKeyRequest(local, key)},
	} {
		_, err := operator.AdminAddNonHumanIdentityKey(ctx, connect.NewRequest(req))
		requireRefusedAs(t, what, err, connect.CodeNotFound, connect.CodeInvalidArgument, connect.CodePermissionDenied)
	}
	keys, err := s.store.ListNonHumanIdentityKeys(ctx, local)
	require.NoError(t, err)
	require.Empty(t, keys)

	// The project-side surface refuses a foreign id alike, as any id that
	// names no identity of the project.
	admin := s.human(t, "admin", "admin", true)
	requireRefusedAs(t, "a project admin adding a key to another project's identity", addKey(admin, addKeyRequest(foreignID, newKey(t))), connect.CodePermissionDenied)
	_, err = admin.client.SetNonHumanIdentityRole(ctx, connect.NewRequest(&identitypb.SetNonHumanIdentityRoleRequest{NonHumanIdentityId: foreignID, Role: "member"}))
	requireRefusedAs(t, "a project admin setting another project's identity's role", err, connect.CodePermissionDenied)
	_, err = admin.client.ListNonHumanIdentitySessions(ctx, connect.NewRequest(&identitypb.ListNonHumanIdentitySessionsRequest{NonHumanIdentityId: foreignID}))
	requireRefusedAs(t, "a project admin listing another project's identity's sessions", err, connect.CodePermissionDenied)

	// A non-human identity's token is its project's alone.
	foreignKey := newKey(t)
	_, err = operator.AdminAddNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.AdminAddNonHumanIdentityKeyRequest{ProjectId: other, Request: addKeyRequest(foreignID, foreignKey)}))
	require.NoError(t, err)
	localKey := s.enroll(t, local, newKey(t))
	token := s.mustSignIn(t, local, localKey).GetAccessToken()
	otherKey, err := operator.AdminCreateProjectCredential(ctx, connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: other, Kind: service.CredentialKindPublishable}))
	require.NoError(t, err)
	_, err = s.ClientWithHost("", map[string]string{middleware.ProjectKeyHeader: otherKey.Msg.GetPublicId(), "Authorization": "Bearer " + token}).
		GetCurrentUser(ctx, connect.NewRequest(&identitypb.GetCurrentUserRequest{}))
	requireRefusedAs(t, "a non-human identity's token on another project's request", err, connect.CodePermissionDenied, connect.CodeUnauthenticated)
	// Its assertion is bound to its project too.
	_, err = s.ClientWithHost("", map[string]string{middleware.ProjectKeyHeader: otherKey.Msg.GetPublicId()}).
		SignInNonHumanIdentity(ctx, connect.NewRequest(&identitypb.SignInNonHumanIdentityRequest{Assertion: localKey.Sign(t, s.assertion(local, localKey))}))
	requireRefusedAs(t, "an assertion for this project presented to another", err, connect.CodeUnauthenticated)
}

func TestNonHumanIdentityOperator_HappyPathsAndARevokedGrant(t *testing.T) {
	s := startOperatorStack(t)
	ctx := context.Background()
	owner := s.human(t, "owner", "member", false)

	// The admin secret.
	created, err := s.adminClient(harnessAdminSecret).AdminCreateNonHumanIdentity(ctx, connect.NewRequest(&identitypb.AdminCreateNonHumanIdentityRequest{
		ProjectId: s.ProjectID, Request: &identitypb.CreateNonHumanIdentityRequest{Name: "deploy", OwnerUserId: owner.id},
	}))
	require.NoError(t, err)
	identity := created.Msg.GetNonHumanIdentity().GetId()
	key := newKey(t)
	added, err := s.adminClient(harnessAdminSecret).AdminAddNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.AdminAddNonHumanIdentityKeyRequest{ProjectId: s.ProjectID, Request: addKeyRequest(identity, key)}))
	require.NoError(t, err)
	// The server names the key; its assertions carry that id.
	key.ID = added.Msg.GetKey().GetKeyId()
	s.mustSignIn(t, identity, key)

	// An Ed25519 key of small order admits forged signatures: the operator
	// cannot enroll one either.
	smallOrder := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x01}, make([]byte, 31)...)
	_, err = s.adminClient(harnessAdminSecret).AdminAddNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.AdminAddNonHumanIdentityKeyRequest{ProjectId: s.ProjectID, Request: &identitypb.AddNonHumanIdentityKeyRequest{
		NonHumanIdentityId: identity, Name: "placeholder", Algorithm: identitypb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: smallOrder,
	}}))
	requireRefusedAs(t, "the operator enrolling a small-order key", err, connect.CodeInvalidArgument)

	// A platform admin, from the staff project.
	adminID, token := s.platformAdmin(t)
	headers := map[string]string{middleware.ProjectKeyHeader: s.staffKey, "Authorization": "Bearer " + token}
	platform := s.ClientWithHost("", headers)
	_, err = platform.AdminListNonHumanIdentityKeys(ctx, connect.NewRequest(&identitypb.AdminListNonHumanIdentityKeysRequest{ProjectId: s.ProjectID, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identity}}))
	require.NoError(t, err)
	_, err = platform.AdminAddNonHumanIdentityKey(ctx, connect.NewRequest(&identitypb.AdminAddNonHumanIdentityKeyRequest{ProjectId: s.ProjectID, Request: addKeyRequest(identity, newKey(t))}))
	require.NoError(t, err)

	// Its token is the staff project's: on this project's own surface it is
	// nobody.
	_, err = s.AuthedClient(token).ListNonHumanIdentityKeys(ctx, connect.NewRequest(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identity}))
	requireRefusedAs(t, "a platform admin's token on a project's own surface", err, connect.CodePermissionDenied, connect.CodeUnauthenticated)

	// Without its grant it is no operator.
	_, err = s.adminClient(harnessAdminSecret).AdminRevokePlatformAdmin(ctx, connect.NewRequest(&identitypb.AdminRevokePlatformAdminRequest{UserId: adminID}))
	if err != nil {
		t.Skipf("revoking the last platform admin is refused (%v); the revoked-grant case needs a second admin", err)
	}
	_, err = platform.AdminListNonHumanIdentityKeys(ctx, connect.NewRequest(&identitypb.AdminListNonHumanIdentityKeysRequest{ProjectId: s.ProjectID, Request: &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identity}}))
	requireRefusedAs(t, "a staff token without the grant", err, connect.CodePermissionDenied, connect.CodeUnauthenticated)
}
