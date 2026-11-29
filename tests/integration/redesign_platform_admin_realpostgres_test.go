//go:build integration && realpostgres

package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnectgen "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// staffHarness is a server with a staff project and session revocation, the
// staff project's publishable key, and its id.
type staffHarness struct {
	*RedesignHarness
	staffProjectID string
	staffKey       string
}

func startStaffHarness(t *testing.T) *staffHarness {
	t.Helper()
	staffID := fmt.Sprintf("it-staff-%d", time.Now().UnixNano())
	h := startRedesignHarnessWith(t, func(c *config.Config) {
		c.StaffProjectID = staffID
		c.RevocationMode = config.RevocationModeSession
		c.SessionCacheTTLSeconds = 0
	})
	minted, err := h.adminClient(harnessAdminSecret).AdminCreateProjectCredential(context.Background(),
		connect.NewRequest(&identitypb.AdminCreateProjectCredentialRequest{ProjectId: staffID, Kind: service.CredentialKindPublishable}))
	if err != nil {
		t.Fatalf("minting the staff project's publishable key (the server should have created the project at boot): %v", err)
	}
	return &staffHarness{RedesignHarness: h, staffProjectID: staffID, staffKey: minted.Msg.GetPublicId()}
}

// staffClient is a client whose requests resolve to the staff project, with
// token as its bearer when set.
func (h *staffHarness) staffClient(token string) identityconnectgen.IdentityServiceClient {
	return identityconnectgen.NewIdentityServiceClient(&redesignHTTPClient{
		base: h.HTTP, token: token,
		headers: map[string]string{middleware.ProjectKeyHeader: h.staffKey},
	}, h.BaseURL)
}

// TestRedesign_PlatformAdmin_EndToEnd: the admin secret makes the first
// platform admin; a sign-in without a second factor cannot act as the
// operator; after enrolling TOTP and signing in with it, the platform admin's
// own token manages another project's settings, cannot lock itself out of
// the staff project, and stops working the moment its session ends.
func TestRedesign_PlatformAdmin_EndToEnd(t *testing.T) {
	h := startStaffHarness(t)
	ctx := context.Background()
	operator := h.adminClient(harnessAdminSecret)
	email := fmt.Sprintf("ops-%d@example.com", time.Now().UnixNano())

	// The bootstrap always needs the admin secret.
	_, err := h.Client.CreateFirstPlatformAdmin(ctx, connect.NewRequest(&identitypb.CreateFirstPlatformAdminRequest{Email: email}))
	requireConnectCode(t, "bootstrap without the secret", err, connect.CodePermissionDenied)
	boot, err := operator.CreateFirstPlatformAdmin(ctx, connect.NewRequest(&identitypb.CreateFirstPlatformAdminRequest{Email: email}))
	if err != nil {
		t.Fatalf("CreateFirstPlatformAdmin: %v", err)
	}
	password := boot.Msg.GetGeneratedPassword()
	_, err = operator.CreateFirstPlatformAdmin(ctx, connect.NewRequest(&identitypb.CreateFirstPlatformAdminRequest{Email: "second-" + email}))
	requireConnectCode(t, "a second bootstrap", err, connect.CodeFailedPrecondition)

	// A password-only sign-in is a session without a second factor.
	first, err := h.staffClient("").PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: password}))
	if err != nil {
		t.Fatalf("PasswordLogin: %v", err)
	}
	passwordOnly := h.staffClient(first.Msg.GetAccessToken())
	_, err = passwordOnly.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: h.ProjectID}))
	requireConnectCode(t, "a platform admin without a second factor", err, connect.CodePermissionDenied)

	// Enroll TOTP, then sign in with it.
	setup, err := passwordOnly.BeginTotpSetup(ctx, connect.NewRequest(&identitypb.BeginTotpSetupRequest{}))
	if err != nil {
		t.Fatalf("BeginTotpSetup: %v", err)
	}
	if _, err := passwordOnly.VerifyTotpSetup(ctx, connect.NewRequest(&identitypb.VerifyTotpSetupRequest{
		Code: generateTotpCodeAt(t, setup.Msg.GetSecret(), time.Now()),
	})); err != nil {
		t.Fatalf("VerifyTotpSetup: %v", err)
	}
	challenge, err := h.staffClient("").PasswordLogin(ctx, connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: password}))
	if err != nil || !challenge.Msg.GetTotpRequired() {
		t.Fatalf("PasswordLogin after enrolling: %v %+v", err, challenge)
	}
	signedIn, err := h.staffClient("").VerifyTotp(ctx, connect.NewRequest(&identitypb.VerifyTotpRequest{
		LoginChallengeId: challenge.Msg.GetLoginChallengeId(),
		Code:             generateTotpCodeAt(t, setup.Msg.GetSecret(), time.Now().Add(30*time.Second)),
	}))
	if err != nil {
		t.Fatalf("VerifyTotp: %v", err)
	}
	admin := h.staffClient(signedIn.Msg.GetAccessToken())

	// The platform admin's own token acts as the operator on another project.
	read, err := admin.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: h.ProjectID}))
	if err != nil {
		t.Fatalf("GetProjectConfig as a platform admin: %v", err)
	}
	if _, err := admin.UpsertProjectConfig(ctx, connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
		ProjectId: h.ProjectID, ConfigJson: read.Msg.GetConfigJson(),
	})); err != nil {
		t.Fatalf("UpsertProjectConfig as a platform admin: %v", err)
	}
	// Everything a host's own admin UI needs is reachable with the same token:
	// the settings catalog, the server's settings and every project.
	catalog, err := admin.AdminDescribeProjectSettings(ctx, connect.NewRequest(&identitypb.AdminDescribeProjectSettingsRequest{}))
	if err != nil || len(catalog.Msg.GetSettings()) == 0 {
		t.Fatalf("AdminDescribeProjectSettings as a platform admin: %v", err)
	}
	if _, err := admin.AdminGetServerSettings(ctx, connect.NewRequest(&identitypb.AdminGetServerSettingsRequest{})); err != nil {
		t.Fatalf("AdminGetServerSettings as a platform admin: %v", err)
	}
	projects, err := admin.AdminListProjects(ctx, connect.NewRequest(&identitypb.AdminListProjectsRequest{Limit: 200}))
	if err != nil || len(projects.Msg.GetProjects()) == 0 {
		t.Fatalf("AdminListProjects as a platform admin: %v", err)
	}

	listed, err := admin.AdminListPlatformAdmins(ctx, connect.NewRequest(&identitypb.AdminListPlatformAdminsRequest{}))
	if err != nil || len(listed.Msg.GetPlatformAdmins()) != 1 || listed.Msg.GetPlatformAdmins()[0].GetEmail() != email {
		t.Fatalf("AdminListPlatformAdmins: %v %+v", err, listed)
	}

	// The token is the staff project's: on a request that resolves anywhere
	// else it is refused.
	elsewhere := identityconnectgen.NewIdentityServiceClient(&redesignHTTPClient{base: h.HTTP, token: signedIn.Msg.GetAccessToken()}, h.BaseURL)
	_, err = elsewhere.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: h.ProjectID}))
	requireConnectCode(t, "the staff token on another project's request", err, connect.CodePermissionDenied)

	// It cannot lock itself out of the staff project; the admin secret can
	// change it.
	_, err = admin.UpsertProjectConfig(ctx, connect.NewRequest(&identitypb.UpsertProjectConfigRequest{
		ProjectId: h.staffProjectID, ConfigJson: `{"access":{"mode":"closed"}}`,
	}))
	requireConnectCode(t, "closing the staff project as a platform admin", err, connect.CodeFailedPrecondition)

	// A customer of another project is never a platform admin.
	customerEmail := fmt.Sprintf("customer-%d@example.com", time.Now().UnixNano())
	signup, err := h.Client.PasswordSignup(ctx, connect.NewRequest(&identitypb.PasswordSignupRequest{Email: customerEmail, Password: validPassword}))
	if err != nil {
		t.Fatalf("PasswordSignup: %v", err)
	}
	verifyMailedEmail(t, h.RedesignHarness, h.Client, customerEmail)
	customer := h.AuthedClient(signup.Msg.GetAccessToken())
	_, err = customer.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: h.ProjectID}))
	requireConnectCode(t, "a customer's token at an operator RPC", err, connect.CodePermissionDenied)

	// Ending the session ends the platform admin's operator access at once.
	if _, err := admin.Logout(ctx, connect.NewRequest(&identitypb.LogoutRequest{RefreshToken: signedIn.Msg.GetRefreshToken()})); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	_, err = admin.GetProjectConfig(ctx, connect.NewRequest(&identitypb.GetProjectConfigRequest{ProjectId: h.ProjectID}))
	if err == nil {
		t.Fatal("a signed-out platform admin's token still acts as the operator")
	}
}
