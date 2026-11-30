//go:build browsere2e

package browsere2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/chromedp/chromedp"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/service"
)

// consoleTOTPPeriod is the length of a one-time code's period.
const consoleTOTPPeriod = 30 * time.Second

// totpCodeAt is the six-digit code secret gives at moment.
func totpCodeAt(t *testing.T, secret string, moment time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, moment, totp.ValidateOpts{
		Period: uint(consoleTOTPPeriod / time.Second), Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	return code
}

// enrollTOTP gives the console account at email a one-time-code factor and
// returns its secret. It signs in over the API, as the page does, and does
// the setup an account does in its own settings.
func (s *consoleServer) enrollTOTP(t *testing.T, email string) string {
	t.Helper()
	ctx := context.Background()
	login := connect.NewRequest(&identitypb.PasswordLoginRequest{Email: email, Password: consolePassword})
	login.Header().Set(middleware.ProjectKeyHeader, s.developerKey)
	signedIn, err := s.operator.PasswordLogin(ctx, login)
	require.NoError(t, err)

	begin := connect.NewRequest(&identitypb.BeginTotpSetupRequest{})
	begin.Header().Set(middleware.ProjectKeyHeader, s.developerKey)
	begin.Header().Set("Authorization", "Bearer "+signedIn.Msg.GetAccessToken())
	begun, err := s.operator.BeginTotpSetup(ctx, begin)
	require.NoError(t, err)
	verify := connect.NewRequest(&identitypb.VerifyTotpSetupRequest{Code: totpCodeAt(t, begun.Msg.GetSecret(), time.Now())})
	verify.Header().Set(middleware.ProjectKeyHeader, s.developerKey)
	verify.Header().Set("Authorization", "Bearer "+signedIn.Msg.GetAccessToken())
	_, err = s.operator.VerifyTotpSetup(ctx, verify)
	require.NoError(t, err)
	return begun.Msg.GetSecret()
}

// publicKeyPEM is the PEM of a new Ed25519 public key and the fingerprint the
// server shows for it: the SHA-256 of its DER form, as hex. The private half
// stays here, as it stays where an identity runs.
func publicKeyPEM(t *testing.T) (pemText, fingerprint string) {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), hex.EncodeToString(sum[:])
}

// TestConsole_MemberManagesAProjectsNonHumanIdentities drives the console as
// a member of a project does: sign in with a password and a one-time code,
// create a project, switch its Users page to the non-human identities, create
// one, add the public half of a key, read the fingerprint the page shows,
// suspend the identity, and reactivate it. Adding a key is the step the
// second factor gates, which is why the account has one.
func TestConsole_MemberManagesAProjectsNonHumanIdentities(t *testing.T) {
	// Non-human identities need session revocation and an issuer for their
	// assertions' audience, as config validation requires.
	s := startConsoleServerWith(t, func(cfg *config.Config) {
		cfg.NonHumanIdentitiesEnabled = true
		cfg.RevocationMode = config.RevocationModeSession
		cfg.JWTIssuer = "https://identity.example.test"
	})
	member := uniqueEmail("console-member")
	ownerEmail := uniqueEmail("console-human")
	s.account(t, s.developerProject, member)
	secret := s.enrollTOTP(t, member)
	ctx := newBrowser(t)

	require.NoError(t, chromedp.Run(ctx,
		chromedp.Navigate(s.pageURL),
		chromedp.WaitVisible("signin-form", chromedp.ByID),
		chromedp.SendKeys("signin-email", member, chromedp.ByID),
		chromedp.SendKeys("signin-password", consolePassword, chromedp.ByID),
		chromedp.Click("signin-submit", chromedp.ByID),
		chromedp.WaitVisible("code-form", chromedp.ByID),
		// The next period's code: the setup used this one, and a code works once.
		chromedp.SendKeys("code-input", totpCodeAt(t, secret, time.Now().Add(consoleTOTPPeriod)), chromedp.ByID),
		chromedp.Click("code-submit", chromedp.ByID),
		waitForText("#main", "No projects yet"),
	), "sign in with a password and a one-time code")

	require.NoError(t, chromedp.Run(ctx,
		clickButton("#main", "New project"),
		chromedp.WaitVisible("project-name", chromedp.ByID),
		chromedp.SendKeys("project-name", "Acme Non-Human Identities", chromedp.ByID),
		chromedp.Click("project-create", chromedp.ByID),
		waitForText("#main", "Publishable key"),
	), "create a project")

	memberID := s.memberProjectID(t, member)
	human := s.account(t, memberID, ownerEmail)

	require.NoError(t, chromedp.Run(ctx,
		clickButton("#sidebar", "Users"),
		waitForText("#main", ownerEmail),
		clickButton("#main", "Non-human identities"),
		waitForText("#main", "No non-human identities yet"),
		chromedp.SendKeys("identity-create-name", "Builder", chromedp.ByID),
		chromedp.SendKeys("identity-create-owner", human, chromedp.ByID),
		clickButton("#main", "Create identity"),
		waitForText("#main", "Builder was created"),
		waitForText("#main", "This identity has no key"),
	), "create an identity for a human of the project")

	pemText, fingerprint := publicKeyPEM(t)
	require.NoError(t, chromedp.Run(ctx,
		chromedp.SendKeys("key-name", "ci runner", chromedp.ByID),
		chromedp.SetValue("key-public", pemText, chromedp.ByID),
		clickButton("#main", "Add key"),
		waitForText("#main", "The key ci runner was added"),
		waitForText("#main", "SHA-256 "+fingerprint),
		waitForText("#main", "Ed25519"),
	), "add the public half of a key and see its fingerprint")

	require.NoError(t, chromedp.Run(ctx,
		clickButton("#main", "Suspend"),
		waitForText("#main", "was suspended"),
		waitForText("#main", "Reactivate"),
		clickButton("#main", "Reactivate"),
		waitForText("#main", "can sign in again"),
		waitForText("#main", "Active"),
	), "suspend the identity and reactivate it")

	identity, err := s.accounts.WithProject(memberID).GetUser(context.Background(), s.onlyIdentity(t, memberID, human))
	require.NoError(t, err)
	require.Equal(t, service.StatusActive, identity.Status, "the identity is active again")
	keys, err := s.accounts.WithProject(memberID).ListNonHumanIdentityKeys(context.Background(), identity.ID)
	require.NoError(t, err)
	require.Len(t, keys, 1, "the one key the page added")
	require.Equal(t, "ci runner", keys[0].Name)
}

// memberProjectID is the id of the one project the console account at email
// belongs to.
func (s *consoleServer) memberProjectID(t *testing.T, email string) string {
	t.Helper()
	account, err := s.accounts.WithProject(s.developerProject).FindUserByEmail(context.Background(), email)
	require.NoError(t, err)
	require.NotNil(t, account)
	projects, err := s.projects.ListMemberProjects(context.Background(), account.ID)
	require.NoError(t, err)
	require.Len(t, projects, 1)
	return projects[0].ID
}

// onlyIdentity is the id of the one non-human identity ownerID owns in
// projectID.
func (s *consoleServer) onlyIdentity(t *testing.T, projectID, ownerID string) string {
	t.Helper()
	list, err := s.operator.AdminListNonHumanIdentities(context.Background(), asOperator(&identitypb.AdminListNonHumanIdentitiesRequest{
		ProjectId: projectID,
		Request:   &identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: ownerID},
	}))
	require.NoError(t, err)
	require.Len(t, list.Msg.GetNonHumanIdentities(), 1)
	return list.Msg.GetNonHumanIdentities()[0].GetId()
}
