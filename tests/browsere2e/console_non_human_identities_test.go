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
	"github.com/elloloop/identity/internal/middleware"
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
	signedIn, err := s.api.PasswordLogin(ctx, login)
	require.NoError(t, err)

	begin := connect.NewRequest(&identitypb.BeginTotpSetupRequest{})
	begin.Header().Set(middleware.ProjectKeyHeader, s.developerKey)
	begin.Header().Set("Authorization", "Bearer "+signedIn.Msg.GetAccessToken())
	begun, err := s.api.BeginTotpSetup(ctx, begin)
	require.NoError(t, err)
	verify := connect.NewRequest(&identitypb.VerifyTotpSetupRequest{Code: totpCodeAt(t, begun.Msg.GetSecret(), time.Now())})
	verify.Header().Set(middleware.ProjectKeyHeader, s.developerKey)
	verify.Header().Set("Authorization", "Bearer "+signedIn.Msg.GetAccessToken())
	_, err = s.api.VerifyTotpSetup(ctx, verify)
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
	s := startConsoleServer(t)
	member := uniqueEmail("console-member")
	ownerEmail := uniqueEmail("console-human")
	s.account(t, s.developerKey, member)
	secret := s.enrollTOTP(t, member)
	ctx := newBrowser(t)

	require.NoError(t, chromedp.Run(ctx, s.signsInWithTwoSteps(t, member, secret)), "sign in with a password and a one-time code")
	require.NoError(t, chromedp.Run(ctx, makesProject("Acme Non-Human Identities")), "create a project")

	memberID := s.memberProjectID(t, member)
	s.open(t, s.staff(t), memberID, "Acme Non-Human Identities", nil)
	human, _ := s.account(t, s.publicKey(t, memberID), ownerEmail)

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

	identity := s.onlyIdentity(t, memberID, human)
	require.Equal(t, identitypb.UserStatus_USER_STATUS_ACTIVE, identity.GetStatus(), "the identity is active again")
	keys, err := s.api.AdminListNonHumanIdentityKeys(context.Background(), with(&identitypb.AdminListNonHumanIdentityKeysRequest{
		ProjectId: memberID,
		Request:   &identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: identity.GetId()},
	}, s.staff(t)))
	require.NoError(t, err)
	require.Len(t, keys.Msg.GetKeys(), 1, "the one key the page added")
	require.Equal(t, "ci runner", keys.Msg.GetKeys()[0].GetName())
}

// onlyIdentity is the one non-human identity ownerID owns in projectID.
func (s *consoleServer) onlyIdentity(t *testing.T, projectID, ownerID string) *identitypb.User {
	t.Helper()
	list, err := s.api.AdminListNonHumanIdentities(context.Background(), with(&identitypb.AdminListNonHumanIdentitiesRequest{
		ProjectId: projectID,
		Request:   &identitypb.ListNonHumanIdentitiesRequest{OwnerUserId: ownerID},
	}, s.staff(t)))
	require.NoError(t, err)
	require.Len(t, list.Msg.GetNonHumanIdentities(), 1)
	return list.Msg.GetNonHumanIdentities()[0]
}
