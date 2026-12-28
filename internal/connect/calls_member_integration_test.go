package connect_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	handlers "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// The companies of these tests, both in the shop. Acme has an owner, a domain and people. Nobody governs Beta.
const (
	memberCallsAcme = "acme"
	memberCallsBeta = "beta"
	memberCallsLink = "https://shop.example.com"
)

// memberCallsAll are the calls about who is in a company, and who is invited.
var memberCallsAll = []string{
	"AcceptInvitation", "AcceptTenantInvitation", "AdminAddTenantAdmin", "AdminAddTenantMember", "CheckManagedAddresses",
	"CreateTenantInvitation", "GetTenantInvitation", "InviteProjectUser", "InviteUser", "JoinTenantByDomain",
	"ListJoinableTenants", "ListTenantInvitations", "ListTenantMembers", "MatchTenantMemberPhones", "ReleaseAccount",
	"RemoveTenantMember", "ResetManagedAccount", "RestoreTenantMember", "RevokeTenantInvitation", "SetMembershipAddress",
	"SetMembershipEnd", "SignUpWithTenantInvitation", "SuspendTenantMember", "TakeBackAddress",
}

// memberCallsMails is a relay that takes every mail and keeps it.
type memberCallsMails struct {
	mu   sync.Mutex
	sent []email.Message
}

func (m *memberCallsMails) Send(_ context.Context, mail email.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, mail)
	return nil
}

// tokenTo returns the token of the link to a page of the shop in the one mail that has such a link and went to an
// address.
func (m *memberCallsMails) tokenTo(t *testing.T, address, page string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	link := regexp.MustCompile(regexp.QuoteMeta(memberCallsLink+"/"+page+"?token=") + `([\w-]+)`)
	var tokens []string
	for _, mail := range m.sent {
		if found := link.FindStringSubmatch(mail.Text); mail.To == address && found != nil {
			tokens = append(tokens, found[1])
		}
	}
	require.Len(t, tokens, 1, "the mails to %s with a link to %s", address, page)
	return tokens[0]
}

// memberCallsText is something the test typed or was given, and the calls whose answers may say it. A secret is in
// nothing else that people read. An address may be in an audit list, which only the company's admins read.
type memberCallsText struct {
	what, text string
	isSecret   bool
	shownBy    []string
}

// memberCallsServer is a whole server with two companies in the shop, the mails it sent, and what it answered.
type memberCallsServer struct {
	*settingsServer
	mails *memberCallsMails
	// answered and refused have, by the name of a call, everything it answered when it was let through and when it was
	// refused.
	answered, refused map[string]string
	texts             []memberCallsText
}

func newMemberCallsServer(t *testing.T) *memberCallsServer {
	t.Helper()
	dsn, secretsKey := storetest.DSN(t), make([]byte, 32)
	core, logs := observer.New(zap.DebugLevel)
	s := &memberCallsServer{
		settingsServer: &settingsServer{
			signer: jwttest.NewSigner(t, "members"), logs: logs, secrets: service.NewProjectSecretVault(secretsKey),
		},
		mails: &memberCallsMails{}, answered: map[string]string{}, refused: map[string]string{},
	}
	srv, err := identityserver.New(context.Background(), identityserver.Options{
		Config: config.Config{ // #nosec G101 -- passkey relying-party settings are public WebAuthn metadata.
			PostgresDSN:                           dsn,
			DefaultTenantID:                       "tenant",
			DefaultProjectID:                      settingsShop,
			DeveloperProjectID:                    settingsConsole,
			StaffProjectID:                        settingsStaff,
			ConsoleEnabled:                        true,
			AdminAPISecret:                        "a-secret-of-the-operator-of-this-test",
			ProjectSecretsKey:                     base64.StdEncoding.EncodeToString(secretsKey),
			RevocationMode:                        config.RevocationModeSession,
			DefaultProjectAccessMode:              "open",
			AuthAllowLocal:                        true,
			PasswordSignupEnabled:                 true,
			PasswordResetEnabled:                  true,
			ManagedAccountsEnabled:                true,
			TenantSelectionEnabled:                true,
			SMTPFrom:                              "no-reply@example.com",
			AllowedOrigins:                        "http://localhost:9002",
			JWTExpirySeconds:                      900,
			RefreshExpirySeconds:                  604800,
			LoginMaxFailedAttempts:                5,
			LoginLockoutSeconds:                   900,
			PasskeyRPID:                           "localhost",
			PasskeyRPName:                         "MembersTest",
			PasskeyOrigin:                         "http://localhost:9002",
			QRLoginExpirySeconds:                  300,
			PasswordResetExpirySeconds:            3600,
			TenantInvitationExpirySeconds:         config.DefaultTenantInvitationExpirySeconds,
			TenantInvitationWindowSeconds:         config.DefaultTenantInvitationWindowSeconds,
			TenantInvitationMaxPerTenant:          config.DefaultTenantInvitationMaxPerTenant,
			TenantInvitationMaxPerInviter:         config.DefaultTenantInvitationMaxPerInviter,
			TenantInvitationMaxPerRecipient:       config.DefaultTenantInvitationMaxPerRecipient,
			TenantInvitationResendCooldownSeconds: config.DefaultTenantInvitationResendCooldownSeconds,
			RateLimitWindowSeconds:                config.DefaultRateLimitWindowSeconds,
			RateLimitPhoneMatchPerTenant:          config.DefaultRateLimitPhoneMatchPerTenant,
			RateLimitManagedAddressCheckPerTenant: config.DefaultRateLimitManagedAddressCheckPerTenant,
		},
		Logger:          zap.New(core),
		Signer:          s.signer,
		MetricsRegistry: prometheus.NewRegistry(),
		EmailTransport:  s.mails,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start(context.Background()))
	t.Cleanup(func() { assert.NoError(t, srv.Shutdown(context.Background())) })
	web := httptest.NewServer(srv.Handler())
	t.Cleanup(web.Close)
	s.web = identityv1connect.NewIdentityServiceClient(web.Client(), web.URL)

	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	s.db = store.New(pool)

	now := identity.NowMs()
	for _, project := range []string{settingsShop, settingsConsole, settingsStaff} {
		s.write(t, project, `INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
			VALUES ($2, $1, 'publishable', $2, '', 'active', $3)`, settingsKeyOf(project), now)
	}
	// The shop lets in whom a company invites, makes or has on its domain, and nobody else.
	s.write(t, settingsShop, `UPDATE projects SET config_json = '{
		"access":{"mode":"invite","admit_tenant_invitations":true,"admit_domain_join":true,"admit_managed_accounts":true},
		"passkey":{"source":"host_default"},
		"look":{"source":"host_default","name":"Shop","link_base":"`+memberCallsLink+`"}}' WHERE id = $1`)
	s.write(t, settingsShop, `INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ('acme', $1, 'Acme', 'claimed', $2, $2), ('beta', $1, 'Beta', 'claimed', $2, $2)`, now)
	// The domain was Acme's before anybody here proved an address on it.
	s.write(t, settingsShop, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms, allow_join)
		VALUES ('acme-domain', $1, 'acme', 'acme.example', 'dns_txt', 'verified', $2, $2, $2, true)`, now-time.Hour.Milliseconds())
	return s
}

// secret says that a text opens something, and which calls may answer with it.
func (s *memberCallsServer) secret(what, text string, shownBy ...string) string {
	s.texts = append(s.texts, memberCallsText{what: what, text: text, isSecret: true, shownBy: shownBy})
	return text
}

// personal says that a text tells who somebody is, and which calls may answer with it.
func (s *memberCallsServer) personal(what, text string, shownBy ...string) string {
	s.texts = append(s.texts, memberCallsText{what: what, text: text, shownBy: shownBy})
	return text
}

// signedIn adds an account of the shop and returns the headers of what they call.
func (s *memberCallsServer) signedIn(t *testing.T, name string, change ...func(*jwt.Claims)) http.Header {
	t.Helper()
	by := s.person(t, settingsShop, name, change...)
	s.secret("the token of "+name, strings.TrimPrefix(by.Get("Authorization"), "Bearer "))
	return by
}

// governs adds Olive, who owns Acme and is signed in there. Acme asks its people for a passkey, which she has.
func (s *memberCallsServer) governs(t *testing.T) http.Header {
	t.Helper()
	olive := s.signedIn(t, "olive", func(c *jwt.Claims) { c.Tenant, c.TenantRole = memberCallsAcme, identity.RoleOwner })
	s.place(t, "olive", identity.RoleOwner, "olive-address")
	s.write(t, settingsShop, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, version, updated_by, updated_at_ms)
		VALUES ($1, 'acme', '{"ways":["passkey"]}', '{}', 1, 'olive', $2)`, identity.NowMs())
	return olive
}

// place puts an account in Acme by one of its identifiers. The session it is signed in with has entered.
func (s *memberCallsServer) place(t *testing.T, name, role, identifierID string) {
	t.Helper()
	s.write(t, settingsShop, `INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, source, role, duties, status, created_at_ms, updated_at_ms, identifier_id)
		VALUES ($2, $1, 'acme', $3, 'added', $4, '{}', 'active', $5, $5, $6)`, name+"-at-acme", name, role, identity.NowMs(), identifierID)
	s.write(t, settingsShop, `INSERT INTO tenant_visits (project_id, sid, tenant_id, membership_id, entered_at_ms, last_used_at_ms)
		VALUES ($1, $2, 'acme', $3, $4, $4)`, name+"-session", name+"-at-acme", identity.NowMs())
}

// second adds one more address to an account, which its holder proved just now, and returns the identifier's id.
func (s *memberCallsServer) second(t *testing.T, name, address string) string {
	t.Helper()
	id := name + "-second-address"
	_, domain, found := strings.Cut(address, "@")
	require.True(t, found, address)
	s.write(t, settingsShop, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, is_main, state, added_at_ms, proved_at_ms, value_key_version)
		VALUES ($2, $1, $3, 'email', $4, $4, $5, 'sign_in', false, 'active', $6, $6, 0)`, id, name, address, domain, identity.NowMs())
	return id
}

// holding adds a credential of the shop, and returns the headers of a service that shows it in header.
func (s *memberCallsServer) holding(t *testing.T, kind, header string) http.Header {
	t.Helper()
	secret := s.secret("the secret of the "+kind, "only-a-service-of-the-shop-has-this-"+kind)
	digest := sha256.Sum256([]byte(secret))
	s.write(t, settingsShop, `INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
		VALUES ($2, $1, $3, $2, $4, 'active', $5)`, kind+"-of-the-shop", kind, hex.EncodeToString(digest[:]), identity.NowMs())
	h := s.visitor(settingsShop)
	h.Set(header, kind+"-of-the-shop."+secret)
	return h
}

// state is what became of an identifier.
func (s *memberCallsServer) state(t *testing.T, identifierID string) string {
	t.Helper()
	var state string
	require.NoError(t, s.db.QueryRow(identity.WithProject(t.Context(), identity.Project{ID: settingsShop}),
		`SELECT state FROM identifiers WHERE project_id = $1 AND id = $2`, settingsShop, identifierID).Scan(&state))
	return state
}

// memberCallsMessage is a message of the contract, by the type of its fields.
type memberCallsMessage[M any] interface {
	*M
	proto.Message
}

// memberCallsName is the name of the call a request is for.
func memberCallsName(request proto.Message) string {
	return strings.TrimSuffix(string(request.ProtoReflect().Descriptor().Name()), "Request")
}

// memberCallsLet sends a call that is let through, keeps what it answered, and returns that.
func memberCallsLet[Q, A any, PQ memberCallsMessage[Q], PA memberCallsMessage[A]](
	t *testing.T, s *memberCallsServer, by http.Header,
	call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), msg *Q,
) *A {
	t.Helper()
	name := memberCallsName(PQ(msg))
	answer, err := settingsSend(t, by, call, msg)
	require.NoError(t, err, name)
	s.answered[name] += protojson.Format(PA(answer))
	return answer
}

// memberCallsRefused sends a call that is refused: with a code, with these details and no others, and with its reason
// in one line of the log and nowhere else.
func memberCallsRefused[Q, A any, PQ memberCallsMessage[Q]](
	t *testing.T, s *memberCallsServer, by http.Header,
	call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), msg *Q,
	code connect.Code, reason refusal.Reason, details ...proto.Message,
) {
	t.Helper()
	name, before := memberCallsName(PQ(msg)), s.logs.Len()
	_, err := settingsSend(t, by, call, msg)
	var refused *connect.Error
	require.ErrorAs(t, err, &refused, name)
	assert.Equal(t, code, refused.Code(), "%s: %s", name, refused.Message())
	assert.NotContains(t, refused.Message(), string(reason), name)
	require.Len(t, refused.Details(), len(details), name)
	for i, detail := range refused.Details() {
		said, unread := detail.Value()
		require.NoError(t, unread, name)
		assert.True(t, proto.Equal(details[i], said), "%s was refused with %v", name, said)
	}

	var lines []map[string]any
	for _, line := range s.logs.All()[before:] {
		if refusal.IsRefusalMessage(line.Message) {
			lines = append(lines, line.ContextMap())
		}
	}
	s.refused[name] += refused.Error()
	if refusal.Sampled(reason) && len(lines) == 0 {
		return // Anybody can cause it at will, so only some of its lines are written.
	}
	require.Len(t, lines, 1, "the lines that say %s was refused", name)
	assert.Equal(t, string(reason), lines[0]["reason"], name)
	assert.Equal(t, name, lines[0]["procedure"])
}

// nothingLeaked looks for every text of the run in every answer, in every line of the log and, for one that opens
// something, in the audit lists. It names what it found and does not print it.
func (s *memberCallsServer) nothingLeaked(t *testing.T) {
	t.Helper()
	var log strings.Builder
	for _, line := range s.logs.All() {
		fmt.Fprintf(&log, "%s %v\n", line.Message, line.ContextMap())
	}
	kept := s.kept(t)
	for _, it := range s.texts {
		require.NotEmpty(t, it.text, it.what)
		for name, answer := range s.answered {
			if strings.Contains(answer, it.text) {
				assert.Contains(t, it.shownBy, name, "%s is in an answer", it.what)
			}
		}
		for name, answer := range s.refused {
			assert.False(t, strings.Contains(answer, it.text), "%s is in a refusal of %s", it.what, name)
		}
		assert.False(t, strings.Contains(log.String(), it.text), "%s is in the log", it.what)
		if it.isSecret {
			assert.False(t, strings.Contains(kept, it.text), "%s is in an audit list", it.what)
		}
	}
}

func TestEveryMemberCallThroughItsHandler(t *testing.T) {
	t.Parallel()
	s := newMemberCallsServer(t)
	olive, visitor := s.governs(t), s.visitor(settingsShop)

	t.Run("an invitation to an address", func(t *testing.T) {
		ivy, frank := s.signedIn(t, "ivy"), s.signedIn(t, "frank")
		ivysAddress := s.personal("the invited address", "ivy@example.com", "CreateTenantInvitation", "GetTenantInvitation",
			"ListTenantInvitations", "AcceptTenantInvitation", "ListTenantMembers")
		kaisAddress := s.personal("the address of the revoked invitation", "kai@example.com", "CreateTenantInvitation",
			"ListTenantInvitations", "RevokeTenantInvitation")

		sent := memberCallsLet(t, s, olive, s.web.CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: memberCallsAcme, Email: ivysAddress, Role: identity.RoleMember, Note: "See you on Monday.",
		})
		assert.Equal(t, identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT, sent.GetEmailSendStatus())
		assert.Empty(t, sent.GetRawToken(), "the link is for the reader of the mailbox alone")
		assert.Equal(t, identity.InvitationPending, sent.GetInvitation().GetStatus())
		assert.Equal(t, "olive", sent.GetInvitation().GetInvitedBy())
		token := s.secret("the token of an invitation", s.mails.tokenTo(t, ivysAddress, "tenant-invitation"))

		shown := memberCallsLet(t, s, visitor, s.web.GetTenantInvitation, &identitypb.GetTenantInvitationRequest{Token: token})
		assert.Equal(t, "Acme", shown.GetTenantName())
		assert.Equal(t, "olive", shown.GetInviterName())
		assert.Equal(t, ivysAddress, shown.GetEmail())
		assert.Equal(t, "See you on Monday.", shown.GetNote())
		assert.True(t, shown.GetAccountExists())
		memberCallsRefused(t, s, visitor, s.web.GetTenantInvitation, &identitypb.GetTenantInvitationRequest{
			Token: s.secret("a token nobody was sent", "a-token-that-nobody-was-ever-sent"),
		}, connect.CodeNotFound, refusal.InvitationNotFound)

		toKai := memberCallsLet(t, s, olive, s.web.CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: memberCallsAcme, Email: kaisAddress, Role: identity.RoleMember,
		})
		s.secret("the token of the revoked invitation", s.mails.tokenTo(t, kaisAddress, "tenant-invitation"))
		listed := memberCallsLet(t, s, olive, s.web.ListTenantInvitations, &identitypb.ListTenantInvitationsRequest{TenantId: memberCallsAcme})
		var open []string
		for _, invitation := range listed.GetInvitations() {
			open = append(open, invitation.GetId())
		}
		assert.ElementsMatch(t, []string{sent.GetInvitation().GetId(), toKai.GetInvitation().GetId()}, open)
		// Nothing in the area refuses a list. It is the gate that keeps one company's from another's owner.
		memberCallsRefused(t, s, olive, s.web.ListTenantInvitations, &identitypb.ListTenantInvitationsRequest{TenantId: memberCallsBeta},
			connect.CodePermissionDenied, refusal.CallerOtherTenant)

		revoked := memberCallsLet(t, s, olive, s.web.RevokeTenantInvitation, &identitypb.RevokeTenantInvitationRequest{
			TenantId: memberCallsAcme, InvitationId: toKai.GetInvitation().GetId(),
		})
		assert.Equal(t, identity.InvitationRevoked, revoked.GetInvitation().GetStatus())
		memberCallsRefused(t, s, olive, s.web.RevokeTenantInvitation, &identitypb.RevokeTenantInvitationRequest{
			TenantId: memberCallsAcme, InvitationId: "no-such-invitation",
		}, connect.CodeNotFound, refusal.InvitationNotFound)

		memberCallsRefused(t, s, frank, s.web.AcceptTenantInvitation, &identitypb.AcceptTenantInvitationRequest{Token: token},
			connect.CodePermissionDenied, refusal.InvitationOtherAddress)
		accepted := memberCallsLet(t, s, ivy, s.web.AcceptTenantInvitation, &identitypb.AcceptTenantInvitationRequest{Token: token})
		assert.Equal(t, "ivy", accepted.GetMembership().GetUserId())
		assert.Equal(t, identity.PlaceActive, accepted.GetMembership().GetStatus())
		assert.Equal(t, ivysAddress, accepted.GetMembership().GetThrough())
		assert.Positive(t, accepted.GetExpiresIn())
		s.secret("the token for the company", accepted.GetAccessToken(), "AcceptTenantInvitation")

		members := memberCallsLet(t, s, olive, s.web.ListTenantMembers, &identitypb.ListTenantMembersRequest{TenantId: memberCallsAcme})
		roles := map[string]string{}
		for _, member := range members.GetMembers() {
			roles[member.GetUserId()] = member.GetRole()
		}
		assert.Equal(t, map[string]string{"olive": identity.RoleOwner, "ivy": identity.RoleMember}, roles)
		memberCallsRefused(t, s, olive, s.web.ListTenantMembers, &identitypb.ListTenantMembersRequest{TenantId: memberCallsBeta},
			connect.CodePermissionDenied, refusal.CallerOtherTenant)
	})

	t.Run("an account the company makes", func(t *testing.T) {
		address := s.personal("the address of an account the company made", "casey@acme.example", "CreateTenantInvitation",
			"ResetManagedAccount", "SignUpWithTenantInvitation")
		delivery := s.personal("where the link of a made account goes", "letters@example.com", "CreateTenantInvitation")
		elsewhere := s.personal("an address of nobody here", "elsewhere@example.com")
		casey := &identitypb.ManagedAddress{Username: "casey", Domain: "acme.example"}
		check := &identitypb.CheckManagedAddressesRequest{TenantId: memberCallsAcme, Addresses: []*identitypb.ManagedAddress{casey}}

		before := memberCallsLet(t, s, olive, s.web.CheckManagedAddresses, check)
		require.Len(t, before.GetResults(), 1)
		assert.Equal(t, identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_FREE, before.GetResults()[0].GetStatus())
		memberCallsRefused(t, s, olive, s.web.CheckManagedAddresses, &identitypb.CheckManagedAddressesRequest{TenantId: memberCallsAcme},
			connect.CodeInvalidArgument, refusal.MadeAccountInvalid)

		made := memberCallsLet(t, s, olive, s.web.CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: memberCallsAcme, Email: delivery, Role: identity.RoleMember,
			AccountUsername: casey.GetUsername(), AccountDomain: casey.GetDomain(), DisplayName: "Casey",
		})
		assert.Equal(t, identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT, made.GetEmailSendStatus())
		assert.Empty(t, made.GetRawToken())
		assert.True(t, made.GetInvitation().GetIsManagedSetup())
		assert.Equal(t, address, made.GetInvitation().GetAccountAddress())
		s.secret("the token of a set-up link", s.mails.tokenTo(t, delivery, "tenant-invitation"))
		userID := made.GetInvitation().GetUserId()
		require.NotEmpty(t, userID)

		memberCallsRefused(t, s, olive, s.web.ResetManagedAccount, &identitypb.ResetManagedAccountRequest{
			TenantId: memberCallsAcme, UserId: userID, DeliveryAddress: elsewhere, HandOver: true,
		}, connect.CodeInvalidArgument, refusal.MadeDeliveryElsewhere)
		reset := memberCallsLet(t, s, olive, s.web.ResetManagedAccount, &identitypb.ResetManagedAccountRequest{
			TenantId: memberCallsAcme, UserId: userID, HandOver: true,
		})
		assert.Equal(t, identitypb.EmailSendStatus_EMAIL_SEND_STATUS_UNSPECIFIED, reset.GetEmailSendStatus())
		assert.Empty(t, reset.GetInvitation().GetEmail(), "a code that is handed over goes to no address")
		code := s.secret("the code that was handed over", reset.GetSetupCode(), "ResetManagedAccount")

		password := s.secret("the password of a made account", "Four grey herons, 2 by the lake")
		memberCallsRefused(t, s, visitor, s.web.SignUpWithTenantInvitation, &identitypb.SignUpWithTenantInvitationRequest{
			Token: s.secret("a wrong code", "WRNGWRNGWRNG"), AccountName: address, Password: password,
		}, connect.CodeUnauthenticated, refusal.SetupCodeWrong)
		entered := memberCallsLet(t, s, visitor, s.web.SignUpWithTenantInvitation, &identitypb.SignUpWithTenantInvitationRequest{
			Token: code, AccountName: address, Name: "Casey", Password: password,
		})
		assert.Equal(t, userID, entered.GetUser().GetId())
		s.secret("the access token of a made account", entered.GetAccessToken(), "SignUpWithTenantInvitation")
		s.secret("the refresh token of a made account", entered.GetRefreshToken(), "SignUpWithTenantInvitation")

		after := memberCallsLet(t, s, olive, s.web.CheckManagedAddresses, check)
		require.Len(t, after.GetResults(), 1)
		assert.Equal(t, identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_MANAGED_BY_THIS_TENANT, after.GetResults()[0].GetStatus())
		memberCallsRefused(t, s, olive, s.web.CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: memberCallsAcme, Email: elsewhere, Role: identity.RoleMember,
			AccountUsername: casey.GetUsername(), AccountDomain: casey.GetDomain(), DisplayName: "Casey",
		}, connect.CodeAlreadyExists, refusal.MadeAccountRefused, &identitypb.ManagedAccountRefusedDetails{
			Reason: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_MANAGED_BY_THIS_TENANT,
		})
	})

	t.Run("an invitation to the project", func(t *testing.T) {
		ada := s.signedIn(t, "ada", func(c *jwt.Claims) { c.Role = identity.RoleAdmin })
		s.write(t, settingsShop, `UPDATE users SET role = 'admin' WHERE project_id = $1 AND id = 'ada'`)
		cora := s.owner(t)
		s.secret("the token of cora", strings.TrimPrefix(cora.Get("Authorization"), "Bearer "))
		ninasAddress := s.personal("an address invited to the project", "nina@example.com", "InviteUser", "AcceptInvitation")
		omarsAddress := s.personal("an address invited from the console", "omar@example.com", "InviteProjectUser")
		held := s.personal("the address of an account that is there", "olive@example.com", "GetTenantInvitation", "ListTenantMembers")

		invited := memberCallsLet(t, s, ada, s.web.InviteUser, &identitypb.InviteUserRequest{
			Email: ninasAddress, Name: "Nina", Role: identity.RoleMember,
		})
		memberCallsRefused(t, s, ada, s.web.InviteUser, &identitypb.InviteUserRequest{
			Email: s.personal("an address to make an account for at once", "pat@example.com"), Name: "Pat", CreateImmediately: true,
		}, connect.CodeInvalidArgument, refusal.InvitationHandsOver)

		accept := &identitypb.AcceptInvitationRequest{
			InvitationToken: s.secret("the token of a project's invitation", s.mails.tokenTo(t, ninasAddress, "accept-invitation")),
			Password:        s.secret("the password of who was invited", "Seven brown foxes, 3 in the snow"),
			Name:            "Nina",
		}
		entered := memberCallsLet(t, s, visitor, s.web.AcceptInvitation, accept)
		assert.Equal(t, invited.GetUser().GetId(), entered.GetUser().GetId())
		s.secret("the access token of who was invited", entered.GetAccessToken(), "AcceptInvitation")
		s.secret("the refresh token of who was invited", entered.GetRefreshToken(), "AcceptInvitation")
		memberCallsRefused(t, s, visitor, s.web.AcceptInvitation, accept, connect.CodeFailedPrecondition, refusal.InvitationNotOpen)

		fromConsole := memberCallsLet(t, s, cora, s.web.InviteProjectUser, &identitypb.InviteProjectUserRequest{
			ProjectId: settingsShop, Email: omarsAddress, Name: "Omar", Role: identity.RoleMember,
		})
		assert.True(t, fromConsole.GetEmailSent())
		assert.Equal(t, omarsAddress, fromConsole.GetUser().GetEmail())
		s.secret("the token of an invitation from the console", s.mails.tokenTo(t, omarsAddress, "accept-invitation"))
		memberCallsRefused(t, s, cora, s.web.InviteProjectUser, &identitypb.InviteProjectUserRequest{
			ProjectId: settingsShop, Email: held, Name: "Olive", Role: identity.RoleMember,
		}, connect.CodeAlreadyExists, refusal.InvitationAddressHeld)
	})

	t.Run("a place", func(t *testing.T) {
		s.signedIn(t, "bea")
		s.place(t, "bea", identity.RoleMember, "bea-address")

		suspended := memberCallsLet(t, s, olive, s.web.SuspendTenantMember, &identitypb.SuspendTenantMemberRequest{TenantId: memberCallsAcme, UserId: "bea"})
		assert.Equal(t, identity.PlaceSuspended, suspended.GetMembership().GetStatus())
		memberCallsRefused(t, s, olive, s.web.SuspendTenantMember, &identitypb.SuspendTenantMemberRequest{TenantId: memberCallsAcme, UserId: "olive"},
			connect.CodeInvalidArgument, refusal.MemberIsCaller)

		restored := memberCallsLet(t, s, olive, s.web.RestoreTenantMember, &identitypb.RestoreTenantMemberRequest{TenantId: memberCallsAcme, UserId: "bea"})
		assert.Equal(t, identity.PlaceActive, restored.GetMembership().GetStatus())
		memberCallsRefused(t, s, olive, s.web.RestoreTenantMember, &identitypb.RestoreTenantMemberRequest{TenantId: memberCallsAcme, UserId: "olive"},
			connect.CodeInvalidArgument, refusal.MemberIsCaller)

		endsAt := timestamppb.New(time.Now().Add(30 * 24 * time.Hour).Truncate(time.Millisecond))
		ending := memberCallsLet(t, s, olive, s.web.SetMembershipEnd, &identitypb.SetMembershipEndRequest{TenantId: memberCallsAcme, UserId: "bea", EndsAt: endsAt})
		assert.True(t, proto.Equal(endsAt, ending.GetMembership().GetEndsAt()), "the place ends at %v", ending.GetMembership().GetEndsAt())
		memberCallsRefused(t, s, olive, s.web.SetMembershipEnd, &identitypb.SetMembershipEndRequest{TenantId: memberCallsAcme, UserId: "olive", EndsAt: endsAt},
			connect.CodeFailedPrecondition, refusal.MemberLastOwner)

		removed := memberCallsLet(t, s, olive, s.web.RemoveTenantMember, &identitypb.RemoveTenantMemberRequest{TenantId: memberCallsAcme, UserId: "bea"})
		assert.Zero(t, removed.GetAddressesTakenBack(), "the address is not on a domain of the company's")
		assert.Equal(t, identity.IdentifierActive, s.state(t, "bea-address"))
		memberCallsRefused(t, s, olive, s.web.RemoveTenantMember, &identitypb.RemoveTenantMemberRequest{TenantId: memberCallsAcme, UserId: "olive"},
			connect.CodeFailedPrecondition, refusal.MemberLastOwner)
	})

	t.Run("an address", func(t *testing.T) {
		gus := s.signedIn(t, "gus")
		s.place(t, "gus", identity.RoleMember, "gus-address")
		other := s.personal("the other address of a member", "gus.at.home@example.com", "SetMembershipAddress")
		moved := memberCallsLet(t, s, gus, s.web.SetMembershipAddress, &identitypb.SetMembershipAddressRequest{
			TenantId: memberCallsAcme, IdentifierId: s.second(t, "gus", other),
		})
		assert.Equal(t, memberCallsAcme, moved.GetTenant().GetTenantId())
		assert.Equal(t, other, moved.GetTenant().GetThrough())
		memberCallsRefused(t, s, gus, s.web.SetMembershipAddress, &identitypb.SetMembershipAddressRequest{
			TenantId: memberCallsAcme, IdentifierId: "olive-address",
		}, connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn)

		s.signedIn(t, "hana")
		hanasAddress := s.personal("the address that was taken back", "hana@acme.example")
		hanas := s.second(t, "hana", hanasAddress)
		s.place(t, "hana", identity.RoleMember, hanas)
		memberCallsLet(t, s, olive, s.web.TakeBackAddress, &identitypb.TakeBackAddressRequest{
			TenantId: memberCallsAcme, Address: hanasAddress, ClientRequestId: "take-back-one",
		})
		assert.Equal(t, identity.IdentifierTakenBack, s.state(t, hanas))
		assert.Equal(t, identity.IdentifierActive, s.state(t, "hana-address"), "their own address stays")
		memberCallsRefused(t, s, olive, s.web.TakeBackAddress, &identitypb.TakeBackAddressRequest{
			TenantId: memberCallsAcme, Address: s.personal("an address of nobody's company", "nobody@example.com"), ClientRequestId: "take-back-two",
		}, connect.CodeFailedPrecondition, refusal.TakeBackNotOurs)

		s.signedIn(t, "rae")
		raes := s.second(t, "rae", s.personal("the address of an account that is let go", "rae@acme.example", "ReleaseAccount"))
		s.place(t, "rae", identity.RoleMember, raes)
		s.write(t, settingsShop, `INSERT INTO credentials_under_tenant (project_id, user_id, kind, credential_id, tenant_id, added_at_ms, release_asked_at_ms)
			VALUES ($1, 'rae', 'identifier', $2, 'acme', $3, $3)`, raes, identity.NowMs())
		memberCallsRefused(t, s, olive, s.web.ReleaseAccount, &identitypb.ReleaseAccountRequest{
			TenantId: memberCallsAcme, UserId: "rae", IdentifierId: "rae-address",
		}, connect.CodeFailedPrecondition, refusal.ReleaseNotAsked)
		released := memberCallsLet(t, s, olive, s.web.ReleaseAccount, &identitypb.ReleaseAccountRequest{
			TenantId: memberCallsAcme, UserId: "rae", IdentifierId: raes,
		})
		assert.Equal(t, int32(1), released.GetSessionsEnded())
		assert.Equal(t, "rae", released.GetMembership().GetUserId())
	})

	t.Run("joining by the domain", func(t *testing.T) {
		jo := s.signedIn(t, "jo")
		josAddress := s.personal("the address somebody joined by", "jo@acme.example", "JoinTenantByDomain")
		s.second(t, "jo", josAddress)

		offered := memberCallsLet(t, s, jo, s.web.ListJoinableTenants, &identitypb.ListJoinableTenantsRequest{})
		require.Len(t, offered.GetTenants(), 1)
		assert.Equal(t, memberCallsAcme, offered.GetTenants()[0].GetTenantId())
		assert.Equal(t, "Acme", offered.GetTenants()[0].GetName())
		// Nothing in the area refuses this list either: whoever has no company to join gets an empty one.
		memberCallsRefused(t, s, visitor, s.web.ListJoinableTenants, &identitypb.ListJoinableTenantsRequest{},
			connect.CodeUnauthenticated, refusal.MissingBearer)

		memberCallsRefused(t, s, jo, s.web.JoinTenantByDomain, &identitypb.JoinTenantByDomainRequest{TenantId: memberCallsBeta},
			connect.CodePermissionDenied, refusal.DomainJoinNotOffered)
		joined := memberCallsLet(t, s, jo, s.web.JoinTenantByDomain, &identitypb.JoinTenantByDomainRequest{TenantId: memberCallsAcme})
		assert.Equal(t, identity.PlaceActive, joined.GetMembership().GetStatus())
		assert.Equal(t, josAddress, joined.GetMembership().GetThrough())
	})

	t.Run("the phones of a company's people", func(t *testing.T) {
		directory := s.holding(t, "directory_reader", handlers.DirectoryKeyHeader)
		s.signedIn(t, "pam")
		s.place(t, "pam", identity.RoleMember, "pam-address")
		number := s.personal("the number of a member", "+15550100")
		s.write(t, settingsShop, `INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, is_main, state, added_at_ms, proved_at_ms, value_key_version, findable)
			VALUES ('pam-phone', $1, 'pam', 'phone', $2, '', '', 'sign_in', false, 'active', $3, $3, 0, true)`, number, identity.NowMs())
		theirs, nobodys := sha256.Sum256([]byte(number)), sha256.Sum256([]byte("+15550199"))
		s.personal("the digest of a member's number", hex.EncodeToString(theirs[:]))
		s.personal("the digest of a member's number, as an app sends it", base64.StdEncoding.EncodeToString(theirs[:]))

		found := memberCallsLet(t, s, directory, s.web.MatchTenantMemberPhones, &identitypb.MatchTenantMemberPhonesRequest{
			TenantId: memberCallsAcme, PhoneNumberHashes: [][]byte{nobodys[:], theirs[:]},
		})
		assert.Equal(t, []string{"pam"}, found.GetUserIds())
		memberCallsRefused(t, s, directory, s.web.MatchTenantMemberPhones, &identitypb.MatchTenantMemberPhonesRequest{
			TenantId: memberCallsAcme, PhoneNumberHashes: [][]byte{theirs[:31]},
		}, connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid)
	})

	t.Run("the word of the product's staff", func(t *testing.T) {
		operator := s.holding(t, "tenant_operator", middleware.TenantOperatorKeyHeader)
		s.signedIn(t, "tess")
		s.signedIn(t, "abe")

		appointed := memberCallsLet(t, s, operator, s.web.AdminAddTenantAdmin, &identitypb.AdminAddTenantAdminRequest{
			ProjectId: settingsShop, TenantId: memberCallsBeta, UserId: "tess", Role: identity.RoleOwner, Reason: "Its only owner left.",
		})
		assert.Equal(t, "tess", appointed.GetMembership().GetUserId())
		assert.Equal(t, identity.RoleOwner, appointed.GetMembership().GetRole())
		assert.Equal(t, identity.PlaceActive, appointed.GetMembership().GetStatus())
		memberCallsRefused(t, s, operator, s.web.AdminAddTenantAdmin, &identitypb.AdminAddTenantAdminRequest{
			ProjectId: settingsShop, TenantId: memberCallsAcme, UserId: "tess", Role: identity.RoleOwner, Reason: "Its only owner left.",
		}, connect.CodeFailedPrecondition, refusal.StaffTenantGoverned)

		added := memberCallsLet(t, s, operator, s.web.AdminAddTenantMember, &identitypb.AdminAddTenantMemberRequest{
			ProjectId: settingsShop, TenantId: memberCallsBeta, UserId: "abe", Reason: "Its owner asked for them.",
		})
		assert.Equal(t, "abe", added.GetMembership().GetUserId())
		assert.Equal(t, identity.RoleMember, added.GetMembership().GetRole())
		memberCallsRefused(t, s, operator, s.web.AdminAddTenantMember, &identitypb.AdminAddTenantMemberRequest{
			ProjectId: settingsShop, TenantId: memberCallsBeta, UserId: "nobody", Reason: "Its owner asked for them.",
		}, connect.CodeNotFound, refusal.StaffTargetUnknown)
	})

	assert.ElementsMatch(t, memberCallsAll, slices.Collect(maps.Keys(s.answered)), "the calls that were let through")
	assert.ElementsMatch(t, memberCallsAll, slices.Collect(maps.Keys(s.refused)), "the calls that were refused")
	s.nothingLeaked(t)
}
